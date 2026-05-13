use std::cmp::max;
use std::collections::BTreeSet;
use std::fs;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use libbpf_rs::MapCore;
use libbpf_rs::Xdp;
use libbpf_rs::XdpFlags;

use libc::{if_nametoindex};

use clap::Parser;
use ctrlc;
use sysinfo::System;

mod utils {
    pub mod btree_node;
    pub mod btree_node_cm;
    pub mod constants;
    pub mod monitoring;
}

mod strategies {
    pub mod probabilistic;
    pub mod probabilistic_cm;
}

use crate::strategies::probabilistic::ProbabilisticSampling;
use crate::strategies::probabilistic_cm::{N_HASHES,COUNTMIN_ENTRY_SIZE,COUNTMIN_SIZE, ProbabilisticSamplingCm};
use crate::utils::btree_node::BTreeNode;
use crate::utils::btree_node_cm::BTreeNodeCM;
use crate::utils::constants::*;
use crate::utils::monitoring::{monitor_cpus, monitor_dropped_pkts_suricata};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(
        short,
        long,
        required = true,
        help = "Network interface to attach the XDP program to"
    )]
    interface: String,
    #[arg(short, long, required = true, help = "Suricata folder to monitor")]
    suricata_folder: String,
    #[arg(
        short,
        long,
        required = true,
        help = "Suricata cores range (e.g., 16-32 or 16,32)"
    )]
    cores_range: String,
    #[arg(
        short,
        long,
        required = false,
        default_value = "probabilistic",
        help = "Sampling type: probabilistic or probabilistic_cm"
    )]
    type_sampling: Option<String>,
}

struct ParsedArgs {
    if_index: u32,
    suricata_folder: String,
    cores_start: u8,
    cores_end: u8,
    type_sampling: String,
}

fn process_args() -> ParsedArgs {
    let args = Args::parse();
    println!("Interface: {}", args.interface);
    println!("Suricata folder: {}", args.suricata_folder);
    println!("Cores range: {}", args.cores_range);
    println!("Sampling type: {}", args.type_sampling.as_ref().unwrap());

    let cores: Vec<&str> = args.cores_range.split(&[',', '-'][..]).collect();
    let start_core: u8;
    let end_core: u8;
    if cores.len() == 2 {
        start_core = cores[0].parse().expect("Invalid start core");
        end_core = cores[1].parse().expect("Invalid end core");
    } else {
        println!("Invalid cores range format. Use 'start-end' or 'core1,core2,...'");
        std::process::exit(1);
    }

    let if_name = std::ffi::CString::new(args.interface)
        .expect("Failed to convert interface name to CString");
    let if_index = unsafe { if_nametoindex(if_name.as_ptr()) };

    return ParsedArgs {
        if_index,
        suricata_folder: args.suricata_folder,
        cores_start: start_core,
        cores_end: end_core,
        type_sampling: args.type_sampling.unwrap(),
    };
}

enum SamplingClass {
    Probabilistic(ProbabilisticSampling),
    ProbabilisticCm(ProbabilisticSamplingCm),
}

impl SamplingClass {
    fn increase_k(&mut self, hard_start: bool) {
        match self {
            SamplingClass::Probabilistic(s) => s.increase_k(hard_start),
            SamplingClass::ProbabilisticCm(s) => s.increase_k(hard_start),
        }
    }

    fn decrease_k(&mut self, hard_stop: bool) {
        match self {
            SamplingClass::Probabilistic(s) => s.decrease_k(hard_stop),
            SamplingClass::ProbabilisticCm(s) => s.decrease_k(hard_stop),
        }
    }

    fn increase_sampling(
        &mut self,
        bpf_object: &libbpf_rs::Object,
        ordered_flows: BTreeSet<BTreeNode>,
        ordered_cm_pos: BTreeSet<BTreeNodeCM>,
        total_packets: u64,
    ) {
        match self {
            SamplingClass::Probabilistic(s) => {
                s.increase_sampling(bpf_object, ordered_flows, total_packets);
            }
            SamplingClass::ProbabilisticCm(s) => {
                s.increase_sampling(bpf_object, ordered_cm_pos, total_packets);
            }
        }
    }

    fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        match self {
            SamplingClass::Probabilistic(s) => s.decrease_sampling(bpf_object),
            SamplingClass::ProbabilisticCm(s) => s.decrease_sampling(bpf_object),
        }
    }
}

fn order_flows(bpf_object: &libbpf_rs::Object) -> (BTreeSet<BTreeNode>, u64) {
    let mut total_packets: u64 = 0;
    let mut ordered_flows = BTreeSet::<BTreeNode>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        let map_entries_count = map.keys().count() as u32;
        println!("(Ordering) Timestamp {} - Found flow_monitor map. {} entries found.", chrono::Utc::now().timestamp_millis(), map_entries_count);
        let batch_map_iter = match map.lookup_batch(map_entries_count, libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY) {
            Ok(iter) => iter,
            Err(_) => return (ordered_flows, total_packets),
        };

        for (key, value) in batch_map_iter {
            if value.is_empty() == false && value.len() >= 12 {
                let packet_count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                ordered_flows.insert(BTreeNode {
                    packet_count: packet_count as u64,
                    flow_key: key.clone(),
                });
                total_packets += packet_count as u64;
            }
        }
        println!("(Ordering) Timestamp {} - Finished reading flow_monitor map and ordering flows.", chrono::Utc::now().timestamp_millis());
    }
    (ordered_flows, total_packets)
}

fn order_cms_positions(bpf_object: &libbpf_rs::Object) -> (BTreeSet<BTreeNodeCM>, u64) {
    let mut total_packets: [u64; N_HASHES as usize] = [0u64; N_HASHES as usize];
    let mut ordered_cm_pos = BTreeSet::<BTreeNodeCM>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "countmin") {
        let mut hash_id = 0;
        let mut hash_array_pos = 0;

        let key = (0u32).to_le_bytes().to_vec();
        if let Some(countmin) = map.lookup(&key, libbpf_rs::MapFlags::ANY).expect("Failed to lookup batch from countmin map"){
            for cm_entry in countmin.chunks(COUNTMIN_ENTRY_SIZE) {
                if cm_entry.is_empty() == false && cm_entry.len() >= COUNTMIN_ENTRY_SIZE {
                    if hash_array_pos > 0 && hash_array_pos % COUNTMIN_SIZE == 0 {
                        hash_id += 1;
                        hash_array_pos = 0;
                    }

                    let packet_count = u32::from_le_bytes([cm_entry[0], cm_entry[1], cm_entry[2], cm_entry[3]]);
                    if packet_count == 0 {
                        hash_array_pos += 1;
                        continue;
                    }

                    ordered_cm_pos.insert(BTreeNodeCM {
                        packet_count: packet_count as u64,
                        hash_id,
                        hash_array_pos,
                    });
                    
                    total_packets[hash_id as usize] += packet_count as u64;
                    hash_array_pos += 1;
                }
            }
        }
        println!("(Ordering) Timestamp {} - Finished reading countmin map. Packets per CMS: {:?}.", chrono::Utc::now().timestamp_millis(), total_packets);
        println!("(Ordering) Timestamp {} - Finished reading countmin map. Total CMS positions with count > 0: {}.", chrono::Utc::now().timestamp_millis(), ordered_cm_pos.len());
    }
    (ordered_cm_pos, total_packets[0])
}

fn main() {
    let args = process_args();

    let ebpf_file_path = format!(
        "{}/bpf/strategies/{}.c",
        env!("CARGO_MANIFEST_DIR"),
        args.type_sampling
    );
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let bpf_object = Arc::new(
        libbpf_rs::ObjectBuilder::default()
            .open_memory(data)
            .unwrap()
            .load()
            .unwrap(),
    );
    let prog_name = format!("{}_sampling", args.type_sampling);
    let prog = bpf_object
        .progs_mut()
        .find(|x| x.name() == prog_name.as_str())
        .expect(&format!("Failed to find program `{}`", prog_name));

    let xdp_flags = XdpFlags::DRV_MODE;
    let xdp_prog = Xdp::new(prog.as_fd());
    if let Err(e) = xdp_prog.attach(
        args.if_index.try_into().expect("Failed converting to i32"),
        XdpFlags::from_bits_retain(xdp_flags.bits()),
    ) {
        panic!("Failed to attach XDP program: {}", e);
    }

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        println!("Ctrl+C pressed. Exiting loop and detaching XDP");
    })
    .expect("Error setting Ctrl-C handler");

    let s = System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_cpu(sysinfo::CpuRefreshKind::everything()),
    );
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);

    let mut sampling_class = if args.type_sampling == "probabilistic_cm" {
        SamplingClass::ProbabilisticCm(ProbabilisticSamplingCm::new(TRAFFIC_THRESHOLD_PERCENTAGE))
    } else {
        SamplingClass::Probabilistic(ProbabilisticSampling::new(TRAFFIC_THRESHOLD_PERCENTAGE))
    };

    let action = Arc::new(std::sync::Mutex::new(SamplingMetric::Nothing));
    let action_cl = action.clone();

    let k_changed = Arc::new(AtomicBool::new(false));
    let k_changed_cl = k_changed.clone();

    let _monitor_metrics = thread::spawn(move || {
        let mut sys = s;
        let mut prev_packets = 0u64;
        let mut prev_drops = 0u64;
        let mut drops_percent: f64;
        loop {
            let cpu_usages = monitor_cpus(&mut sys, args.cores_start, args.cores_end);
            let avg = if cpu_usages.is_empty() {
                0.0
            } else {
                cpu_usages.iter().sum::<f32>() / cpu_usages.len() as f32
            };

            let monitoring_output = monitor_dropped_pkts_suricata(&args.suricata_folder.clone(), prev_packets, prev_drops);
            (prev_packets, prev_drops, drops_percent) = if let Some((prev_packets, prev_drops, drops_percent)) = monitoring_output {
                (prev_packets, prev_drops, drops_percent)
            } else {
                (prev_packets, prev_drops, -1.0)
            };

            let cpu_usage_decision = if avg > INCREASE_CPU_USAGE_THRESHOLD {
                SamplingMetric::CpuUsageIncrease
            } else if avg < DECREASE_CPU_USAGE_THRESHOLD {
                SamplingMetric::CpuUsageDecrease
            } else {
                SamplingMetric::Nothing
            };

            let dropped_pkts_decision = if drops_percent > DROPPED_PACKETS_THRESHOLD {
                SamplingMetric::DroppedPacketsIncrease
            /*} else if drops_percent == 0.0 {
                SamplingMetric::DroppedPacketsDecrease */
            } else {
                SamplingMetric::Nothing
            };

            let decision = max(cpu_usage_decision, dropped_pkts_decision);
            println!(
                "(Metric) Timestamp {} - Average CPU usage across monitored cores: {:.2}%. Drops percentage from Suricata: {}%., decision: {:?}",
                chrono::Utc::now().timestamp_millis(), avg, drops_percent, decision
            );

            *action_cl.lock().unwrap() = decision;
            k_changed_cl.store(true, Ordering::SeqCst);
            thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL));
        }
    });

    println!("Running XDP program. Press CTRL-C to gracefully stop it");

    let t_bpf_object_clone = bpf_object.clone(); 
    let t_sampling_type = args.type_sampling.clone();

    let ordered_flows = Arc::new(Mutex::new(BTreeSet::<BTreeNode>::new()));
    let ordered_cm_pos = Arc::new(Mutex::new(BTreeSet::<BTreeNodeCM>::new()));
    let total_packets = Arc::new(Mutex::new(0u64));
    
    let t_ordered_flows = ordered_flows.clone();
    let t_ordered_cm_pos = ordered_cm_pos.clone();
    let t_total_packets = total_packets.clone();

    let ebpf_monitor_ready = Arc::new(AtomicBool::new(false));
    let t_ebpf_monitor_ready = ebpf_monitor_ready.clone();

    let _order_map = thread::spawn(move || {
        loop {
            println!("(Ordering) Timestamp {} - Spawning thread to compute top flows and adjust sampling...", chrono::Utc::now().timestamp_millis());        
            if t_sampling_type == "probabilistic_cm" {
                let (cm_pos, packets) = order_cms_positions(&t_bpf_object_clone);
                let mut ordered_cm_pos = t_ordered_cm_pos.lock().unwrap();
                *ordered_cm_pos = cm_pos;
                let mut total_packets_lock = t_total_packets.lock().unwrap();
                *total_packets_lock = packets;
            } else {
                let (flows, packets) = order_flows(&t_bpf_object_clone);
                let mut ordered_flows = t_ordered_flows.lock().unwrap();
                *ordered_flows = flows;
                let mut total_packets_lock = t_total_packets.lock().unwrap();
                *total_packets_lock = packets;
            }
            t_ebpf_monitor_ready.store(true, Ordering::SeqCst);
            thread::sleep(std::time::Duration::from_millis(ORDER_EBPF_MAP_ENTRIES_INTERVAL));
        }
    });

    /* Loop until CTRL-C  */
    while running.load(Ordering::SeqCst) {
        let k_changed_local = k_changed.load(Ordering::SeqCst);
        if k_changed_local {
            println!("(Metric) Timestamp {} - Metric change detected. Adjusting sampling if needed...", chrono::Utc::now().timestamp_millis());
            let local_action = *action.lock().unwrap();
            if local_action == SamplingMetric::CpuUsageIncrease || local_action == SamplingMetric::DroppedPacketsIncrease{
                sampling_class.increase_k(
                    if local_action == SamplingMetric::DroppedPacketsIncrease {
                        true
                    } else {
                        false
                    },
                );

                if ebpf_monitor_ready.load(Ordering::SeqCst) {
                    println!("(Ordering) Timestamp {} - Adjusting sampling based on new top flows", chrono::Utc::now().timestamp_millis());
                    if args.type_sampling == "probabilistic_cm" {
                        let ordered_cm_pos = ordered_cm_pos.lock().unwrap();
                        sampling_class.increase_sampling(
                            &bpf_object,
                            BTreeSet::new(),
                            ordered_cm_pos.clone(), total_packets.lock().unwrap().clone(),
                        );
                    } else {
                        let ordered_flows = ordered_flows.lock().unwrap();
                        sampling_class.increase_sampling(
                            &bpf_object,
                            ordered_flows.clone(),
                            BTreeSet::new(), total_packets.lock().unwrap().clone(),
                        );
                    }
                    ebpf_monitor_ready.store(false, Ordering::SeqCst);
                    println!("(Ordering) Timestamp {} - Finished adjusting sampling map", chrono::Utc::now().timestamp_millis());
                }
            } else if local_action == SamplingMetric::CpuUsageDecrease || local_action == SamplingMetric::DroppedPacketsDecrease{
                sampling_class.decrease_k(
                    if local_action == SamplingMetric::DroppedPacketsDecrease {
                        true
                    } else {
                        false
                    },
                );
                sampling_class.decrease_sampling(&bpf_object);
            }

            k_changed.store(false, Ordering::SeqCst);
        }
    }

    let mut total_packets: u32 = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "total_packet_count") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 4 {
                total_packets = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
        }
    }
    println!("(Info) Timestamp {} - Ending program and detaching XDP. Total packets observed: {}", chrono::Utc::now().timestamp_millis(), total_packets);

    let mut packets_dropped: u32 = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "packets_dropped") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 4 {
                packets_dropped = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
        }
    }
    println!("(Info) Timestamp {} - Ending program and detaching XDP. Packets dropped: {}", chrono::Utc::now().timestamp_millis(), packets_dropped);

    /* Detach the XDP code from the interface because it by default outlives the user plane program  */
    if let Err(e) = xdp_prog.detach(
        args.if_index.try_into().expect("Failed converting to i32"),
        XdpFlags::from_bits_retain(xdp_flags.bits()),
    ) {
        panic!("Failed to detach XDP program: {}", e);
    }
}

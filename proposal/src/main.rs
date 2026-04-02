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

use libc::if_nametoindex;

use clap::Parser;
use ctrlc;
use sysinfo::System;

mod utils {
    pub mod btree_node;
    pub mod btree_node_cm;
    pub mod common;
    pub mod constants;
    pub mod monitoring;
}

mod strategies {
    pub mod probabilistic;
    pub mod probabilistic_cm;
}

use crate::strategies::probabilistic::ProbabilisticSampling;
use crate::strategies::probabilistic_cm::{COUNTMIN_SIZE, ProbabilisticSamplingCm};
use crate::utils::btree_node::BTreeNode;
use crate::utils::btree_node_cm::BTreeNodeCM;
use crate::utils::common::get_total_packets;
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
    ) {
        match self {
            SamplingClass::Probabilistic(s) => {
                s.increase_sampling(bpf_object, ordered_flows);
            }
            SamplingClass::ProbabilisticCm(s) => {
                s.increase_sampling(bpf_object, ordered_cm_pos);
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

fn find_top_flows(bpf_object: &libbpf_rs::Object) -> BTreeSet<BTreeNode> {
    let total_packets = get_total_packets(bpf_object);
    if total_packets == 0 {
        return BTreeSet::new();
    }

    println!("(Info) Timestamp {} - Total packets observed: {}. Finding top flows...", chrono::Utc::now().timestamp_millis(), total_packets);

    let mut ordered_flows = BTreeSet::<BTreeNode>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        for key in map.keys() {
            if let Ok(Some(value)) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                if value.is_empty() == false && value.len() >= 12 {
                    let packet_count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let percentage = (packet_count as f64 / total_packets as f64) * 100.0;
                    ordered_flows.insert(BTreeNode {
                        percentage,
                        num_packets: packet_count as u64,
                        flow_key: key.clone(),
                    });
                }
            }
        }
    }
    ordered_flows
}

fn find_top_flows_cm(bpf_object: &libbpf_rs::Object) -> BTreeSet<BTreeNodeCM> {
    let total_packets = get_total_packets(bpf_object);
    if total_packets == 0 {
        return BTreeSet::new();
    }
    println!(
        "(Info) Timestamp {} - Total packets observed: {}. Finding top flows from Count-Min sketch...",
        chrono::Utc::now().timestamp_millis(),
        total_packets
    );

    let mut ordered_cm_pos = BTreeSet::<BTreeNodeCM>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "countmin") {
        let mut hash_id = 0;
        let mut hash_array_pos = 0;

        let countmin_entry_size = 12;
        let key = (0u32).to_le_bytes().to_vec();
        if let Some(countmin) = map
            .lookup(&key, libbpf_rs::MapFlags::ANY)
            .expect("Failed to lookup batch from countmin map")
        {
            let mut array_pos = 0;
            for cm_entry in countmin.chunks(countmin_entry_size) {
                if cm_entry.is_empty() == false && cm_entry.len() >= 12 {
                    if array_pos > 0 && array_pos % COUNTMIN_SIZE == 0 {
                        hash_id += 1;
                        hash_array_pos = 0;
                    }

                    let packet_count =
                        u32::from_le_bytes([cm_entry[0], cm_entry[1], cm_entry[2], cm_entry[3]]);
                    if packet_count == 0 {
                        hash_array_pos += 1;
                        array_pos += 1;
                        continue;
                    }

                    let percentage = (packet_count as f64 / total_packets as f64) * 100.0;
                    ordered_cm_pos.insert(BTreeNodeCM {
                        percentage,
                        num_packets: packet_count as u64,
                        hash_id,
                        hash_array_pos,
                    });
                    hash_array_pos += 1;
                    array_pos += 1;
                }
            }
        }
    }
    ordered_cm_pos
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

    let xdp_flags = XdpFlags::SKB_MODE;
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

    //let sampling_type = args.type_sampling.clone();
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
        loop {
            let cpu_usages = monitor_cpus(&mut sys, args.cores_start, args.cores_end);
            let avg = if cpu_usages.is_empty() {
                0.0
            } else {
                cpu_usages.iter().sum::<f32>() / cpu_usages.len() as f32
            };

            let monitoring_output =
                monitor_dropped_pkts_suricata(&args.suricata_folder.clone(), &0u64, &0u64);
            let drops_percent = if let Some((drops_percent, _, _)) = monitoring_output {
                drops_percent
            } else {
                0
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
            } else if drops_percent == 0 {
                SamplingMetric::DroppedPacketsDecrease
            } else {
                SamplingMetric::Nothing
            };

            let decision = max(cpu_usage_decision, dropped_pkts_decision);
            println!(
                "(Metric) Timestamp {} - Average CPU usage across monitored cores: {:.2}%. Drops percentage from Suricata: {}%., decision: {:?}",
                chrono::Utc::now(), avg, drops_percent, decision
            );

            *action_cl.lock().unwrap() = decision;
            k_changed_cl.store(true, Ordering::SeqCst);
            thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL));
        }
    });

    // if args.type_sampling == "probabilistic_cm" {
    //     let _ = find_top_flows_cm(&bpf_object);
    // } else {
    //     let _ = find_top_flows(&bpf_object);
    // }

    let ordered_flows = Arc::new(Mutex::new(BTreeSet::<BTreeNode>::new()));
    let ordered_cm_pos = Arc::new(Mutex::new(BTreeSet::<BTreeNodeCM>::new()));

    let ebpf_monitor_ready = Arc::new(AtomicBool::new(false));
    let ebpf_monitor_computing = Arc::new(AtomicBool::new(false));

    /* Loop until CTRL-C  */
    println!("Running XDP program. Press CTRL-C to gracefully stop it");
    while running.load(Ordering::SeqCst) {
        let k_changed_local = k_changed.load(Ordering::SeqCst);
        if k_changed_local {
            println!("(Metric) Timestamp {} - Metric change detected. Adjusting sampling if needed...", chrono::Utc::now());
            let local_action = *action.lock().unwrap();
            if local_action == SamplingMetric::CpuUsageIncrease
                || local_action == SamplingMetric::DroppedPacketsIncrease
            {
                sampling_class.increase_k(
                    if local_action == SamplingMetric::DroppedPacketsIncrease {
                        true
                    } else {
                        false
                    },
                );

                // If not already computing top flows, trigger increase_sampling directly
                if !ebpf_monitor_computing.load(Ordering::SeqCst) {
                    let _ = thread::spawn({
                        println!("(Ordering) Timestamp {} - Spawning thread to compute top flows and adjust sampling...", chrono::Utc::now().timestamp_millis());
                        let t_ordered_cm_pos = ordered_cm_pos.clone();
                        let t_ordered_flows = ordered_flows.clone();

                        let t_ebpf_monitor_ready = ebpf_monitor_ready.clone();
                        let t_ebpf_monitor_computing = ebpf_monitor_computing.clone();

                        let t_sampling_type = args.type_sampling.clone();
                        let t_bpf_object_clone = bpf_object.clone();
                        move || {
                            t_ebpf_monitor_computing.store(true, Ordering::SeqCst);
                            if t_sampling_type == "probabilistic_cm" {
                                let cm_pos = find_top_flows_cm(&t_bpf_object_clone);
                                let mut ordered_cm_pos = t_ordered_cm_pos.lock().unwrap();
                                *ordered_cm_pos = cm_pos;
                            } else {
                                let flows = find_top_flows(&t_bpf_object_clone);
                                let mut ordered_flows = t_ordered_flows.lock().unwrap();
                                *ordered_flows = flows;
                            }

                            t_ebpf_monitor_ready.store(true, Ordering::SeqCst);
                            t_ebpf_monitor_computing.store(false, Ordering::SeqCst); // Wait to update before finding top flows again?
                        }
                    });
                }

                if ebpf_monitor_ready.load(Ordering::SeqCst) {
                    k_changed.store(false, Ordering::SeqCst);
                    println!("(Ordering) Timestamp {} - Adjusting sampling based on new top flows", chrono::Utc::now().timestamp_millis());
                    if args.type_sampling == "probabilistic_cm" {
                        let ordered_cm_pos = ordered_cm_pos.lock().unwrap();
                        sampling_class.increase_sampling(
                            &bpf_object,
                            BTreeSet::new(),
                            ordered_cm_pos.clone(),
                        );
                    } else {
                        let ordered_flows = ordered_flows.lock().unwrap();
                        sampling_class.increase_sampling(
                            &bpf_object,
                            ordered_flows.clone(),
                            BTreeSet::new(),
                        );
                    }
                    ebpf_monitor_ready.store(false, Ordering::SeqCst);
                    println!("(Ordering) Timestamp {} - Finished adjusting sampling map", chrono::Utc::now().timestamp_millis());

                }
            } else if local_action == SamplingMetric::CpuUsageDecrease
                || local_action == SamplingMetric::DroppedPacketsDecrease
            {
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

    println!("Ending program and detaching XDP");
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

    /* Detach the XDP code from the interface because it by default outlives the user plane program  */
    if let Err(e) = xdp_prog.detach(
        args.if_index.try_into().expect("Failed converting to i32"),
        XdpFlags::from_bits_retain(xdp_flags.bits()),
    ) {
        panic!("Failed to detach XDP program: {}", e);
    }
}

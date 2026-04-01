use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::fs;
use std::os::fd::AsFd;
use std::thread;
use std::collections::BTreeSet;

use libbpf_rs::{Xdp};
use libbpf_rs::XdpFlags;
use libbpf_rs::MapCore;

use libc::{if_nametoindex};

use ctrlc;
use clap::Parser;
use sysinfo::System;

mod utils {
    pub mod btree_node;
    pub mod btree_node_cm;
    pub mod monitoring;
}

mod strategies {
    pub mod probabilistic;
    pub mod probabilistic_cm;
}

use crate::utils::btree_node::BTreeNode;
use crate::utils::btree_node_cm::BTreeNodeCM;
use crate::utils::monitoring::{monitor_dropped_packets_from_suricata_folder, monitor_cpus};
use crate::strategies::probabilistic::ProbabilisticSampling;
use crate::strategies::probabilistic_cm::{COUNTMIN_SIZE, ProbabilisticSamplingCm};

const CPU_MONITORING_INTERVAL: u64 = 1000; // in milliseconds
const INCREASE_CPU_USAGE_THRESHOLD: f32 = 80.0; // CPU usage percentage threshold to increase sampling
const DECREASE_CPU_USAGE_THRESHOLD: f32 = 10.0; // CPU usage percentage threshold to decrease sampling

const DROPPED_PACKETS_MONITORING_INTERVAL: u64 = 2500; // in milliseconds
const DROPPED_PACKETS_THRESHOLD: u64 = 1; // Percent of dropped packets from Suricata to trigger sampling adjustments

const TRAFFIC_THRESHOLD_PERCENTAGE: f64 = 95.0; // Example threshold for identifying problematic flows


trait SamplingStrategy {
    fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, from_drops: bool);
    fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object, from_drops: bool);
}

impl SamplingStrategy for ProbabilisticSampling {
    fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, from_drops: bool) {
        let ordered_flows = find_top_flows(bpf_object);
        self.increase_sampling(&ordered_flows, bpf_object, from_drops);
    }
    fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object, from_drops: bool) {
        self.decrease_sampling(bpf_object, from_drops);
    }
}

impl SamplingStrategy for ProbabilisticSamplingCm {
    fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, from_drops: bool) {
        let ordered_flows = find_top_flows_from_cm(bpf_object);
        self.increase_sampling(&ordered_flows, bpf_object, from_drops);
    }
    fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object, from_drops: bool) {
        self.decrease_sampling(bpf_object, from_drops);
    }
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long, required=true, help = "Network interface to attach the XDP program to")]
    interface: String,
    #[arg(short, long, required=true, help = "Suricata folder to monitor")]
    suricata_folder: String,
    #[arg(short, long, required=true, help = "Suricata cores range (e.g., 16-32 or 16,32)")]
    cores_range: String,
    #[arg(short, long, required=false, default_value = "probabilistic", help = "Sampling type: probabilistic or probabilistic_cm")]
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

    let if_name = std::ffi::CString::new(args.interface).expect("Failed to convert interface name to CString");
    let if_index = unsafe { if_nametoindex(if_name.as_ptr()) };

    return ParsedArgs {
        if_index,
        suricata_folder: args.suricata_folder,
        cores_start: start_core,
        cores_end: end_core,
        type_sampling: args.type_sampling.unwrap(),
    };
}


fn get_total_packets(bpf_object: &libbpf_rs::Object) -> u32 {
    let mut total_packets: u32 = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "total_packet_count") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 4 {
                total_packets = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
        }
    }
    total_packets
}


fn find_top_flows(bpf_object: &libbpf_rs::Object) -> BTreeSet<BTreeNode> {
    let total_packets = get_total_packets(bpf_object);
    if total_packets == 0 {
        println!("Total packets count is zero, cannot find top flows");
        return BTreeSet::<BTreeNode>::new();
    }

    println!("Total packets observed: {}. Finding top flows...", total_packets);

    let mut problematic_flows = BTreeSet::<BTreeNode>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        for key in map.keys() {
            if let Ok(Some(value)) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                if value.is_empty() == false && value.len() >= 12 {
                    let packet_count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let percentage = (packet_count as f64 / total_packets as f64) * 100.0;
                    problematic_flows.insert(BTreeNode { percentage, num_packets: packet_count as u64, flow_key: key.clone() });
                }
            }
        } 
    } 
    problematic_flows
}

fn find_top_flows_from_cm(bpf_object: &libbpf_rs::Object) -> BTreeSet<BTreeNodeCM> {
    let total_packets = get_total_packets(bpf_object);
    if total_packets == 0 {
        println!("Total packets count is 0, cannot find top flows");
        return BTreeSet::<BTreeNodeCM>::new();
    }
    println!("Total packets observed: {}. Finding top flows from Count-Min sketch...", total_packets);

    let mut problematic_flows = BTreeSet::<BTreeNodeCM>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "countmin") {
        let mut hash_id = 0;
        let mut hash_array_pos = 0;

        let countmin_entry_size = 12;
        let key = (0u32).to_le_bytes().to_vec();
        if let Some(countmin) = map.lookup(&key, libbpf_rs::MapFlags::ANY).expect("Failed to lookup batch from countmin map") {
            let mut array_pos = 0;
            for cm_entry in countmin.chunks(countmin_entry_size) {
                if cm_entry.is_empty() == false && cm_entry.len() >= 12 {
                    if array_pos > 0 && array_pos % COUNTMIN_SIZE == 0 {
                        hash_id+=1;
                        hash_array_pos = 0;
                    }
                
                    let packet_count = u32::from_le_bytes([cm_entry[0], cm_entry[1], cm_entry[2], cm_entry[3]]);
                    if packet_count == 0 {
                        hash_array_pos += 1;
                        array_pos += 1;
                        continue;
                    }
                    
                    let percentage = (packet_count as f64 / total_packets as f64) * 100.0;
                    problematic_flows.insert(BTreeNodeCM { percentage, num_packets: packet_count as u64, hash_id, hash_array_pos});
                    hash_array_pos += 1;
                    array_pos += 1;
                }
            }
        }
    }
    problematic_flows
}


fn main() {
    let args = process_args();

    let ebpf_file_path = format!("{}/bpf/strategies/{}.c", env!("CARGO_MANIFEST_DIR"), args.type_sampling);
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let bpf_object = libbpf_rs::ObjectBuilder::default().open_memory(data).unwrap().load().unwrap();
    let prog_name = format!("{}_sampling", args.type_sampling);
    let prog = bpf_object.progs_mut().find(|x| x.name() == prog_name.as_str()).
                    expect(&format!("Failed to find program `{}`", prog_name));

    let xdp_flags = XdpFlags::SKB_MODE;
    let xdp_prog = Xdp::new(prog.as_fd());
    if let Err(e) = xdp_prog.attach(args.if_index.try_into().expect("Failed converting to i32"), XdpFlags::from_bits_retain(xdp_flags.bits())) {
        panic!("Failed to attach XDP program: {}", e);
    }   

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        println!("Ctrl+C pressed. Exiting loop and detaching XDP");
    }).expect("Error setting Ctrl-C handler");

    let s = System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_cpu(sysinfo::CpuRefreshKind::everything()),
    );
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);

    let mut sampling_class: Box<dyn SamplingStrategy> = if args.type_sampling == "probabilistic_cm" {
        Box::new(ProbabilisticSamplingCm::new(TRAFFIC_THRESHOLD_PERCENTAGE))
    } else {
        Box::new(ProbabilisticSampling::new(TRAFFIC_THRESHOLD_PERCENTAGE))
    };

    let sample_on_cpu_usage = Arc::new(std::sync::Mutex::new(0i64));
    let sample_on_cpu_usage_cl = sample_on_cpu_usage.clone();
    let cpu_usage_changed = Arc::new(AtomicBool::new(false));
    let cpu_usage_changed_cl = cpu_usage_changed.clone();
    let _thread_cpu_monitor = thread::spawn(move || {
        let mut sys = s;
        loop {
            let cpu_usages = monitor_cpus(&mut sys, args.cores_start, args.cores_end);
            let avg = if cpu_usages.is_empty() {
                0.0
            } else {
                cpu_usages.iter().sum::<f32>() / cpu_usages.len() as f32
            };

            if avg > INCREASE_CPU_USAGE_THRESHOLD {
                println!("Average CPU usage {}% exceeds threshold of {}%. Increasing sampling...", avg, INCREASE_CPU_USAGE_THRESHOLD);
                *sample_on_cpu_usage_cl.lock().unwrap() = 1;
            }else if avg < DECREASE_CPU_USAGE_THRESHOLD {
                println!("Average CPU usage {}% is below threshold of {}%. Decreasing sampling...", avg, DECREASE_CPU_USAGE_THRESHOLD);
                *sample_on_cpu_usage_cl.lock().unwrap() = -1;
            }else {
                *sample_on_cpu_usage_cl.lock().unwrap() = 0;
            }
            cpu_usage_changed_cl.store(true, Ordering::SeqCst);

            thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL));
        }
    });

    let suricata_folder_cl = args.suricata_folder.clone();
    let sample_on_dropped_pkts = Arc::new(std::sync::Mutex::new(0i64));
    let sample_on_dropped_pkts_cl = sample_on_dropped_pkts.clone();
    let dropped_packets_changed = Arc::new(AtomicBool::new(false));
    let dropped_packets_changed_cl = dropped_packets_changed.clone();
    let _thread_suricata_monitor = thread::spawn(move || {
        let mut prev_drop_count = 0u64;
        let mut prev_packet_count = 0u64;
        loop {
            let monitoring_output = monitor_dropped_packets_from_suricata_folder(&suricata_folder_cl, &prev_packet_count, &prev_drop_count);
            let drops_percent = if let Some((drops_percent, _prev_packet_count, _prev_drop_count)) = monitoring_output {
                prev_packet_count = _prev_packet_count;
                prev_drop_count = _prev_drop_count;
                drops_percent
            } else {
                0
            };

            *sample_on_dropped_pkts_cl.lock().unwrap() = 0;
            if drops_percent > DROPPED_PACKETS_THRESHOLD {
                println!("Dropped packets from Suricata {}% exceeds threshold of {}%. Increasing sampling...", drops_percent, DROPPED_PACKETS_THRESHOLD);
                *sample_on_dropped_pkts_cl.lock().unwrap() = 1;
            } else if drops_percent == 0 {
                println!("Dropped packets from Suricata {}% is below threshold of {}%. Decreasing sampling...", drops_percent, DROPPED_PACKETS_THRESHOLD);
                *sample_on_dropped_pkts_cl.lock().unwrap() = -1;
            }

            dropped_packets_changed_cl.store(true, Ordering::SeqCst);
            thread::sleep(std::time::Duration::from_millis(DROPPED_PACKETS_MONITORING_INTERVAL));
        }
    });

    /* Loop until CTRL-C  */
    println!("Running XDP program. Press CTRL-C to gracefully stop it");
    while running.load(Ordering::SeqCst){
        {
            let changed = cpu_usage_changed.load(Ordering::SeqCst);
            if changed {
                let sample_value = *sample_on_cpu_usage.lock().unwrap();
                if sample_value == 1 {
                    sampling_class.increase_sampling(&bpf_object, false);
                }else if sample_value == -1 {
                    sampling_class.decrease_sampling(&bpf_object, false);
                }
                cpu_usage_changed.store(false, Ordering::SeqCst);
            }
           
        }

        {
            let changed = dropped_packets_changed.load(Ordering::SeqCst);
            if changed {
                let sample_value = *sample_on_dropped_pkts.lock().unwrap();
                if sample_value == 1 {
                    sampling_class.increase_sampling(&bpf_object, true);
                }else if sample_value == -1 {
                    sampling_class.decrease_sampling(&bpf_object, true);
                }
                dropped_packets_changed.store(false, Ordering::SeqCst);
            }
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
    println!("Total packets observed: {}", total_packets);

     /* Detach the XDP code from the interface because it by default outlives the user plane program  */
    if let Err(e) = xdp_prog.detach(args.if_index.try_into().expect("Failed converting to i32"), XdpFlags::from_bits_retain(xdp_flags.bits())) {
        panic!("Failed to detach XDP program: {}", e);
    }
 
}

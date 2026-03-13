use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::fs;
use std::os::fd::AsFd;

use libbpf_rs::{Xdp};
use libbpf_rs::XdpFlags;
use libbpf_rs::MapCore;

use libc::{if_nametoindex};

use ctrlc;
use clap::Parser;
use sysinfo::System;

use std::thread;
use std::collections::BTreeSet;


mod utils {
    pub mod btree_node;
    pub mod monitoring;
}

mod strategies {
    pub mod probabilistic;
    //pub mod first_n;
    //pub mod offloaded;
}

use crate::utils::btree_node::BTreeNode;
use crate::utils::monitoring::{monitor_dropped_packets_from_suricata_folder, monitor_cpus};
use crate::strategies::probabilistic::ProbabilisticSampling;

const CPU_MONITORING_INTERVAL: u64 = 1000; // in milliseconds
const INCREASE_CPU_USAGE_THRESHOLD: f32 = 80.0; // CPU usage percentage threshold to increase sampling
const DECREASE_CPU_USAGE_THRESHOLD: f32 = 10.0; // CPU usage percentage threshold to decrease sampling

const DROPPED_PACKETS_MONITORING_INTERVAL: u64 = 10000; // in milliseconds
const DROPPED_PACKETS_THRESHOLD: i64 = 1; // Percent of dropped packets from Suricata to trigger sampling adjustments

const TRAFFIC_THRESHOLD_PERCENTAGE: f64 = 80.0; // Example threshold for identifying problematic flows

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long, required=true, help = "Network interface to attach the XDP program to")]
    interface: String,
    #[arg(short, long, required=true, help = "Suricata folder to monitor")]
    suricata_folder: String,
    #[arg(short, long, required=true, help = "Suricata cores range (e.g., 16-32 or 16,32)")]
    cores_range: String,
    #[arg(short, long, required=false, default_value = "probabilistic", help = "Sampling type: probabilistic, first_n, or offloaded")]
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

fn find_top_flows(bpf_object: &libbpf_rs::Object) -> BTreeSet<BTreeNode> {
    let mut total_packets: u32 = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "total_packet_count") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 4 {
                total_packets = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
        }
    }

    let mut problematic_flows = BTreeSet::<BTreeNode>::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        for key in map.keys() {
            if let Ok(value) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 12 {
                    let packet_count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let percentage = (packet_count as f64 / total_packets as f64) * 100.0;
                    problematic_flows.insert(BTreeNode { percentage, flow_key: key.clone() });
                }
            }
        } 
    }
    problematic_flows
}

fn print_bpf_sampling_config(bpf_object: &libbpf_rs::Object) {
    if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
        println!("Current sampling configuration:");
        for key in sampling_map.keys() {
            if let Ok(value) = sampling_map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 8 {
                    let percent_to_sample = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let scale = u32::from_le_bytes([value[4], value[5], value[6], value[7]]);
                    println!("Flow key: {:02x?}, Percent to sample: {}%", key, 100.0 * (percent_to_sample as f64 / scale as f64));
                }
            }
        }
    }
}

fn print_bpf_flow_monitor(bpf_object: &libbpf_rs::Object) {
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        println!("Current flow monitor state:");
        for key in map.keys() {
            if let Ok(value) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 12 {
                    let packet_count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    println!("Flow key: {:02x?}, Packet count: {}", key, packet_count);
                }
            }
        }
    }
}

fn main() {
    let args = process_args();

    let ebpf_file_path = format!("{}/bpf/{}.c", env!("CARGO_MANIFEST_DIR"), args.type_sampling);
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let bpf_object = libbpf_rs::ObjectBuilder::default().open_memory(data).unwrap().load().unwrap();
    let prog_name = format!("{}_sampling", args.type_sampling);
    let prog = bpf_object.progs_mut().find(|x| x.name() == prog_name.as_str()).
                    expect(&format!("Failed to find program `{}`", prog_name));

    let xdp_flags = XdpFlags::DRV_MODE;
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

    let cpu_usage_list = Arc::new(std::sync::Mutex::new(Vec::<f32>::new()));
    let cpu_usage_list_clone = cpu_usage_list.clone();
    let _thread_cpu_monitor = thread::spawn(move || {
        let mut sys = s;
        loop {
            let cpu_usages = monitor_cpus(&mut sys, args.cores_start, args.cores_end);
            {
                let mut cpu_usage_list = cpu_usage_list_clone.lock().unwrap();
                *cpu_usage_list = cpu_usages;
            }
            thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL));
        }
    });

    let suricata_folder_clone = args.suricata_folder.clone();
    let suricata_dropped_packets = Arc::new(std::sync::Mutex::new(0i64));
    let suricata_dropped_packets_clone = suricata_dropped_packets.clone();
    let _thread_suricata_monitor = thread::spawn(move || {
        let mut old_drop_count = 0i64;
        loop {
            let (drops_percent, new_drop_count) = monitor_dropped_packets_from_suricata_folder(&suricata_folder_clone, &old_drop_count);
            old_drop_count = new_drop_count;
            if drops_percent >= 0 {
                *suricata_dropped_packets_clone.lock().unwrap() = drops_percent;
            } else {
                *suricata_dropped_packets_clone.lock().unwrap() = 0;
            }
            thread::sleep(std::time::Duration::from_millis(DROPPED_PACKETS_MONITORING_INTERVAL));
        }
    });

    let mut sampling_class = ProbabilisticSampling::new(TRAFFIC_THRESHOLD_PERCENTAGE);

    /* Loop until CTRL-C  */
    println!("Running XDP program. Press CTRL-C to gracefully stop it");
    while running.load(Ordering::SeqCst){
        {
            let cpu_usage_list = cpu_usage_list.lock().unwrap();
            let avg = if cpu_usage_list.is_empty() {
                0.0
            } else {
                cpu_usage_list.iter().sum::<f32>() / cpu_usage_list.len() as f32
            };

            if avg > INCREASE_CPU_USAGE_THRESHOLD {
                println!("Average CPU usage {}% exceeds threshold of {}%. Increasing sampling...", avg, INCREASE_CPU_USAGE_THRESHOLD);
                let ordered_flows = find_top_flows(&bpf_object);
                sampling_class.increase_sampling(&ordered_flows, &bpf_object, false);
            }else if avg < DECREASE_CPU_USAGE_THRESHOLD {
                println!("Average CPU usage {}% is below threshold of {}%. Decreasing sampling...", avg, DECREASE_CPU_USAGE_THRESHOLD);
                sampling_class.decrease_sampling(&bpf_object);
            }else {
                println!("Average CPU usage {}% is between thresholds. No sampling adjustments will be made.", avg);
            }
        }

        {
            let percent_suricata_dropped_packets = suricata_dropped_packets.lock().unwrap();
            if *percent_suricata_dropped_packets > DROPPED_PACKETS_THRESHOLD {
                println!("Dropped packets from Suricata {}% exceeds threshold of {}%. Increasing sampling...", *percent_suricata_dropped_packets, DROPPED_PACKETS_THRESHOLD);
                let ordered_flows = find_top_flows(&bpf_object);
                sampling_class.increase_sampling(&ordered_flows, &bpf_object, true);
            }else if *percent_suricata_dropped_packets == 0 {
                println!("Dropped packets from Suricata {}% is below threshold of {}%. Decreasing sampling...", *percent_suricata_dropped_packets, DROPPED_PACKETS_THRESHOLD);
                sampling_class.decrease_sampling(&bpf_object);
            }
        }
        thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL));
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
 
}

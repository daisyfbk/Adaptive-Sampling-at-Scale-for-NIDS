use std::fs::File;
use std::io::{BufRead, BufReader};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::fs;
use std::os::fd::AsFd;

use libbpf_rs::{Xdp};
use libbpf_rs::XdpFlags;
use libbpf_rs::MapCore;

use libc::if_nametoindex;

use ctrlc;
use clap::Parser;
use sysinfo::System;

use std::thread;
use std::collections::BinaryHeap;

const MONITORING_INTERVAL: u64 = 1; // in seconds
const PROGRAM_NAME: &str = "dynamic_sampling";
const TRAFFIC_THRESHOLD_PERCENTAGE: u32 = 80; // Example threshold for identifying problematic flows

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long, required=true, help = "Network interface to attach the XDP program to")]
    interface: String,
    #[arg(short, long, required=true, help = "Suricata folder to monitor")]
    suricata_folder: String,
    #[arg(short, long, required=true, help = "Suricata cores range (e.g., 16-32 or 16,32)")]
    cores_range: String,
}

fn monitor_dropped_packets_from_if(interface: &str, previous_count: u64) -> (i64, u64) {
    let stats_file = format!("/sys/class/net/{}/statistics/rx_packets", interface);

    if let Ok(file) = File::open(&stats_file) {
        let reader = BufReader::new(file);
        if let Some(Ok(line)) = reader.lines().next() {
            if let Ok(count) = line.parse::<u64>() {
                let dropped_packets = count - previous_count;
                return (dropped_packets as i64, count);
            }
        } else {
            println!("Failed to read dropped packets from {}", stats_file);
        }
    } else {
        println!("Failed to open {}", stats_file);
    }

    return (-1, previous_count);
}

fn monitor_dropped_packets_from_suricata_folder(suricata_folder: &str) -> i64 {
    let stats_file = format!("{}/stats.log", suricata_folder);

    if let Ok(file) = File::open(&stats_file) {
        let file = BufReader::new(file);
        let mut lines: Vec<String> = file.lines().filter_map(|line| line.ok()).collect();
        lines.reverse();
        for line in lines {
            if line.starts_with("capture.kernel_packets") {
                break;
            }
            if line.starts_with("capture.kernel_drops") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(drops) = num_str.parse::<i64>() {
                        return drops;
                    }
                }
            }
        }
    } else {
        println!("Failed to open {}", stats_file);
    }

    return -1;
}

fn monitor_cpus(system: &mut System, start_core: u8, end_core: u8) -> Vec<f32> {
    system.refresh_cpu_usage();

    let mut cpu_usages = Vec::new();
    for (i, cpu) in system.cpus().iter().enumerate() {
        if i as u8 >= start_core && i as u8 <= end_core {
            cpu_usages.push(cpu.cpu_usage());
        }
    }
    cpu_usages
}



struct HeapNode {
    percentage: f32,
    flow_key: Vec<u8>,
}

impl PartialEq for HeapNode {
    fn eq(&self, other: &Self) -> bool {
        self.percentage.to_bits() == other.percentage.to_bits()
    }
}

impl Eq for HeapNode {}

impl PartialOrd for HeapNode {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapNode {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.percentage.partial_cmp(&other.percentage).unwrap_or(std::cmp::Ordering::Equal)
    }
}


fn find_problematic_flows(bpf_object: &libbpf_rs::Object) -> BinaryHeap<HeapNode> {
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

    let mut problematic_flows = BinaryHeap::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        let mut flow_count: u32 = 0;
        for key in map.keys() {
            if let Ok(value) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                flow_count += 1;
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 25 {
                    let _packets_to_sample = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let _windows_size_ns = u64::from_le_bytes([value[4], value[5], value[6], value[7], value[8], value[9], value[10], value[11]]);
                    let packet_count = u32::from_le_bytes([value[12], value[13], value[14], value[15]]);
                    let percentage = (packet_count as f32 / total_packets as f32) * 100.0;
                    problematic_flows.push(HeapNode { percentage, flow_key: key });
                }
            }
        } 
        println!("Total flows observed: {}", flow_count);
    }
    problematic_flows
}

fn setup_sampling(max_heap: &BinaryHeap<HeapNode>, bpf_object: &libbpf_rs::Object) {
    let mut flow_percent_used = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        for node in max_heap.iter() {
            let key = node.flow_key.clone();
            flow_percent_used += node.percentage as u32;
            if let Ok(value) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 25 {
                    let mut packets_to_sample = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let windows_size_ns = u64::from_le_bytes([value[4], value[5], value[6], value[7], value[8], value[9], value[10], value[11]]);
                    let packets = u32::from_le_bytes([value[12], value[13], value[14], value[15]]);
                    let last_seen = u64::from_le_bytes([value[16], value[17], value[18], value[19], value[20], value[21], value[22], value[23]]);
                    let sample = 1u8; // Mark this flow for sampling
                    let mut new_value = Vec::new();
                    new_value.extend_from_slice(&packets_to_sample.to_le_bytes());
                    new_value.extend_from_slice(&windows_size_ns.to_le_bytes());
                    new_value.extend_from_slice(&packets.to_le_bytes());
                    new_value.extend_from_slice(&last_seen.to_le_bytes());
                    new_value.push(sample);
                    map.update(&key, &new_value, libbpf_rs::MapFlags::ANY).expect("Failed to update flow_monitor map");
                }
            }

            println!("Flow with key {:?} marked for sampling ({}% of traffic)", node.flow_key, node.percentage);

            if flow_percent_used >= TRAFFIC_THRESHOLD_PERCENTAGE {
                break;
            }
        }
    }

}


fn main() {
    let args = Args::parse();
    println!("Interface: {}", args.interface);
    println!("Suricata folder: {}", args.suricata_folder);
    println!("Cores range: {}", args.cores_range);

    let cores: Vec<&str> = args.cores_range.split(&[',', '-'][..]).collect();
    let mut start_core: u8 = 0;
    let mut end_core: u8 = 0;
    if cores.len() == 2 {
        start_core = cores[0].parse().expect("Invalid start core");
        end_core = cores[1].parse().expect("Invalid end core");
    } else {
        println!("Invalid cores range format. Use 'start-end' or 'core1,core2,...'");
    }

    let if_name = std::ffi::CString::new(args.interface).expect("Failed to convert interface name to CString");
    let if_index = unsafe { if_nametoindex(if_name.as_ptr()) };

    let ebpf_file_path = format!("{}/bpf/{}.c", env!("CARGO_MANIFEST_DIR"), "dynamic_sampling");
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let bpf_object = libbpf_rs::ObjectBuilder::default().open_memory(data).unwrap().load().unwrap();
    let prog = bpf_object.progs_mut().find(|x| x.name() == PROGRAM_NAME).
                    expect(&format!("Failed to find program `{PROGRAM_NAME}`"));

    let xdp_flags = XdpFlags::DRV_MODE;
    let xdp_prog = Xdp::new(prog.as_fd());
    if let Err(e) = xdp_prog.attach(if_index.try_into().expect("Failed converting to i32"), XdpFlags::from_bits_retain(xdp_flags.bits())) {
        panic!("Failed to attach XDP program: {}", e);
    }   

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        println!("Ctrl+C pressed. Exiting loop and detaching XDP");
    }).expect("Error setting Ctrl-C handler");

    println!("Press CTRC-C to gracefully stop it\n");
    
    let s = System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_cpu(sysinfo::CpuRefreshKind::everything()),
    );
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);

    let cpu_usage_list = Arc::new(std::sync::Mutex::new(Vec::<f32>::new()));
    let cpu_usage_list_clone = cpu_usage_list.clone();
    let _thread_cpu_monitor = thread::spawn(move || {
        let mut sys = s;
        loop {
            let cpu_usages = monitor_cpus(&mut sys, start_core, end_core);
            {
                let mut cpu_usage_list = cpu_usage_list_clone.lock().unwrap();
                *cpu_usage_list = cpu_usages;
            }
            thread::sleep(std::time::Duration::from_secs(MONITORING_INTERVAL));
        }
    });

    let rx_dropped_packets = Arc::new(std::sync::Mutex::new(0i64));
    let rx_dropped_packets_clone = rx_dropped_packets.clone();
    let _thread_rx_drops_from_if = thread::spawn(move || {
        println!("Monitoring dropped packets on interface: {}", if_name.to_str().unwrap());
        let mut prev_count = 0u64;
        loop {
            let (dropped_packets, new_count) = monitor_dropped_packets_from_if(if_name.to_str().unwrap(), prev_count);
            prev_count = new_count;
            {
                let mut rx_dropped_packets = rx_dropped_packets_clone.lock().unwrap();
                *rx_dropped_packets = dropped_packets;
            }
            thread::sleep(std::time::Duration::from_secs(MONITORING_INTERVAL));
        }
    });

    let suricata_folder_clone = args.suricata_folder.clone();
    let suricata_dropped_packets = Arc::new(std::sync::Mutex::new(0i64));
    let suricata_dropped_packets_clone = suricata_dropped_packets.clone();
    let _thread_suricata_monitor = thread::spawn(move || {
        println!("Monitoring dropped packets from Suricata folder: {}", suricata_folder_clone);
        loop {
            let suricata_drops = monitor_dropped_packets_from_suricata_folder(&suricata_folder_clone);
            {
                let mut suricata_dropped_packets = suricata_dropped_packets_clone.lock().unwrap();
                *suricata_dropped_packets = suricata_drops;
            }
            thread::sleep(std::time::Duration::from_secs(MONITORING_INTERVAL));
        }
    });

    let mut sample = true;
    /* Loop until CTRL-C  */
    while running.load(Ordering::SeqCst){
        {
            let cpu_usage_list = cpu_usage_list.lock().unwrap();
            println!("Current CPU usage for cores {} to {}: {:?}", start_core, end_core, *cpu_usage_list);
            // if cpu_usage_list.iter().any(|&usage| usage > 90.0) {
               
            // }
        }

        // {
        //     let rx_dropped_packets = rx_dropped_packets.lock().unwrap();
        //     println!("Current dropped packets {}", *rx_dropped_packets);
        // }

        {
            let suricata_dropped_packets = suricata_dropped_packets.lock().unwrap();
            println!("Current dropped packets from Suricata {}", *suricata_dropped_packets);
        }
        thread::sleep(std::time::Duration::from_secs(MONITORING_INTERVAL));
        if sample {
            thread::sleep(std::time::Duration::from_secs(3));
            let problematic_flows = find_problematic_flows(&bpf_object);
            setup_sampling(&problematic_flows, &bpf_object);
            sample = false; // For demonstration, we only set up sampling once. In a real implementation, you might want to periodically re-evaluate and adjust the sampling.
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
 
}

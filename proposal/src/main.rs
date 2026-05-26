use std::cmp::{min,max};
use std::{fs, u64};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use std::fs::File;
use std::io::Write;
use std::path::Path;

use libbpf_rs::MapCore;
use libbpf_rs::Xdp;
use libbpf_rs::XdpFlags;

use libc::if_nametoindex;

use clap::Parser;
use ctrlc;
use sysinfo::System;

mod utils {
    pub mod constants;
    pub mod monitoring;
}

use crate::utils::constants::*;
use crate::utils::monitoring::*;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long, required = true, help = "Network interface to attach the XDP program to")]
    interface: String,
    #[arg(short, long, required = true, help = "Suricata folder to monitor")]
    suricata_folder: String,
    #[arg(short, long, required = true, help = "Suricata cores range (e.g., 16-32 or 16,32)")]
    cores_range: String,
    #[arg(long, required = false, action, help = "File path to save flow sizes")]
    save_flow_sizes: bool,
}

struct ParsedArgs {
    if_index: u32,
    suricata_folder: String,
    cores_start: u8,
    cores_end: u8,
    save_flow_sizes: bool,
}

fn process_args() -> ParsedArgs {
    let args = Args::parse();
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

    println!("Parsed arguments:");
    println!("  Interface: {} (index: {})", if_name.to_str().unwrap(), if_index);
    println!("  Suricata folder: {}", args.suricata_folder);
    println!("  Cores range: {}", args.cores_range);
    println!("  Save flow sizes: {}", args.save_flow_sizes);

    return ParsedArgs {
        if_index,
        suricata_folder: args.suricata_folder,
        cores_start: start_core,
        cores_end: end_core,
        save_flow_sizes: args.save_flow_sizes,
    };
}

fn update_sampling_value(bpf_object: &libbpf_rs::Object, packets_to_sample: u32) {
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "sampling_value") {
        let mut config = Vec::new();
        config.extend_from_slice(&packets_to_sample.to_le_bytes());
        map.update(&0u32.to_le_bytes(), &config, libbpf_rs::MapFlags::ANY).expect("Failed to update BPF map");
    }
}

/* Read packet count from a BPF map "map_name" that contains a single u64 value */
fn read_packet_count(bpf_object: &libbpf_rs::Object, map_name: &str) -> Option<u64> {
    if let Some(map) = bpf_object.maps().find(|x| x.name() == map_name) {
        if let Ok(Some(value)) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            if value.len() >= 8 {
                return Some(u64::from_le_bytes([
                    value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
                ]));
            }
        }
    }
    None
}

/*  Based on the average CPU usage and drops percentage, decide the next action.

    CPU_USAGE_LIMIT indicates the threshold when Suricata is under the right amount of load
    - The program either should increase the sampling value (send more packets) or decrease it (send fewer packets) to reach that CPU usage 

    DROPPED_PACKETS_INCREASE_THRESHOLD indicates the percentage (really small <1%) of dropped packets that should trigger an increase in sampling value, as it may indicate that Suricata is not seeing enough traffic to detect the attacks.
*/
fn compute_metrics_decision(avg_cpu_usage: f32, drops_percent: f64) -> (Decision, Decision) {
    let cpu_decision = if avg_cpu_usage > CPU_USAGE_LIMIT {
        Decision::CpuUsageIncrease
    } else if avg_cpu_usage < CPU_USAGE_LIMIT {
        Decision::CpuUsageDecrease
    } else {
        Decision::Nothing
    };

    let drops_decision = if drops_percent > DROPPED_PACKETS_INCREASE_THRESHOLD {
        Decision::DroppedPacketsIncrease
    } else {
        Decision::Nothing
    };

    (cpu_decision, drops_decision)
}

/*  Based on the decision, compute the next packets_to_sample value
    - Nothing, keep the same value
    - CPU usage decrease, increase the sampling value (more packets are sent) by a factor related to how far the current CPU usage is from the threshold (the further, the more increase)
    - CPU usage increase, decrease the sampling value (fewer packets are sent) by a factor related to how far the current CPU usage is from the threshold (the further, the more decrease)
    - Dropped packets increase, increase the sampling value by a factor of 3, reducing the number of packets significantly
*/
fn next_packets_to_sample_from_decision(current_packets_to_sample: u32, decision: Decision, current_cpu_usage: f32) -> u32 {
    match decision {
        Decision::Nothing => current_packets_to_sample,
        Decision::CpuUsageDecrease => {
            if current_packets_to_sample == MAX_SAMPLE {
                0
            } else {
                let diff = (CPU_USAGE_LIMIT - current_cpu_usage).abs();
                let new_value = (current_packets_to_sample as f32 * 1.0 / (1.0 - diff / 100.0)) as u32; // * (sum / 200.0)))) as u32;
                println!("(Info) Multiplying packets_to_sample by {} due to CPU usage decrease decision. Diff: {:.2}%, Old value: {}, New value: {}", 1.0 / (1.0 - diff / 100.0), diff, current_packets_to_sample, new_value);
                min(MAX_SAMPLE, new_value)
            }
        }
        Decision::CpuUsageIncrease => {
            if current_packets_to_sample == 0 {
                MAX_SAMPLE
            } else {
                let diff = (CPU_USAGE_LIMIT - current_cpu_usage).abs();
                let new_value = (current_packets_to_sample as f32 * (1.0 - diff / 100.0)) as u32; // * (1.0 - sum / 200.0))) as u32;
                println!("(Info) Multiplying packets_to_sample by {} due to CPU usage increase decision. Diff: {:.2}%, Old value: {}, New value: {}", (1.0 - diff / 100.0), diff, current_packets_to_sample, new_value);
                max(MIN_SAMPLE, new_value)
            }
        }
        Decision::DroppedPacketsIncrease => max(MIN_SAMPLE, current_packets_to_sample / 3),
    }
}

/* Debugging function */
fn save_flow_sizes(bpf_object: &libbpf_rs::Object, output_filepath: &str) {
    let path = Path::new(output_filepath);
    let file = File::create(&path).expect("Failed to create output file");
    let mut buffer = std::io::BufWriter::new(file);

    let mut flow_sizes: Vec<u64> = Vec::new();
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        for key in map.keys() {
            if let Ok(value) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 12 {
                    let packets = u64::from_le_bytes([value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7]]);
                    flow_sizes.push(packets);
                    writeln!(buffer, "{}", packets).expect("Failed to write to output file");
                }
            }
        }
    } 
    buffer.flush().expect("Failed to flush buffer");
}

fn main() {
    let args = process_args();
    
    /* Find eBPF program and load it */
    let ebpf_file_path = format!("{}/bpf/nids_sampling.c", env!("CARGO_MANIFEST_DIR"));
    println!("\nLoading eBPF program from: {}", ebpf_file_path);
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let bpf_object = Arc::new(
        libbpf_rs::ObjectBuilder::default()
            .open_memory(data)
            .unwrap()
            .load()
            .unwrap(),
    );
    let prog_name = format!("nids_sampling");
    let prog = bpf_object.progs_mut().find(|x| x.name() == prog_name.as_str()).expect(&format!("Failed to find program `{}`", prog_name));

    /* Attach XDP program with DRV_MODE */
    let xdp_flags = XdpFlags::DRV_MODE;
    let xdp_prog = Xdp::new(prog.as_fd());
    if let Err(e) = xdp_prog.attach(
        args.if_index.try_into().expect("Failed converting to i32"),
        XdpFlags::from_bits_retain(xdp_flags.bits()),
    ) {
        panic!("Failed to attach XDP program: {}", e);
    }

    /* Create CTRL-C handler */
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        println!("Ctrl+C pressed. Exiting loop and detaching XDP");
    })
    .expect("Error setting Ctrl-C handler");

    /* Monitor Suricata alerts */
    let suricata_folder_clone = &args.suricata_folder.clone();
    let bpf_object_cl = bpf_object.clone();
    let _monitor_alerts = thread::spawn(move || {
        if let Err(e) = monitor_suricata_alerts(&args.suricata_folder, &bpf_object_cl) {
            eprintln!("Error monitoring Suricata alerts: {:?}", e);
        }
    });
    
    let mut sys = System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_cpu(sysinfo::CpuRefreshKind::everything()),
    );
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);

    let mut packets_to_sample = STARTING_SAMPLE;

    let mut prev_suricata_packets: u64 = 0;
    let mut prev_suricata_drops: u64 = 0;
    let mut drops_percent: f64 = 0.0;

    let mut total_packets: u64 = 0;
    let mut previous_total_packets: u64 = 0;

    println!("Running XDP program. Press CTRL-C to gracefully stop it\n");
    println!("***************************************************************************************");

    while running.load(Ordering::SeqCst) {
        update_sampling_value(&bpf_object, packets_to_sample);

        thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL)); 

        println!("\n----------------------------------------------------------------------------------------------");
        println!("(Info) Timestamp {} - Starting new monitoring window", chrono::Utc::now().timestamp_millis());
        if let Some(current_total_packets) = read_packet_count(&bpf_object, "total_packet_count") {
            total_packets = current_total_packets;
        }
        let packets_in_previous_window = total_packets.saturating_sub(previous_total_packets);

        if packets_in_previous_window == 0 {
            println!("(Info) No packets observed in the previous window. Skipping monitoring and decision process for this window.");
            continue;
        }

        let cpu_usages = monitor_cpus(&mut sys, args.cores_start, args.cores_end);
        let avg_cpu_usage = if cpu_usages.is_empty() {
            0.0
        } else {
            cpu_usages.iter().sum::<f32>() / cpu_usages.len() as f32
        };

        let monitoring_output = monitor_dropped_pkts_suricata(&suricata_folder_clone, prev_suricata_packets, prev_suricata_drops, drops_percent);
        if let Ok((new_packets, new_drops, new_drops_percent)) = monitoring_output {
            prev_suricata_packets = new_packets;
            prev_suricata_drops = new_drops;
            drops_percent = new_drops_percent;
        } else {
            break;
        }

        let (cpu_usage_decision, dropped_pkts_decision) = compute_metrics_decision(avg_cpu_usage, drops_percent);
        let mut decision = max(cpu_usage_decision, dropped_pkts_decision);
        
        /* If the CPU usage is decreasing AND we are already at the maximum sample rate (a lot of packets being sent)), but the CPU usage is above the limit, do nothing instead of stopping the sampling altogether */
        if decision == Decision::CpuUsageDecrease && packets_to_sample == MAX_SAMPLE && avg_cpu_usage > CPU_USAGE_LIMIT{
            decision = Decision::Nothing;
        }
        println!("(Info & Decision) Average CPU usage {:.2}%, Drops percentage {}%, Packets in previous window {}, Packets to sample {}, Decision {:?}", 
            avg_cpu_usage, drops_percent, packets_in_previous_window, packets_to_sample, decision);

        packets_to_sample = next_packets_to_sample_from_decision(packets_to_sample, decision, avg_cpu_usage);
        println!("(Decision) Updated packets_to_sample for the next window: {}", packets_to_sample);

        previous_total_packets = total_packets;
    }

    let mut total_packets: u64 = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "total_packet_count") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 8 {
                total_packets = u64::from_le_bytes([value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7]]);
            }
        }
    }

    if args.save_flow_sizes {
        let output_filepath = format!("{}/flow_sizes.txt", suricata_folder_clone);
        save_flow_sizes(&bpf_object, &output_filepath);
    }
    
    println!("***************************************************************************************");
    println!("Ending program and detaching XDP. Total packets observed: {}", total_packets);
    /* Detach the XDP code from the interface because it by default outlives the user plane program  */
    if let Err(e) = xdp_prog.detach(
        args.if_index.try_into().expect("Failed converting to i32"),
        XdpFlags::from_bits_retain(xdp_flags.bits()),
    ) {
        panic!("Failed to detach XDP program: {}", e);
    }
}

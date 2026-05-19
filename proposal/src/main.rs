use std::cmp::{min,max};
use std::fs;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use libbpf_rs::MapCore;
use libbpf_rs::Xdp;
use libbpf_rs::XdpFlags;

use libc::{if_nametoindex};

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
    #[arg(short, long, required = false, default_value = "hashmap", help = "Sampling type: hashmap or countmin")]
    monitoring_type: Option<String>,
}

struct ParsedArgs {
    if_index: u32,
    suricata_folder: String,
    cores_start: u8,
    cores_end: u8,
    program: String,
}

fn process_args() -> ParsedArgs {
    let args = Args::parse();
    println!("Interface: {}", args.interface);
    println!("Suricata folder: {}", args.suricata_folder);
    println!("Cores range: {}", args.cores_range);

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
        program: args.monitoring_type.unwrap_or_else(|| "hashmap".to_string()),
    };
}

fn main() {
    let args = process_args();

    let ebpf_file_path = format!("{}/bpf/{}_monitor.c", env!("CARGO_MANIFEST_DIR"), args.program);
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let bpf_object = Arc::new(
        libbpf_rs::ObjectBuilder::default()
            .open_memory(data)
            .unwrap()
            .load()
            .unwrap(),
    );
    let prog_name = format!("sampling");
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

    let mut prev_packets: u64 = 0;
    let mut prev_drops: u64 = 0;
    let mut drops_percent: f64;
    let mut k = 0;

    println!("Running XDP program. Press CTRL-C to gracefully stop it");
    while running.load(Ordering::SeqCst) {
        let cpu_usages = monitor_cpus(&mut sys, args.cores_start, args.cores_end);
        let avg = if cpu_usages.is_empty() {
            0.0
        } else {
            cpu_usages.iter().sum::<f32>() / cpu_usages.len() as f32
        };

        let monitoring_output = monitor_dropped_pkts_suricata(&suricata_folder_clone, prev_packets, prev_drops);
        (prev_packets, prev_drops, drops_percent) = if let Some((prev_packets, prev_drops, drops_percent)) = monitoring_output {
            (prev_packets, prev_drops, drops_percent)
        } else {
            (prev_packets, prev_drops, 0.0)
        };

        let cpu_usage_decision = if avg > INCREASE_CPU_USAGE_THRESHOLD {
            SamplingMultiplier::CpuUsageIncrease
        } else if avg < DECREASE_CPU_USAGE_THRESHOLD {
            SamplingMultiplier::CpuUsageDecrease
        } else {
            SamplingMultiplier::Nothing
        };

        let dropped_pkts_decision = if drops_percent > DROPPED_PACKETS_THRESHOLD {
            SamplingMultiplier::DroppedPacketsIncrease
        } else {
            SamplingMultiplier::Nothing
        };

        let decision = max(cpu_usage_decision, dropped_pkts_decision);
        k = match decision {
            SamplingMultiplier::Nothing => min(MAX_K, k + K_STEP), /* Reduce sampling */
            SamplingMultiplier::CpuUsageDecrease => min(MAX_K, k + K_STEP), /* Reduce sampling */
            SamplingMultiplier::CpuUsageIncrease => {if k == 0 { k = MAX_K; } max(MIN_K, k.saturating_sub(K_STEP))}, /* Increase sampling */
            SamplingMultiplier::DroppedPacketsIncrease => MIN_K, /* Max sampling */
        };
        println!(
            "(Metric) Timestamp {} - Average CPU usage across monitored cores: {:.2}%. Drops percentage from Suricata: {}%., decision: {:?}, k: {}",
            chrono::Utc::now().timestamp_millis(), avg, drops_percent, decision, k
        );

        if let Some(map) = bpf_object.maps().find(|x| x.name() == "sampling_modifier") {
            let mut config = Vec::new();
            config.extend_from_slice(&k.to_le_bytes());
            map.update(&0u32.to_le_bytes(), &config, libbpf_rs::MapFlags::ANY).expect("Failed to update BPF map");
        } 

        thread::sleep(std::time::Duration::from_millis(CPU_MONITORING_INTERVAL)); 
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

    /* Detach the XDP code from the interface because it by default outlives the user plane program  */
    if let Err(e) = xdp_prog.detach(
        args.if_index.try_into().expect("Failed converting to i32"),
        XdpFlags::from_bits_retain(xdp_flags.bits()),
    ) {
        panic!("Failed to detach XDP program: {}", e);
    }
}

use std::fs::File;
use std::io::{BufRead, BufReader};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::fs;
use std::path::Path;

use libbpf_rs::{Xdp};
use libbpf_rs::XdpFlags;
use libbpf_rs::MapCore;

use libc::if_nametoindex;

use ctrlc;
use clap::Parser;
use serde_json;

use sysinfo::System;
use network_interface::NetworkInterface;

use std::thread;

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


fn monitor_dropped_packets(suricata_folder: &str) {
    let stats_file = format!("{}/stats.log", suricata_folder);
    
    if let Ok(file) = File::open(&stats_file) {
        let reader = BufReader::new(file);
        let mut last_kernel_drops_line = None;
        
        for line in reader.lines() {
            if let Ok(content) = line {
                if content.contains("capture.kernel_drops") {
                    last_kernel_drops_line = Some(content);
                }
            }
        }
        
        if let Some(line) = last_kernel_drops_line {
            println!("Latest kernel_drops line: {}", line);
        } else {
            println!("No 'capture.kernel_drops' found in {}", stats_file);
        }
    } else {
        println!("Failed to open stats.log at {}", stats_file);
    }
}


fn monitor_dropped_packets_from_if(interface: &str) {
    let stats_file = format!("/sys/class/net/{}/statistics/rx_dropped", interface);
    
    if let Ok(file) = File::open(&stats_file) {
        let reader = BufReader::new(file);
        if let Some(Ok(line)) = reader.lines().next() {
            println!("Dropped packets on {}: {}", interface, line);
        } else {
            println!("Failed to read dropped packets from {}", stats_file);
        }
    } else {
        println!("Failed to open {}", stats_file);
    }
}


fn monitor_cpus(start_core: u8, end_core: u8) {
    let mut system = System::new_all();
    system.refresh_all();

    for (i, cpu) in system.cpus().iter().enumerate() {
        if i as u8 >= start_core && i as u8 <= end_core {
            println!("CPU {}: {}%", i, cpu.cpu_usage());
        }
    }
}


fn main() {
    let args = Args::parse();
    println!("Interface: {}", args.interface);
    println!("Suricata folder: {}", args.suricata_folder);
    println!("Cores range: {}", args.cores_range);

    let cores: Vec<&str> = args.cores_range.split(&[',', '-'][..]).collect();
    let start_core: u8;
    let end_core: u8;
    if cores.len() == 2 {
        let start_core: u8 = cores[0].parse().expect("Invalid start core");
        let end_core: u8 = cores[1].parse().expect("Invalid end core");
        monitor_cpus(start_core, end_core);
    } else {
        println!("Invalid cores range format. Use 'start-end' or 'core1,core2,...'");
    }

    let if_name = std::ffi::CString::new(args.interface).expect("Failed to convert interface name to CString");
    let if_index = unsafe { if_nametoindex(if_name.as_ptr()) };

    let sampling_filepath = Path::new(&args.sampling_config);
    let sampling_name = sampling_filepath.file_stem().unwrap().to_str().unwrap();
    let ebpf_file_path = format!("{}/bpf/{}.c", env!("CARGO_MANIFEST_DIR"), sampling_name);

    println!("{}", ebpf_file_path);
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let mut bpf_object = libbpf_rs::ObjectBuilder::default().open_memory(data).unwrap().load().unwrap();


    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        println!("Ctrl+C pressed. Exiting loop and detaching XDP");
    }).expect("Error setting Ctrl-C handler");

    println!("\nRunning Sampling algorithm `{}` on {:?}", sampling_name, if_name);
    println!("Press CTRC-C to gracefully stop it\n");
    
    /* Loop until CTRL-C  */
    while running.load(Ordering::SeqCst){
        monitor_cpus(start_core, end_core);
        monitor_dropped_packets(&args.suricata_folder);
        thread::sleep(std::time::Duration::from_secs(5));
    }

}

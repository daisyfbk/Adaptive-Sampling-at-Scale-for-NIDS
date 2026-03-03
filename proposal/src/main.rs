use std::fs::File;
use std::io::{BufRead, BufReader};

use sysinfo::System;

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
    if cores.len() == 2 {
        let start_core: u8 = cores[0].parse().expect("Invalid start core");
        let end_core: u8 = cores[1].parse().expect("Invalid end core");
        monitor_cpus(start_core, end_core);
    } else {
        println!("Invalid cores range format. Use 'start-end' or 'core1,core2,...'");
    }
}

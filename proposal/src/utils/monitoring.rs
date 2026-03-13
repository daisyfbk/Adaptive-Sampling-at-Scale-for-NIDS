use std::io::{BufRead, BufReader};
use sysinfo::System;

use std::fs::File;

pub fn monitor_dropped_packets_from_suricata_folder(suricata_folder: &str, old_drop_count: &i64) -> (i64, i64) {
    let stats_file = format!("{}/stats.log", suricata_folder);

    if let Ok(file) = File::open(&stats_file) {
        let mut packets = 0;
        let mut drops = 0;

        let file = BufReader::new(file);
        let mut lines: Vec<String> = file.lines().filter_map(|line| line.ok()).collect();
        lines.reverse();
        for line in lines {
            if line.starts_with("capture.kernel_packets") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(temp_packets) = num_str.parse::<i64>() {
                        packets = temp_packets;
                    }
                }
                break;
            }
            if line.starts_with("capture.kernel_drops") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(temp_drops) = num_str.parse::<i64>() {
                        drops = temp_drops;
                    }
                }
            }
        }

        if packets <= 0 {
            return (0, 0);
        }

        let new_drops = drops - *old_drop_count;
        println!("Packets captured by Suricata: {}, Packets dropped by Suricata: {}, New drops: {}", packets, drops, new_drops);
        return ((100*new_drops)/packets, drops);
    } else {
        println!("Failed to open {}", stats_file);
    }

    return (0, 0);

}

pub fn monitor_cpus(system: &mut System, start_core: u8, end_core: u8) -> Vec<f32> {
    system.refresh_cpu_usage();

    let mut cpu_usages = Vec::new();
    for (i, cpu) in system.cpus().iter().enumerate() {
        if i as u8 >= start_core && i as u8 <= end_core {
            cpu_usages.push(cpu.cpu_usage());
        }
    }
    cpu_usages
}
use std::io::{BufRead, BufReader};
use sysinfo::System;

use std::fs::File;

pub fn monitor_dropped_packets_from_suricata_folder(suricata_folder: &str, prev_packet_count: &u64, prev_drop_count: &u64) -> Option<(u64, u64, u64)> {
    let stats_file = format!("{}/stats.log", suricata_folder);

    if let Ok(file) = File::open(&stats_file) {
        let mut total_packets = 0;
        let mut total_drops = 0;

        let file = BufReader::new(file);
        let mut lines: Vec<String> = file.lines().filter_map(|line| line.ok()).collect();
        lines.reverse();
        for line in lines {
            if line.starts_with("capture.kernel_packets") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(packets) = num_str.parse::<u64>() {
                        total_packets = packets;
                    }
                }
                break;
            }
            if line.starts_with("capture.kernel_drops") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(drops) = num_str.parse::<u64>() {
                        total_drops = drops;
                    }
                }
            }
        }

        if total_packets == 0 || total_packets == *prev_packet_count {
            return None;
        }

        let new_packets = total_packets - *prev_packet_count;
        let new_drops = total_drops - *prev_drop_count;
        if *prev_packet_count > 0u64 {
            println!("  Old packets: {}, Old drops: {}, Old drop percentage: {}%", prev_packet_count, prev_drop_count, (100*prev_drop_count)/prev_packet_count);
        }

        println!("  New packets: {}, New drops: {}, Drop percentage: {}%", new_packets, new_drops, (100*new_drops)/new_packets);
        return Some(((100*new_drops)/new_packets, new_packets, new_drops));
    } else {
        println!("Failed to open {}", stats_file);
    }

    return None;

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
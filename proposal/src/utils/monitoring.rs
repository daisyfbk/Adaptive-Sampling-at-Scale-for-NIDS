use std::io::{BufRead, BufReader};
use sysinfo::System;

use std::fs::File;

pub fn monitor_dropped_pkts_suricata(suricata_folder: &str, prev_packet_count: u64, prev_drop_count: u64) -> Option<(u64, u64, f64)> {
    let stats_file = format!("{}/stats.log", suricata_folder);
    if let Ok(file) = File::open(&stats_file) {
        let mut new_packets: u64 = 0;
        let mut new_drops: u64 = 0;

        let file = BufReader::new(file);
        let mut lines: Vec<String> = file.lines().filter_map(|line| line.ok()).collect();
        lines.reverse();
        for line in lines {
            if line.starts_with("capture.kernel_packets") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(packets) = num_str.parse::<u64>() {
                        new_packets = packets;
                    }
                }
                break;
            }
            if line.starts_with("capture.kernel_drops") {
                if let Some(num_str) = line.split_whitespace().last() {
                    let num_str = num_str.trim_end_matches(',');
                    if let Ok(drops) = num_str.parse::<u64>() {
                        new_drops = drops;
                    }
                }
            }
        }

        if new_packets == 0 || new_packets == prev_packet_count {
            return None;
        }

        let delta_packets = new_packets - prev_packet_count;
        let delta_drops = new_drops - prev_drop_count;
        if prev_packet_count > 0u64 {
            let old_drop_percent = (100*prev_drop_count) as f64 / prev_packet_count as f64;
            println!("  Old packets: {}, Old drops: {}, Old drop percentage: {}%", prev_packet_count, prev_drop_count, old_drop_percent);
        }

        let drops_percent = if delta_packets > 0 {
            (100*delta_drops) as f64 / delta_packets as f64
        } else {
            0.0
        };
        println!("  New packets in interval: {}, New drops in interval: {}, Drop percentage: {}%", delta_packets, delta_drops, drops_percent);
        return Some((new_packets, new_drops, drops_percent));
    } else {
        eprintln!("Failed to open {}", stats_file);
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
use std::{collections::{HashMap, HashSet}, io::{BufRead, BufReader}};
use sysinfo::System;

use std::fs::File;
use std::path::Path;

use libbpf_rs::{MapCore, MapImpl};

use notify::{RecommendedWatcher, Watcher, RecursiveMode, Config};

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
            println!("  Old packets: {}, Old drops: {}, Old drop percentage: {}%", prev_packet_count, prev_drop_count, (100.0*prev_drop_count as f64)/prev_packet_count as f64);
        }

        let drops_percent = (100.0*delta_drops as f64)/delta_packets as f64;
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


#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct FiveTuple {
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
}

impl FiveTuple {
    fn to_bytes(&self) -> [u8; 37] {
        let mut bytes = [0u8; 37];
        bytes[0..16].copy_from_slice(&self.src_ip);
        bytes[16..32].copy_from_slice(&self.dst_ip);
        bytes[32..34].copy_from_slice(&self.src_port.to_le_bytes());
        bytes[34..36].copy_from_slice(&self.dst_port.to_le_bytes());
        bytes[36] = self.protocol;
        bytes
    }
}

#[derive(Debug)]
struct Alert{
    five_tuple: FiveTuple,
    signature: String,
    priority: String,
}

fn parse_ip_address(ip_str: &str) -> [u8; 16] {
    let mut ip_bytes = [0u8; 16];
    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                ip_bytes[0..4].copy_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                ip_bytes.copy_from_slice(&v6.octets());
            }
        }
    }
    ip_bytes
}

fn protocol_string_to_u8(protocol: &str) -> u8 {
    match protocol.to_uppercase().as_str() {
        "TCP" => 6,
        "UDP" => 17,
        "ICMP" => 1,
        _ => 0,
    }
}

fn process_alert(line: &str) -> Alert {
    let split_line: Vec<&str> = line.split(' ').collect(); 
    let last_pos = split_line.len() - 1;

    let dirty_signature = split_line.get(3).unwrap_or(&"Unknown signature");
    let clean_signature = dirty_signature.trim_matches(&['[', ']'][..]);

    let mut dest_ap = split_line.get(last_pos).unwrap_or(&"Unknown destination").split(':');
    let mut src_ap = split_line.get(last_pos-2).unwrap_or(&"Unknown destination").split(':');

    let protocol = split_line.get(last_pos-3).unwrap_or(&"Unknown protocol");
    let protocol_str_len = protocol.len();
    let protocol_str = &protocol[1..protocol_str_len-1];

    let five_tuple = FiveTuple {
        src_ip: parse_ip_address(src_ap.next().unwrap_or("0.0.0.0")),
        dst_ip: parse_ip_address(dest_ap.next().unwrap_or("0.0.0.0")),
        src_port: src_ap.next().and_then(|s: &str| s.parse::<u16>().ok()).unwrap_or(0),
        dst_port: dest_ap.next().and_then(|s: &str| s.parse::<u16>().ok()).unwrap_or(0),
        protocol: protocol_string_to_u8(protocol_str),
    };

    let dirty_priority = split_line.get(last_pos-4).unwrap_or(&"Unknown protocol");
    let clean_priority = dirty_priority.trim_matches(']');

    return Alert {
        five_tuple,
        signature: clean_signature.to_string(),
        priority: clean_priority.to_string(),
    };
}

fn update_map(map: &MapImpl, alert: &Alert, local_alerted_flows: &mut HashMap<FiveTuple, (HashSet<String>, u8)>) {
    let mut flow_start = 0;
    if let Ok(Some(entry)) = map.lookup(&alert.five_tuple.to_bytes(), libbpf_rs::MapFlags::ANY) {
        flow_start = u64::from_le_bytes(entry[2..10].try_into().unwrap());
    } else {
        println!("Flow not found in BPF map");
        if local_alerted_flows.contains_key(&alert.five_tuple){
            println!("Flow found in local map but not in BPF map, removing flow from local map");
            local_alerted_flows.remove(&alert.five_tuple);
        }
    }

    if local_alerted_flows.contains_key(&alert.five_tuple) {
        if !local_alerted_flows.get(&alert.five_tuple).unwrap().0.contains(&alert.signature) {
            local_alerted_flows.get_mut(&alert.five_tuple).unwrap().0.insert(alert.signature.clone());
            local_alerted_flows.get_mut(&alert.five_tuple).unwrap().1 += 1;

            let mut config = Vec::new();
            config.extend_from_slice(&local_alerted_flows.get(&alert.five_tuple).unwrap().1.to_le_bytes());
            config.extend_from_slice(&1u8.to_le_bytes());
            config.extend_from_slice(&flow_start.to_le_bytes());
            map.update(&alert.five_tuple.to_bytes(), &config, libbpf_rs::MapFlags::ANY).expect("Failed to update BPF map");

            println!("Old flow new alert {:?}: {}, priority: {}", alert.five_tuple, alert.signature, alert.priority);
        }
    } else {
        let increase: u8 = 2;
        local_alerted_flows.insert(alert.five_tuple.clone(), (HashSet::from([alert.signature.clone()]), increase));

        let mut config = Vec::new();
        config.extend_from_slice(&increase.to_le_bytes());
        config.extend_from_slice(&1u8.to_le_bytes());
        config.extend_from_slice(&0u64.to_le_bytes());
        map.update(&alert.five_tuple.to_bytes(), &config, libbpf_rs::MapFlags::ANY).expect("Failed to update BPF map");

        println!("New flow with new alert {:?}: {}, priority: {}", alert.five_tuple, alert.signature, alert.priority);
    }
}

pub fn monitor_suricata_alerts(suricata_folder: &str, bpf_object: &libbpf_rs::Object) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "alerted_flows") {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |result| {
                tx.send(result).expect("Failed to send event");
            },
            Config::default(),
        )?;
        
        let path_str = format!("{}/{}", suricata_folder, "fast.log");
        let path = Path::new(path_str.as_str());
        watcher.watch(&path, RecursiveMode::Recursive)?;

        println!("Watching {:?} for changes...", path);

        let mut local_alerted_flows = HashMap::<FiveTuple, (HashSet<String>, u8)>::new();
        let mut lines_to_skip = 0;
        for result in rx {
            if let Ok(event) = result {
                if event.kind.is_modify() {
                if let Ok(file) = File::open(&path_str) { 
                        let file = BufReader::new(file);
                        let mut lines_read = 0;
                        file.lines().skip(lines_to_skip).filter_map(|line| line.ok()).for_each(|line| {
                            let alert = process_alert(&line);
                            update_map(&map, &alert, &mut local_alerted_flows);
                            lines_read += 1;
                        });
                        lines_to_skip += lines_read;
                    }
                }
            } else {
                eprintln!("Failed to open {}", path_str);
            }   
        }
        Ok(())
    } else {
        Err("Failed to find BPF map `alerted_flows`. Alerts are not used to change sampling behaviour".into())
    }
}
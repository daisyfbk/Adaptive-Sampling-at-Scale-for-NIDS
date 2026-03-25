fn _print_bpf_sampling_config(bpf_object: &libbpf_rs::Object) {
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

fn _print_bpf_flow_monitor(bpf_object: &libbpf_rs::Object) {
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


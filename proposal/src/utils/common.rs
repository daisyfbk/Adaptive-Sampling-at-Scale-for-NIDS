use libbpf_rs::MapCore;

pub fn get_total_packets(bpf_object: &libbpf_rs::Object) -> u32 {
    println!("Getting total packets count from eBPF map...");
    let mut total_packets: u32 = 0;
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "total_packet_count") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 4 {
                total_packets = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            }
        }
    }
    total_packets
}

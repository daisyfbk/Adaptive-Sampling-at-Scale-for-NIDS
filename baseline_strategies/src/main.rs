use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::os::fd::AsFd;
use std::fs;
use std::path::Path;
use std::io::Write;

use libbpf_rs::{Xdp};
use libbpf_rs::XdpFlags;
use libbpf_rs::MapCore;

use libc::if_nametoindex;

use ctrlc;
use clap::Parser;
use serde_json;

const SAMPLING_SCALE: f64 = 10000.0; // Scale factor for flow sampling to convert probabilities to integers
const NANOSECONDS_IN_SECOND: u64 = 1000000000;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long, required=true, help = "Network interface to attach the XDP program to")]
    interface: String,
    #[arg(short, long, required=true, help = "Config file for the desired sampling type")]
    sampling_config: String,
    #[arg(long, required = false, help = "Directory path to save flow sizes")]
    save_flow_sizes: Option<String>,
}

fn read_queue_packet_config(sampling_filepath: &Path) -> u32 {
    let config_data = fs::read_to_string(sampling_filepath).expect("Failed to read sampling config file");
    let config_json: serde_json::Value = serde_json::from_str(&config_data).expect("Failed to parse JSON");
    
    let packets = config_json["packets"].as_u64().expect("Failed to read 'packets' from config");
    
    return packets as u32;
}

fn read_flow_packet_sample(sampling_filepath: &Path) -> (u32, f64) {
    let config_data = fs::read_to_string(sampling_filepath).expect("Failed to read sampling config file");
    let config_json: serde_json::Value = serde_json::from_str(&config_data).expect("Failed to parse JSON");
    
    let packets = config_json["packets"].as_u64().expect("Failed to read 'packets' from config");
    let window_size = config_json["window_size"].as_f64().expect("Failed to read 'window_size' from config");
    
    return (packets as u32, window_size);
}

fn save_flow_sizes(bpf_object: &libbpf_rs::Object, output_filepath: &str) {
    let path = Path::new(output_filepath);
    let file = fs::File::create(&path).expect("Failed to create output file");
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
    let args = Args::parse();  

    let if_name = std::ffi::CString::new(args.interface).expect("Failed to convert interface name to CString");
    let if_index = unsafe { if_nametoindex(if_name.as_ptr()) };

    let sampling_filepath = Path::new(&args.sampling_config);
    let sampling_name = sampling_filepath.file_stem().unwrap().to_str().unwrap();
    let ebpf_file_path = format!("{}/bpf/{}.c", env!("CARGO_MANIFEST_DIR"), sampling_name);

    println!("{}", ebpf_file_path);
    let data: &[u8] = &fs::read(ebpf_file_path.replace(".c", ".o")).unwrap();
    let mut bpf_object = libbpf_rs::ObjectBuilder::default().open_memory(data).unwrap().load().unwrap();

    if sampling_name == "queue_packet_sample" {
        let packets = read_queue_packet_config(sampling_filepath);
        let percentage = ((1.0 / packets as f64) * SAMPLING_SCALE) as u32 ;
        println!("Configuring sampling strategy `{}` with 1 packet for every {} ({}%) ", sampling_name, packets, percentage);
        let map_name = "queue_monitor";
        if let Some(map) = bpf_object.maps_mut().find(|x| x.name() == map_name) {
            let mut value = vec![];
            value.extend_from_slice(&percentage.to_le_bytes());
            for i in 0..128 {
                let key_bytes = (i as u32).to_le_bytes();
                if let Err(e) = map.update(&key_bytes, &value, libbpf_rs::MapFlags::ANY)  {
                    eprintln!("Failed to update map: {}", e);
                }
            }
        }
    } else if sampling_name == "flow_packet_sample" {
        let (packets, window_size) = read_flow_packet_sample(sampling_filepath);
        let final_window_size = (window_size * NANOSECONDS_IN_SECOND as f64) as u64; // Convert to nanoseconds for the eBPF code
        println!("Configuring sampling strategy `{}` with packets={} and window_size={} seconds", sampling_name, packets, window_size);
        let map_name = "sampler_map";
        if let Some(map) = bpf_object.maps_mut().find(|x| x.name() == map_name) {
            let mut value = vec![];
            value.extend_from_slice(&packets.to_le_bytes());
            value.extend_from_slice(&final_window_size.to_le_bytes());
            let key = 0u32;
            let key_bytes = key.to_le_bytes();
            if let Err(e) = map.update(&key_bytes, &value, libbpf_rs::MapFlags::ANY)  {
                eprintln!("Failed to update map: {}", e);
            }
        }
    } else {
        panic!("Unsupported sampling strategy: {}", sampling_name);
    }

    /* Get the eBPF function/program from the eBPF source code */
    let prog_name = "sample";
    let prog = bpf_object.progs_mut().find(|x| x.name() == prog_name).
                    expect(&format!("Failed to find program `{prog_name}`"));

     /* Attach the function to the interface with *_MODE */
    let xdp_flags = XdpFlags::DRV_MODE;
    let xdp_prog = Xdp::new(prog.as_fd());
    if let Err(e) = xdp_prog.attach(if_index.try_into().expect("Failed converting to i32"), XdpFlags::from_bits_retain(xdp_flags.bits())) {
        panic!("Failed to attach XDP program: {}", e);
    }   
    
     /* Initialize CTRL-C handler to stop loop */
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        println!("Ctrl+C pressed. Exiting loop and detaching XDP");
    }).expect("Error setting Ctrl-C handler");

    println!("\nRunning Sampling algorithm `{}` on {:?}", sampling_name, if_name);
    println!("Press CTRC-C to gracefully stop it\n");
    
    /* Loop until CTRL-C  */
    while running.load(Ordering::SeqCst){}

    if let Some(map) = bpf_object.maps().find(|x| x.name() == "total_packet_count") {
        if let Ok(value) = map.lookup(&0u32.to_le_bytes(), libbpf_rs::MapFlags::ANY) {
            let value = value.unwrap();
            if value.is_empty() == false && value.len() >= 8 {
                let packet_count = u64::from_le_bytes([value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7]]);
                println!("\nTotal packets processed: {}", packet_count);
            } else {
                println!("\nFailed to read packet count from total_packet_count");
            }
        }
    }
    
    /* Print flow_monitor map entries */
    if let Some(map) = bpf_object.maps().find(|x| x.name() == "flow_monitor") {
        let mut entries = Vec::new();
        
        println!("\nAmount of entries in flow_monitor map: {}", map.keys().count());
        for key in map.keys() {
            if let Ok(value) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                let value = value.unwrap();
                if value.is_empty() == false && value.len() >= 12 {
                    let packets = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    entries.push((key, packets));
                }
            }
        }
        
        entries.sort_by(|a, b| b.1.cmp(&a.1));
        let n = 10;
        let top_entries: Vec<_> = entries.clone().iter().take(n).cloned().collect();
        let last_entries: Vec<_> = entries.clone().iter().rev().take(n).cloned().collect();
        
        println!("\nTop {} biggest entries in flow_monitor map:", n);
        for (key, packets) in top_entries {
            println!("Key: {:?}, packets={}", key, packets);
        }

        println!("\nLast {} entries in flow_monitor map:", n);
        for (key, packets) in last_entries {
            println!("Key: {:?}, packets={}", key, packets);
        }
    }

    if let Some(output_filepath) = &args.save_flow_sizes {
        let output_filepath = format!("{}/flow_sizes.txt", output_filepath);
        save_flow_sizes(&bpf_object, &output_filepath);
    }

    /* Detach the XDP code from the interface because it by default outlives the user plane program  */
    if let Err(e) = xdp_prog.detach(if_index.try_into().expect("Failed converting to i32"), XdpFlags::from_bits_retain(xdp_flags.bits())) {
        panic!("Failed to detach XDP program: {}", e);
    }
}

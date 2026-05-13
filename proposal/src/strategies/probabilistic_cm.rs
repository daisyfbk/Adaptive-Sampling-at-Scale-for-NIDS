use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;

use libbpf_rs::MapCore;

use crate::utils::btree_node_cm::BTreeNodeCM;


pub const N_HASHES: u32 = 5;
pub const COUNTMIN_SIZE: u32 = 500000; // 100000;
pub const COUNTMIN_ENTRY_SIZE: usize = 12;

const MIN_K: u32 = 8;
const MAX_K: u32 = 8192;

const SCALE: u32 = 1000000; // Scale to convert percentage to a value between 0 and SCALE to deal with floats in user space
const SAMPLING_MAP_VALUE_SIZE: usize = 4; // 4 bytes for percentage and 4 bytes for scale 


pub struct ProbabilisticSamplingCm{
    traffic_threshold_percentage: f64,
    times_k_was_increased: u8,
    hard_start: bool,
    sampling_rate_history: HashMap<Vec<u8>, (u8, f64)>,

    pub k: u32,
    pub cm_pos_to_sample: HashSet<Vec<u8>>,
}

impl ProbabilisticSamplingCm {
    pub fn new(traffic_threshold: f64) -> Self {
        println!("(Start) Timestamp {} - Initialized ProbabilisticSamplingCm with traffic threshold percentage: {}%. N_HASHES: {}. COUNTMIN POS {}.", chrono::Utc::now().timestamp_millis(), traffic_threshold, N_HASHES, COUNTMIN_SIZE);       
        ProbabilisticSamplingCm {
            traffic_threshold_percentage: traffic_threshold,
            times_k_was_increased: 0,
            hard_start: false,
            sampling_rate_history: HashMap::new(),

            k: MIN_K,
            cm_pos_to_sample: HashSet::new(),
        } 
    }

    pub fn increase_k(&mut self, hard_start: bool) {
        if hard_start {
            self.hard_start = true;
            self.k = MAX_K;
            self.times_k_was_increased = (MAX_K as f64).log2() as u8; // Set k to the value it would have if we had increased it from MIN_K to MAX_K
        }else{
            if self.k < MAX_K {
                self.times_k_was_increased += 1;
                self.k = 2u32.pow(self.times_k_was_increased as u32);
            }
        }

        println!("(Sampling) Timestamp {} - Increased sample with {} hard_start. New k value: {} {}", chrono::Utc::now().timestamp_millis(), hard_start, self.k, self.times_k_was_increased);
    }

    pub fn decrease_k(&mut self, hard_stop: bool) {
        if self.hard_start && !hard_stop {
            return;
        }

        if self.k > MIN_K {
            self.times_k_was_increased -= 1;
            self.k = 2u32.pow(self.times_k_was_increased as u32);
        }
        println!("(Sampling) Timestamp {} - Decreasing sampling. New k value: {} {}", chrono::Utc::now().timestamp_millis(), self.k, self.times_k_was_increased);
    }

    fn percentage_to_sample(&self, cms_pos_percentage: f64, scale: u32) -> f64 {
        let k_normalized = self.k as f64 / 100.0; // Normalize k to a value between 0 and 1
        let k_2 = -1.0*k_normalized*k_normalized;
        return scale as f64 * (1.0 - std::f64::consts::E.powf(k_2*cms_pos_percentage));
    }

    pub fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, ordered_cm_pos: BTreeSet<BTreeNodeCM>, total_packets: u64) {
        let mut percentage_vec:  Vec<(u64, f64, f64)> = Vec::new();

        let mut break_count = 0;
        let mut hash_array_percent_used = vec![0.0; N_HASHES as usize];
        let mut hash_ids_complete = HashSet::new();
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
            for node in ordered_cm_pos.iter().rev() {
                if hash_ids_complete.contains(&node.hash_id) {
                    continue; // Skip if this hash_id has already reached the traffic threshold
                }

                let key = ((node.hash_id * COUNTMIN_SIZE + node.hash_array_pos) as u32).to_le_bytes().to_vec();
                let percentage = node.packet_count as f64 / total_packets as f64 * 100.0;
                hash_array_percent_used[node.hash_id as usize] += percentage;
                
                let percent_to_sample = self.percentage_to_sample(percentage, SCALE) as u32;
                let mut sampling_config = Vec::new();
                sampling_config.extend_from_slice(&percent_to_sample.to_le_bytes());
                if let Err(e) = sampling_map.update(&key, &sampling_config, libbpf_rs::MapFlags::ANY) {
                    eprintln!("Failed to update cm_pos_to_sample map: {}", e);
                    continue;
                }

                let float_percent_to_sample = percent_to_sample as f64 / SCALE as f64 * 100.0;
                percentage_vec.push((node.packet_count, percentage, float_percent_to_sample));

                self.cm_pos_to_sample.insert(key.clone());
                self.sampling_rate_history.insert(key.clone(), (self.times_k_was_increased, percentage));
                if hash_array_percent_used[node.hash_id as usize] >= self.traffic_threshold_percentage {
                    break_count += 1;
                    hash_ids_complete.insert(node.hash_id);
                    println!("(Sampling) Timestamp {} - Reached traffic threshold percentage: {}% for hash id {}.", chrono::Utc::now().timestamp_millis(), hash_array_percent_used[node.hash_id as usize], node.hash_id);
                }

                if break_count == N_HASHES {
                    break;
                }
            }
            println!("Hash id percentage used: {:?}", hash_array_percent_used);
            println!("(Sampling) Timestamp {} - CMS positions being sampled after increase: {} ", chrono::Utc::now().timestamp_millis(), self.cm_pos_to_sample.len());
            println!("(Sampling) Timestamp {} - Top 5 positions to sample percentages", chrono::Utc::now().timestamp_millis());
            for i in 0..self.cm_pos_to_sample.len().min(5) {
                println!("(Sampling) Timestamp {} - Node and Sampling percentage: {:?}%", chrono::Utc::now().timestamp_millis(), percentage_vec[i]);
            }
            println!("(Sampling) Timestamp {} - Last 5 positions to sample percentages", chrono::Utc::now().timestamp_millis());
            for i in 0..self.cm_pos_to_sample.len().min(5) {
                println!("(Sampling) Timestamp {} - Node and Sampling percentage: {:?}%", chrono::Utc::now().timestamp_millis(),percentage_vec[percentage_vec.len() - 1 - i]);
            }
        }
    }

    pub fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        if self.cm_pos_to_sample.len() == 0 {
            return;
        }

        /* Resetting cm_pos_to_sample map if we are at the initial state */
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
            if self.times_k_was_increased == 0 {
                println!("(Sampling) Timestamp {} - Resetting cm_pos_to_sample map to initial state.", chrono::Utc::now().timestamp_millis());
                if self.cm_pos_to_sample.len() == 0 {
                    return;
                }
                let flattened_keys: Vec<u8> = self.cm_pos_to_sample.iter().flatten().cloned().collect();
                let flattened_values: Vec<u8> = vec![0u8; self.cm_pos_to_sample.len()*SAMPLING_MAP_VALUE_SIZE]; // Assuming the value is 0 for all keys
                match sampling_map.update_batch(&flattened_keys, &flattened_values, self.cm_pos_to_sample.len() as u32,  libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY) {
                    Ok(_) => eprintln!("Successfully reset cm_pos_to_sample map."),
                    Err(e) => eprintln!("Failed to reset cm_pos_to_sample map: {}.", e),
                }
                self.cm_pos_to_sample.clear();
                self.sampling_rate_history.clear();
            }else{
                /* Updating cm_pos_to_sample map with the sampling rate used before the previous increase */
                for cm_pos in self.cm_pos_to_sample.iter() {
                    let (old_k_increase, old_percentage) = match self.sampling_rate_history.get(cm_pos) {
                        Some(history) => (history.0, history.1),
                        None => continue,
                    };

                    if self.times_k_was_increased > old_k_increase {
                        continue; // Not in the correct state to update this cm pos, skip it
                    }
                    self.sampling_rate_history.insert(cm_pos.clone(), (self.times_k_was_increased, old_percentage)); // Update the history to reflect the decrease
                    let new_percentage = self.percentage_to_sample(old_percentage, SCALE) as u32; // Assuming 0% for the decrease, adjust if needed
                    
                    let mut sampling_config = Vec::new();
                    sampling_config.extend_from_slice(&new_percentage.to_le_bytes());
                    sampling_map.update(cm_pos, &sampling_config, libbpf_rs::MapFlags::ANY).expect("Failed to update cm_pos_to_sample map");
                }
            }
        }
    }
}
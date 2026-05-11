use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;

use libbpf_rs::MapCore;

use crate::utils::btree_node_cm::BTreeNodeCM;


pub const N_HASHES: u32 = 5;
pub const COUNTMIN_SIZE: u32 = 500000; // 100000;
pub const COUNTMIN_ENTRY_SIZE: usize = 12;

const MIN_K: u32 = 10;
const MAX_K: u32 = 8198;

const SCALE: u32 = 100000; // Scale to convert percentage to a value between 0 and SCALE to deal with floats in user space
const SAMPLING_MAP_VALUE_SIZE: usize = 8; // 4 bytes for percentage and 4 bytes for scale 


pub struct ProbabilisticSamplingCm{
    traffic_threshold_percentage: f64,
    times_k_was_increased: u8,
    hard_start: bool,
    sampling_rate_history: HashMap<Vec<u8>, Vec<(u8, u32)>>,

    pub k: u32,
    pub cm_pos_to_sample: HashSet<Vec<u8>>,
}

impl ProbabilisticSamplingCm {
    pub fn new(traffic_threshold: f64) -> Self {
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
            self.times_k_was_increased = (MAX_K as f64 / 2.0).log2() as u8; // Set k to the value it would have if we had increased it from MIN_K to MAX_K
        }else{
            if self.k < MAX_K {
                self.times_k_was_increased += 1;
                self.k = self.k + 2u32.pow(self.times_k_was_increased as u32);
            }
        }

        println!("(Sampling) Timestamp {} - Increased sample with {} hard_start. New k value: {} {}", chrono::Utc::now().timestamp_millis(), hard_start, self.k, self.times_k_was_increased);
    }

    pub fn decrease_k(&mut self, hard_stop: bool) {
        if self.hard_start && !hard_stop {
            return;
        }

        if self.k > MIN_K {
            self.k = self.k - 2u32.pow(self.times_k_was_increased as u32);
            self.times_k_was_increased -= 1;
        }
        println!("(Sampling) Timestamp {} - Decreasing sampling. New k value: {} {}", chrono::Utc::now().timestamp_millis(), self.k, self.times_k_was_increased);
    }

    fn percentage_to_sample(&self, cms_pos_percentage: f64, scale: u32) -> f64 {
        let k_normalized = self.k as f64 / 100.0; // Normalize k to a value between 0 and 1
        let k_2 = -1.0*k_normalized*k_normalized;
        return scale as f64 * (1.0 - std::f64::consts::E.powf(k_2*cms_pos_percentage));
    }

    pub fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, ordered_cm_pos: BTreeSet<BTreeNodeCM>, total_packets: u64) {
        let mut node_percentage:  Vec<f64> = Vec::new();
        let mut sampling_percentage: Vec<f64> = Vec::new();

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
                sampling_config.extend_from_slice(&SCALE.to_le_bytes());      
                if let Err(e) = sampling_map.update(&key, &sampling_config, libbpf_rs::MapFlags::ANY) {
                    eprintln!("Failed to update cm_pos_to_sample map: {}", e);
                    continue;
                }

                let float_percent_to_sample = percent_to_sample as f64 / SCALE as f64 * 100.0;
                node_percentage.push(percentage);
                sampling_percentage.push(float_percent_to_sample);

                self.cm_pos_to_sample.insert(key.clone());
                
                if self.sampling_rate_history.contains_key(&key) {
                    if let Some(last_entry) = self.sampling_rate_history.get(&key).unwrap().last() {
                        if last_entry.0 != self.times_k_was_increased {
                            self.sampling_rate_history.get_mut(&key).unwrap().push((self.times_k_was_increased, percent_to_sample));
                        }
                    }
                } else {
                    self.sampling_rate_history.insert(key.clone(), vec![(self.times_k_was_increased, percent_to_sample)]);
                }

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
                println!("(Sampling) Timestamp {} - Node percentage: {}%, Sampling percentage: {}%", chrono::Utc::now().timestamp_millis(), node_percentage[i], sampling_percentage[i]);
            }
            println!("(Sampling) Timestamp {} - Last 5 positions to sample percentages", chrono::Utc::now().timestamp_millis());
            for i in 0..self.cm_pos_to_sample.len().min(5) {
                println!("(Sampling) Timestamp {} - Node percentage: {}%, Sampling percentage: {}%", chrono::Utc::now().timestamp_millis(), node_percentage[node_percentage.len() - 1 - i], sampling_percentage[sampling_percentage.len() - 1 - i]);
            }
        }
    }

    pub fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        if self.cm_pos_to_sample.len() == 0 {
            return;
        }

        /* Resetting cm_pos_to_sample map if we are at the initial state */
        if self.times_k_was_increased == 0 {
            println!("(Sampling) Timestamp {} - Resetting cm_pos_to_sample map to initial state.", chrono::Utc::now().timestamp_millis());
            if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
                if self.cm_pos_to_sample.len() == 0 {
                    return;
                }
                let flattened_keys: Vec<u8> = self.cm_pos_to_sample.iter().flatten().cloned().collect();
                let flattened_values: Vec<u8> = vec![0u8; self.cm_pos_to_sample.len()*SAMPLING_MAP_VALUE_SIZE]; // Assuming the value is 0 for all keys
                match sampling_map.update_batch(&flattened_keys, &flattened_values, self.cm_pos_to_sample.len() as u32,  libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY) {
                    Ok(_) => eprintln!("Successfully reset cm_pos_to_sample map."),
                    Err(e) => eprintln!("Failed to reset cm_pos_to_sample map: {}.", e),
                }
                
            }
            self.cm_pos_to_sample.clear();
        }

        /* Updating cm_pos_to_sample map with the sampling rate used before the previous increase */
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
            for cm_pos in self.cm_pos_to_sample.iter() {
                if self.sampling_rate_history.contains_key(cm_pos) == false {
                    continue; // Skip if we don't have history for this cm pos
                }
                
                // Remove the latest entry for this cm pos if it was set in the last increase_k call
                if let Some(latest_entry) = self.sampling_rate_history.get(cm_pos).unwrap().last() {
                    if latest_entry.0 == self.times_k_was_increased + 1 {
                        let _ = self.sampling_rate_history.get_mut(cm_pos).unwrap().pop(); 
                    }
                }

                if let Some(latest_entry) = self.sampling_rate_history.get(cm_pos).unwrap().last() {
                    if latest_entry.0 > self.times_k_was_increased {
                        continue; // Skip if the latest entry was set in a future increase_k call
                    }
                    let mut sampling_config = Vec::new();
                    sampling_config.extend_from_slice(&latest_entry.1.to_le_bytes());
                    sampling_config.extend_from_slice(&SCALE.to_le_bytes());
                    sampling_map.update(cm_pos, &sampling_config, libbpf_rs::MapFlags::ANY).expect("Failed to update cm_pos_to_sample map");
                } else {
                    self.sampling_rate_history.remove(cm_pos).expect("Failed to delete cm pos from cm_pos_to_sample map");
                }
            }
        }
    }
}
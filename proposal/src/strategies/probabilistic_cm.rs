use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;

use libbpf_rs::MapCore;

use crate::utils::btree_node_cm::BTreeNodeCM;


const MIN_K: u32 = 10;
const MAX_K: u32 = 8200;

const SCALE: u32 = 10000; // Scale to convert percentage to a value between 0 and SCALE to deal with floats in user space

const SAMPLING_MAP_KEY_SIZE: usize = 4;
const SAMPLING_MAP_VALUE_SIZE: usize = 8; // 4 bytes for percentage and 4 bytes for scale

pub const N_HASHES: u32 = 4;
pub const COUNTMIN_SIZE: u32 = 32768;

pub struct ProbabilisticSamplingCm{
    traffic_threshold_percentage: f64,
    pub k: u32,
    times_k_was_increased: u8,
    hard_start: bool,
    pub cm_pos_to_sample: HashSet<Vec<u8>>,
    sampling_rate_history: HashMap<Vec<u8>, Vec<(u8, u32)>>,
}

impl ProbabilisticSamplingCm {
    pub fn new(traffic_threshold: f64) -> Self {
        ProbabilisticSamplingCm {
            traffic_threshold_percentage: traffic_threshold,
            k: MIN_K,
            times_k_was_increased: 0,
            hard_start: false,
            cm_pos_to_sample: HashSet::new(),
            sampling_rate_history: HashMap::new(),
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

        println!("Increased sample with {} hard_start. New k value: {} {}", hard_start, self.k, self.times_k_was_increased);
    }

    pub fn decrease_k(&mut self, hard_stop: bool) {
        if self.hard_start && !hard_stop {
            println!("Hard start was enabled, but hard stop is not enabled. No decreases will be made.");
            return;
        }

        println!("Decreasing sampling. Current k value: {} {}", self.k, self.times_k_was_increased);

        if self.hard_start && hard_stop {
            self.hard_start = false;
            self.k = MAX_K;
            self.times_k_was_increased = (MAX_K as f64 / 2.0).log2() as u8; // Reset k to the value it would have if we had increased it from MIN_K to MAX_K
        }else{
            if self.k > MIN_K {
                self.k = self.k - 2u32.pow(self.times_k_was_increased as u32);
                self.times_k_was_increased -= 1;
            }
        }
        println!("Decreasing sampling. New k value: {} {}", self.k, self.times_k_was_increased);

    }

    fn percentage_to_sample(&self, flow_percentage: f64, scale: u32) -> f64 {
        let k_normalized = self.k as f64 / 100.0; // Normalize k to a value between 0 and 1
        let k_2 = -1.0*k_normalized*k_normalized;
        return scale as f64 * (1.0 - std::f64::consts::E.powf(k_2*flow_percentage));
    }

    pub fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, ordered_cm_pos: BTreeSet<BTreeNodeCM>) {
        let mut node_percentage:  Vec<f64> = Vec::new();
        let mut sampling_percentage: Vec<f64> = Vec::new();
        let mut count = 0;

        let mut break_count = 0;
        let mut flow_percent_used = vec![0.0; N_HASHES as usize];
        let mut hash_ids_complete = HashSet::new();
        println!("Increasing sampling. Current k value: {} {}", self.k, self.times_k_was_increased);
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
            for node in ordered_cm_pos.iter().rev() {
                if hash_ids_complete.contains(&node.hash_id) {
                    continue; // Skip if this hash_id has already reached the traffic threshold
                }

                let key = ((node.hash_id * COUNTMIN_SIZE + node.hash_array_pos) as u32).to_le_bytes().to_vec();
                flow_percent_used[node.hash_id as usize] += node.percentage;
                let percent_to_sample = self.percentage_to_sample(node.percentage, SCALE) as u32;

                if node.hash_id == 0 && count < 25 {
                    println!("Hash array {} and position {} has percentage used {} with {} packets. Calculated percentage to sample: {}.", node.hash_id, node.hash_array_pos, node.percentage, node.num_packets, percent_to_sample);
                    count += 1;
                }

                let mut sampling_config = Vec::new();
                sampling_config.extend_from_slice(&percent_to_sample.to_le_bytes());
                sampling_config.extend_from_slice(&SCALE.to_le_bytes());      
                if let Err(e) = sampling_map.update(&key, &sampling_config, libbpf_rs::MapFlags::ANY) {
                    eprintln!("Failed to update cm_pos_to_sample map: {}", e);
                    continue;
                }

                let float_percent_to_sample = percent_to_sample as f64 / SCALE as f64 * 100.0;
                node_percentage.push(node.percentage);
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

                if flow_percent_used[node.hash_id as usize] >= self.traffic_threshold_percentage {
                    break_count += 1;
                    hash_ids_complete.insert(node.hash_id);
                    println!("Hash array {} has reached the traffic threshold with total percentage {}. It will not be sampled in future increases.", node.hash_id, flow_percent_used[node.hash_id as usize]);
                }

                if break_count == N_HASHES {
                    break;
                }
            }
            println!("Avg node percentage: {:.6}%. Avg sampling percentage: {:.6}%.", node_percentage.iter().sum::<f64>() / node_percentage.len() as f64, sampling_percentage.iter().sum::<f64>() / sampling_percentage.len() as f64);
            println!("CMS positions being sampled after increase: {} ", self.cm_pos_to_sample.len());
        }
    }

    pub fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        if self.cm_pos_to_sample.len() == 0 {
            println!("No cms positions being sampled. No further decreases will be made.");
            return;
        }

        /* Resetting cm_pos_to_sample map if we are at the initial state */
        if self.times_k_was_increased == 0 {
            println!("Resetting cm_pos_to_sample map to initial state.");
            if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
                if self.cm_pos_to_sample.len() == 0 {
                    return;
                }
                let flattened_keys: Vec<u8> = self.cm_pos_to_sample.iter().flatten().cloned().collect();
                let flattened_values: Vec<u8> = vec![0u8; flattened_keys.len()*SAMPLING_MAP_VALUE_SIZE]; // Assuming the value is 0 for all keys
                match sampling_map.update_batch(&flattened_keys, &flattened_values, (self.cm_pos_to_sample.len()*SAMPLING_MAP_KEY_SIZE) as u32,  libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY) {
                    Ok(_) => println!("Successfully reset cm_pos_to_sample map."),
                    Err(e) => println!("Failed to reset cm_pos_to_sample map: {}.", e),
                }
                
            }
            self.cm_pos_to_sample.clear();
        }

        /* Updating cm_pos_to_sample map with the sampling rate used before the previous increase */
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "cm_pos_to_sample") {
            for cm_pos in self.cm_pos_to_sample.iter() {
                if self.sampling_rate_history.contains_key(cm_pos) == false {
                    continue; // Skip if we don't have history for this flow
                }
                
                // Remove the latest entry for this flow if it was set in the last increase_k call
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
                    self.sampling_rate_history.remove(cm_pos).expect("Failed to delete flow from cm_pos_to_sample map");
                }
            }
        }
    }
}
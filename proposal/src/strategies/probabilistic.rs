use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;

use libbpf_rs::MapCore;

use crate::utils::btree_node::BTreeNode;

const MIN_K: u32 = 10;
const MAX_K: u32 = 8198;

const SCALE: u32 = 10000; // Scale to convert percentage to a value between 0 and SCALE to deal with floats in user space

pub struct ProbabilisticSampling{
    traffic_threshold_percentage: f64,
    pub k: u32,
    times_k_was_increased: u8,
    hard_start: bool,
    pub flows_to_sample: HashSet<Vec<u8>>,
    sampling_rate_history: HashMap<Vec<u8>, Vec<(u8, u32)>>,
}

impl ProbabilisticSampling {
    pub fn new(traffic_threshold: f64) -> Self {
        ProbabilisticSampling {
            traffic_threshold_percentage: traffic_threshold,
            k: MIN_K,
            times_k_was_increased: 0,
            hard_start: false,
            flows_to_sample: HashSet::new(),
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

    pub fn increase_sampling(&mut self, bpf_object: &libbpf_rs::Object, ordered_flows: BTreeSet<BTreeNode>) {
        println!("Number of flows currently being sampled: {}. Current traffic percentage being sampled: {:.2}%.", self.flows_to_sample.len(), ordered_flows.iter().filter(|node| self.flows_to_sample.contains(&node.flow_key)).map(|node| node.percentage).sum::<f64>());
        /* Updating flows_to_sample map with a sampling rate bigger than the one used before */
        let mut flow_percent_used = 0.0;
        let mut flow_sizes_in_pkts: Vec<u64> = Vec::new();
        let mut node_percentage:  Vec<f64> = Vec::new();
        let mut sampling_percentage: Vec<f64> = Vec::new();
        println!("Increasing sampling. Current k value: {} {}", self.k, self.times_k_was_increased);
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
            let mut count: u32 = 0;
            for node in ordered_flows.iter().rev() {
                let key = node.flow_key.clone();
                flow_percent_used += node.percentage;

                let percent_to_sample = self.percentage_to_sample(node.percentage, SCALE) as u32;

                if count < 25{
                    println!("Flow key {:?} has percentage used {} with {} packets. Calculated percentage to sample: {}.", node.flow_key, node.percentage, node.num_packets, percent_to_sample);
                }
                
                let mut sampling_config = Vec::new();
                sampling_config.extend_from_slice(&percent_to_sample.to_le_bytes());
                sampling_config.extend_from_slice(&SCALE.to_le_bytes());
                if let Err(e) = sampling_map.update(&key, &sampling_config, libbpf_rs::MapFlags::ANY) {
                    println!("Failed to update flows_to_sample map for flow {:?} with error: {:?}", key, e);
                    continue;
                }
                
                let float_percent_to_sample = percent_to_sample as f64 / SCALE as f64 * 100.0;
                node_percentage.push(node.percentage);
                sampling_percentage.push(float_percent_to_sample);
                flow_sizes_in_pkts.push(node.num_packets);

                self.flows_to_sample.insert(key.clone());
                
                if self.sampling_rate_history.contains_key(&key) {
                    if let Some(last_entry) = self.sampling_rate_history.get(&key).unwrap().last() {
                        if last_entry.0 != self.times_k_was_increased {
                            self.sampling_rate_history.get_mut(&key).unwrap().push((self.times_k_was_increased, percent_to_sample));
                        }
                    }
                } else {
                    self.sampling_rate_history.insert(key.clone(), vec![(self.times_k_was_increased, percent_to_sample)]);
                }

                count += 1;
                if flow_percent_used >= self.traffic_threshold_percentage {
                    println!("{} flows are being sampled, covering {:.2}% of the traffic.", count, flow_percent_used);
                    break;
                }
            }
            println!("Avg node percentage: {:.6}%. Avg sampling percentage: {:.6}%. Avg flow size in packets: {:.2}", node_percentage.iter().sum::<f64>() / node_percentage.len() as f64, sampling_percentage.iter().sum::<f64>() / sampling_percentage.len() as f64, flow_sizes_in_pkts.iter().sum::<u64>() as f64 / flow_sizes_in_pkts.len() as f64);
        }
    }

    pub fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        if self.flows_to_sample.len() == 0 {
            println!("No flows being sampled. No further decreases will be made.");
            return;
        }

        /* Resetting flows_to_sample map if we are at the initial state */
        if self.times_k_was_increased == 0 {
            println!("Resetting flows_to_sample map to initial state.");
            if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
                if self.flows_to_sample.len() == 0 {
                    return;
                }
                let flattened_keys: Vec<u8> = self.flows_to_sample.iter().flatten().cloned().collect();
                sampling_map.delete_batch(&flattened_keys, self.flows_to_sample.len() as u32, libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY).expect("Failed to reset flows_to_sample map");
            }
            self.flows_to_sample.clear();
        }

        /* Updating flows_to_sample map with the sampling rate used before the previous increase */
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
            for flow_key in self.flows_to_sample.iter() {
                if self.sampling_rate_history.contains_key(flow_key) == false {
                    continue; // Skip if we don't have history for this flow
                }
                
                // Remove the latest entry for this flow if it was set in the last increase_k call
                if let Some(latest_entry) = self.sampling_rate_history.get(flow_key).unwrap().last() {
                    if latest_entry.0 == self.times_k_was_increased + 1 {
                        let _ = self.sampling_rate_history.get_mut(flow_key).unwrap().pop(); 
                    }
                }

                if let Some(latest_entry) = self.sampling_rate_history.get(flow_key).unwrap().last() {
                    if latest_entry.0 > self.times_k_was_increased {
                        continue; // Skip if the latest entry was set in a future increase_k call
                    }
                    let mut sampling_config = Vec::new();
                    sampling_config.extend_from_slice(&latest_entry.1.to_le_bytes());
                    sampling_config.extend_from_slice(&SCALE.to_le_bytes());
                    sampling_map.update(flow_key, &sampling_config, libbpf_rs::MapFlags::ANY).expect("Failed to update flows_to_sample map");
                    // println!("Decreasing sampling for flow {:?} to {}%", flow_key, latest_entry.1 as f64 / SCALE as f64 * 100.0);
                } else {
                    self.sampling_rate_history.remove(flow_key).expect("Failed to delete flow from flows_to_sample map");
                }
            }
        }
    }
}
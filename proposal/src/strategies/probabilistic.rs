use std::collections::BTreeSet;
use std::collections::HashMap;

use libbpf_rs::MapCore;

use crate::utils::btree_node::BTreeNode;

const MIN_K: u8 = 10;
const MAX_K: u8 = 72;

const SCALE: u32 = 10000; // Scale to convert percentage to a value between 0 and SCALE to deal with floats in user space

pub struct ProbabilisticSampling{
    traffic_threshold_percentage: f64,
    pub k: u8,
    times_k_was_increased: u8,
    pub flows_to_sample: Vec<Vec<u8>>,
    sampling_rate_history: HashMap<Vec<u8>, Vec<(u8, u32)>>,
    hard_start: bool,
}

impl ProbabilisticSampling {
    pub fn new(traffic_threshold: f64) -> Self {
        ProbabilisticSampling {
            traffic_threshold_percentage: traffic_threshold,
            k: MIN_K,
            times_k_was_increased: 0,
            flows_to_sample: Vec::new(),
            sampling_rate_history: HashMap::new(),
            hard_start: false,
        }
    }

    fn increase_k(&mut self) {
        if self.k < MAX_K {
            self.times_k_was_increased += 1;
            self.k = self.k + 2u8.pow(self.times_k_was_increased as u32);
        }
    }

    fn decrease_k(&mut self) {
        if self.k > MIN_K {
            self.k = self.k - 2u8.pow(self.times_k_was_increased as u32);
            self.times_k_was_increased -= 1;
        }
    }

    fn percentage_to_sample(&self, flow_percentage: f64, scale: u32) -> f64 {
        let k_normalized = self.k as f64 / 100.0; // Normalize k to a value between 0 and 1
        let k_2 = -1.0*k_normalized*k_normalized;
        return scale as f64 * (1.0 - std::f64::consts::E.powf(k_2*flow_percentage));
    }

    pub fn increase_sampling(&mut self, flows_ordered_by_size: &BTreeSet<BTreeNode>, bpf_object: &libbpf_rs::Object, hard_start: bool) {
        let mut flow_percent_used = 0.0;

        if self.k >= MAX_K {
            println!("Already at maximum sampling rate (k = {}). No further increases will be made.", self.k);
            return;
        }

        /* Hard start for when there are dropped packets */
        if hard_start {
            self.hard_start = true;
            self.k = MAX_K;
        }

        /* Updating flows_to_sample map with a sampling rate bigger than the one used before */
        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
            for node in flows_ordered_by_size.iter().rev() {
                let key = node.flow_key.clone();
                flow_percent_used += node.percentage;

                let percent_to_sample = self.percentage_to_sample(node.percentage, SCALE) as u32;
                let mut sampling_config = Vec::new();
                sampling_config.extend_from_slice(&percent_to_sample.to_le_bytes());
                sampling_config.extend_from_slice(&SCALE.to_le_bytes());
                sampling_map.update(&key, &sampling_config, libbpf_rs::MapFlags::ANY).expect("Failed to update flows_to_sample map");
                self.flows_to_sample.push(node.flow_key.clone());
                
                println!("Increasing sampling for flow {:?} with percentage of traffic {}% to {}%", key, node.percentage, percent_to_sample as f64 / SCALE as f64 * 100.0);
                if !self.hard_start {
                    if self.sampling_rate_history.contains_key(&key) {
                        if let Some(last_entry) = self.sampling_rate_history.get(&key).unwrap().last() {
                            if last_entry.0 == self.times_k_was_increased {
                                continue; // Skip if we already have an entry for this flow with the current times_k_was_increased
                            }
                        }
                        self.sampling_rate_history.get_mut(&key).unwrap().push((self.times_k_was_increased, percent_to_sample));
                    } else {
                        self.sampling_rate_history.insert(key.clone(), vec![(self.times_k_was_increased, percent_to_sample)]);
                    }
                }

                if flow_percent_used >= self.traffic_threshold_percentage {
                    break;
                }
            }
        }
        self.increase_k();
    }


    pub fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        if self.flows_to_sample.len() == 0 {
            println!("No flows being sampled. No further decreases will be made.");
            return;
        }


        /* Resetting hard start vs normal increase */
        if self.hard_start {
            self.hard_start = false;
            self.k = MIN_K;
        } else {
            self.decrease_k();
        }

        println!("Decreasing sampling. New k value is {}. times_k_was_increased: {}", self.k, self.times_k_was_increased);

        /* Resetting flows_to_sample map if we are at the initial state */
        if self.times_k_was_increased == 0 {
            if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
                if self.flows_to_sample.len() == 0 {
                    return;
                }
                let flattened_keys: Vec<u8> = self.flows_to_sample.iter().flatten().cloned().collect();
                sampling_map.delete_batch(&flattened_keys, self.flows_to_sample.len() as u32, libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY).expect("Failed to reset flows_to_sample map");
            }
            self.flows_to_sample.clear();
            println!("Sampling reset to initial state (k = {}). No flows will be sampled.", self.k);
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
                } else {
                    self.sampling_rate_history.remove(flow_key).expect("Failed to delete flow from flows_to_sample map");
                }
            }
        }
    }
}
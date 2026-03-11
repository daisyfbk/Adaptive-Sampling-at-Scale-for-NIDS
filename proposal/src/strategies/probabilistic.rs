use std::collections::BTreeSet;
use std::collections::HashMap;

use libbpf_rs::MapCore;

use crate::utils::btree_node::BTreeNode;

const MIN_K: u8 = 10;
const MAX_K: u8 = 100;

pub struct ProbabilisticSampling{
    traffic_threshold_percentage: u32,
    k: u8,
    times_k_was_increased: u8,
    flows_to_sample: Vec<Vec<u8>>,
    sampling_rate_history: HashMap<Vec<u8>, Vec<(u8, u32)>>,
}

impl ProbabilisticSampling {
    pub fn new(traffic_threshold: u32) -> Self {
        ProbabilisticSampling {
            traffic_threshold_percentage: traffic_threshold,
            k: MIN_K,
            times_k_was_increased: 0,
            flows_to_sample: Vec::new(),
            sampling_rate_history: HashMap::new(),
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
            if self.times_k_was_increased == 0 {
                self.k = MIN_K;
                return;
            }
            self.k = self.k - 2u8.pow(self.times_k_was_increased as u32);
            self.times_k_was_increased -= 1;
        }
    }

    fn percentage_to_sample(&self, flow_percentage: u32) -> u32 {
        let k_normalized = self.k as f64 / 100.0; // Normalize k to a value between 0 and 1
        let k_2 = -1.0*k_normalized*k_normalized;
        return (100.0*(1.0 - std::f64::consts::E.powf(k_2*flow_percentage as f64))) as u32;
    }

    pub fn increase_sampling(&mut self, flows_ordered_by_size: &BTreeSet<BTreeNode>, bpf_object: &libbpf_rs::Object) {
        let mut flow_percent_used = 0;

        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
            for node in flows_ordered_by_size.iter().rev() {
                let key = node.flow_key.clone();
                flow_percent_used += node.percentage as u32;

                let percent_to_sample = self.percentage_to_sample(node.percentage as u32);
                let mut sampling_config = Vec::new();
                sampling_config.extend_from_slice(&percent_to_sample.to_le_bytes());
                sampling_map.update(&key, &sampling_config, libbpf_rs::MapFlags::ANY).expect("Failed to update flows_to_sample map");
                    
                self.flows_to_sample.push(node.flow_key.clone());

                if self.sampling_rate_history.contains_key(&key) {
                    if self.sampling_rate_history.get(&key).unwrap().last().unwrap().0 == self.times_k_was_increased {
                        continue; // Skip if we already have an entry for this flow with the current times_k_was_increased
                    }
                    self.sampling_rate_history.get_mut(&key).unwrap().push((self.times_k_was_increased, percent_to_sample));
                } else {
                    self.sampling_rate_history.insert(key.clone(), vec![(self.times_k_was_increased, percent_to_sample)]);
                }
                if flow_percent_used >= self.traffic_threshold_percentage {
                    break;
                }
            }
        }
        self.increase_k();
    }


    pub fn decrease_sampling(&mut self, bpf_object: &libbpf_rs::Object) {
        self.decrease_k();

        if self.times_k_was_increased == 0 {
            if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
                let flattened_keys: Vec<u8> = self.flows_to_sample.iter().flatten().cloned().collect();
                sampling_map.delete_batch(&flattened_keys, self.flows_to_sample.len() as u32, libbpf_rs::MapFlags::ANY, libbpf_rs::MapFlags::ANY).expect("Failed to reset flows_to_sample map");
            }
            self.flows_to_sample.clear();
        }

        if let Some(sampling_map) = bpf_object.maps().find(|x| x.name() == "flows_to_sample") {
            for flow_key in self.flows_to_sample.iter() {
                if self.sampling_rate_history.contains_key(flow_key) == false {
                    continue; // Skip if we don't have history for this flow
                }
                
                // Remove the latest entry for this flow if it was set in the last increase_k call
                if self.sampling_rate_history.get(flow_key).unwrap().last().unwrap().0 == self.times_k_was_increased + 1 {
                    let _ = self.sampling_rate_history.get_mut(flow_key).unwrap().pop(); 
                }

                let latest_entry = self.sampling_rate_history.get(flow_key).unwrap().last().unwrap();
                if latest_entry.0 != self.times_k_was_increased {
                    continue; // Skip if the latest entry was not set in the last increase_k call
                }

                let mut sampling_config = Vec::new();
                sampling_config.extend_from_slice(&latest_entry.1.to_le_bytes());
                sampling_map.update(flow_key, &sampling_config, libbpf_rs::MapFlags::ANY).expect("Failed to update flows_to_sample map");
            }
        }
    }
}
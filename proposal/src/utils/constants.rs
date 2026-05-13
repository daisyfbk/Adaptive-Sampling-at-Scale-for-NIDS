pub const CPU_MONITORING_INTERVAL: u64 = 1000; // in milliseconds
pub const ORDER_EBPF_MAP_ENTRIES_INTERVAL: u64 = 250; // in milliseconds

pub const INCREASE_CPU_USAGE_THRESHOLD: f32 = 50.0; // CPU usage percentage threshold to increase sampling
pub const DECREASE_CPU_USAGE_THRESHOLD: f32 = 10.0; // CPU usage percentage threshold to decrease sampling

pub const DROPPED_PACKETS_THRESHOLD: f64 = 1.0; // Percent of dropped packets from Suricata to trigger sampling adjustments

pub const TRAFFIC_THRESHOLD_PERCENTAGE: f64 = 90.0; // Example threshold for identifying problematic flows

#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Debug)]
pub enum SamplingMetric {
    Nothing,
    CpuUsageDecrease,
    DroppedPacketsDecrease,
    CpuUsageIncrease,
    DroppedPacketsIncrease,
}

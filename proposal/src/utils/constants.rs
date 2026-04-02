pub const CPU_MONITORING_INTERVAL: u64 = 1000; // in milliseconds
pub const INCREASE_CPU_USAGE_THRESHOLD: f32 = 80.0; // CPU usage percentage threshold to increase sampling
pub const DECREASE_CPU_USAGE_THRESHOLD: f32 = 10.0; // CPU usage percentage threshold to decrease sampling

// const DROPPED_PACKETS_MONITORING_INTERVAL: u64 = 2500; // in milliseconds
pub const DROPPED_PACKETS_THRESHOLD: u64 = 1; // Percent of dropped packets from Suricata to trigger sampling adjustments

pub const TRAFFIC_THRESHOLD_PERCENTAGE: f64 = 95.0; // Example threshold for identifying problematic flows

#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Debug)]
pub enum SamplingMetric {
    Nothing,
    CpuUsageDecrease,
    DroppedPacketsDecrease,
    CpuUsageIncrease,
    DroppedPacketsIncrease,
}

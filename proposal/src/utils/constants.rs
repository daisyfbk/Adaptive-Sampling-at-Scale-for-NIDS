pub const CPU_MONITORING_INTERVAL: u64 = 1000; // in milliseconds

pub const INCREASE_CPU_USAGE_THRESHOLD: f32 = 80.0; // CPU usage percentage threshold to increase sampling
pub const DECREASE_CPU_USAGE_THRESHOLD: f32 = 20.0; // CPU usage percentage threshold to decrease sampling

pub const DROPPED_PACKETS_THRESHOLD: f64 = 1.0; // Percent of dropped packets from Suricata to trigger sampling adjustments

pub const MIN_K : u32 = 1;
pub const MAX_K : u32 = 300;
pub const K_STEP: u32 = 10;

#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Debug)]
pub enum SamplingMultiplier {
    Nothing,
    CpuUsageDecrease,
    CpuUsageIncrease,
    DroppedPacketsIncrease,
}

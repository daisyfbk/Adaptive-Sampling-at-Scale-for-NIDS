pub const CPU_MONITORING_INTERVAL: u64 = 1000; // in milliseconds

pub const INCREASE_CPU_USAGE_THRESHOLD: f32 = 70.0; // CPU usage percentage threshold to increase sampling
pub const DECREASE_CPU_USAGE_THRESHOLD: f32 = 30.0; // CPU usage percentage threshold to decrease sampling

pub const DROPPED_PACKETS_INCREASE_THRESHOLD: f32 = 1.0; // Percentage of dropped packets to trigger increase in sampling

pub const STARTING_SAMPLE: u32 = 100; // Initial number of packets to sample
pub const MIN_SAMPLE : u32 = 10;
pub const MAX_SAMPLE : u32 = 1000;

#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Debug)]
pub enum SamplingMultiplier {
    Nothing,
    CpuUsageDecrease,
    CpuUsageIncrease,
    DroppedPacketsIncrease,
}

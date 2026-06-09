pub const MONITORING_INTERVAL: u64 =  1000;
pub const CPU_USAGE_LIMIT: f32 =  70.0;

pub const STARTING_SAMPLE: u32 = 100; // Initial number of packets to sample
pub const MIN_SAMPLE : u32 = 10;

#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Debug)]
pub enum Decision {
    Nothing,
    CpuUsageDecrease,
    CpuUsageIncrease,
    DroppedPacketsIncrease,
}

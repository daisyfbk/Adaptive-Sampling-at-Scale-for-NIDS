pub const MONITORING_INTERVAL: u64 =  1000;
pub const CPU_USAGE_LIMIT: f32 =  90.0;

pub const MIN_SAMPLE : u16 = 10;

#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Debug)]
pub enum Outcome {
    Nothing,
    CpuUsageDecrease,
    CpuUsageIncrease,
    DroppedPacketsIncrease,
}

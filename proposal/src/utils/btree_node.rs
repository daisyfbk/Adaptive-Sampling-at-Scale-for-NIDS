#[derive(Debug, Clone)]
pub struct BTreeNode {
    pub percentage: f64,
    pub num_packets: u64,
    pub flow_key: Vec<u8>,
}

impl PartialEq for BTreeNode {
    fn eq(&self, other: &Self) -> bool {
        self.percentage.to_bits() == other.percentage.to_bits() &&
        self.flow_key == other.flow_key && 
        self.num_packets == other.num_packets
    }
}

impl Eq for BTreeNode {}

impl PartialOrd for BTreeNode {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BTreeNode {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.percentage.partial_cmp(&other.percentage).unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| self.flow_key.cmp(&other.flow_key))
    }
}
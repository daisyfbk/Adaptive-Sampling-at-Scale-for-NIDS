#[derive(Debug, Clone)]
pub struct BTreeNodeCM{
    pub percentage: f64,
    pub num_packets: u64,
    pub hash_id: u32,
    pub hash_array_pos: u32
}

impl PartialEq for BTreeNodeCM {
    fn eq(&self, other: &Self) -> bool {
        self.percentage.to_bits() == other.percentage.to_bits() &&
        self.hash_id == other.hash_id && 
        self.hash_array_pos == other.hash_array_pos &&
        self.num_packets == other.num_packets
    }
}

impl Eq for BTreeNodeCM {}

impl PartialOrd for BTreeNodeCM {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BTreeNodeCM {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.percentage.partial_cmp(&other.percentage).unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| self.hash_id.cmp(&other.hash_id))
            .then_with(|| self.hash_array_pos.cmp(&other.hash_array_pos))
    }
}
#[derive(Debug, Clone)]
pub struct BTreeNodeCM{
    pub packet_count: u64,
    pub hash_id: u32,
    pub hash_array_pos: u32
}

impl PartialEq for BTreeNodeCM {
    fn eq(&self, other: &Self) -> bool {
        self.packet_count == other.packet_count &&
        self.hash_id == other.hash_id && 
        self.hash_array_pos == other.hash_array_pos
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
        self.packet_count.cmp(&other.packet_count)
            .then_with(|| self.hash_id.cmp(&other.hash_id))
            .then_with(|| self.hash_array_pos.cmp(&other.hash_array_pos))
    }
}
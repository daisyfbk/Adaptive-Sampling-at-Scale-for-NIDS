#[derive(Debug, Clone)]
pub struct BTreeNode {
    pub packet_count: u64,
    pub flow_key: Vec<u8>,
}

impl PartialEq for BTreeNode {
    fn eq(&self, other: &Self) -> bool {
        self.packet_count == other.packet_count &&
        self.flow_key == other.flow_key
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
        self.packet_count.cmp(&other.packet_count)
            .then_with(|| self.flow_key.cmp(&other.flow_key))
    }
}
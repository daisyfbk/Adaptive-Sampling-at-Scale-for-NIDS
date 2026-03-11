mod btree_node;

pub struct BTreeNode {
    percentage: f32,
    flow_key: Vec<u8>,
}

impl PartialEq for BTreeNode {
    fn eq(&self, other: &Self) -> bool {
        self.percentage.to_bits() == other.percentage.to_bits() &&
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
        self.percentage.partial_cmp(&other.percentage).unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| self.flow_key.cmp(&other.flow_key))
    }
}
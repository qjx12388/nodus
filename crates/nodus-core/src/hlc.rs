use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Hybrid Logical Clock timestamp for deterministic offline-first delta ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub logical: u32,
    pub node_id: String,
}

impl HlcTimestamp {
    pub fn new(wall_ms: u64, logical: u32, node_id: impl Into<String>) -> Self {
        Self {
            wall_ms,
            logical,
            node_id: node_id.into(),
        }
    }

    pub fn now(node_id: impl Into<String>) -> Self {
        Self::new(current_unix_ms(), 0, node_id)
    }

    /// Advance local clock before writing a new mutation.
    pub fn tick(&mut self, now_ms: u64) -> Self {
        if now_ms > self.wall_ms {
            self.wall_ms = now_ms;
            self.logical = 0;
        } else {
            self.logical = self.logical.saturating_add(1);
        }
        self.clone()
    }

    /// Merge with an observed remote timestamp and advance monotonically.
    pub fn merge(&mut self, remote: &Self, now_ms: u64) -> Self {
        let max_wall = self.wall_ms.max(remote.wall_ms).max(now_ms);
        if max_wall == self.wall_ms && max_wall == remote.wall_ms {
            self.logical = self.logical.max(remote.logical).saturating_add(1);
        } else if max_wall == self.wall_ms {
            self.logical = self.logical.saturating_add(1);
        } else if max_wall == remote.wall_ms {
            self.wall_ms = remote.wall_ms;
            self.logical = remote.logical.saturating_add(1);
        } else {
            self.wall_ms = now_ms;
            self.logical = 0;
        }
        self.clone()
    }
}

impl Ord for HlcTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.wall_ms
            .cmp(&other.wall_ms)
            .then_with(|| self.logical.cmp(&other.logical))
            .then_with(|| self.node_id.cmp(&other.node_id))
    }
}

impl PartialOrd for HlcTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn current_unix_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hlc::HlcTimestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortForwardKind {
    Local,
    Remote,
    DynamicSocks,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub kind: PortForwardKind,
    pub host_id: Uuid,
    pub bind_address: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub auto_start: bool,
    pub tags: Vec<String>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

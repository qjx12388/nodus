use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hlc::HlcTimestamp;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBookmark {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub host_id: Uuid,
    pub session_log_id: Option<Uuid>,
    pub title: String,
    pub excerpt: String,
    pub line_offset: u64,
    pub created_at: DateTime<Utc>,
    pub tags: Vec<String>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLogMeta {
    pub id: Uuid,
    pub host_id: Option<Uuid>,
    pub host_label: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub text_log_path: String,
    pub cast_log_path: Option<String>,
    pub byte_count: u64,
}

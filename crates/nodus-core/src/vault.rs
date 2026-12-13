use bitflags::bitflags;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VaultKind {
    Personal,
    Team,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VaultRole {
    Viewer,
    Operator,
    Editor,
    Admin,
    Owner,
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct VaultPermission: u32 {
        const READ_METADATA  = 1 << 0;
        const CONNECT        = 1 << 1;
        const RUN_SNIPPET    = 1 << 2;
        const SFTP           = 1 << 3;
        const WRITE_ITEMS    = 1 << 4;
        const REVEAL_SECRET  = 1 << 5;
        const MANAGE_MEMBERS = 1 << 6;
        const ROTATE_KEYS    = 1 << 7;
        const VIEW_AUDIT     = 1 << 8;
    }
}

impl VaultRole {
    /// Returns exact capabilities granted to each Team/Personal vault role.
    /// Notably, `Operator` can connect, run snippets, and use SFTP,
    /// while being strictly barred from revealing raw secrets or editing vault items.
    pub fn permissions(self) -> VaultPermission {
        match self {
            VaultRole::Viewer => VaultPermission::READ_METADATA,
            VaultRole::Operator => {
                VaultPermission::READ_METADATA
                    | VaultPermission::CONNECT
                    | VaultPermission::RUN_SNIPPET
                    | VaultPermission::SFTP
            }
            VaultRole::Editor => {
                VaultPermission::READ_METADATA
                    | VaultPermission::CONNECT
                    | VaultPermission::RUN_SNIPPET
                    | VaultPermission::SFTP
                    | VaultPermission::WRITE_ITEMS
                    | VaultPermission::REVEAL_SECRET
            }
            VaultRole::Admin => {
                VaultPermission::READ_METADATA
                    | VaultPermission::CONNECT
                    | VaultPermission::RUN_SNIPPET
                    | VaultPermission::SFTP
                    | VaultPermission::WRITE_ITEMS
                    | VaultPermission::REVEAL_SECRET
                    | VaultPermission::MANAGE_MEMBERS
                    | VaultPermission::ROTATE_KEYS
                    | VaultPermission::VIEW_AUDIT
            }
            VaultRole::Owner => VaultPermission::all(),
        }
    }

    pub fn has(self, required: VaultPermission) -> bool {
        self.permissions().contains(required)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            VaultRole::Viewer => "viewer",
            VaultRole::Operator => "operator",
            VaultRole::Editor => "editor",
            VaultRole::Admin => "admin",
            VaultRole::Owner => "owner",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(VaultRole::Viewer),
            "operator" => Some(VaultRole::Operator),
            "editor" => Some(VaultRole::Editor),
            "admin" => Some(VaultRole::Admin),
            "owner" => Some(VaultRole::Owner),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    pub id: Uuid,
    pub name: String,
    pub kind: VaultKind,
    pub org_id: Option<Uuid>,
    pub key_epoch: u32,
    pub role: VaultRole,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

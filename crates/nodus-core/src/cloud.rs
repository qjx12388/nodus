use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hlc::HlcTimestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudProviderKind {
    Aws,
    DigitalOcean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IpPreference {
    #[default]
    PublicThenPrivate,
    PrivateOnly,
    DnsName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudOrigin {
    pub integration_id: Uuid,
    pub provider: CloudProviderKind,
    pub external_id: String,
    pub region: String,
    pub last_synced_at: DateTime<Utc>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum CloudCredentials {
    Aws {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        role_arn: Option<String>,
        #[zeroize(skip)]
        regions: Vec<String>,
        #[zeroize(skip)]
        ip_preference: IpPreference,
        #[zeroize(skip)]
        include_lightsail: bool,
    },
    DigitalOcean {
        api_token: String,
    },
}

impl std::fmt::Debug for CloudCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CloudCredentials::Aws { regions, .. } => f
                .debug_struct("CloudCredentials::Aws")
                .field("regions", regions)
                .finish(),
            CloudCredentials::DigitalOcean { .. } => {
                f.write_str("CloudCredentials::DigitalOcean(..)")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudIntegration {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub name: String,
    pub target_group_id: Option<Uuid>,
    pub tag_filter: Vec<String>,
    pub credentials: CloudCredentials,
    pub default_identity_id: Option<Uuid>,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

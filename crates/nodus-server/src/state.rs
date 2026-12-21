use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, Mutex, RwLock};
use uuid::Uuid;

use crate::db::DbPool;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub database_url: String,
    pub bind_addr: String,
    pub jwt_secret: Vec<u8>,
    pub access_ttl_secs: i64,
    pub refresh_ttl_secs: i64,
    pub ai_upstream_url: Option<String>,
    pub ai_upstream_key: Option<String>,
    pub ai_default_monthly_limit: i64,
    pub public_base_url: String,
    pub argon2_memory_kib: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            database_url: "sqlite://nodus-server.db".into(),
            bind_addr: "127.0.0.1:8787".into(),
            jwt_secret: b"nodus-dev-insecure-change-me-in-production-32b".to_vec(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 60 * 60 * 24 * 30,
            ai_upstream_url: None,
            ai_upstream_key: None,
            ai_default_monthly_limit: 250_000,
            public_base_url: "http://127.0.0.1:8787".into(),
            argon2_memory_kib: 32_768,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SyncNotification {
    pub vault_id: Uuid,
    pub server_seq: i64,
    pub entity_id: Uuid,
    pub entity_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareParticipantRole {
    Spectator,
    Collaborator,
}

#[derive(Debug)]
pub struct LiveGuestConn {
    pub guest_id: Uuid,
    pub display_name: String,
    pub role: ShareParticipantRole,
    pub tx: mpsc::UnboundedSender<String>,
}

#[derive(Debug)]
pub struct LiveRoom {
    pub session_id: Uuid,
    pub host_user_id: Uuid,
    pub mode: String,
    pub host_tx: Option<mpsc::UnboundedSender<String>>,
    pub guests: HashMap<Uuid, LiveGuestConn>,
    pub cached_host_handshake: Option<String>,
}

#[derive(Default)]
pub struct LiveShareHub {
    pub rooms: RwLock<HashMap<Uuid, Arc<Mutex<LiveRoom>>>>,
}

#[derive(Clone)]
pub struct AppState {
    pub db: DbPool,
    pub cfg: ServerConfig,
    pub audit_lock: Arc<Mutex<()>>,
    pub sync_tx: broadcast::Sender<SyncNotification>,
    pub live_hub: Arc<LiveShareHub>,
    pub http: reqwest::Client,
    pub http_loopback: reqwest::Client,
}

impl AppState {
    pub async fn new(cfg: ServerConfig) -> crate::error::Result<Self> {
        let db = DbPool::connect(&cfg.database_url).await?;
        let (sync_tx, _) = broadcast::channel(512);
        Ok(Self {
            db,
            cfg,
            audit_lock: Arc::new(Mutex::new(())),
            sync_tx,
            live_hub: Arc::new(LiveShareHub::default()),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|e| crate::error::ServerError::Internal(e.to_string()))?,
            http_loopback: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .no_proxy()
                .build()
                .map_err(|e| crate::error::ServerError::Internal(e.to_string()))?,
        })
    }

    pub fn http_for(&self, url: &str) -> &reqwest::Client {
        if nodus_core::is_loopback_url(url) {
            &self.http_loopback
        } else {
            &self.http
        }
    }
}

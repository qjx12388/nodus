use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,

    #[error("vault database is already initialized")]
    AlreadyInitialized,

    #[error("vault database is not initialized")]
    NotInitialized,

    #[error("vault {0} not found")]
    VaultNotFound(Uuid),

    #[error("entity {0} not found in vault {1}")]
    EntityNotFound(Uuid, Uuid),

    #[error("core error: {0}")]
    Core(#[from] nodus_core::CoreError),

    #[error("crypto error: {0}")]
    Crypto(#[from] nodus_crypto::CryptoError),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ssh-key error: {0}")]
    SshKey(#[from] ssh_key::Error),

    #[error("import error: {0}")]
    Import(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;

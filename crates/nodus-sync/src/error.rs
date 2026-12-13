use thiserror::Error;

pub type Result<T> = std::result::Result<T, SyncError>;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("http transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("websocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    #[error("server error ({status} {code}): {message}")]
    Server {
        status: u16,
        code: String,
        message: String,
    },

    #[error("vault error: {0}")]
    Vault(#[from] nodus_vault::VaultError),

    #[error("crypto error: {0}")]
    Crypto(#[from] nodus_crypto::CryptoError),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid url: {0}")]
    Url(#[from] url::ParseError),

    #[error("not authenticated")]
    NotAuthenticated,

    #[error("protocol error: {0}")]
    Protocol(String),
}

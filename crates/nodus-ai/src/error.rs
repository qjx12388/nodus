use thiserror::Error;

pub type Result<T> = std::result::Result<T, AiError>;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("sync error: {0}")]
    Sync(#[from] nodus_sync::SyncError),

    #[error("provider error ({status}): {body}")]
    Provider { status: u16, body: String },

    #[error("parse error: {0}")]
    Parse(String),
}

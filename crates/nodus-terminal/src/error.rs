use thiserror::Error;

#[derive(Debug, Error)]
pub enum TerminalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid regex: {0}")]
    Regex(#[from] regex::Error),

    #[error("PTY error: {0}")]
    Pty(String),

    #[error("invalid asciicast file: {0}")]
    InvalidCast(String),
}

pub type Result<T> = std::result::Result<T, TerminalError>;

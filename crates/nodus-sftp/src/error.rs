use thiserror::Error;

#[derive(Debug, Error)]
pub enum SftpError {
    #[error("SSH error: {0}")]
    Ssh(#[from] nodus_ssh::SshError),

    #[error("SFTP protocol error: {0}")]
    Protocol(#[from] russh_sftp::client::error::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("transfer cancelled")]
    Cancelled,

    #[error("file already exists: {0}")]
    AlreadyExists(String),

    #[error("invalid path: {0}")]
    InvalidPath(String),
}

pub type Result<T> = std::result::Result<T, SftpError>;

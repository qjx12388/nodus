use thiserror::Error;

#[derive(Debug, Error)]
pub enum MoshError {
    #[error("SSH bootstrap error: {0}")]
    Ssh(#[from] nodus_ssh::SshError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("OCB3 authentication failed")]
    AuthFailed,

    #[error("invalid OCB3 nonce or key length")]
    InvalidKeyOrNonce,

    #[error("failed to parse MOSH CONNECT from server output: {0}")]
    BootstrapParse(String),

    #[error("malformed mosh packet: {0}")]
    Protocol(String),
}

pub type Result<T> = std::result::Result<T, MoshError>;

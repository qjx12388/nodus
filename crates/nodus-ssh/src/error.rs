use thiserror::Error;

#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH transport/protocol error: {0}")]
    Russh(#[from] russh::Error),

    #[error("SSH key error: {0}")]
    Key(#[from] ssh_key::Error),

    #[error("russh key error: {0}")]
    RusshKey(#[from] russh::keys::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("host key verification failed for {host}:{port} — expected {expected}, got {actual}")]
    HostKeyMismatch {
        host: String,
        port: u16,
        expected: String,
        actual: String,
    },

    #[error("host key rejected by user/policy for {host}:{port} ({fingerprint})")]
    HostKeyRejected {
        host: String,
        port: u16,
        fingerprint: String,
    },

    #[error("authentication failed for {user}@{host}:{port}")]
    AuthenticationFailed {
        user: String,
        host: String,
        port: u16,
    },

    #[error("proxy connection failed: {0}")]
    ProxyFailed(String),

    #[error("connection timed out after {0}s")]
    Timeout(u64),

    #[error("tunnel bind/forward error: {0}")]
    TunnelError(String),

    #[error("session disconnected")]
    Disconnected,
}

pub type Result<T> = std::result::Result<T, SshError>;

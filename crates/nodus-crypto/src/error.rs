use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    KdfFailed(String),

    #[error("AEAD encryption failed")]
    EncryptFailed,

    #[error("AEAD authentication/decryption failed (wrong key, wrong password, or tampered ciphertext)")]
    DecryptFailed,

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("invalid grant signature")]
    InvalidSignature,

    #[error("grant recipient mismatch")]
    RecipientMismatch,

    #[error("non-contributory Diffie-Hellman shared secret")]
    NonContributoryExchange,

    #[error("random number generator failed: {0}")]
    RngFailed(String),

    #[error("audit chain integrity broken at entry index {index}")]
    AuditChainBroken { index: usize },

    #[error("invalid recovery key format")]
    InvalidRecoveryKey,

    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

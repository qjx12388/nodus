use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// OWASP-aligned interactive Argon2id profile (64 MiB, 3 iterations, 4 lanes).
    pub fn interactive() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }

    /// Fast profile for automated unit/integration tests without weakening live defaults.
    pub fn fast_for_tests() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::interactive()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKek(pub [u8; 32]);

impl MasterKek {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKek([REDACTED])")
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::RngFailed(e.to_string()))?;
    Ok(buf)
}

pub fn derive_master_kek(password: &str, salt: &[u8; 32], params: &KdfParams) -> Result<MasterKek> {
    let argon_params = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(MasterKek(out))
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey(pub [u8; 32]);

impl RecoveryKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes::<32>()?))
    }

    /// Format as `NODUS-XXXX-XXXX-...` (16 groups of 4 uppercase hex chars).
    pub fn to_formatted_string(&self) -> String {
        let hex_str = hex::encode_upper(self.0);
        let groups: Vec<&str> = hex_str
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect();
        format!("NODUS-{}", groups.join("-"))
    }

    pub fn from_formatted_string(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().to_ascii_uppercase();
        let stripped = trimmed
            .strip_prefix("NODUS-")
            .unwrap_or(&trimmed)
            .replace(['-', ' ', '\n', '\r'], "");
        let bytes = hex::decode(&stripped).map_err(|_| CryptoError::InvalidRecoveryKey)?;
        if bytes.len() != 32 {
            return Err(CryptoError::InvalidRecoveryKey);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    pub fn as_kek(&self) -> MasterKek {
        MasterKek(self.0)
    }
}

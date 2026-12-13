use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use keyring::Entry;
use thiserror::Error;
use zeroize::Zeroizing;

pub const KEYCHAIN_SERVICE: &str = "dev.nodus.app";

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("secret not found: {0}")]
    NotFound(String),
    #[error("keyring error: {0}")]
    Keyring(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Cross-platform OS credential storage abstraction (macOS Keychain, Linux Secret Service, Windows Credential Manager).
pub trait SecretStore: Send + Sync {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError>;
    fn set_secret(&self, account: &str, value: &[u8]) -> Result<(), SecretError>;
    fn delete_secret(&self, account: &str) -> Result<(), SecretError>;
}

/// Native OS secret store backed by `keyring` with optional file-backed fallback for headless Linux sessions without D-Bus Secret Service.
pub struct OsSecretStore {
    service: String,
    fallback_dir: Option<PathBuf>,
}

impl OsSecretStore {
    pub fn new(service: impl Into<String>, fallback_dir: Option<PathBuf>) -> Self {
        Self {
            service: service.into(),
            fallback_dir,
        }
    }

    pub fn default_store(fallback_dir: Option<PathBuf>) -> Self {
        Self::new(KEYCHAIN_SERVICE, fallback_dir)
    }

    fn fallback_path(&self, account: &str) -> Option<PathBuf> {
        let dir = self.fallback_dir.as_ref()?;
        let safe: String = account
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        Some(dir.join(format!(".secret_{safe}.b64")))
    }

    fn read_fallback(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
        let Some(path) = self.fallback_path(account) else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        let encoded = std::fs::read_to_string(path)?;
        let decoded = B64
            .decode(encoded.trim())
            .map_err(|e| SecretError::Keyring(format!("corrupt secret fallback: {e}")))?;
        Ok(Some(Zeroizing::new(decoded)))
    }

    fn write_fallback(&self, account: &str, value: &[u8]) -> Result<(), SecretError> {
        let Some(path) = self.fallback_path(account) else {
            return Err(SecretError::Keyring(
                "OS secret service unavailable and no fallback directory configured".into(),
            ));
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, B64.encode(value))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

impl SecretStore for OsSecretStore {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
        let entry = Entry::new(&self.service, account)
            .map_err(|e| SecretError::Keyring(e.to_string()))?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(keyring::Error::NoEntry) => self.read_fallback(account),
            Err(keyring::Error::NoStorageAccess(_)) | Err(keyring::Error::PlatformFailure(_)) => {
                self.read_fallback(account)
            }
            Err(err) => {
                tracing::debug!(error = %err, "keyring read failed, checking fallback");
                self.read_fallback(account)
            }
        }
    }

    fn set_secret(&self, account: &str, value: &[u8]) -> Result<(), SecretError> {
        let entry = Entry::new(&self.service, account)
            .map_err(|e| SecretError::Keyring(e.to_string()))?;
        match entry.set_secret(value) {
            Ok(()) => Ok(()),
            Err(err) => {
                tracing::debug!(error = %err, "keyring write unavailable, writing fallback secret");
                self.write_fallback(account, value)
            }
        }
    }

    fn delete_secret(&self, account: &str) -> Result<(), SecretError> {
        let entry = Entry::new(&self.service, account)
            .map_err(|e| SecretError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(err) => tracing::debug!(error = %err, "keyring delete fallback"),
        }
        if let Some(path) = self.fallback_path(account)
            && path.exists()
        {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
}

/// In-memory secret store for automated tests and isolated sessions.
#[derive(Default)]
pub struct MemorySecretStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl SecretStore for MemorySecretStore {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
        Ok(self
            .map
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .map(Zeroizing::new))
    }

    fn set_secret(&self, account: &str, value: &[u8]) -> Result<(), SecretError> {
        self.map
            .lock()
            .unwrap()
            .insert(account.to_string(), value.to_vec());
        Ok(())
    }

    fn delete_secret(&self, account: &str) -> Result<(), SecretError> {
        self.map.lock().unwrap().remove(account);
        Ok(())
    }
}

/// Helper to store/load a 32-byte biometric KEK into any [`SecretStore`].
pub fn store_biometric_kek(
    store: &dyn SecretStore,
    vault_id: &str,
    kek: &[u8; 32],
) -> Result<(), SecretError> {
    store.set_secret(&format!("biometric-kek:{vault_id}"), kek)
}

pub fn load_biometric_kek(
    store: &dyn SecretStore,
    vault_id: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, SecretError> {
    let Some(bytes) = store.get_secret(&format!("biometric-kek:{vault_id}"))? else {
        return Ok(None);
    };
    if bytes.len() != 32 {
        return Err(SecretError::Keyring("invalid biometric KEK length".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(Some(Zeroizing::new(out)))
}

pub fn clear_biometric_kek(store: &dyn SecretStore, vault_id: &str) -> Result<(), SecretError> {
    store.delete_secret(&format!("biometric-kek:{vault_id}"))
}

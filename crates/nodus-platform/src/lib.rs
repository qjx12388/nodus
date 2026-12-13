pub mod biometrics;
pub mod fido2;
pub mod paths;
pub mod secrets;

pub use biometrics::{BiometricAuth, BiometricError, BiometricKind};
pub use fido2::{AgentSocketInfo, Fido2Bridge};
pub use paths::AppPaths;
pub use secrets::{
    MemorySecretStore, OsSecretStore, SecretError, SecretStore, clear_biometric_kek,
    load_biometric_kek, store_biometric_kek,
};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn app_paths_and_fallback_secret_store_roundtrip() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        paths.ensure_dirs().unwrap();
        assert!(paths.data_dir.exists());
        assert!(paths.logs_dir.exists());
        assert!(paths.sftp_temp_dir.exists());

        let mem = MemorySecretStore::default();
        let kek = [42u8; 32];
        store_biometric_kek(&mem, "vault-1", &kek).unwrap();
        assert_eq!(*load_biometric_kek(&mem, "vault-1").unwrap().unwrap(), kek);
        clear_biometric_kek(&mem, "vault-1").unwrap();
        assert!(load_biometric_kek(&mem, "vault-1").unwrap().is_none());

        // Safe non-interactive checks
        let _ = BiometricAuth::available_kind();
        let _ = Fido2Bridge::discover_agents();
    }
}

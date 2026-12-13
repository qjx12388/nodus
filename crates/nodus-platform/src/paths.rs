use std::path::{Path, PathBuf};

/// Standard directories and files used by Nodus on the current platform.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub vault_db: PathBuf,
    pub known_hosts_cache: PathBuf,
    pub sftp_temp_dir: PathBuf,
    pub clipboard_uploads_dir: PathBuf,
}

impl AppPaths {
    /// Resolve default OS-standard directories for Nodus.
    pub fn default_paths() -> Self {
        let base_data = dirs::data_local_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Nodus");
        let config_dir = dirs::config_dir()
            .unwrap_or_else(|| base_data.clone())
            .join("Nodus");
        let cache_dir = dirs::cache_dir()
            .unwrap_or_else(|| base_data.join("cache"))
            .join("Nodus");
        Self::from_dirs(base_data, config_dir, cache_dir)
    }

    /// Construct isolated paths rooted at a single directory (useful for tests & portable mode).
    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self::from_dirs(root.join("data"), root.join("config"), root.join("cache"))
    }

    fn from_dirs(data_dir: PathBuf, config_dir: PathBuf, cache_dir: PathBuf) -> Self {
        let logs_dir = data_dir.join("logs");
        let vault_db = data_dir.join("nodus-vault.sqlite");
        let known_hosts_cache = config_dir.join("known_hosts");
        let sftp_temp_dir = cache_dir.join("sftp-edit");
        let clipboard_uploads_dir = cache_dir.join("clipboard");
        Self {
            data_dir,
            config_dir,
            cache_dir,
            logs_dir,
            vault_db,
            known_hosts_cache,
            sftp_temp_dir,
            clipboard_uploads_dir,
        }
    }

    /// Ensure all Nodus directories exist on disk with strict permissions on Unix.
    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        for dir in [
            &self.data_dir,
            &self.config_dir,
            &self.cache_dir,
            &self.logs_dir,
            &self.sftp_temp_dir,
            &self.clipboard_uploads_dir,
        ] {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }
}

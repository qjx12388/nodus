use nodus_ssh::SshConnection;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub permissions: u32,
    pub mtime: Option<u32>,
    pub owner: Option<String>,
    pub symlink_target: Option<String>,
}

pub struct SftpClient {
    conn: Arc<SshConnection>,
    session: Mutex<Arc<SftpSession>>,
}

impl SftpClient {
    pub async fn connect(conn: Arc<SshConnection>) -> Result<Arc<Self>> {
        let ch = conn.open_sftp_channel().await?;
        let sftp = SftpSession::new(ch.into_stream()).await?;
        Ok(Arc::new(Self {
            conn,
            session: Mutex::new(Arc::new(sftp)),
        }))
    }

    pub async fn reconnect(&self) -> Result<()> {
        let ch = self.conn.open_sftp_channel().await?;
        let sftp = SftpSession::new(ch.into_stream()).await?;
        let mut guard = self.session.lock().await;
        *guard = Arc::new(sftp);
        Ok(())
    }

    pub async fn session(&self) -> Arc<SftpSession> {
        Arc::clone(&*self.session.lock().await)
    }

    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        let s = self.session().await;
        Ok(s.canonicalize(path).await?)
    }

    pub async fn read_dir(&self, dir_path: &str) -> Result<Vec<RemoteEntry>> {
        let s = self.session().await;
        let entries = s.read_dir(dir_path).await?;
        let mut out = Vec::new();
        for entry in entries {
            let meta = entry.metadata();
            let path = entry.path();
            let kind = if meta.is_dir() {
                EntryKind::Directory
            } else if meta.is_symlink() {
                EntryKind::Symlink
            } else if meta.is_regular() {
                EntryKind::File
            } else {
                EntryKind::Other
            };
            let symlink_target = if kind == EntryKind::Symlink {
                s.read_link(path.as_str()).await.ok()
            } else {
                None
            };
            out.push(RemoteEntry {
                name: entry.file_name(),
                path,
                kind,
                size: meta.size.unwrap_or(0),
                permissions: meta.permissions.unwrap_or(0),
                mtime: meta.mtime,
                owner: meta.user,
                symlink_target,
            });
        }
        out.sort_by(|a, b| {
            let a_dir = a.kind == EntryKind::Directory;
            let b_dir = b.kind == EntryKind::Directory;
            b_dir.cmp(&a_dir).then_with(|| a.name.cmp(&b.name))
        });
        Ok(out)
    }

    pub async fn stat(&self, path: &str) -> Result<FileAttributes> {
        let s = self.session().await;
        Ok(s.metadata(path).await?)
    }

    pub async fn lstat(&self, path: &str) -> Result<FileAttributes> {
        let s = self.session().await;
        Ok(s.symlink_metadata(path).await?)
    }

    pub async fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let s = self.session().await;
        let mut attrs = s.metadata(path).await?;
        let type_bits = attrs.permissions.unwrap_or(0) & 0o170000;
        attrs.permissions = Some(type_bits | (mode & 0o7777));
        s.set_metadata(path, attrs).await?;
        Ok(())
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let s = self.session().await;
        if s.posix_rename(from, to).await.unwrap_or(false) {
            return Ok(());
        }
        s.rename(from, to).await?;
        Ok(())
    }

    pub async fn mkdir(&self, path: &str) -> Result<()> {
        let s = self.session().await;
        s.create_dir(path).await?;
        Ok(())
    }

    pub async fn mkdir_all(&self, path: &str) -> Result<()> {
        let s = self.session().await;
        let mut cur = if path.starts_with('/') {
            String::from("/")
        } else {
            String::new()
        };
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            if !cur.is_empty() && !cur.ends_with('/') {
                cur.push('/');
            }
            cur.push_str(comp);
            if !s.try_exists(cur.as_str()).await.unwrap_or(false) {
                let _ = s.create_dir(cur.as_str()).await;
            }
        }
        Ok(())
    }

    pub async fn remove_file(&self, path: &str) -> Result<()> {
        let s = self.session().await;
        s.remove_file(path).await?;
        Ok(())
    }

    pub async fn remove_recursive(&self, path: &str) -> Result<()> {
        let meta = self.lstat(path).await?;
        if !meta.is_dir() {
            return self.remove_file(path).await;
        }
        let entries = self.read_dir(path).await?;
        for entry in entries {
            Box::pin(self.remove_recursive(&entry.path)).await?;
        }
        let s = self.session().await;
        s.remove_dir(path).await?;
        Ok(())
    }

    pub async fn read_file_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let s = self.session().await;
        let mut f = s.open_with_flags(path, OpenFlags::READ).await?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).await?;
        Ok(buf)
    }

    pub async fn read_file_text(&self, path: &str) -> Result<String> {
        let bytes = self.read_file_bytes(path).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Atomic remote write: writes to `.nodus.tmp.<uuid>`, flushes, preserves permissions if existing, and renames over target.
    pub async fn write_file_atomic(&self, path: &str, data: &[u8]) -> Result<()> {
        let s = self.session().await;
        let orig_perms = s.metadata(path).await.ok().and_then(|m| m.permissions);
        let (dir, name) = match path.rsplit_once('/') {
            Some((d, n)) => (d, n),
            None => ("", path),
        };
        let tmp_name = format!(".nodus.tmp.{}.{}", name, Uuid::now_v7());
        let tmp_path = if dir.is_empty() {
            tmp_name
        } else {
            format!("{}/{}", dir.trim_end_matches('/'), tmp_name)
        };

        let mut f = s
            .open_with_flags(
                tmp_path.as_str(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await?;
        f.write_all(data).await?;
        f.flush().await?;
        f.shutdown().await?;

        if let Some(perms) = orig_perms {
            let attrs = FileAttributes {
                permissions: Some(perms),
                ..Default::default()
            };
            let _ = s.set_metadata(tmp_path.as_str(), attrs).await;
        }

        if let Err(err) = self.rename(&tmp_path, path).await {
            // Fallback for SFTP servers without posix-rename when destination exists
            let _ = s.remove_file(path).await;
            if self.rename(&tmp_path, path).await.is_err() {
                let _ = s.remove_file(tmp_path.as_str()).await;
                return Err(err);
            }
        }
        Ok(())
    }

    pub async fn open_at_offset(
        &self,
        path: &str,
        flags: OpenFlags,
        offset: u64,
    ) -> Result<russh_sftp::client::fs::File> {
        let s = self.session().await;
        let mut file = s.open_with_flags(path, flags).await?;
        if offset > 0 {
            file.seek(std::io::SeekFrom::Start(offset)).await?;
        }
        Ok(file)
    }

    pub async fn upload_clipboard_image(&self, remote_dir: &str, png_bytes: &[u8]) -> Result<String> {
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let dest = format!("{}/clipboard-{ts}.png", remote_dir.trim_end_matches('/'));
        self.write_file_atomic(&dest, png_bytes).await?;
        Ok(dest)
    }
}

#[cfg(unix)]
use russh_sftp::protocol::FileAttributes;
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex, Notify};
use uuid::Uuid;

use crate::client::{EntryKind, SftpClient};
use crate::error::{Result, SftpError};

const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    Overwrite,
    Skip,
    Rename,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Upload,
    Download,
    RemoteToRemote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Queued,
    Running,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub id: Uuid,
    pub direction: TransferDirection,
    pub source: String,
    pub destination: String,
    pub status: TransferStatus,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub bytes_per_sec: u64,
    pub eta_secs: Option<u64>,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct TransferControl {
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Default for TransferControl {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferControl {
    pub fn new() -> Self {
        Self {
            paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    async fn checkpoint(&self) -> Result<()> {
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(SftpError::Cancelled);
            }
            if !self.paused.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.notify.notified().await;
        }
    }
}

#[derive(Default)]
pub struct TransferQueue {
    controls: Mutex<HashMap<Uuid, TransferControl>>,
    snapshots: Mutex<HashMap<Uuid, TransferProgress>>,
}

impl TransferQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn list_transfers(&self) -> Vec<TransferProgress> {
        self.snapshots.lock().await.values().cloned().collect()
    }

    pub fn try_list_transfers(&self) -> Option<Vec<TransferProgress>> {
        self.snapshots
            .try_lock()
            .ok()
            .map(|g| g.values().cloned().collect())
    }

    pub async fn pause(&self, id: Uuid) {
        if let Some(c) = self.controls.lock().await.get(&id) {
            c.pause();
        }
        if let Some(s) = self.snapshots.lock().await.get_mut(&id) {
            s.status = TransferStatus::Paused;
        }
    }

    pub async fn resume(&self, id: Uuid) {
        if let Some(c) = self.controls.lock().await.get(&id) {
            c.resume();
        }
        if let Some(s) = self.snapshots.lock().await.get_mut(&id) {
            s.status = TransferStatus::Running;
        }
    }

    pub async fn cancel(&self, id: Uuid) {
        if let Some(c) = self.controls.lock().await.get(&id) {
            c.cancel();
        }
        if let Some(s) = self.snapshots.lock().await.get_mut(&id) {
            s.status = TransferStatus::Cancelled;
        }
    }

    async fn register(&self, id: Uuid, progress: TransferProgress) -> TransferControl {
        let ctrl = TransferControl::new();
        self.controls.lock().await.insert(id, ctrl.clone());
        self.snapshots.lock().await.insert(id, progress);
        ctrl
    }

    async fn emit(&self, progress: &TransferProgress, tx: Option<&mpsc::UnboundedSender<TransferProgress>>) {
        self.snapshots.lock().await.insert(progress.id, progress.clone());
        if let Some(sender) = tx {
            let _ = sender.send(progress.clone());
        }
    }

    pub async fn upload_file(
        &self,
        client: &SftpClient,
        local_path: &Path,
        remote_path: &str,
        resume_existing: bool,
        conflict: ConflictPolicy,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<TransferProgress> {
        let id = Uuid::now_v7();
        let meta = tokio::fs::metadata(local_path).await?;
        let total = meta.len();

        let effective_remote = resolve_remote_conflict(client, remote_path, conflict, resume_existing).await?;
        let Some(effective_remote) = effective_remote else {
            let skipped = TransferProgress {
                id,
                direction: TransferDirection::Upload,
                source: local_path.display().to_string(),
                destination: remote_path.to_string(),
                status: TransferStatus::Completed,
                bytes_done: total,
                bytes_total: total,
                bytes_per_sec: 0,
                eta_secs: Some(0),
                error: None,
            };
            self.emit(&skipped, progress_tx).await;
            return Ok(skipped);
        };

        let mut start_offset = 0u64;
        if resume_existing && let Ok(rm) = client.stat(&effective_remote).await {
            let sz = rm.size.unwrap_or(0);
            if sz > 0 && sz <= total {
                start_offset = sz;
            }
        }

        let mut progress = TransferProgress {
            id,
            direction: TransferDirection::Upload,
            source: local_path.display().to_string(),
            destination: effective_remote.clone(),
            status: TransferStatus::Running,
            bytes_done: start_offset,
            bytes_total: total,
            bytes_per_sec: 0,
            eta_secs: None,
            error: None,
        };
        let ctrl = self.register(id, progress.clone()).await;

        let mut local = tokio::fs::File::open(local_path).await?;
        if start_offset > 0 {
            local.seek(std::io::SeekFrom::Start(start_offset)).await?;
        }
        let flags = if start_offset > 0 {
            OpenFlags::CREATE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        };
        let mut remote = client.open_at_offset(&effective_remote, flags, start_offset).await?;

        let started = Instant::now();
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            ctrl.checkpoint().await?;
            let n = local.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            remote.write_all(&buf[..n]).await?;
            progress.bytes_done += n as u64;
            update_rate(&mut progress, start_offset, started);
            self.emit(&progress, progress_tx).await;
        }
        remote.flush().await?;
        remote.shutdown().await?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            let s = client.session().await;
            let _ = s
                .set_metadata(
                    effective_remote.as_str(),
                    FileAttributes {
                        permissions: Some(mode),
                        ..Default::default()
                    },
                )
                .await;
        }

        progress.status = TransferStatus::Completed;
        progress.eta_secs = Some(0);
        self.emit(&progress, progress_tx).await;
        Ok(progress)
    }

    pub async fn download_file(
        &self,
        client: &SftpClient,
        remote_path: &str,
        local_path: &Path,
        resume_existing: bool,
        conflict: ConflictPolicy,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<TransferProgress> {
        let id = Uuid::now_v7();
        let rmeta = client.stat(remote_path).await?;
        let total = rmeta.size.unwrap_or(0);

        let effective_local = resolve_local_conflict(local_path, conflict, resume_existing);
        let Some(effective_local) = effective_local else {
            let skipped = TransferProgress {
                id,
                direction: TransferDirection::Download,
                source: remote_path.to_string(),
                destination: local_path.display().to_string(),
                status: TransferStatus::Completed,
                bytes_done: total,
                bytes_total: total,
                bytes_per_sec: 0,
                eta_secs: Some(0),
                error: None,
            };
            self.emit(&skipped, progress_tx).await;
            return Ok(skipped);
        };

        if let Some(parent) = effective_local.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let mut start_offset = 0u64;
        if resume_existing && let Ok(lm) = tokio::fs::metadata(&effective_local).await {
            let sz = lm.len();
            if sz > 0 && sz <= total {
                start_offset = sz;
            }
        }

        let mut progress = TransferProgress {
            id,
            direction: TransferDirection::Download,
            source: remote_path.to_string(),
            destination: effective_local.display().to_string(),
            status: TransferStatus::Running,
            bytes_done: start_offset,
            bytes_total: total,
            bytes_per_sec: 0,
            eta_secs: None,
            error: None,
        };
        let ctrl = self.register(id, progress.clone()).await;

        let mut remote = client.open_at_offset(remote_path, OpenFlags::READ, start_offset).await?;
        let mut local = if start_offset > 0 {
            let mut f = tokio::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&effective_local)
                .await?;
            f.seek(std::io::SeekFrom::Start(start_offset)).await?;
            f
        } else {
            tokio::fs::File::create(&effective_local).await?
        };

        let started = Instant::now();
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            ctrl.checkpoint().await?;
            let n = remote.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            local.write_all(&buf[..n]).await?;
            progress.bytes_done += n as u64;
            update_rate(&mut progress, start_offset, started);
            self.emit(&progress, progress_tx).await;
        }
        local.flush().await?;

        #[cfg(unix)]
        if let Some(mode) = rmeta.permissions {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(
                &effective_local,
                std::fs::Permissions::from_mode(mode & 0o777),
            )
            .await;
        }

        progress.status = TransferStatus::Completed;
        progress.eta_secs = Some(0);
        self.emit(&progress, progress_tx).await;
        Ok(progress)
    }

    pub async fn upload_dir_recursive(
        &self,
        client: &SftpClient,
        local_dir: &Path,
        remote_dir: &str,
        conflict: ConflictPolicy,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<usize> {
        client.mkdir_all(remote_dir).await?;
        let mut count = 0usize;
        let mut rd = tokio::fs::read_dir(local_dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let remote_child = format!("{}/{}", remote_dir.trim_end_matches('/'), name);
            let meta = entry.metadata().await?;
            if meta.is_dir() {
                count += Box::pin(self.upload_dir_recursive(
                    client,
                    &entry.path(),
                    &remote_child,
                    conflict,
                    progress_tx,
                ))
                .await?;
            } else if meta.is_file() {
                self.upload_file(client, &entry.path(), &remote_child, false, conflict, progress_tx)
                    .await?;
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn download_dir_recursive(
        &self,
        client: &SftpClient,
        remote_dir: &str,
        local_dir: &Path,
        conflict: ConflictPolicy,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<usize> {
        tokio::fs::create_dir_all(local_dir).await?;
        let mut count = 0usize;
        for entry in client.read_dir(remote_dir).await? {
            let local_child = local_dir.join(&entry.name);
            if entry.kind == EntryKind::Directory {
                count += Box::pin(self.download_dir_recursive(
                    client,
                    &entry.path,
                    &local_child,
                    conflict,
                    progress_tx,
                ))
                .await?;
            } else if entry.kind == EntryKind::File {
                self.download_file(client, &entry.path, &local_child, false, conflict, progress_tx)
                    .await?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Stream directly from `src_client` to `dst_client` over a bounded memory ring without touching local disk.
    pub async fn transfer_remote_to_remote(
        &self,
        src_client: &SftpClient,
        src_path: &str,
        dst_client: &SftpClient,
        dst_path: &str,
        progress_tx: Option<&mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<TransferProgress> {
        let id = Uuid::now_v7();
        let meta = src_client.stat(src_path).await?;
        let total = meta.size.unwrap_or(0);

        let mut progress = TransferProgress {
            id,
            direction: TransferDirection::RemoteToRemote,
            source: src_path.to_string(),
            destination: dst_path.to_string(),
            status: TransferStatus::Running,
            bytes_done: 0,
            bytes_total: total,
            bytes_per_sec: 0,
            eta_secs: None,
            error: None,
        };
        let ctrl = self.register(id, progress.clone()).await;

        let mut src_file = src_client.open_at_offset(src_path, OpenFlags::READ, 0).await?;
        let mut dst_file = dst_client
            .open_at_offset(
                dst_path,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                0,
            )
            .await?;

        let (chunk_tx, mut chunk_rx) = mpsc::channel::<Vec<u8>>(8);
        let reader_ctrl = ctrl.clone();
        let reader_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK_SIZE];
            loop {
                reader_ctrl.checkpoint().await?;
                let n = src_file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if chunk_tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            Ok::<(), SftpError>(())
        });

        let started = Instant::now();
        while let Some(chunk) = chunk_rx.recv().await {
            ctrl.checkpoint().await?;
            dst_file.write_all(&chunk).await?;
            progress.bytes_done += chunk.len() as u64;
            update_rate(&mut progress, 0, started);
            self.emit(&progress, progress_tx).await;
        }
        reader_handle.await.map_err(|e| SftpError::InvalidPath(e.to_string()))??;
        dst_file.flush().await?;
        dst_file.shutdown().await?;

        progress.status = TransferStatus::Completed;
        progress.eta_secs = Some(0);
        self.emit(&progress, progress_tx).await;
        Ok(progress)
    }
}

fn update_rate(progress: &mut TransferProgress, start_offset: u64, started: Instant) {
    let elapsed = started.elapsed().as_secs_f64();
    if elapsed > 0.01 {
        let delta = progress.bytes_done.saturating_sub(start_offset);
        let bps = (delta as f64 / elapsed) as u64;
        progress.bytes_per_sec = bps;
        if bps > 0 && progress.bytes_total >= progress.bytes_done {
            progress.eta_secs = Some((progress.bytes_total - progress.bytes_done) / bps);
        }
    }
}

async fn resolve_remote_conflict(
    client: &SftpClient,
    remote_path: &str,
    conflict: ConflictPolicy,
    resume_existing: bool,
) -> Result<Option<String>> {
    if resume_existing || conflict == ConflictPolicy::Overwrite {
        return Ok(Some(remote_path.to_string()));
    }
    let exists = client.session().await.try_exists(remote_path).await.unwrap_or(false);
    if !exists {
        return Ok(Some(remote_path.to_string()));
    }
    match conflict {
        ConflictPolicy::Overwrite => Ok(Some(remote_path.to_string())),
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Rename => {
            for i in 1..=99 {
                let candidate = format!("{remote_path}.{i}");
                if !client.session().await.try_exists(candidate.as_str()).await.unwrap_or(false) {
                    return Ok(Some(candidate));
                }
            }
            Err(SftpError::AlreadyExists(remote_path.to_string()))
        }
    }
}

fn resolve_local_conflict(
    local_path: &Path,
    conflict: ConflictPolicy,
    resume_existing: bool,
) -> Option<std::path::PathBuf> {
    if resume_existing || conflict == ConflictPolicy::Overwrite || !local_path.exists() {
        return Some(local_path.to_path_buf());
    }
    match conflict {
        ConflictPolicy::Overwrite => Some(local_path.to_path_buf()),
        ConflictPolicy::Skip => None,
        ConflictPolicy::Rename => {
            for i in 1..=99 {
                let candidate = std::path::PathBuf::from(format!("{}.{i}", local_path.display()));
                if !candidate.exists() {
                    return Some(candidate);
                }
            }
            Some(local_path.to_path_buf())
        }
    }
}

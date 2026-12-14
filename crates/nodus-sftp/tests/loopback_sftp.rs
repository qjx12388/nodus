use nodus_core::{Host, Identity, KnownHost, VaultEntity};
use nodus_crypto::KdfParams;
use nodus_sftp::{ConflictPolicy, SftpClient, TransferQueue};
use nodus_ssh::{AcceptUnknownOnceVerifier, NullAuthPrompter, SshConnection};
use nodus_vault::VaultStore;
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File as SftpFile, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status,
    StatusCode, Version,
};
use ssh_key::{getrandom::SysRng, rand_core::UnwrapErr, Algorithm, PrivateKey};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tempfile::tempdir;
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Clone)]
struct LocalFsSshServer {
    root: PathBuf,
}

struct LocalFsSshSession {
    root: PathBuf,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for LocalFsSshServer {
    type Handler = LocalFsSshSession;
    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        LocalFsSshSession {
            root: self.root.clone(),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for LocalFsSshSession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, _user: &str, _pw: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.lock().await.remove(&channel_id)
        {
            session.channel_success(channel_id)?;
            let handler = LocalSftpHandler::new(self.root.clone());
            russh_sftp::server::run(ch.into_stream(), handler).await;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

enum OpenHandle {
    Dir { entries: Vec<SftpFile>, sent: bool },
    File(tokio::fs::File),
}

struct LocalSftpHandler {
    root: PathBuf,
    next_id: u64,
    handles: HashMap<SftpHandle, OpenHandle>,
}

impl LocalSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_id: 1,
            handles: HashMap::new(),
        }
    }

    fn resolve(&self, path: &str) -> PathBuf {
        let rel = path.trim_start_matches('/');
        if rel.is_empty() || rel == "." {
            self.root.clone()
        } else {
            self.root.join(rel)
        }
    }

    fn next_handle(&mut self) -> SftpHandle {
        let h = format!("h{}", self.next_id);
        self.next_id += 1;
        h.into()
    }
}

fn to_sftp_attrs(meta: &std::fs::Metadata) -> FileAttributes {
    #[cfg(unix)]
    let perms = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode())
    };
    #[cfg(not(unix))]
    let perms = Some(if meta.is_dir() { 0o040755 } else { 0o100644 });
    FileAttributes {
        size: Some(meta.len()),
        permissions: perms,
        ..Default::default()
    }
}

impl russh_sftp::server::Handler for LocalSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _v: u32, _ext: HashMap<String, String>) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let _ = path;
        Ok(Name {
            id,
            files: vec![SftpFile::new("/", FileAttributes::default())],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let p = self.resolve(&path);
        let m = fs::metadata(&p).await.map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: to_sftp_attrs(&m),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let p = self.resolve(&path);
        let m = fs::symlink_metadata(&p).await.map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: to_sftp_attrs(&m),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        #[cfg_attr(not(unix), allow(unused_variables))] path: String,
        #[cfg_attr(not(unix), allow(unused_variables))] attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            let p = self.resolve(&path);
            let _ = fs::set_permissions(&p, std::fs::Permissions::from_mode(mode & 0o777)).await;
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let p = self.resolve(&path);
        let mut rd = fs::read_dir(&p).await.map_err(|_| StatusCode::NoSuchFile)?;
        let mut entries = Vec::new();
        while let Ok(Some(e)) = rd.next_entry().await {
            if let Ok(m) = e.metadata().await {
                let mut f = SftpFile::new(e.file_name().to_string_lossy().into_owned(), to_sftp_attrs(&m));
                f.attrs = to_sftp_attrs(&m);
                entries.push(f);
            }
        }
        let handle = self.next_handle();
        self.handles.insert(handle.clone(), OpenHandle::Dir { entries, sent: false });
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(OpenHandle::Dir { entries, sent }) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::BadMessage);
        };
        if *sent {
            return Err(StatusCode::Eof);
        }
        *sent = true;
        Ok(Name {
            id,
            files: entries.clone(),
        })
    }

    async fn mkdir(&mut self, id: u32, path: String, _attrs: FileAttributes) -> Result<Status, Self::Error> {
        let p = self.resolve(&path);
        fs::create_dir(&p).await.map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let p = self.resolve(&path);
        fs::remove_dir(&p).await.map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn remove(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let p = self.resolve(&path);
        fs::remove_file(&p).await.map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn rename(&mut self, id: u32, old: String, new: String) -> Result<Status, Self::Error> {
        let p1 = self.resolve(&old);
        let p2 = self.resolve(&new);
        fs::rename(&p1, &p2).await.map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = self.resolve(&filename);
        let mut opts = OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ) || !pflags.contains(OpenFlags::WRITE))
            .write(pflags.contains(OpenFlags::WRITE))
            .create(pflags.contains(OpenFlags::CREATE))
            .truncate(pflags.contains(OpenFlags::TRUNCATE));
        let file = opts.open(&p).await.map_err(|_| StatusCode::NoSuchFile)?;
        let handle = self.next_handle();
        self.handles.insert(handle.clone(), OpenHandle::File(file));
        Ok(Handle { id, handle })
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Result<Data, Self::Error> {
        let Some(OpenHandle::File(f)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::BadMessage);
        };
        f.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|_| StatusCode::Failure)?;
        let mut buf = vec![0u8; len as usize];
        let n = f.read(&mut buf).await.map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
        let Some(OpenHandle::File(f)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::BadMessage);
        };
        f.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).await.map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(&handle);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }
}

async fn spawn_sftp_server(root: &Path) -> SocketAddr {
    let mut rng = UnwrapErr(SysRng);
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let cfg = Arc::new(russh::server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let mut srv = LocalFsSshServer {
        root: root.to_path_buf(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    addr
}

#[tokio::test]
async fn sftp_upload_download_atomic_edit_chmod_and_remote_to_remote() {
    let dir = tempdir().unwrap();
    let remote_a = dir.path().join("remote_a");
    let remote_b = dir.path().join("remote_b");
    let local_src = dir.path().join("local_src");
    let local_dst = dir.path().join("local_dst");
    std::fs::create_dir_all(&remote_a).unwrap();
    std::fs::create_dir_all(&remote_b).unwrap();
    std::fs::create_dir_all(local_src.join("nested")).unwrap();
    std::fs::write(local_src.join("hello.txt"), b"hello-sftp-world").unwrap();
    std::fs::write(local_src.join("nested/cfg.toml"), b"port = 8080\n").unwrap();

    let addr_a = spawn_sftp_server(&remote_a).await;
    let addr_b = spawn_sftp_server(&remote_b).await;

    let (mut store, _) =
        VaultStore::init_personal(&dir.path().join("sftp.db"), "pw", KdfParams::fast_for_tests())
            .unwrap();
    let vid = store.personal_vault_id().unwrap();
    let hlc = store.next_hlc().unwrap();
    let ident = Identity {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "id".into(),
        username: "user".into(),
        password: Some("pw".into()),
        key_id: None,
        tags: vec![],
        updated_hlc: hlc.clone(),
        deleted: false,
    };
    let mut host_a = Host::new_ssh(vid, "a", "127.0.0.1", hlc.clone());
    host_a.ssh.port = Some(addr_a.port());
    host_a.identity_id = Some(ident.id);
    let mut host_b = Host::new_ssh(vid, "b", "127.0.0.1", hlc);
    host_b.ssh.port = Some(addr_b.port());
    host_b.identity_id = Some(ident.id);

    store.put_entity(VaultEntity::Identity(ident)).unwrap();
    store.put_entity(VaultEntity::Host(host_a.clone())).unwrap();
    store.put_entity(VaultEntity::Host(host_b.clone())).unwrap();

    let kh = Arc::new(RwLock::new(Vec::<KnownHost>::new()));
    let conn_a = Arc::new(
        SshConnection::connect_chain(
            &[store.resolve_auth_handle(vid, host_a.id).unwrap()],
            Arc::clone(&kh),
            Arc::new(AcceptUnknownOnceVerifier),
            &NullAuthPrompter,
        )
        .await
        .unwrap(),
    );
    let conn_b = Arc::new(
        SshConnection::connect_chain(
            &[store.resolve_auth_handle(vid, host_b.id).unwrap()],
            Arc::clone(&kh),
            Arc::new(AcceptUnknownOnceVerifier),
            &NullAuthPrompter,
        )
        .await
        .unwrap(),
    );

    let sftp_a = SftpClient::connect(conn_a).await.unwrap();
    let sftp_b = SftpClient::connect(conn_b).await.unwrap();
    let queue = TransferQueue::new();

    // 1. Recursive upload to A
    let uploaded = queue
        .upload_dir_recursive(&sftp_a, &local_src, "/app", ConflictPolicy::Overwrite, None)
        .await
        .unwrap();
    assert_eq!(uploaded, 2);

    // 2. Chmod + atomic remote file edit
    sftp_a.chmod("/app/hello.txt", 0o600).await.unwrap();
    sftp_a.write_file_atomic("/app/hello.txt", b"edited-atomically").await.unwrap();
    assert_eq!(sftp_a.read_file_text("/app/hello.txt").await.unwrap(), "edited-atomically");

    // 3. Remote-to-Remote streamed copy from A -> B (never touches local disk)
    let r2r = queue
        .transfer_remote_to_remote(&sftp_a, "/app/hello.txt", &sftp_b, "/copied.txt", None)
        .await
        .unwrap();
    assert_eq!(r2r.bytes_done, b"edited-atomically".len() as u64);
    assert_eq!(std::fs::read(remote_b.join("copied.txt")).unwrap(), b"edited-atomically");

    // 4. Recursive download from A -> local_dst
    let downloaded = queue
        .download_dir_recursive(&sftp_a, "/app", &local_dst, ConflictPolicy::Overwrite, None)
        .await
        .unwrap();
    assert_eq!(downloaded, 2);
    assert_eq!(std::fs::read(local_dst.join("hello.txt")).unwrap(), b"edited-atomically");
    assert_eq!(std::fs::read(local_dst.join("nested/cfg.toml")).unwrap(), b"port = 8080\n");

    // 5. Recursive remote delete
    sftp_a.remove_recursive("/app").await.unwrap();
    assert!(!remote_a.join("app").exists());
}

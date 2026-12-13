use nodus_core::{
    compute_sha256_fingerprint, Host, Identity, KeyAlgorithm, KnownHost, PortForwardKind,
    PortForwardRule, VaultEntity,
};
use nodus_crypto::KdfParams;
use nodus_ssh::{
    deploy_public_key, generate_keypair, AcceptUnknownOnceVerifier, HostKeyDecision,
    HostKeyPrompt, KnownHostVerifier, NullAuthPrompter, SshConnection, SshError, TunnelManager,
};
use nodus_vault::VaultStore;
use russh::server::{Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use ssh_key::encoding::Encode;
use ssh_key::{getrandom::SysRng, rand_core::UnwrapErr, Algorithm, PrivateKey};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Clone)]
struct TestSshServer {
    expected_user: String,
    expected_password: String,
    accepted_pubkey: Option<String>,
    deployed_keys: Arc<Mutex<Vec<String>>>,
}

#[derive(Clone)]
struct TestServerHandler {
    cfg: TestSshServer,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for TestSshServer {
    type Handler = TestServerHandler;
    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        TestServerHandler {
            cfg: self.clone(),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for TestServerHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.cfg.expected_user && password == self.cfg.expected_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.cfg.expected_user
            && let Some(exp) = &self.cfg.accepted_pubkey
            && key.public_key.to_openssh().ok().as_deref() == Some(exp.as_str())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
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

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let addr = format!("{host_to_connect}:{port_to_connect}");
        match tokio::net::TcpStream::connect(&addr).await {
            Ok(mut upstream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(_) => {
                reply
                    .reject(russh::ChannelOpenFailure::ConnectFailed)
                    .await;
            }
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let handle = session.handle();
        let bind_addr = if address.is_empty() { "127.0.0.1" } else { address };
        let listener = TcpListener::bind((bind_addr, *port as u16)).await?;
        let actual_port = listener.local_addr()?.port();
        *port = actual_port as u32;
        let orig_addr = address.to_string();

        tokio::spawn(async move {
            if let Ok((mut client_tcp, peer)) = listener.accept().await
                && let Ok(ch) = handle
                    .channel_open_forwarded_tcpip(
                        orig_addr,
                        actual_port as u32,
                        peer.ip().to_string(),
                        peer.port() as u32,
                    )
                    .await
            {
                let mut stream = ch.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut client_tcp, &mut stream).await;
            }
        });
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        let ch = self.channels.lock().await.remove(&channel_id);
        session.channel_success(channel_id)?;
        if let Some(ch) = ch {
            if cmd.contains("authorized_keys") {
                self.cfg.deployed_keys.lock().await.push(cmd);
                let _ = ch.exit_status(0).await;
            } else {
                let msg = format!("EXEC:{cmd}");
                let _ = ch.data(msg.as_bytes()).await;
                let _ = ch.exit_status(0).await;
            }
            let _ = ch.eof().await;
            let _ = ch.close().await;
        }
        Ok(())
    }
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });
    addr
}

async fn spawn_ssh_server(
    user: &str,
    pw: &str,
    accepted_pubkey: Option<String>,
) -> (SocketAddr, String, Arc<Mutex<Vec<String>>>) {
    let mut rng = UnwrapErr(SysRng);
    let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let mut wire = Vec::new();
    let _ = host_key.public_key().key_data().encode(&mut wire);
    let fp = compute_sha256_fingerprint(&wire);

    let cfg = Arc::new(russh::server::Config {
        keys: vec![host_key],
        ..Default::default()
    });
    let deployed = Arc::new(Mutex::new(Vec::new()));
    let mut srv = TestSshServer {
        expected_user: user.into(),
        expected_password: pw.into(),
        accepted_pubkey,
        deployed_keys: Arc::clone(&deployed),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    (addr, fp, deployed)
}

#[tokio::test]
async fn ssh_jump_chain_key_auth_tunnels_mitm_and_deploy_key() {
    let echo_addr = spawn_echo_server().await;
    let dir = tempdir().unwrap();
    let (mut store, _) =
        VaultStore::init_personal(&dir.path().join("ssh.db"), "pw", KdfParams::fast_for_tests())
            .unwrap();
    let vid = store.personal_vault_id().unwrap();
    let hlc = store.next_hlc().unwrap();

    // Generate Ed25519 keypair for target auth
    let gen_key = generate_keypair(vid, "target-ed25519", KeyAlgorithm::Ed25519, None, hlc.clone()).unwrap();
    let gen_pub = gen_key.public_key_openssh.clone();
    let gen_key_id = gen_key.id;
    store.put_entity(VaultEntity::SshKey(gen_key)).unwrap();

    let (bastion_addr, _bastion_fp, _) =
        spawn_ssh_server("bastion", "bastion-pw", None).await;
    let (target_addr, _target_fp, deployed_keys) =
        spawn_ssh_server("deploy", "unused", Some(gen_pub.clone())).await;

    let bastion_ident = Identity {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "b-id".into(),
        username: "bastion".into(),
        password: Some("bastion-pw".into()),
        key_id: None,
        tags: vec![],
        updated_hlc: hlc.clone(),
        deleted: false,
    };
    let target_ident = Identity {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "t-id".into(),
        username: "deploy".into(),
        password: None,
        key_id: Some(gen_key_id),
        tags: vec![],
        updated_hlc: hlc.clone(),
        deleted: false,
    };

    let mut bastion = Host::new_ssh(vid, "bastion", "127.0.0.1", hlc.clone());
    bastion.ssh.port = Some(bastion_addr.port());
    bastion.identity_id = Some(bastion_ident.id);

    let mut target = Host::new_ssh(vid, "target", "127.0.0.1", hlc.clone());
    target.ssh.port = Some(target_addr.port());
    target.identity_id = Some(target_ident.id);

    store.put_entity(VaultEntity::Identity(bastion_ident)).unwrap();
    store.put_entity(VaultEntity::Identity(target_ident)).unwrap();
    store.put_entity(VaultEntity::Host(bastion.clone())).unwrap();
    store.put_entity(VaultEntity::Host(target.clone())).unwrap();

    let h_bastion = store.resolve_auth_handle(vid, bastion.id).unwrap();
    let h_target = store.resolve_auth_handle(vid, target.id).unwrap();

    // 1. Connect 2-hop chain: client -> bastion -> target (key auth!)
    let known_hosts = Arc::new(RwLock::new(Vec::<KnownHost>::new()));
    struct RememberAll;
    #[async_trait::async_trait]
    impl KnownHostVerifier for RememberAll {
        async fn on_unknown_host(&self, _p: HostKeyPrompt) -> HostKeyDecision {
            HostKeyDecision::TrustAndRemember
        }
    }

    let conn = Arc::new(
        SshConnection::connect_chain(
            &[h_bastion.clone(), h_target.clone()],
            Arc::clone(&known_hosts),
            Arc::new(RememberAll),
            &NullAuthPrompter,
        )
        .await
        .unwrap(),
    );
    assert_eq!(conn.newly_trusted_hosts.len(), 2);

    // 2. Verify exec_command and deploy_public_key over 2-hop chain
    let out = conn.exec_command("uname -a", &Default::default()).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "EXEC:uname -a");
    deploy_public_key(&conn, &gen_pub).await.unwrap();
    assert_eq!(deployed_keys.lock().await.len(), 1);

    // 3. Verify Local (-L), Dynamic SOCKS5 (-D), and Remote (-R) port forwarding
    let tm = TunnelManager::new();

    let local_rule = PortForwardRule {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "local-echo".into(),
        kind: PortForwardKind::Local,
        host_id: target.id,
        bind_address: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: echo_addr.port(),
        auto_start: false,
        tags: vec![],
        updated_hlc: hlc.clone(),
        deleted: false,
    };
    let local_addr = tm.start_tunnel(local_rule.clone(), Arc::clone(&conn)).await.unwrap();
    {
        let mut s = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        s.write_all(b"ping-local").await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-local");
    }

    let socks_rule = PortForwardRule {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "socks5".into(),
        kind: PortForwardKind::DynamicSocks,
        host_id: target.id,
        bind_address: "127.0.0.1".into(),
        bind_port: 0,
        target_host: String::new(),
        target_port: 0,
        auto_start: false,
        tags: vec![],
        updated_hlc: hlc.clone(),
        deleted: false,
    };
    let socks_addr = tm.start_tunnel(socks_rule.clone(), Arc::clone(&conn)).await.unwrap();
    {
        let mut s = tokio::net::TcpStream::connect(socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(b"ping-socks").await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-socks");
    }

    let remote_rule = PortForwardRule {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "remote-echo".into(),
        kind: PortForwardKind::Remote,
        host_id: target.id,
        bind_address: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: echo_addr.port(),
        auto_start: false,
        tags: vec![],
        updated_hlc: hlc.clone(),
        deleted: false,
    };
    let remote_addr = tm.start_tunnel(remote_rule.clone(), Arc::clone(&conn)).await.unwrap();
    {
        let mut s = tokio::net::TcpStream::connect(remote_addr).await.unwrap();
        s.write_all(b"ping-rem").await.unwrap();
        let mut buf = [0u8; 8];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-rem");
    }

    let stats = tm.stats().await;
    assert_eq!(stats.len(), 3);
    assert!(stats.iter().all(|st| st.bytes_tx > 0 && st.bytes_rx > 0));
    tm.stop_tunnel(local_rule.id).await.unwrap();
    tm.stop_tunnel(socks_rule.id).await.unwrap();
    tm.stop_tunnel(remote_rule.id).await.unwrap();

    // 4. MITM host-key mismatch must hard-reject!
    {
        let mut guard = known_hosts.write().unwrap();
        let mut bogus = conn.newly_trusted_hosts[0].clone();
        bogus.fingerprint_sha256 = "SHA256:TAMPERED_KEY".into();
        guard.push(bogus);
    }
    let mitm_res = SshConnection::connect_chain(
        &[h_bastion],
        Arc::clone(&known_hosts),
        Arc::new(AcceptUnknownOnceVerifier),
        &NullAuthPrompter,
    )
    .await;
    assert!(matches!(mitm_res, Err(SshError::HostKeyMismatch { .. })));
}

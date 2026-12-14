use async_trait::async_trait;
use nodus_core::{compute_sha256_fingerprint, openssh_randomart, KnownHost};
use russh::client::{self, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId};
use ssh_key::encoding::Encode;
use ssh_key::public::PublicKey;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::SshError;

#[derive(Debug, Clone)]
pub struct HostKeyPrompt {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub public_key_base64: String,
    pub fingerprint_sha256: String,
    pub randomart: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    TrustAndRemember,
    TrustOnce,
    Reject,
}

#[async_trait]
pub trait KnownHostVerifier: Send + Sync {
    async fn on_unknown_host(&self, prompt: HostKeyPrompt) -> HostKeyDecision;
    async fn on_mismatch(
        &self,
        _prompt: HostKeyPrompt,
        _expected_fingerprint: &str,
    ) -> bool {
        // Hard-block MITM mismatch by default unless explicitly overridden.
        false
    }
    async fn on_banner(&self, _banner: &str) {}
}

/// Auto-accepts unknown hosts once (useful in tests or explicit `--strict=no`), while still blocking mismatches unless configured.
pub struct AcceptUnknownOnceVerifier;

#[async_trait]
impl KnownHostVerifier for AcceptUnknownOnceVerifier {
    async fn on_unknown_host(&self, _prompt: HostKeyPrompt) -> HostKeyDecision {
        HostKeyDecision::TrustOnce
    }
}

#[derive(Debug, Clone)]
pub struct RemoteForwardTarget {
    pub target_host: String,
    pub target_port: u16,
    pub stats_tx: Arc<std::sync::atomic::AtomicU64>,
    pub stats_rx: Arc<std::sync::atomic::AtomicU64>,
    pub active_conns: Arc<std::sync::atomic::AtomicUsize>,
}

pub type RemoteForwardMap = Arc<RwLock<HashMap<(String, u16), RemoteForwardTarget>>>;

pub struct NodusSshHandler {
    pub host: String,
    pub port: u16,
    pub known_hosts: Arc<RwLock<Vec<KnownHost>>>,
    pub verifier: Arc<dyn KnownHostVerifier>,
    pub agent_forwarding_allowed: bool,
    pub remote_forwards: RemoteForwardMap,
    pub newly_trusted: Arc<RwLock<Option<KnownHost>>>,
}

impl NodusSshHandler {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        known_hosts: Arc<RwLock<Vec<KnownHost>>>,
        verifier: Arc<dyn KnownHostVerifier>,
        agent_forwarding_allowed: bool,
        remote_forwards: RemoteForwardMap,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            known_hosts,
            verifier,
            agent_forwarding_allowed,
            remote_forwards,
            newly_trusted: Arc::new(RwLock::new(None)),
        }
    }
}

fn encode_pub_wire(pk: &PublicKey) -> Vec<u8> {
    let mut wire = Vec::new();
    let _ = pk.key_data().encode(&mut wire);
    wire
}

impl client::Handler for NodusSshHandler {
    type Error = SshError;

    async fn auth_banner(&mut self, banner: &str, _session: &mut Session) -> Result<(), Self::Error> {
        self.verifier.on_banner(banner).await;
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pk = server_public_key.public_key();
        let wire = encode_pub_wire(&pk);
        let fp = compute_sha256_fingerprint(&wire);
        let key_type = pk.algorithm().as_str().to_string();
        let openssh = pk.to_openssh()?;
        let b64 = openssh.split_whitespace().nth(1).unwrap_or("").to_string();

        // Check `@cert-authority` first if the server presented an OpenSSH host certificate.
        if let Some(cert) = server_public_key.certificate() {
            let mut ca_wire = Vec::new();
            let _ = cert.signature_key().encode(&mut ca_wire);
            let ca_fp = compute_sha256_fingerprint(&ca_wire);
            let matched_ca = {
                let guard = self.known_hosts.read().expect("known_hosts lock");
                guard.iter().any(|kh| {
                    !kh.deleted
                        && !kh.revoked
                        && kh.is_cert_authority
                        && pattern_matches(&kh.host_pattern, &self.host)
                        && kh.fingerprint_sha256 == ca_fp
                })
            };
            if matched_ca {
                return Ok(true);
            }
        }

        // Check exact/pattern host entry
        let existing: Option<(String, bool)> = {
            let guard = self.known_hosts.read().expect("known_hosts lock");
            guard
                .iter()
                .find(|kh| {
                    !kh.deleted
                        && !kh.is_cert_authority
                        && kh.port == self.port
                        && pattern_matches(&kh.host_pattern, &self.host)
                })
                .map(|kh| (kh.fingerprint_sha256.clone(), kh.revoked))
        };

        if let Some((expected_fp, revoked)) = existing {
            if revoked {
                return Err(SshError::HostKeyRejected {
                    host: self.host.clone(),
                    port: self.port,
                    fingerprint: fp,
                });
            }
            if expected_fp == fp {
                return Ok(true);
            }
            let prompt = HostKeyPrompt {
                host: self.host.clone(),
                port: self.port,
                key_type,
                public_key_base64: b64,
                fingerprint_sha256: fp.clone(),
                randomart: openssh_randomart(&wire, &self.host),
            };
            if self.verifier.on_mismatch(prompt, &expected_fp).await {
                return Ok(true);
            }
            return Err(SshError::HostKeyMismatch {
                host: self.host.clone(),
                port: self.port,
                expected: expected_fp,
                actual: fp,
            });
        }

        let prompt = HostKeyPrompt {
            host: self.host.clone(),
            port: self.port,
            key_type: key_type.clone(),
            public_key_base64: b64.clone(),
            fingerprint_sha256: fp.clone(),
            randomart: openssh_randomart(&wire, &self.host),
        };
        match self.verifier.on_unknown_host(prompt.clone()).await {
            HostKeyDecision::TrustAndRemember => {
                let now = chrono::Utc::now();
                let record = KnownHost {
                    id: uuid::Uuid::now_v7(),
                    vault_id: uuid::Uuid::nil(),
                    host_pattern: self.host.clone(),
                    port: self.port,
                    key_type,
                    public_key_base64: b64,
                    fingerprint_sha256: fp,
                    randomart: prompt.randomart,
                    is_cert_authority: false,
                    revoked: false,
                    first_seen: now,
                    last_seen: now,
                    updated_hlc: nodus_core::HlcTimestamp::now("local"),
                    deleted: false,
                };
                if let Ok(mut guard) = self.newly_trusted.write() {
                    *guard = Some(record);
                }
                Ok(true)
            }
            HostKeyDecision::TrustOnce => Ok(true),
            HostKeyDecision::Reject => Err(SshError::HostKeyRejected {
                host: self.host.clone(),
                port: self.port,
                fingerprint: fp,
            }),
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let port = connected_port as u16;
        let target = {
            let guard = self.remote_forwards.read().expect("remote_forwards lock");
            guard
                .get(&(connected_address.to_string(), port))
                .or_else(|| guard.get(&("0.0.0.0".to_string(), port)))
                .or_else(|| guard.get(&("127.0.0.1".to_string(), port)))
                .or_else(|| guard.get(&("localhost".to_string(), port)))
                .cloned()
        };

        let Some(target) = target else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };

        reply.accept().await;
        tokio::spawn(async move {
            target
                .active_conns
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut local_stream) =
                TcpStream::connect((target.target_host.as_str(), target.target_port)).await
            {
                let mut ch_stream = channel.into_stream();
                let _ = copy_bidirectional_counted(
                    &mut ch_stream,
                    &mut local_stream,
                    &target.stats_rx,
                    &target.stats_tx,
                )
                .await;
            }
            target
                .active_conns
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        #[cfg_attr(not(unix), allow(unused_variables))] channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.agent_forwarding_allowed {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        #[cfg(unix)]
        if let Ok(sock_path) = std::env::var("SSH_AUTH_SOCK")
            && !sock_path.is_empty()
        {
            reply.accept().await;
            tokio::spawn(async move {
                if let Ok(mut agent_stream) = tokio::net::UnixStream::connect(sock_path).await {
                    let mut ch_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut agent_stream).await;
                }
            });
            return Ok(());
        }
        reply
            .reject(russh::ChannelOpenFailure::ConnectFailed)
            .await;
        Ok(())
    }
}

pub fn pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern == host || pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.ends_with(suffix) && host.len() > suffix.len();
    }
    false
}

pub async fn copy_bidirectional_counted<A, B>(
    a: &mut A,
    b: &mut B,
    a_to_b: &std::sync::atomic::AtomicU64,
    b_to_a: &std::sync::atomic::AtomicU64,
) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let forward_a = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = ar.read(&mut buf).await?;
            if n == 0 {
                let _ = bw.shutdown().await;
                break Ok::<(), std::io::Error>(());
            }
            bw.write_all(&buf[..n]).await?;
            a_to_b.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    };

    let forward_b = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = br.read(&mut buf).await?;
            if n == 0 {
                let _ = aw.shutdown().await;
                break Ok::<(), std::io::Error>(());
            }
            aw.write_all(&buf[..n]).await?;
            b_to_a.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    };

    let _ = tokio::join!(forward_a, forward_b);
    Ok(())
}

impl std::fmt::Debug for NodusSshHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodusSshHandler")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

pub fn make_channel_id_marker(_id: ChannelId) {}

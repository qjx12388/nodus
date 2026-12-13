use nodus_core::KnownHost;
use nodus_vault::OpaqueAuthHandle;
use russh::client::{self, Config, Handle};
use russh::Preferred;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;

use crate::auth::{authenticate_session, AuthPrompter};
use crate::error::{Result, SshError};
use crate::handler::{KnownHostVerifier, NodusSshHandler, RemoteForwardMap};
use crate::proxy::connect_via_proxy;
use crate::shell::{open_interactive_shell, run_exec_command, ExecOutput, InteractiveShell};

pub struct SshConnection {
    pub target: OpaqueAuthHandle,
    pub handle: Arc<Handle<NodusSshHandler>>,
    pub remote_forwards: RemoteForwardMap,
    pub newly_trusted_hosts: Vec<KnownHost>,
    _hop_handles: Vec<Handle<NodusSshHandler>>,
    _keepalive_stop: watch::Sender<bool>,
}

impl Drop for SshConnection {
    fn drop(&mut self) {
        let _ = self._keepalive_stop.send(true);
    }
}

fn build_russh_config(auth: &OpaqueAuthHandle) -> Arc<Config> {
    let preferred = if auth.host.ssh.prefer_pq_kex {
        Preferred::DEFAULT
    } else {
        Preferred {
            kex: std::borrow::Cow::Borrowed(&[
                russh::kex::CURVE25519,
                russh::kex::ECDH_SHA2_NISTP256,
                russh::kex::ECDH_SHA2_NISTP384,
                russh::kex::DH_GEX_SHA256,
            ]),
            ..Preferred::DEFAULT
        }
    };
    let keepalive = if auth.host.ssh.keepalive_secs > 0 {
        Some(Duration::from_secs(auth.host.ssh.keepalive_secs as u64))
    } else {
        None
    };
    Arc::new(Config {
        inactivity_timeout: None,
        keepalive_interval: keepalive,
        keepalive_max: auth.host.ssh.server_alive_count_max.max(1) as usize,
        nodelay: true,
        preferred,
        ..Default::default()
    })
}

impl SshConnection {
    /// Connect to a target host, traversing any intermediate jump hosts in `chain` (`[hop0, hop1, ..., target]`).
    pub async fn connect_chain(
        chain: &[OpaqueAuthHandle],
        known_hosts: Arc<RwLock<Vec<KnownHost>>>,
        verifier: Arc<dyn KnownHostVerifier>,
        prompter: &dyn AuthPrompter,
    ) -> Result<Self> {
        if chain.is_empty() {
            return Err(SshError::TunnelError("empty host chain".into()));
        }

        let mut hop_handles: Vec<Handle<NodusSshHandler>> = Vec::new();
        let mut newly_trusted_hosts = Vec::new();
        let remote_forwards: RemoteForwardMap = Arc::new(RwLock::new(HashMap::new()));

        // Connect first hop over direct TCP or configured proxy
        let first = &chain[0];
        let is_target_only = chain.len() == 1;
        let first_rf = if is_target_only {
            Arc::clone(&remote_forwards)
        } else {
            Arc::new(RwLock::new(HashMap::new()))
        };
        let first_stream = connect_via_proxy(
            &first.host.address,
            first.host.ssh.port,
            &first.host.proxy,
            first.host.ssh.connect_timeout_secs,
        )
        .await?;
        let first_handler = NodusSshHandler::new(
            &first.host.address,
            first.host.ssh.port,
            Arc::clone(&known_hosts),
            Arc::clone(&verifier),
            first.host.ssh.agent_forwarding,
            first_rf,
        );
        let newly_ref = Arc::clone(&first_handler.newly_trusted);
        let mut current =
            client::connect_stream(build_russh_config(first), first_stream, first_handler).await?;
        authenticate_session(&mut current, first, prompter).await?;
        if let Ok(mut guard) = newly_ref.write()
            && let Some(kh) = guard.take()
        {
            newly_trusted_hosts.push(kh);
        }

        // Traverse remaining jump hops via direct-tcpip streams
        for (idx, hop) in chain.iter().enumerate().skip(1) {
            let is_last = idx + 1 == chain.len();
            let channel = current
                .channel_open_direct_tcpip(
                    &hop.host.address,
                    hop.host.ssh.port as u32,
                    "127.0.0.1",
                    0,
                )
                .await?;
            let stream = channel.into_stream();
            hop_handles.push(current);

            let rf = if is_last {
                Arc::clone(&remote_forwards)
            } else {
                Arc::new(RwLock::new(HashMap::new()))
            };
            let handler = NodusSshHandler::new(
                &hop.host.address,
                hop.host.ssh.port,
                Arc::clone(&known_hosts),
                Arc::clone(&verifier),
                hop.host.ssh.agent_forwarding,
                rf,
            );
            let trusted_ref = Arc::clone(&handler.newly_trusted);
            let mut next_handle =
                client::connect_stream(build_russh_config(hop), stream, handler).await?;
            authenticate_session(&mut next_handle, hop, prompter).await?;
            if let Ok(mut guard) = trusted_ref.write()
                && let Some(kh) = guard.take()
            {
                newly_trusted_hosts.push(kh);
            }
            current = next_handle;
        }

        let target = chain.last().expect("non-empty chain").clone();
        let handle = Arc::new(current);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        if target.host.ssh.keepalive_secs > 0 {
            let ka_handle = Arc::clone(&handle);
            let secs = target.host.ssh.keepalive_secs.max(1) as u64;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(secs));
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            if ka_handle.send_keepalive(true).await.is_err() {
                                break;
                            }
                        }
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        Ok(Self {
            target,
            handle,
            remote_forwards,
            newly_trusted_hosts,
            _hop_handles: hop_handles,
            _keepalive_stop: stop_tx,
        })
    }

    pub async fn open_shell(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
        startup_script: Option<&str>,
    ) -> Result<InteractiveShell> {
        let ch = self.handle.channel_open_session().await?;
        if self.target.host.ssh.agent_forwarding {
            let _ = ch.agent_forward(true).await;
        }
        open_interactive_shell(
            ch,
            term,
            cols,
            rows,
            &self.target.host.env,
            startup_script,
        )
        .await
    }

    pub async fn exec_command(
        &self,
        command: &str,
        extra_env: &BTreeMap<String, String>,
    ) -> Result<ExecOutput> {
        let ch = self.handle.channel_open_session().await?;
        let mut merged = self.target.host.env.clone();
        for (k, v) in extra_env {
            merged.insert(k.clone(), v.clone());
        }
        run_exec_command(ch, command, &merged).await
    }

    pub async fn open_sftp_channel(&self) -> Result<russh::Channel<russh::client::Msg>> {
        let ch = self.handle.channel_open_session().await?;
        ch.request_subsystem(true, "sftp").await?;
        Ok(ch)
    }

    pub async fn open_direct_tcpip(
        &self,
        host_to_connect: &str,
        port_to_connect: u16,
    ) -> Result<russh::Channel<russh::client::Msg>> {
        Ok(self
            .handle
            .channel_open_direct_tcpip(host_to_connect, port_to_connect as u32, "127.0.0.1", 0)
            .await?)
    }

    pub async fn disconnect(&self) -> Result<()> {
        let _ = self._keepalive_stop.send(true);
        self.handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await?;
        Ok(())
    }
}

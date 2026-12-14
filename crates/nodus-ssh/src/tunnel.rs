use nodus_core::{PortForwardKind, PortForwardRule};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use uuid::Uuid;

use crate::chain::SshConnection;
use crate::error::{Result, SshError};
use crate::handler::{copy_bidirectional_counted, RemoteForwardTarget};

#[derive(Debug, Clone)]
pub struct TunnelStatsSnapshot {
    pub rule_id: Uuid,
    pub label: String,
    pub kind: PortForwardKind,
    pub bind_addr: String,
    pub active_conns: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

struct ActiveTunnel {
    rule: PortForwardRule,
    bound_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
    remote_bound: Option<(String, u16)>,
    conn: Arc<SshConnection>,
}

#[derive(Default)]
pub struct TunnelManager {
    active: Mutex<HashMap<Uuid, ActiveTunnel>>,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start_tunnel(
        &self,
        rule: PortForwardRule,
        conn: Arc<SshConnection>,
    ) -> Result<SocketAddr> {
        let mut guard = self.active.lock().await;
        if guard.contains_key(&rule.id) {
            return Err(SshError::TunnelError(format!(
                "tunnel '{}' is already active",
                rule.label
            )));
        }

        let active_conns = Arc::new(AtomicUsize::new(0));
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        match rule.kind {
            PortForwardKind::Local => {
                let listener = TcpListener::bind((rule.bind_address.as_str(), rule.bind_port))
                    .await
                    .map_err(|e| {
                        SshError::TunnelError(format!(
                            "cannot bind {}:{}: {e}",
                            rule.bind_address, rule.bind_port
                        ))
                    })?;
                let bound_addr = listener.local_addr()?;

                let c = Arc::clone(&conn);
                let target_host = rule.target_host.clone();
                let target_port = rule.target_port;
                let ac = Arc::clone(&active_conns);
                let tx_cnt = Arc::clone(&bytes_tx);
                let rx_cnt = Arc::clone(&bytes_rx);

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            accept_res = listener.accept() => {
                                let Ok((mut client_stream, _)) = accept_res else { break; };
                                let ch_conn = Arc::clone(&c);
                                let th = target_host.clone();
                                let ac2 = Arc::clone(&ac);
                                let tx2 = Arc::clone(&tx_cnt);
                                let rx2 = Arc::clone(&rx_cnt);
                                tokio::spawn(async move {
                                    ac2.fetch_add(1, Ordering::Relaxed);
                                    if let Ok(channel) = ch_conn.open_direct_tcpip(&th, target_port).await {
                                        let mut ch_stream = channel.into_stream();
                                        let _ = copy_bidirectional_counted(&mut client_stream, &mut ch_stream, &tx2, &rx2).await;
                                    }
                                    ac2.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                });

                guard.insert(
                    rule.id,
                    ActiveTunnel {
                        rule,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        bytes_tx,
                        bytes_rx,
                        remote_bound: None,
                        conn,
                    },
                );
                Ok(bound_addr)
            }
            PortForwardKind::DynamicSocks => {
                let listener = TcpListener::bind((rule.bind_address.as_str(), rule.bind_port))
                    .await
                    .map_err(|e| {
                        SshError::TunnelError(format!(
                            "cannot bind SOCKS5 {}:{}: {e}",
                            rule.bind_address, rule.bind_port
                        ))
                    })?;
                let bound_addr = listener.local_addr()?;

                let c = Arc::clone(&conn);
                let ac = Arc::clone(&active_conns);
                let tx_cnt = Arc::clone(&bytes_tx);
                let rx_cnt = Arc::clone(&bytes_rx);

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            accept_res = listener.accept() => {
                                let Ok((stream, _)) = accept_res else { break; };
                                let ch_conn = Arc::clone(&c);
                                let ac2 = Arc::clone(&ac);
                                let tx2 = Arc::clone(&tx_cnt);
                                let rx2 = Arc::clone(&rx_cnt);
                                tokio::spawn(async move {
                                    ac2.fetch_add(1, Ordering::Relaxed);
                                    let _ = handle_socks5_client(stream, ch_conn, tx2, rx2).await;
                                    ac2.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                });

                guard.insert(
                    rule.id,
                    ActiveTunnel {
                        rule,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        bytes_tx,
                        bytes_rx,
                        remote_bound: None,
                        conn,
                    },
                );
                Ok(bound_addr)
            }
            PortForwardKind::Remote => {
                let bind_host = if rule.bind_address.is_empty() {
                    "127.0.0.1".to_string()
                } else {
                    rule.bind_address.clone()
                };
                let assigned_port = conn
                    .handle
                    .tcpip_forward(&bind_host, rule.bind_port as u32)
                    .await? as u16;
                let effective_port = if rule.bind_port == 0 {
                    assigned_port
                } else {
                    rule.bind_port
                };
                {
                    let mut rf = conn.remote_forwards.write().expect("remote_forwards lock");
                    rf.insert(
                        (bind_host.clone(), effective_port),
                        RemoteForwardTarget {
                            target_host: rule.target_host.clone(),
                            target_port: rule.target_port,
                            stats_tx: Arc::clone(&bytes_tx),
                            stats_rx: Arc::clone(&bytes_rx),
                            active_conns: Arc::clone(&active_conns),
                        },
                    );
                }
                let bound_addr: SocketAddr = format!("127.0.0.1:{effective_port}")
                    .parse()
                    .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], effective_port)));
                guard.insert(
                    rule.id,
                    ActiveTunnel {
                        rule,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        bytes_tx,
                        bytes_rx,
                        remote_bound: Some((bind_host, effective_port)),
                        conn,
                    },
                );
                Ok(bound_addr)
            }
        }
    }

    pub async fn stop_tunnel(&self, rule_id: Uuid) -> Result<()> {
        let entry = self.active.lock().await.remove(&rule_id);
        if let Some(t) = entry {
            let _ = t.stop_tx.send(true);
            if let Some((host, port)) = t.remote_bound {
                {
                    let mut rf = t
                        .conn
                        .remote_forwards
                        .write()
                        .expect("remote_forwards lock");
                    rf.remove(&(host.clone(), port));
                }
                let _ = t.conn.handle.cancel_tcpip_forward(host, port as u32).await;
            }
        }
        Ok(())
    }

    pub async fn stats(&self) -> Vec<TunnelStatsSnapshot> {
        let guard = self.active.lock().await;
        Self::snapshot_map(&guard)
    }

    pub fn try_stats(&self) -> Option<Vec<TunnelStatsSnapshot>> {
        let guard = self.active.try_lock().ok()?;
        Some(Self::snapshot_map(&guard))
    }

    fn snapshot_map(guard: &HashMap<Uuid, ActiveTunnel>) -> Vec<TunnelStatsSnapshot> {
        guard
            .values()
            .map(|t| TunnelStatsSnapshot {
                rule_id: t.rule.id,
                label: t.rule.label.clone(),
                kind: t.rule.kind,
                bind_addr: t.bound_addr.to_string(),
                active_conns: t.active_conns.load(Ordering::Relaxed),
                bytes_tx: t.bytes_tx.load(Ordering::Relaxed),
                bytes_rx: t.bytes_rx.load(Ordering::Relaxed),
            })
            .collect()
    }
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    conn: Arc<SshConnection>,
    tx_cnt: Arc<AtomicU64>,
    rx_cnt: Arc<AtomicU64>,
) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    let dest_host = match req_head[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            Ipv4Addr::from(addr).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dom).await?;
            String::from_utf8_lossy(&dom).to_string()
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        _ => return Ok(()),
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let dest_port = u16::from_be_bytes(port_buf);

    match conn.open_direct_tcpip(&dest_host, dest_port).await {
        Ok(channel) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut ch_stream = channel.into_stream();
            let _ = copy_bidirectional_counted(&mut stream, &mut ch_stream, &tx_cnt, &rx_cnt).await;
        }
        Err(_) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
    }
    Ok(())
}

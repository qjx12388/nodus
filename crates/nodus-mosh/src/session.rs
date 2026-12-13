use nodus_core::MoshPredictMode;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::bootstrap::MoshConnectInfo;
use crate::error::Result;
use crate::prediction::PredictionEngine;
use crate::protocol::{
    decode_host_message, encode_user_message, open_mosh_datagram, seal_mosh_datagram,
    TransportInstruction, UserAction,
};

pub enum MoshCmd {
    Keystroke(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    /// Trigger UDP socket rebind when client switches network interfaces (Wi-Fi <-> 5G).
    RoamNetwork,
    Close,
}

pub struct MoshSession {
    tx: mpsc::UnboundedSender<MoshCmd>,
    pub rx_output: mpsc::UnboundedReceiver<Vec<u8>>,
    last_rx_age_ms: Arc<AtomicU64>,
}

impl MoshSession {
    pub async fn connect(
        info: MoshConnectInfo,
        predict_mode: MoshPredictMode,
    ) -> Result<Self> {
        let remote: SocketAddr = tokio::net::lookup_host((info.host.as_str(), info.udp_port))
            .await?
            .next()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved UDP addr")
            })?;
        Self::connect_addr(remote, info.key, predict_mode).await
    }

    pub async fn connect_addr(
        remote: SocketAddr,
        key: [u8; 16],
        predict_mode: MoshPredictMode,
    ) -> Result<Self> {
        let bind_addr = if remote.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let mut socket = UdpSocket::bind(bind_addr).await?;
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<MoshCmd>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let last_rx_age_ms = Arc::new(AtomicU64::new(0));
        let age_ref = Arc::clone(&last_rx_age_ms);

        tokio::spawn(async move {
            let start = Instant::now();
            let mut last_rx = Instant::now();
            let mut last_remote_ts: u16 = 0;
            let mut tx_seq: u64 = 1;
            let mut client_state_num: u64 = 1;
            let mut last_server_state: u64 = 0;
            let mut predictor = PredictionEngine::new(predict_mode);
            let mut heartbeat = tokio::time::interval(Duration::from_secs(3));
            heartbeat.tick().await;
            let mut rx_buf = [0u8; 8192];

            loop {
                age_ref.store(last_rx.elapsed().as_millis() as u64, Ordering::Relaxed);
                tokio::select! {
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(MoshCmd::Keystroke(bytes)) => {
                                client_state_num += 1;
                                if let Some(echo) = predictor.on_local_input(client_state_num, &bytes) {
                                    let _ = out_tx.send(echo);
                                }
                                let diff = encode_user_message(&[UserAction::Keystroke(bytes)]);
                                let instr = TransportInstruction {
                                    protocol_version: Some(2),
                                    old_num: Some(client_state_num - 1),
                                    new_num: Some(client_state_num),
                                    ack_num: Some(last_server_state),
                                    throwaway_num: None,
                                    diff: Some(diff),
                                    chaff: None,
                                };
                                let ts = (start.elapsed().as_millis() & 0xffff) as u16;
                                if let Ok(pkt) = seal_mosh_datagram(&key, false, tx_seq, ts, last_remote_ts, &instr) {
                                    tx_seq += 1;
                                    let _ = socket.send_to(&pkt, remote).await;
                                }
                            }
                            Some(MoshCmd::Resize { cols, rows }) => {
                                client_state_num += 1;
                                let diff = encode_user_message(&[UserAction::Resize { cols, rows }]);
                                let instr = TransportInstruction {
                                    protocol_version: Some(2),
                                    old_num: Some(client_state_num - 1),
                                    new_num: Some(client_state_num),
                                    ack_num: Some(last_server_state),
                                    throwaway_num: None,
                                    diff: Some(diff),
                                    chaff: None,
                                };
                                let ts = (start.elapsed().as_millis() & 0xffff) as u16;
                                if let Ok(pkt) = seal_mosh_datagram(&key, false, tx_seq, ts, last_remote_ts, &instr) {
                                    tx_seq += 1;
                                    let _ = socket.send_to(&pkt, remote).await;
                                }
                            }
                            Some(MoshCmd::RoamNetwork) => {
                                if let Ok(new_sock) = UdpSocket::bind(bind_addr).await {
                                    socket = new_sock;
                                }
                            }
                            Some(MoshCmd::Close) | None => break,
                        }
                    }
                    recv_res = socket.recv_from(&mut rx_buf) => {
                        if let Ok((n, _from)) = recv_res
                            && let Ok((hdr, instr)) = open_mosh_datagram(&key, &rx_buf[..n])
                        {
                            last_rx = Instant::now();
                            last_remote_ts = hdr.timestamp_ms;
                            let now_ts = (start.elapsed().as_millis() & 0xffff) as u16;
                            if hdr.timestamp_reply_ms != 0 {
                                let rtt = now_ts.wrapping_sub(hdr.timestamp_reply_ms) as u32;
                                predictor.update_rtt(rtt);
                            }
                            if let Some(new_s) = instr.new_num {
                                last_server_state = last_server_state.max(new_s);
                            }
                            if let Some(ack) = instr.ack_num {
                                predictor.on_server_ack(ack);
                            }
                            if let Some(diff) = &instr.diff
                                && let Ok(msgs) = decode_host_message(diff)
                            {
                                for msg in msgs {
                                    if let Some(bytes) = msg.bytes
                                        && out_tx.send(bytes).is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    _ = heartbeat.tick() => {
                        let instr = TransportInstruction {
                            protocol_version: Some(2),
                            old_num: Some(client_state_num),
                            new_num: Some(client_state_num),
                            ack_num: Some(last_server_state),
                            ..Default::default()
                        };
                        let ts = (start.elapsed().as_millis() & 0xffff) as u16;
                        if let Ok(pkt) = seal_mosh_datagram(&key, false, tx_seq, ts, last_remote_ts, &instr) {
                            tx_seq += 1;
                            let _ = socket.send_to(&pkt, remote).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            tx: cmd_tx,
            rx_output: out_rx,
            last_rx_age_ms,
        })
    }

    pub fn send_input(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(MoshCmd::Keystroke(bytes));
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        let _ = self.tx.send(MoshCmd::Resize { cols, rows });
    }

    pub fn roam_network(&self) {
        let _ = self.tx.send(MoshCmd::RoamNetwork);
    }

    pub fn last_rx_age_ms(&self) -> u64 {
        self.last_rx_age_ms.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        let _ = self.tx.send(MoshCmd::Close);
    }

    pub fn cmd_sender(&self) -> mpsc::UnboundedSender<MoshCmd> {
        self.tx.clone()
    }
}

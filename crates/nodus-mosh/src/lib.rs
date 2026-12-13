pub mod bootstrap;
pub mod error;
pub mod ocb3;
pub mod prediction;
pub mod protocol;
pub mod session;

pub use bootstrap::*;
pub use error::*;
pub use ocb3::*;
pub use prediction::*;
pub use protocol::*;
pub use session::*;

#[cfg(test)]
mod tests {
    use super::*;
    use nodus_core::MoshPredictMode;
    use tokio::net::UdpSocket;

    #[test]
    fn parse_mosh_connect_and_prediction_state() {
        let info = parse_mosh_connect_output(
            "10.0.0.5",
            "Nothing here\nMOSH CONNECT 60001 4NeWv5+2T4g0h6j8k2m4nQ\n",
        )
        .unwrap();
        assert_eq!(info.udp_port, 60001);
        assert_eq!(info.host, "10.0.0.5");

        let mut pred = PredictionEngine::new(MoshPredictMode::Adaptive);
        pred.update_rtt(120);
        let echo = pred.on_local_input(1, b"ls").unwrap();
        assert!(echo.starts_with(b"\x1b[4m"));
        assert_eq!(pred.pending_count(), 1);
        assert_eq!(pred.on_server_ack(1), 1);
        assert_eq!(pred.pending_count(), 0);
    }

    #[tokio::test]
    async fn mosh_udp_ssp_session_roaming_and_roundtrip() {
        let key = [0x42u8; 16];
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // Receive first client keystroke packet, echo host message back to client's ephemeral addr
            let (n, peer) = server_sock.recv_from(&mut buf).await.unwrap();
            let (hdr, instr) = open_mosh_datagram(&key, &buf[..n]).unwrap();
            assert!(!hdr.from_server);
            assert!(instr.diff.is_some());

            let reply = TransportInstruction {
                protocol_version: Some(2),
                old_num: Some(0),
                new_num: Some(1),
                ack_num: instr.new_num,
                diff: Some(encode_host_message_bytes(b"MOSH_ECHO_OK")),
                ..Default::default()
            };
            let pkt = seal_mosh_datagram(&key, true, 1, 100, hdr.timestamp_ms, &reply).unwrap();
            server_sock.send_to(&pkt, peer).await.unwrap();

            // Client roams to new local UDP socket & sends again -> server replies to new peer
            let (n2, peer2) = server_sock.recv_from(&mut buf).await.unwrap();
            assert_ne!(peer, peer2);
            let (hdr2, instr2) = open_mosh_datagram(&key, &buf[..n2]).unwrap();
            let reply2 = TransportInstruction {
                protocol_version: Some(2),
                old_num: Some(1),
                new_num: Some(2),
                ack_num: instr2.new_num,
                diff: Some(encode_host_message_bytes(b"ROAM_OK")),
                ..Default::default()
            };
            let pkt2 = seal_mosh_datagram(&key, true, 2, 200, hdr2.timestamp_ms, &reply2).unwrap();
            server_sock.send_to(&pkt2, peer2).await.unwrap();
        });

        let mut sess = MoshSession::connect_addr(server_addr, key, MoshPredictMode::Never)
            .await
            .unwrap();
        sess.send_input(b"hi".to_vec());
        let out1 = sess.rx_output.recv().await.unwrap();
        assert_eq!(out1, b"MOSH_ECHO_OK");

        // Simulate Wi-Fi -> 5G roam
        sess.roam_network();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        sess.send_input(b"roam".to_vec());
        let out2 = sess.rx_output.recv().await.unwrap();
        assert_eq!(out2, b"ROAM_OK");

        srv_task.await.unwrap();
        sess.close();
    }
}

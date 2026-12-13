use nodus_core::{SerialFlowControl, SerialLineEnding, SerialOptions, SerialParity};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum SerialError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serial error: {0}")]
    Serial(String),
}

pub type Result<T> = std::result::Result<T, SerialError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialPortInfo {
    pub port_name: String,
    pub description: String,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
}

pub enum SerialCmd {
    Input(Vec<u8>),
    SetDtr(bool),
    SetRts(bool),
    Close,
}

pub struct SerialSession {
    tx: mpsc::UnboundedSender<SerialCmd>,
    pub rx_output: mpsc::UnboundedReceiver<Vec<u8>>,
    local_echo: bool,
    line_ending: SerialLineEnding,
    echo_tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl SerialSession {
    pub fn send_input(&self, data: Vec<u8>) {
        let translated = translate_line_endings(&data, self.line_ending);
        if self.local_echo {
            let _ = self.echo_tx.send(translated.clone());
        }
        let _ = self.tx.send(SerialCmd::Input(translated));
    }

    pub fn set_dtr(&self, level: bool) {
        let _ = self.tx.send(SerialCmd::SetDtr(level));
    }

    pub fn set_rts(&self, level: bool) {
        let _ = self.tx.send(SerialCmd::SetRts(level));
    }

    pub fn close(&self) {
        let _ = self.tx.send(SerialCmd::Close);
    }

    pub fn cmd_sender(&self) -> mpsc::UnboundedSender<SerialCmd> {
        self.tx.clone()
    }

    /// Create a channel-backed session useful for Android USB OTG bridges or virtual streams.
    pub fn from_byte_channels(
        opts: &SerialOptions,
        tx_to_device: mpsc::UnboundedSender<Vec<u8>>,
        mut rx_from_device: mpsc::UnboundedReceiver<Vec<u8>>,
    ) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SerialCmd>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let echo_tx = out_tx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(cmd) = cmd_rx.recv() => {
                        match cmd {
                            SerialCmd::Input(data) => {
                                if tx_to_device.send(data).is_err() {
                                    break;
                                }
                            }
                            SerialCmd::SetDtr(_) | SerialCmd::SetRts(_) => {}
                            SerialCmd::Close => break,
                        }
                    }
                    Some(chunk) = rx_from_device.recv() => {
                        if out_tx.send(chunk).is_err() {
                            break;
                        }
                    }
                    else => break,
                }
            }
        });

        Self {
            tx: cmd_tx,
            rx_output: out_rx,
            local_echo: opts.local_echo,
            line_ending: opts.line_ending,
            echo_tx,
        }
    }
}

pub fn translate_line_endings(data: &[u8], ending: SerialLineEnding) -> Vec<u8> {
    if ending == SerialLineEnding::Lf {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        if b == b'\n' || b == b'\r' {
            match ending {
                SerialLineEnding::Cr => out.push(b'\r'),
                SerialLineEnding::CrLf => out.extend_from_slice(b"\r\n"),
                SerialLineEnding::Lf => out.push(b'\n'),
            }
        } else {
            out.push(b);
        }
    }
    out
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub fn list_serial_ports() -> Result<Vec<SerialPortInfo>> {
    let ports = tokio_serial::available_ports().map_err(|e| SerialError::Serial(e.to_string()))?;
    Ok(ports
        .into_iter()
        .map(|p| {
            let (desc, vid, pid) = match p.port_type {
                tokio_serial::SerialPortType::UsbPort(u) => (
                    u.product.unwrap_or_else(|| "USB Serial".into()),
                    Some(u.vid),
                    Some(u.pid),
                ),
                tokio_serial::SerialPortType::PciPort => ("PCI Serial".into(), None, None),
                tokio_serial::SerialPortType::BluetoothPort => ("Bluetooth Serial".into(), None, None),
                tokio_serial::SerialPortType::Unknown => ("Serial Port".into(), None, None),
            };
            SerialPortInfo {
                port_name: p.port_name,
                description: desc,
                vid,
                pid,
            }
        })
        .collect())
}

#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn list_serial_ports() -> Result<Vec<SerialPortInfo>> {
    Ok(Vec::new())
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub fn open_serial(opts: &SerialOptions) -> Result<SerialSession> {
    use tokio_serial::{DataBits, FlowControl, Parity, SerialPortBuilderExt, StopBits};

    let data_bits = match opts.data_bits {
        5 => DataBits::Five,
        6 => DataBits::Six,
        7 => DataBits::Seven,
        _ => DataBits::Eight,
    };
    let parity = match opts.parity {
        SerialParity::None => Parity::None,
        SerialParity::Odd => Parity::Odd,
        SerialParity::Even => Parity::Even,
    };
    let stop_bits = match opts.stop_bits {
        2 => StopBits::Two,
        _ => StopBits::One,
    };
    let flow = match opts.flow_control {
        SerialFlowControl::None => FlowControl::None,
        SerialFlowControl::Software => FlowControl::Software,
        SerialFlowControl::Hardware => FlowControl::Hardware,
    };

    let stream = tokio_serial::new(&opts.port_path, opts.baud_rate)
        .data_bits(data_bits)
        .parity(parity)
        .stop_bits(stop_bits)
        .flow_control(flow)
        .open_native_async()
        .map_err(|e| SerialError::Serial(e.to_string()))?;

    Ok(attach_serial_stream(stream, opts))
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub fn attach_serial_stream(
    mut stream: tokio_serial::SerialStream,
    opts: &SerialOptions,
) -> SerialSession {
    use tokio_serial::SerialPort;

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SerialCmd>();
    let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let echo_tx = out_tx.clone();

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(SerialCmd::Input(data)) => {
                            if stream.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Some(SerialCmd::SetDtr(lvl)) => {
                            let _ = stream.write_data_terminal_ready(lvl);
                        }
                        Some(SerialCmd::SetRts(lvl)) => {
                            let _ = stream.write_request_to_send(lvl);
                        }
                        Some(SerialCmd::Close) | None => break,
                    }
                }
                res = stream.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if out_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    SerialSession {
        tx: cmd_tx,
        rx_output: out_rx,
        local_echo: opts.local_echo,
        line_ending: opts.line_ending,
        echo_tx,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_pseudo_serial_pair_roundtrip_and_line_ending() {
        let (master, mut slave) = tokio_serial::SerialStream::pair().unwrap();
        let opts = SerialOptions {
            local_echo: true,
            line_ending: SerialLineEnding::CrLf,
            ..Default::default()
        };
        let mut sess = attach_serial_stream(master, &opts);
        sess.send_input(b"AT\n".to_vec());

        // Local echo receives AT\r\n immediately
        let echoed = sess.rx_output.recv().await.unwrap();
        assert_eq!(echoed, b"AT\r\n");

        // Slave receives AT\r\n and replies OK\r\n
        let mut buf = [0u8; 16];
        let n = slave.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"AT\r\n");

        slave.write_all(b"OK\r\n").await.unwrap();
        let reply = sess.rx_output.recv().await.unwrap();
        assert_eq!(reply, b"OK\r\n");
        sess.close();
    }
}

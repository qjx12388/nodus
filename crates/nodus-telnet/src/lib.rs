use nodus_core::TelnetOptions;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

#[derive(Debug, Error)]
pub enum TelnetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, TelnetError>;

pub enum TelnetCmd {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

pub struct TelnetSession {
    tx: mpsc::UnboundedSender<TelnetCmd>,
    pub rx_output: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl TelnetSession {
    pub async fn connect(host: &str, opts: &TelnetOptions, cols: u16, rows: u16) -> Result<Self> {
        let stream = TcpStream::connect((host, opts.port)).await?;
        let _ = stream.set_nodelay(true);
        let term_type = opts.term_type.clone();

        let (mut rd, mut wr) = stream.into_split();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<TelnetCmd>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (iac_tx, mut iac_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        tokio::spawn(async move {
            let mut naws_enabled = false;
            loop {
                tokio::select! {
                    Some(reply) = iac_rx.recv() => {
                        if reply.starts_with(&[IAC, WILL, OPT_NAWS]) {
                            naws_enabled = true;
                        }
                        if wr.write_all(&reply).await.is_err() {
                            break;
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(TelnetCmd::Data(data)) => {
                                // Escape literal 0xFF as IAC IAC per RFC 854.
                                let mut escaped = Vec::with_capacity(data.len());
                                for b in data {
                                    escaped.push(b);
                                    if b == IAC {
                                        escaped.push(IAC);
                                    }
                                }
                                if wr.write_all(&escaped).await.is_err() {
                                    break;
                                }
                            }
                            Some(TelnetCmd::Resize { cols, rows }) => {
                                if naws_enabled {
                                    let pkt = encode_naws(cols, rows);
                                    if wr.write_all(&pkt).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(TelnetCmd::Close) | None => {
                                let _ = wr.shutdown().await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        tokio::spawn(async move {
            let mut parser = TelnetParser::new(term_type, cols, rows);
            let mut buf = [0u8; 4096];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let (display, replies) = parser.feed(&buf[..n]);
                        for r in replies {
                            let _ = iac_tx.send(r);
                        }
                        if !display.is_empty() && out_tx.send(display).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            tx: cmd_tx,
            rx_output: out_rx,
        })
    }

    pub fn send_input(&self, data: Vec<u8>) {
        let _ = self.tx.send(TelnetCmd::Data(data));
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.tx.send(TelnetCmd::Resize { cols, rows });
    }

    pub fn close(&self) {
        let _ = self.tx.send(TelnetCmd::Close);
    }

    pub fn cmd_sender(&self) -> mpsc::UnboundedSender<TelnetCmd> {
        self.tx.clone()
    }
}

fn encode_naws(cols: u16, rows: u16) -> Vec<u8> {
    let mut pkt = vec![IAC, SB, OPT_NAWS];
    for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        pkt.push(b);
        if b == IAC {
            pkt.push(IAC);
        }
    }
    pkt.extend_from_slice(&[IAC, SE]);
    pkt
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    Cmd(u8),
    SubNeg,
    SubNegIac,
}

struct TelnetParser {
    state: State,
    sub_buf: Vec<u8>,
    term_type: String,
    cols: u16,
    rows: u16,
}

impl TelnetParser {
    fn new(term_type: String, cols: u16, rows: u16) -> Self {
        Self {
            state: State::Data,
            sub_buf: Vec::new(),
            term_type,
            cols,
            rows,
        }
    }

    fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut display = Vec::new();
        let mut replies = Vec::new();
        for &b in input {
            match self.state {
                State::Data => {
                    if b == IAC {
                        self.state = State::Iac;
                    } else {
                        display.push(b);
                    }
                }
                State::Iac => match b {
                    IAC => {
                        display.push(IAC);
                        self.state = State::Data;
                    }
                    WILL | WONT | DO | DONT => {
                        self.state = State::Cmd(b);
                    }
                    SB => {
                        self.sub_buf.clear();
                        self.state = State::SubNeg;
                    }
                    _ => {
                        self.state = State::Data;
                    }
                },
                State::Cmd(cmd) => {
                    match (cmd, b) {
                        (DO, OPT_NAWS) => {
                            replies.push(vec![IAC, WILL, OPT_NAWS]);
                            replies.push(encode_naws(self.cols, self.rows));
                        }
                        (DO, OPT_TTYPE) => {
                            replies.push(vec![IAC, WILL, OPT_TTYPE]);
                        }
                        (DO, OPT_SGA) => {
                            replies.push(vec![IAC, WILL, OPT_SGA]);
                        }
                        (DO, opt) => {
                            replies.push(vec![IAC, WONT, opt]);
                        }
                        (WILL, OPT_ECHO) | (WILL, OPT_SGA) => {
                            replies.push(vec![IAC, DO, b]);
                        }
                        (WILL, opt) => {
                            replies.push(vec![IAC, DONT, opt]);
                        }
                        _ => {}
                    }
                    self.state = State::Data;
                }
                State::SubNeg => {
                    if b == IAC {
                        self.state = State::SubNegIac;
                    } else if self.sub_buf.len() < 1024 {
                        self.sub_buf.push(b);
                    }
                }
                State::SubNegIac => {
                    if b == SE {
                        // TTYPE SEND (24, 1) -> TTYPE IS (24, 0, term...)
                        if self.sub_buf.as_slice() == [OPT_TTYPE, 1] {
                            let mut pkt = vec![IAC, SB, OPT_TTYPE, 0];
                            pkt.extend_from_slice(self.term_type.as_bytes());
                            pkt.extend_from_slice(&[IAC, SE]);
                            replies.push(pkt);
                        }
                        self.sub_buf.clear();
                        self.state = State::Data;
                    } else if b == IAC {
                        self.sub_buf.push(IAC);
                        self.state = State::SubNeg;
                    } else {
                        self.sub_buf.clear();
                        self.state = State::Data;
                    }
                }
            }
        }
        (display, replies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn telnet_iac_naws_ttype_and_data_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(&[IAC, DO, OPT_NAWS, IAC, DO, OPT_TTYPE])
                .await
                .unwrap();

            let mut buf = [0u8; 256];
            let mut received = Vec::new();
            while received.len() < 15 {
                let n = sock.read(&mut buf).await.unwrap();
                received.extend_from_slice(&buf[..n]);
            }
            assert!(received.windows(3).any(|w| w == [IAC, WILL, OPT_NAWS]));
            assert!(received.windows(3).any(|w| w == [IAC, WILL, OPT_TTYPE]));

            // Ask for TTYPE
            sock.write_all(&[IAC, SB, OPT_TTYPE, 1, IAC, SE, b'H', b'i'])
                .await
                .unwrap();

            let mut buf2 = [0u8; 256];
            let n = sock.read(&mut buf2).await.unwrap();
            assert!(buf2[..n].windows(14).any(|w| w == b"xterm-256color"));
        });

        let opts = TelnetOptions {
            port: addr.port(),
            term_type: "xterm-256color".into(),
        };
        let mut session = TelnetSession::connect("127.0.0.1", &opts, 120, 40)
            .await
            .unwrap();
        let out = session.rx_output.recv().await.unwrap();
        assert_eq!(out, b"Hi");
        session.resize(132, 50);
        server_task.await.unwrap();
        session.close();
    }
}

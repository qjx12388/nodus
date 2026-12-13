use base64::{engine::general_purpose::STANDARD, Engine};
use nodus_core::ProxyConfig;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;

use crate::error::{Result, SshError};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

struct ProcessStream {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
}

impl Drop for ProcessStream {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl AsyncRead for ProcessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProcessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

pub async fn connect_via_proxy(
    target_host: &str,
    target_port: u16,
    proxy: &ProxyConfig,
    timeout_secs: u16,
) -> Result<BoxedStream> {
    let dur = Duration::from_secs(timeout_secs.max(1) as u64);
    tokio::time::timeout(dur, connect_inner(target_host, target_port, proxy))
        .await
        .map_err(|_| SshError::Timeout(dur.as_secs()))?
}

async fn connect_inner(
    target_host: &str,
    target_port: u16,
    proxy: &ProxyConfig,
) -> Result<BoxedStream> {
    match proxy {
        ProxyConfig::None => {
            let stream = TcpStream::connect((target_host, target_port)).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream))
        }
        ProxyConfig::HttpConnect {
            host,
            port,
            username,
            password,
        } => {
            let mut stream = TcpStream::connect((host.as_str(), *port)).await?;
            let mut req = format!(
                "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
            );
            if let Some(u) = username {
                let creds = format!("{u}:{}", password.as_deref().unwrap_or(""));
                req.push_str(&format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    STANDARD.encode(creds.as_bytes())
                ));
            }
            req.push_str("\r\n");
            stream.write_all(req.as_bytes()).await?;

            let mut reader = BufReader::new(&mut stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).await?;
            if !status_line.contains(" 200") {
                return Err(SshError::ProxyFailed(format!(
                    "HTTP CONNECT failed: {}",
                    status_line.trim()
                )));
            }
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).await?;
                if header.trim().is_empty() {
                    break;
                }
            }
            drop(reader);
            Ok(Box::new(stream))
        }
        ProxyConfig::Socks4 { host, port } => {
            let mut stream = TcpStream::connect((host.as_str(), *port)).await?;
            let mut pkt = vec![0x04, 0x01];
            pkt.extend_from_slice(&target_port.to_be_bytes());
            if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
                pkt.extend_from_slice(&ip.octets());
                pkt.push(0x00); // user id terminator
            } else {
                // SOCKS4a domain resolution
                pkt.extend_from_slice(&[0, 0, 0, 1]);
                pkt.push(0x00);
                pkt.extend_from_slice(target_host.as_bytes());
                pkt.push(0x00);
            }
            stream.write_all(&pkt).await?;
            let mut resp = [0u8; 8];
            stream.read_exact(&mut resp).await?;
            if resp[1] != 0x5A {
                return Err(SshError::ProxyFailed(format!(
                    "SOCKS4 request rejected (code 0x{:02x})",
                    resp[1]
                )));
            }
            Ok(Box::new(stream))
        }
        ProxyConfig::Socks5 {
            host,
            port,
            username,
            password,
        } => {
            let mut stream = TcpStream::connect((host.as_str(), *port)).await?;
            if username.is_some() {
                stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            } else {
                stream.write_all(&[0x05, 0x01, 0x00]).await?;
            }
            let mut method_resp = [0u8; 2];
            stream.read_exact(&mut method_resp).await?;
            if method_resp[0] != 0x05 {
                return Err(SshError::ProxyFailed("invalid SOCKS5 greeting".into()));
            }
            if method_resp[1] == 0x02 {
                let u = username.as_deref().unwrap_or("");
                let p = password.as_deref().unwrap_or("");
                let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
                auth_req.push(0x01);
                auth_req.push(u.len() as u8);
                auth_req.extend_from_slice(u.as_bytes());
                auth_req.push(p.len() as u8);
                auth_req.extend_from_slice(p.as_bytes());
                stream.write_all(&auth_req).await?;
                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(SshError::ProxyFailed("SOCKS5 authentication rejected".into()));
                }
            } else if method_resp[1] != 0x00 {
                return Err(SshError::ProxyFailed("SOCKS5 no acceptable auth method".into()));
            }

            let mut req = vec![0x05, 0x01, 0x00];
            if let Ok(ip) = target_host.parse::<std::net::IpAddr>() {
                match ip {
                    std::net::IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    std::net::IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let bytes = target_host.as_bytes();
                req.push(0x03);
                req.push(bytes.len().min(255) as u8);
                req.extend_from_slice(&bytes[..bytes.len().min(255)]);
            }
            req.extend_from_slice(&target_port.to_be_bytes());
            stream.write_all(&req).await?;

            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await?;
            if head[1] != 0x00 {
                return Err(SshError::ProxyFailed(format!(
                    "SOCKS5 connect failed (rep=0x{:02x})",
                    head[1]
                )));
            }
            match head[3] {
                0x01 => {
                    let mut rest = [0u8; 6];
                    stream.read_exact(&mut rest).await?;
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).await?;
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    stream.read_exact(&mut rest).await?;
                }
                0x04 => {
                    let mut rest = [0u8; 18];
                    stream.read_exact(&mut rest).await?;
                }
                _ => {}
            }
            Ok(Box::new(stream))
        }
        ProxyConfig::ProxyCommand { command } => {
            let expanded = command
                .replace("%h", target_host)
                .replace("%p", &target_port.to_string());
            let mut cmd = if cfg!(windows) {
                let mut c = tokio::process::Command::new("cmd");
                c.args(["/C", &expanded]);
                c
            } else {
                let mut c = tokio::process::Command::new("/bin/sh");
                c.args(["-c", &expanded]);
                c
            };
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            let mut child = cmd.spawn()?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| SshError::ProxyFailed("missing ProxyCommand stdin".into()))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| SshError::ProxyFailed("missing ProxyCommand stdout".into()))?;
            Ok(Box::new(ProcessStream {
                child,
                stdin,
                stdout,
            }))
        }
    }
}

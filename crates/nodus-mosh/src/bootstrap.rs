use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use nodus_core::MoshOptions;
use nodus_ssh::SshConnection;
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{MoshError, Result};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MoshConnectInfo {
    #[zeroize(skip)]
    pub host: String,
    #[zeroize(skip)]
    pub udp_port: u16,
    pub key: [u8; 16],
}

impl std::fmt::Debug for MoshConnectInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoshConnectInfo")
            .field("host", &self.host)
            .field("udp_port", &self.udp_port)
            .finish()
    }
}

pub fn parse_mosh_connect_output(host: &str, output: &str) -> Result<MoshConnectInfo> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("MOSH CONNECT ") {
            let mut parts = rest.split_whitespace();
            let port_str = parts
                .next()
                .ok_or_else(|| MoshError::BootstrapParse(trimmed.into()))?;
            let key_b64 = parts
                .next()
                .ok_or_else(|| MoshError::BootstrapParse(trimmed.into()))?;
            let udp_port: u16 = port_str
                .parse()
                .map_err(|_| MoshError::BootstrapParse(trimmed.into()))?;
            let clean_b64 = key_b64.trim_end_matches('=');
            let raw_key = STANDARD_NO_PAD
                .decode(clean_b64)
                .map_err(|_| MoshError::InvalidKeyOrNonce)?;
            let key: [u8; 16] = raw_key.try_into().map_err(|_| MoshError::InvalidKeyOrNonce)?;
            return Ok(MoshConnectInfo {
                host: host.to_string(),
                udp_port,
                key,
            });
        }
    }
    Err(MoshError::BootstrapParse(output.trim().to_string()))
}

pub async fn bootstrap_mosh(conn: &SshConnection, opts: &MoshOptions) -> Result<MoshConnectInfo> {
    let mut cmd = format!("{} new -s -c 256 -l LANG=en_US.UTF-8", opts.server_path);
    if let Some(range) = &opts.udp_port_range
        && !range.trim().is_empty()
    {
        cmd.push_str(&format!(" -p {}", range.trim()));
    }
    let out = conn.exec_command(&cmd, &BTreeMap::new()).await?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    parse_mosh_connect_output(&conn.target.host.address, &combined)
}

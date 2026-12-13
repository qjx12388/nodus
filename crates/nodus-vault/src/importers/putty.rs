use nodus_core::{
    compute_sha256_fingerprint, HlcTimestamp, Host, Identity, KeyAlgorithm, ProtocolKind,
    SshKeyRecord,
};
use ssh_key::{encoding::Encode, Algorithm, LineEnding, PrivateKey};
use uuid::Uuid;

use crate::error::Result;

fn map_algorithm(alg: &Algorithm) -> KeyAlgorithm {
    match alg {
        Algorithm::Ed25519 => KeyAlgorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        } => KeyAlgorithm::EcdsaP256,
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP384,
        } => KeyAlgorithm::EcdsaP384,
        Algorithm::Rsa { .. } => KeyAlgorithm::Rsa,
        Algorithm::SkEd25519 => KeyAlgorithm::Fido2SkEd25519,
        Algorithm::SkEcdsaSha2NistP256 => KeyAlgorithm::Fido2SkEcdsa,
        _ => KeyAlgorithm::Ed25519,
    }
}

/// Import a PuTTY `.ppk` (v2 or v3) private key into Nodus's OpenSSH-normalized `SshKeyRecord`.
pub fn import_ppk_key(
    ppk_content: &str,
    passphrase: Option<String>,
    label: impl Into<String>,
    vault_id: Uuid,
    hlc: HlcTimestamp,
) -> Result<SshKeyRecord> {
    let private = PrivateKey::from_ppk(ppk_content, passphrase)?;
    let public_openssh = private.public_key().to_openssh()?;
    let pem = private.to_openssh(LineEnding::LF)?;

    let mut wire = Vec::new();
    let _ = private.public_key().key_data().encode(&mut wire);
    let fp = compute_sha256_fingerprint(&wire);

    Ok(SshKeyRecord {
        id: Uuid::now_v7(),
        vault_id,
        label: label.into(),
        algorithm: map_algorithm(&private.algorithm()),
        public_key_openssh: public_openssh,
        private_key_openssh: Some(pem.to_string()),
        passphrase: None,
        certificate_openssh: None,
        fido2_application: None,
        fingerprint_sha256: fp,
        tags: vec!["ppk".into()],
        updated_hlc: hlc,
        deleted: false,
    })
}

/// Import PuTTY session key/value blocks (`HostName=`, `PortNumber=`, `UserName=`, `ProtocolName=`).
pub fn import_putty_session_str(
    session_name: &str,
    ini_content: &str,
    vault_id: Uuid,
    hlc: HlcTimestamp,
) -> Result<(Host, Option<Identity>)> {
    let mut hostname = String::new();
    let mut port: u16 = 22;
    let mut username = None;
    let mut protocol = ProtocolKind::Ssh;
    let mut serial_line = None;
    let mut serial_speed = None;

    for line in ini_content.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().trim_matches('"');
        let val = v.trim().trim_matches('"');
        match key {
            "HostName" => hostname = val.to_string(),
            "PortNumber" => {
                if let Ok(p) = val.parse::<u16>() {
                    port = p;
                }
            }
            "UserName" if !val.is_empty() => username = Some(val.to_string()),
            "ProtocolName" => {
                protocol = match val.to_ascii_lowercase().as_str() {
                    "telnet" => ProtocolKind::Telnet,
                    "serial" => ProtocolKind::Serial,
                    _ => ProtocolKind::Ssh,
                };
            }
            "SerialLine" => serial_line = Some(val.to_string()),
            "SerialSpeed" => serial_speed = val.parse::<u32>().ok(),
            _ => {}
        }
    }

    let mut ident = None;
    let mut identity_id = None;
    if let Some(u) = &username {
        let i = Identity {
            id: Uuid::now_v7(),
            vault_id,
            label: format!("{u}@{session_name}"),
            username: u.clone(),
            password: None,
            key_id: None,
            tags: vec!["putty".into()],
            updated_hlc: hlc.clone(),
            deleted: false,
        };
        identity_id = Some(i.id);
        ident = Some(i);
    }

    let mut host = Host::new_ssh(vault_id, session_name, hostname, hlc);
    host.protocol = protocol;
    host.username_override = username;
    host.identity_id = identity_id;
    host.ssh.port = Some(port);
    host.telnet.port = port;
    if let Some(line) = serial_line {
        host.serial.port_path = line;
    }
    if let Some(baud) = serial_speed {
        host.serial.baud_rate = baud;
    }
    host.tags.push("putty".into());

    Ok((host, ident))
}

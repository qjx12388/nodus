use chrono::Utc;
use nodus_core::{compute_sha256_fingerprint, openssh_randomart, HlcTimestamp, KnownHost};
use ssh_key::known_hosts::{HostPatterns, KnownHosts, Marker};
use ssh_key::public::PublicKey;
use uuid::Uuid;

use crate::error::Result;

fn encode_public_key_wire(pk: &PublicKey) -> Vec<u8> {
    use ssh_key::encoding::Encode;
    let mut buf = Vec::new();
    let _ = pk.key_data().encode(&mut buf);
    buf
}

pub fn import_known_hosts_str(
    content: &str,
    vault_id: Uuid,
    hlc: HlcTimestamp,
) -> Result<(Vec<KnownHost>, Vec<String>)> {
    let mut records = Vec::new();
    let mut warnings = Vec::new();
    let now = Utc::now();

    for entry_res in KnownHosts::new(content) {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!("Skipped malformed known_hosts line: {e}"));
                continue;
            }
        };

        let is_ca = matches!(entry.marker(), Some(Marker::CertAuthority));
        let revoked = matches!(entry.marker(), Some(Marker::Revoked));
        let pk = entry.public_key();
        let key_type = pk.algorithm().as_str().to_string();
        let opens_sh = pk.to_openssh()?;
        let pub_b64 = opens_sh
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let wire = encode_public_key_wire(pk);
        let fp = compute_sha256_fingerprint(&wire);

        let patterns: Vec<String> = match entry.host_patterns() {
            HostPatterns::Patterns(list) => list.clone(),
            HostPatterns::HashedName { salt, hash } => {
                use base64::{engine::general_purpose::STANDARD, Engine};
                vec![format!("|1|{}|{}", STANDARD.encode(salt), STANDARD.encode(hash))]
            }
        };

        for raw_pat in patterns {
            let (host_pattern, port) = parse_host_pattern_and_port(&raw_pat);
            let art = openssh_randomart(&wire, &host_pattern);
            records.push(KnownHost {
                id: Uuid::now_v7(),
                vault_id,
                host_pattern,
                port,
                key_type: key_type.clone(),
                public_key_base64: pub_b64.clone(),
                fingerprint_sha256: fp.clone(),
                randomart: art,
                is_cert_authority: is_ca,
                revoked,
                first_seen: now,
                last_seen: now,
                updated_hlc: hlc.clone(),
                deleted: false,
            });
        }
    }
    Ok((records, warnings))
}

fn parse_host_pattern_and_port(pat: &str) -> (String, u16) {
    if let Some(rest) = pat.strip_prefix('[')
        && let Some((host, port_part)) = rest.split_once("]:")
        && let Ok(port) = port_part.parse::<u16>()
    {
        return (host.to_string(), port);
    }
    (pat.to_string(), 22)
}

pub fn export_known_hosts(records: &[KnownHost]) -> String {
    let mut out = String::new();
    for kh in records.iter().filter(|k| !k.deleted) {
        if kh.is_cert_authority {
            out.push_str("@cert-authority ");
        } else if kh.revoked {
            out.push_str("@revoked ");
        }
        if kh.port == 22 {
            out.push_str(&kh.host_pattern);
        } else {
            out.push_str(&format!("[{}]:{}", kh.host_pattern, kh.port));
        }
        out.push_str(&format!(" {} {}\n", kh.key_type, kh.public_key_base64));
    }
    out
}

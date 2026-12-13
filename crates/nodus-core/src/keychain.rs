use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hlc::HlcTimestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    Rsa,
    MlDsa44,
    MlDsa87,
    Fido2SkEd25519,
    Fido2SkEcdsa,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SshKeyRecord {
    #[zeroize(skip)]
    pub id: Uuid,
    #[zeroize(skip)]
    pub vault_id: Uuid,
    #[zeroize(skip)]
    pub label: String,
    #[zeroize(skip)]
    pub algorithm: KeyAlgorithm,
    #[zeroize(skip)]
    pub public_key_openssh: String,
    pub private_key_openssh: Option<String>,
    pub passphrase: Option<String>,
    #[zeroize(skip)]
    pub certificate_openssh: Option<String>,
    #[zeroize(skip)]
    pub fido2_application: Option<String>,
    #[zeroize(skip)]
    pub fingerprint_sha256: String,
    #[zeroize(skip)]
    pub tags: Vec<String>,
    #[zeroize(skip)]
    pub updated_hlc: HlcTimestamp,
    #[zeroize(skip)]
    pub deleted: bool,
}

impl std::fmt::Debug for SshKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyRecord")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("algorithm", &self.algorithm)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("has_private_key", &self.private_key_openssh.is_some())
            .field("has_certificate", &self.certificate_openssh.is_some())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    #[zeroize(skip)]
    pub id: Uuid,
    #[zeroize(skip)]
    pub vault_id: Uuid,
    #[zeroize(skip)]
    pub label: String,
    #[zeroize(skip)]
    pub username: String,
    pub password: Option<String>,
    #[zeroize(skip)]
    pub key_id: Option<Uuid>,
    #[zeroize(skip)]
    pub tags: Vec<String>,
    #[zeroize(skip)]
    pub updated_hlc: HlcTimestamp,
    #[zeroize(skip)]
    pub deleted: bool,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("key_id", &self.key_id)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub host_pattern: String,
    pub port: u16,
    pub key_type: String,
    pub public_key_base64: String,
    pub fingerprint_sha256: String,
    pub randomart: String,
    pub is_cert_authority: bool,
    pub revoked: bool,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

/// Compute standard OpenSSH `SHA256:<base64-no-pad>` fingerprint from raw public key wire bytes.
pub fn compute_sha256_fingerprint(public_key_wire_bytes: &[u8]) -> String {
    let digest = Sha256::digest(public_key_wire_bytes);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// Generate a Drunken Bishop OpenSSH ASCII randomart box for visual fingerprint verification.
pub fn openssh_randomart(public_key_wire_bytes: &[u8], title: &str) -> String {
    const WIDTH: usize = 17;
    const HEIGHT: usize = 9;
    const CHARS: &[u8] = b" .o+=*BOX@%&#/^SE";

    let digest = Sha256::digest(public_key_wire_bytes);
    let mut field = [[0u8; WIDTH]; HEIGHT];
    let mut x: isize = 8;
    let mut y: isize = 4;

    for byte in digest.iter() {
        let mut b = *byte;
        for _ in 0..4 {
            let dx = if (b & 1) != 0 { 1 } else { -1 };
            let dy = if (b & 2) != 0 { 1 } else { -1 };
            x = (x + dx).clamp(0, (WIDTH - 1) as isize);
            y = (y + dy).clamp(0, (HEIGHT - 1) as isize);
            let ux = x as usize;
            let uy = y as usize;
            if field[uy][ux] < (CHARS.len() - 3) as u8 {
                field[uy][ux] += 1;
            }
            b >>= 2;
        }
    }
    field[4][8] = 15; // 'S'
    field[y as usize][x as usize] = 16; // 'E'

    let header = if title.len() > WIDTH - 2 {
        format!("+[{:.15}]+", title)
    } else {
        let pad_total = WIDTH - title.len() - 2;
        let left = pad_total / 2;
        let right = pad_total - left;
        format!("+{0}[{title}]{1}+", "-".repeat(left), "-".repeat(right))
    };

    let mut out = String::new();
    out.push_str(&header);
    out.push('\n');
    for row in &field {
        out.push('|');
        for &cell in row {
            out.push(CHARS[cell as usize] as char);
        }
        out.push_str("|\n");
    }
    out.push_str("+----[SHA256]-----+");
    out
}

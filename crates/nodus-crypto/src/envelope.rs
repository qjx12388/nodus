use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};
use crate::kdf::{random_bytes, MasterKek};

pub const ENVELOPE_VERSION: u8 = 1;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey(pub [u8; 32]);

impl VaultKey {
    pub fn random() -> Result<Self> {
        Ok(Self(random_bytes::<32>()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u8,
    pub vault_id: Uuid,
    pub key_epoch: u32,
    pub entity_id: Uuid,
    pub entity_type: String,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

fn build_envelope_aad(
    version: u8,
    vault_id: Uuid,
    key_epoch: u32,
    entity_id: Uuid,
    entity_type: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + entity_type.len());
    aad.extend_from_slice(b"nodus:env:v1:");
    aad.push(version);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad.extend_from_slice(entity_id.as_bytes());
    aad.extend_from_slice(entity_type.as_bytes());
    aad
}

pub fn seal_envelope(
    vault_key: &VaultKey,
    vault_id: Uuid,
    key_epoch: u32,
    entity_id: Uuid,
    entity_type: &str,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope> {
    let nonce = random_bytes::<24>()?;
    let aad = build_envelope_aad(ENVELOPE_VERSION, vault_id, key_epoch, entity_id, entity_type);
    let cipher = XChaCha20Poly1305::new(vault_key.as_bytes().into());
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    Ok(EncryptedEnvelope {
        version: ENVELOPE_VERSION,
        vault_id,
        key_epoch,
        entity_id,
        entity_type: entity_type.to_string(),
        nonce,
        ciphertext,
    })
}

pub fn open_envelope(vault_key: &VaultKey, envelope: &EncryptedEnvelope) -> Result<Vec<u8>> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(CryptoError::DecryptFailed);
    }
    let aad = build_envelope_aad(
        envelope.version,
        envelope.vault_id,
        envelope.key_epoch,
        envelope.entity_id,
        &envelope.entity_type,
    );
    let cipher = XChaCha20Poly1305::new(vault_key.as_bytes().into());
    let xnonce = XNonce::from(envelope.nonce);
    cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedSecretBlob {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

pub fn wrap_with_kek(kek: &MasterKek, context_aad: &[u8], plaintext: &[u8]) -> Result<WrappedSecretBlob> {
    let nonce = random_bytes::<24>()?;
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad: context_aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok(WrappedSecretBlob { nonce, ciphertext })
}

pub fn unwrap_with_kek(
    kek: &MasterKek,
    context_aad: &[u8],
    blob: &WrappedSecretBlob,
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let xnonce = XNonce::from(blob.nonce);
    cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: &blob.ciphertext,
                aad: context_aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

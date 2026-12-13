use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use nodus_core::VaultRole;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::{unwrap_with_kek, wrap_with_kek, VaultKey, WrappedSecretBlob};
use crate::error::{CryptoError, Result};
use crate::kdf::{random_bytes, MasterKek};

#[derive(Clone)]
pub struct UserIdentityKeys {
    pub x25519_secret: StaticSecret,
    pub x25519_public: PublicKey,
    pub ed25519_signing: SigningKey,
    pub ed25519_verifying: VerifyingKey,
}

impl std::fmt::Debug for UserIdentityKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserIdentityKeys")
            .field("x25519_public", &hex::encode(self.x25519_public.as_bytes()))
            .field(
                "ed25519_verifying",
                &hex::encode(self.ed25519_verifying.as_bytes()),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct RawIdentitySecrets {
    x25519_secret: [u8; 32],
    ed25519_secret: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedIdentityBundle {
    pub user_id: Uuid,
    pub x25519_public: [u8; 32],
    pub ed25519_public: [u8; 32],
    pub wrapped_secrets: WrappedSecretBlob,
}

impl UserIdentityKeys {
    pub fn generate() -> Result<Self> {
        let x25519_bytes = random_bytes::<32>()?;
        let ed25519_bytes = random_bytes::<32>()?;
        let x25519_secret = StaticSecret::from(x25519_bytes);
        let x25519_public = PublicKey::from(&x25519_secret);
        let ed25519_signing = SigningKey::from_bytes(&ed25519_bytes);
        let ed25519_verifying = ed25519_signing.verifying_key();
        Ok(Self {
            x25519_secret,
            x25519_public,
            ed25519_signing,
            ed25519_verifying,
        })
    }

    pub fn encrypt_bundle(&self, user_id: Uuid, kek: &MasterKek) -> Result<EncryptedIdentityBundle> {
        let raw = RawIdentitySecrets {
            x25519_secret: self.x25519_secret.to_bytes(),
            ed25519_secret: self.ed25519_signing.to_bytes(),
        };
        let mut json = serde_json::to_vec(&raw)?;
        let aad = identity_aad(user_id);
        let wrapped_secrets = wrap_with_kek(kek, &aad, &json);
        json.zeroize();
        Ok(EncryptedIdentityBundle {
            user_id,
            x25519_public: self.x25519_public.to_bytes(),
            ed25519_public: self.ed25519_verifying.to_bytes(),
            wrapped_secrets: wrapped_secrets?,
        })
    }

    pub fn decrypt_bundle(bundle: &EncryptedIdentityBundle, kek: &MasterKek) -> Result<Self> {
        let aad = identity_aad(bundle.user_id);
        let mut json = unwrap_with_kek(kek, &aad, &bundle.wrapped_secrets)?;
        let raw: RawIdentitySecrets = serde_json::from_slice(&json)?;
        json.zeroize();

        let x25519_secret = StaticSecret::from(raw.x25519_secret);
        let x25519_public = PublicKey::from(&x25519_secret);
        let ed25519_signing = SigningKey::from_bytes(&raw.ed25519_secret);
        let ed25519_verifying = ed25519_signing.verifying_key();

        if x25519_public.to_bytes() != bundle.x25519_public
            || ed25519_verifying.to_bytes() != bundle.ed25519_public
        {
            return Err(CryptoError::InvalidKey(
                "bundle public keys do not match decrypted private keys".into(),
            ));
        }

        Ok(Self {
            x25519_secret,
            x25519_public,
            ed25519_signing,
            ed25519_verifying,
        })
    }
}

fn identity_aad(user_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(b"nodus:identity:v1:");
    aad.extend_from_slice(user_id.as_bytes());
    aad
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyGrant {
    pub vault_id: Uuid,
    pub key_epoch: u32,
    pub recipient_user_id: Uuid,
    pub grantor_user_id: Uuid,
    pub grantor_ed25519_pub: [u8; 32],
    pub role: VaultRole,
    pub ephemeral_x25519_pub: [u8; 32],
    pub nonce: [u8; 24],
    pub wrapped_vault_key: Vec<u8>,
    pub signature: Vec<u8>,
}

fn grant_aad(vault_id: Uuid, key_epoch: u32, recipient_user_id: Uuid, role: VaultRole) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(b"nodus:grant:v1:");
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad.extend_from_slice(recipient_user_id.as_bytes());
    aad.extend_from_slice(role.as_str().as_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn grant_sign_transcript(
    vault_id: Uuid,
    key_epoch: u32,
    recipient_user_id: Uuid,
    grantor_user_id: Uuid,
    role: VaultRole,
    ephemeral_x25519_pub: &[u8; 32],
    nonce: &[u8; 24],
    wrapped_vault_key: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + wrapped_vault_key.len());
    msg.extend_from_slice(b"nodus:grant-sig:v1:");
    msg.extend_from_slice(vault_id.as_bytes());
    msg.extend_from_slice(&key_epoch.to_le_bytes());
    msg.extend_from_slice(recipient_user_id.as_bytes());
    msg.extend_from_slice(grantor_user_id.as_bytes());
    msg.extend_from_slice(role.as_str().as_bytes());
    msg.extend_from_slice(ephemeral_x25519_pub);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&(wrapped_vault_key.len() as u32).to_le_bytes());
    msg.extend_from_slice(wrapped_vault_key);
    msg
}

fn derive_grant_wrap_key(
    shared_secret: &[u8; 32],
    vault_id: Uuid,
    key_epoch: u32,
) -> Result<[u8; 32]> {
    let mut salt = Vec::with_capacity(20);
    salt.extend_from_slice(vault_id.as_bytes());
    salt.extend_from_slice(&key_epoch.to_le_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut wrap_key = [0u8; 32];
    hk.expand(b"nodus-vault-key-wrap-v1", &mut wrap_key)
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok(wrap_key)
}

/// Wrap `vault_key` for `recipient_x25519_pub` and sign the grant with `grantor_keys.ed25519_signing`.
#[allow(clippy::too_many_arguments)]
pub fn create_vault_key_grant(
    vault_id: Uuid,
    key_epoch: u32,
    vault_key: &VaultKey,
    recipient_user_id: Uuid,
    recipient_x25519_pub: &[u8; 32],
    role: VaultRole,
    grantor_user_id: Uuid,
    grantor_keys: &UserIdentityKeys,
) -> Result<VaultKeyGrant> {
    let eph_secret = EphemeralSecret::random();
    let eph_pub = PublicKey::from(&eph_secret);
    let recipient_pub = PublicKey::from(*recipient_x25519_pub);
    let shared = eph_secret.diffie_hellman(&recipient_pub);
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryExchange);
    }

    let mut wrap_key = derive_grant_wrap_key(shared.as_bytes(), vault_id, key_epoch)?;
    let nonce = random_bytes::<24>()?;
    let aad = grant_aad(vault_id, key_epoch, recipient_user_id, role);
    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    wrap_key.zeroize();
    let xnonce = XNonce::from(nonce);
    let wrapped_vault_key = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: vault_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let eph_pub_bytes = eph_pub.to_bytes();
    let transcript = grant_sign_transcript(
        vault_id,
        key_epoch,
        recipient_user_id,
        grantor_user_id,
        role,
        &eph_pub_bytes,
        &nonce,
        &wrapped_vault_key,
    );
    let sig: Signature = grantor_keys.ed25519_signing.sign(&transcript);

    Ok(VaultKeyGrant {
        vault_id,
        key_epoch,
        recipient_user_id,
        grantor_user_id,
        grantor_ed25519_pub: grantor_keys.ed25519_verifying.to_bytes(),
        role,
        ephemeral_x25519_pub: eph_pub_bytes,
        nonce,
        wrapped_vault_key,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verify Ed25519 signature against `trusted_grantor_ed25519_pub` and unwrap `VaultKey`.
pub fn verify_and_unwrap_grant(
    grant: &VaultKeyGrant,
    trusted_grantor_ed25519_pub: &[u8; 32],
    recipient_user_id: Uuid,
    recipient_keys: &UserIdentityKeys,
) -> Result<VaultKey> {
    if grant.recipient_user_id != recipient_user_id {
        return Err(CryptoError::RecipientMismatch);
    }
    if &grant.grantor_ed25519_pub != trusted_grantor_ed25519_pub {
        return Err(CryptoError::InvalidSignature);
    }
    let verifying = VerifyingKey::from_bytes(trusted_grantor_ed25519_pub)
        .map_err(|_| CryptoError::InvalidKey("invalid grantor ed25519 key".into()))?;
    let sig = Signature::from_slice(&grant.signature).map_err(|_| CryptoError::InvalidSignature)?;

    let transcript = grant_sign_transcript(
        grant.vault_id,
        grant.key_epoch,
        grant.recipient_user_id,
        grant.grantor_user_id,
        grant.role,
        &grant.ephemeral_x25519_pub,
        &grant.nonce,
        &grant.wrapped_vault_key,
    );
    verifying
        .verify(&transcript, &sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    let eph_pub = PublicKey::from(grant.ephemeral_x25519_pub);
    let shared = recipient_keys.x25519_secret.diffie_hellman(&eph_pub);
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryExchange);
    }

    let mut wrap_key = derive_grant_wrap_key(shared.as_bytes(), grant.vault_id, grant.key_epoch)?;
    let aad = grant_aad(
        grant.vault_id,
        grant.key_epoch,
        grant.recipient_user_id,
        grant.role,
    );
    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    wrap_key.zeroize();
    let xnonce = XNonce::from(grant.nonce);
    let mut raw = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: &grant.wrapped_vault_key,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)?;

    if raw.len() != 32 {
        raw.zeroize();
        return Err(CryptoError::DecryptFailed);
    }
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&raw);
    raw.zeroize();
    Ok(VaultKey::from_bytes(key_bytes))
}

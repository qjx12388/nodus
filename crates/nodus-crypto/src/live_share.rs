use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};
use crate::kdf::random_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareDirection {
    HostToGuest = 1,
    GuestToHost = 2,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LiveShareCipher {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    #[zeroize(skip)]
    tx_dir: u8,
    #[zeroize(skip)]
    rx_dir: u8,
    tx_seq: u64,
    rx_seq_min: u64,
}

impl LiveShareCipher {
    pub fn generate_ephemeral() -> Result<(EphemeralSecret, [u8; 32])> {
        let secret = EphemeralSecret::random();
        let pub_bytes = PublicKey::from(&secret).to_bytes();
        Ok((secret, pub_bytes))
    }

    pub fn from_handshake(
        local_secret: EphemeralSecret,
        peer_public: &[u8; 32],
        session_id: &[u8],
        is_host: bool,
    ) -> Result<Self> {
        let peer = PublicKey::from(*peer_public);
        let shared = local_secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributoryExchange);
        }
        let hk = Hkdf::<Sha256>::new(Some(session_id), shared.as_bytes());
        let mut h2g = [0u8; 32];
        let mut g2h = [0u8; 32];
        hk.expand(b"nodus-share-h2g-v1", &mut h2g)
            .map_err(|_| CryptoError::EncryptFailed)?;
        hk.expand(b"nodus-share-g2h-v1", &mut g2h)
            .map_err(|_| CryptoError::EncryptFailed)?;

        if is_host {
            Ok(Self {
                tx_key: h2g,
                rx_key: g2h,
                tx_dir: ShareDirection::HostToGuest as u8,
                rx_dir: ShareDirection::GuestToHost as u8,
                tx_seq: 0,
                rx_seq_min: 0,
            })
        } else {
            Ok(Self {
                tx_key: g2h,
                rx_key: h2g,
                tx_dir: ShareDirection::GuestToHost as u8,
                rx_dir: ShareDirection::HostToGuest as u8,
                tx_seq: 0,
                rx_seq_min: 0,
            })
        }
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or(CryptoError::EncryptFailed)?;

        let mut nonce = [0u8; 24];
        nonce[0] = self.tx_dir;
        nonce[1..9].copy_from_slice(&seq.to_le_bytes());
        let tail = random_bytes::<15>()?;
        nonce[9..24].copy_from_slice(&tail);

        let cipher = XChaCha20Poly1305::new((&self.tx_key).into());
        let xnonce = XNonce::from(nonce);
        let ct = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: plaintext,
                    aad: &nonce[..9],
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;

        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 24 + 16 {
            return Err(CryptoError::DecryptFailed);
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&frame[..24]);
        if nonce[0] != self.rx_dir {
            return Err(CryptoError::DecryptFailed);
        }
        let seq = u64::from_le_bytes(nonce[1..9].try_into().map_err(|_| CryptoError::DecryptFailed)?);
        if seq < self.rx_seq_min {
            return Err(CryptoError::DecryptFailed);
        }

        let cipher = XChaCha20Poly1305::new((&self.rx_key).into());
        let xnonce = XNonce::from(nonce);
        let pt = cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &frame[24..],
                    aad: &nonce[..9],
                },
            )
            .map_err(|_| CryptoError::DecryptFailed)?;
        self.rx_seq_min = seq + 1;
        Ok(pt)
    }
}

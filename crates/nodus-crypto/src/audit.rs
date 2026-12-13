use sha2::{Digest, Sha256};

use crate::error::{CryptoError, Result};

pub const GENESIS_AUDIT_HASH: [u8; 32] = [0u8; 32];

pub fn compute_audit_entry_hash(prev_hash: &[u8; 32], canonical_payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"nodus:audit:v1:");
    hasher.update(prev_hash);
    hasher.update((canonical_payload.len() as u64).to_le_bytes());
    hasher.update(canonical_payload);
    hasher.finalize().into()
}

pub fn verify_audit_chain<'a, I>(entries: I) -> Result<()>
where
    I: IntoIterator<Item = (&'a [u8; 32], &'a [u8], &'a [u8; 32])>,
{
    let mut expected_prev = GENESIS_AUDIT_HASH;
    for (idx, (prev_hash, payload, entry_hash)) in entries.into_iter().enumerate() {
        if *prev_hash != expected_prev {
            return Err(CryptoError::AuditChainBroken { index: idx });
        }
        let computed = compute_audit_entry_hash(prev_hash, payload);
        if &computed != entry_hash {
            return Err(CryptoError::AuditChainBroken { index: idx });
        }
        expected_prev = *entry_hash;
    }
    Ok(())
}

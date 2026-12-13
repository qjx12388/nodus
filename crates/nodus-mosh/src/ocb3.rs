//! Pure-Rust RFC 7253 AES-128-OCB3 authenticated encryption (128-bit tag).

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::Aes128;

use crate::error::{MoshError, Result};

const BLOCK_LEN: usize = 16;
const TAG_LEN: usize = 16;

#[inline]
fn xor_block(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// GF(2^128) doubling with polynomial x^128 + x^7 + x^2 + x + 1 (RFC 7253 §2).
#[inline]
fn double_block(b: &[u8; 16]) -> [u8; 16] {
    let top_bit = b[0] & 0x80;
    let mut out = [0u8; 16];
    for i in 0..15 {
        out[i] = (b[i] << 1) | (b[i + 1] >> 7);
    }
    out[15] = b[15] << 1;
    if top_bit != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn encrypt_block(cipher: &Aes128, block: &[u8; 16]) -> [u8; 16] {
    let mut arr = Array::from(*block);
    cipher.encrypt_block(&mut arr);
    arr.into()
}

fn decrypt_block(cipher: &Aes128, block: &[u8; 16]) -> [u8; 16] {
    let mut arr = Array::from(*block);
    cipher.decrypt_block(&mut arr);
    arr.into()
}

struct OcbSchedule {
    cipher: Aes128,
    l_star: [u8; 16],
    l_dollar: [u8; 16],
    l_table: Vec<[u8; 16]>,
}

impl OcbSchedule {
    fn new(key: &[u8; 16]) -> Self {
        let cipher = Aes128::new(&Array::from(*key));
        let l_star = encrypt_block(&cipher, &[0u8; 16]);
        let l_dollar = double_block(&l_star);
        let l_0 = double_block(&l_dollar);
        let mut l_table = Vec::with_capacity(32);
        l_table.push(l_0);
        for i in 1..32 {
            l_table.push(double_block(&l_table[i - 1]));
        }
        Self {
            cipher,
            l_star,
            l_dollar,
            l_table,
        }
    }

    fn l_i(&self, i: usize) -> [u8; 16] {
        let tz = i.trailing_zeros() as usize;
        if tz < self.l_table.len() {
            self.l_table[tz]
        } else {
            let mut cur = *self.l_table.last().expect("non-empty L table");
            for _ in (self.l_table.len() - 1)..tz {
                cur = double_block(&cur);
            }
            cur
        }
    }

    /// Derive initial `Offset_0` from 1..=15 byte nonce (RFC 7253 §4.2).
    fn init_offset(&self, nonce: &[u8]) -> Result<[u8; 16]> {
        if nonce.is_empty() || nonce.len() >= 16 {
            return Err(MoshError::InvalidKeyOrNonce);
        }
        // Nonce = num2str(TAGLEN mod 128, 7) || zeros(120 - bitlen(N)) || 1 || N
        // Since TAGLEN = 128 -> TAGLEN mod 128 = 0.
        let mut nonce_padded = [0u8; 16];
        let pad_start = 16 - nonce.len();
        nonce_padded[pad_start..].copy_from_slice(nonce);
        nonce_padded[pad_start - 1] |= 0x01;

        let bottom = (nonce_padded[15] & 0x3f) as usize;
        nonce_padded[15] &= 0xc0;

        let ktop = encrypt_block(&self.cipher, &nonce_padded);
        let mut stretch = [0u8; 24];
        stretch[..16].copy_from_slice(&ktop);
        for i in 0..8 {
            stretch[16 + i] = ktop[i] ^ ktop[i + 1];
        }

        let byte_shift = bottom / 8;
        let bit_shift = bottom % 8;
        let mut offset = [0u8; 16];
        for i in 0..16 {
            let b0 = stretch[byte_shift + i];
            let b1 = stretch[byte_shift + i + 1];
            offset[i] = if bit_shift == 0 {
                b0
            } else {
                (b0 << bit_shift) | (b1 >> (8 - bit_shift))
            };
        }
        Ok(offset)
    }

    /// RFC 7253 §4.1 HASH(K, A).
    fn hash(&self, aad: &[u8]) -> [u8; 16] {
        let mut sum = [0u8; 16];
        let mut offset = [0u8; 16];
        let full_blocks = aad.len() / BLOCK_LEN;

        for i in 1..=full_blocks {
            offset = xor_block(&offset, &self.l_i(i));
            let blk: [u8; 16] = aad[(i - 1) * BLOCK_LEN..i * BLOCK_LEN]
                .try_into()
                .expect("16-byte block");
            let enc = encrypt_block(&self.cipher, &xor_block(&blk, &offset));
            sum = xor_block(&sum, &enc);
        }

        let rem = aad.len() % BLOCK_LEN;
        if rem > 0 {
            offset = xor_block(&offset, &self.l_star);
            let mut pad = [0u8; 16];
            pad[..rem].copy_from_slice(&aad[full_blocks * BLOCK_LEN..]);
            pad[rem] = 0x80;
            let enc = encrypt_block(&self.cipher, &xor_block(&pad, &offset));
            sum = xor_block(&sum, &enc);
        }
        sum
    }
}

/// Encrypt `plaintext` with AES-128-OCB3 returning `ciphertext || 16-byte tag`.
pub fn ocb3_encrypt(key: &[u8; 16], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let sched = OcbSchedule::new(key);
    let mut offset = sched.init_offset(nonce)?;
    let mut checksum = [0u8; 16];
    let full_blocks = plaintext.len() / BLOCK_LEN;
    let rem = plaintext.len() % BLOCK_LEN;

    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    for i in 1..=full_blocks {
        offset = xor_block(&offset, &sched.l_i(i));
        let p_i: [u8; 16] = plaintext[(i - 1) * BLOCK_LEN..i * BLOCK_LEN]
            .try_into()
            .expect("16-byte block");
        let c_i = xor_block(
            &encrypt_block(&sched.cipher, &xor_block(&p_i, &offset)),
            &offset,
        );
        out.extend_from_slice(&c_i);
        checksum = xor_block(&checksum, &p_i);
    }

    if rem > 0 {
        offset = xor_block(&offset, &sched.l_star);
        let pad = encrypt_block(&sched.cipher, &offset);
        let tail = &plaintext[full_blocks * BLOCK_LEN..];
        for j in 0..rem {
            out.push(tail[j] ^ pad[j]);
        }
        let mut p_star = [0u8; 16];
        p_star[..rem].copy_from_slice(tail);
        p_star[rem] = 0x80;
        checksum = xor_block(&checksum, &p_star);
    }

    let tag_input = xor_block(&xor_block(&checksum, &offset), &sched.l_dollar);
    let raw_tag = encrypt_block(&sched.cipher, &tag_input);
    let tag = xor_block(&raw_tag, &sched.hash(aad));
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypt `ciphertext_with_tag` with AES-128-OCB3 verifying the 16-byte tag in constant time.
pub fn ocb3_decrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext_with_tag.len() < TAG_LEN {
        return Err(MoshError::AuthFailed);
    }
    let sched = OcbSchedule::new(key);
    let mut offset = sched.init_offset(nonce)?;
    let ct_len = ciphertext_with_tag.len() - TAG_LEN;
    let ct = &ciphertext_with_tag[..ct_len];
    let supplied_tag = &ciphertext_with_tag[ct_len..];

    let full_blocks = ct_len / BLOCK_LEN;
    let rem = ct_len % BLOCK_LEN;
    let mut checksum = [0u8; 16];
    let mut pt = Vec::with_capacity(ct_len);

    for i in 1..=full_blocks {
        offset = xor_block(&offset, &sched.l_i(i));
        let c_i: [u8; 16] = ct[(i - 1) * BLOCK_LEN..i * BLOCK_LEN]
            .try_into()
            .expect("16-byte block");
        let p_i = xor_block(
            &decrypt_block(&sched.cipher, &xor_block(&c_i, &offset)),
            &offset,
        );
        pt.extend_from_slice(&p_i);
        checksum = xor_block(&checksum, &p_i);
    }

    if rem > 0 {
        offset = xor_block(&offset, &sched.l_star);
        let pad = encrypt_block(&sched.cipher, &offset);
        let tail = &ct[full_blocks * BLOCK_LEN..];
        let mut p_star = [0u8; 16];
        for j in 0..rem {
            let b = tail[j] ^ pad[j];
            pt.push(b);
            p_star[j] = b;
        }
        p_star[rem] = 0x80;
        checksum = xor_block(&checksum, &p_star);
    }

    let tag_input = xor_block(&xor_block(&checksum, &offset), &sched.l_dollar);
    let raw_tag = encrypt_block(&sched.cipher, &tag_input);
    let expected_tag = xor_block(&raw_tag, &sched.hash(aad));

    // Constant-time tag comparison
    let mut diff = 0u8;
    for i in 0..TAG_LEN {
        diff |= expected_tag[i] ^ supplied_tag[i];
    }
    if diff != 0 {
        return Err(MoshError::AuthFailed);
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc_7253_appendix_a_test_vectors() {
        // RFC 7253 Appendix A: K = 000102030405060708090A0B0C0D0E0F
        let k: [u8; 16] = hex_decode("000102030405060708090A0B0C0D0E0F")
            .try_into()
            .unwrap();
        let n = hex_decode("BBAA99887766554433221100");
        let ap = hex_decode("0001020304050607");

        // Vector 1: N = BBAA..00, A = empty, P = empty -> C = 785407BFFFC8AD9EDCC5520AC9111EE6
        let c1 = ocb3_encrypt(&k, &n, &[], &[]).unwrap();
        assert_eq!(c1, hex_decode("785407BFFFC8AD9EDCC5520AC9111EE6"));
        assert_eq!(ocb3_decrypt(&k, &n, &[], &c1).unwrap(), b"");

        // Vector 2 (RFC 7253 Appendix A): N = BBAA..01, A = 00..07, P = 00..07
        let n2 = hex_decode("BBAA99887766554433221101");
        let c2 = ocb3_encrypt(&k, &n2, &ap, &ap).unwrap();
        assert_eq!(
            c2,
            hex_decode("6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009")
        );
        assert_eq!(ocb3_decrypt(&k, &n2, &ap, &c2).unwrap(), ap);
    }
}

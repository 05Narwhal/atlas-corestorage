// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The key chain: passphrase -> PBKDF2 -> key encrypting key -> volume master
//! key -> AES-XTS key of the logical volume.
//!
//! Each user of the encryption context holds a 24-byte wrapped KEK, opened by
//! PBKDF2-HMAC-SHA256 of the passphrase (or of the recovery key as typed,
//! dashes included) over that user's salt. The KEK opens the 24-byte wrapped
//! volume master key (AES key wrap, RFC 3394). The XTS key is the master key
//! followed by the first 16 bytes of SHA-256(master key || the logical volume
//! family's UUID); the tweak is the sector number counted from the start of
//! the logical volume.

use zeroize::Zeroizing;

use crate::{le32, slice};
use atlas_fs_core::error::{Error, Result};
use atlas_luks::kdf::{Hash, ct_eq, digest_into, pbkdf2};
use atlas_luks::xts::{AesKey, Xts};

/// The integrity check value of an unwrapped key.
const IV: [u8; 8] = [0xa6; 8];
/// Bytes of the wrapped key in both structs (8 of check value, 16 of key).
const WRAPPED: usize = 24;

/// What an unlock may spend on key derivation.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most PBKDF2 iterations of one derivation.
    pub pbkdf2_iterations: u32,
    /// Most PBKDF2 iterations over a whole unlock (every user and every
    /// spelling of the key that is tried).
    pub pbkdf2_total: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            pbkdf2_iterations: 20_000_000,
            pbkdf2_total: 160_000_000,
        }
    }
}

/// One passphrase or recovery-key user of the encryption context.
pub(crate) struct User {
    salt: [u8; 16],
    iterations: u32,
    wrapped_kek: [u8; WRAPPED],
    /// The hint, when the context has one.
    pub hint: Option<String>,
}

impl User {
    /// Reads a `PassphraseWrappedKEKStruct` (284 bytes; the first 172 are
    /// used): types 3 and 16 with sizes 16 and 24, the salt at 8, the wrapped
    /// KEK at 32, the iteration count at 168.
    pub fn parse(data: &[u8], hint: Option<String>) -> Option<Self> {
        if le32(data, 0)? != 3 || le32(data, 4)? != 16 || le32(data, 24)? != 16 {
            return None;
        }
        if le32(data, 28)? != 24 {
            return None;
        }
        Some(Self {
            salt: slice(data, 8, 16)?.try_into().ok()?,
            wrapped_kek: slice(data, 32, WRAPPED)?.try_into().ok()?,
            iterations: le32(data, 168)?,
            hint: hint.filter(|h| !h.is_empty()),
        })
    }
}

/// A volume master key wrapped by a KEK (`KEKWrappedVolumeKeyStruct`).
pub(crate) struct WrappedVolumeKey {
    wrapped: [u8; WRAPPED],
}

impl WrappedVolumeKey {
    /// Type 2, size 24, the wrapped key at 8.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if le32(data, 0)? != 2 || le32(data, 4)? != 24 {
            return None;
        }
        Some(Self {
            wrapped: slice(data, 8, WRAPPED)?.try_into().ok()?,
        })
    }
}

/// RFC 3394 unwrap of a 24-byte `wrapped` key into 16 bytes, `None` when the
/// check value is not `A6A6A6A6A6A6A6A6`.
pub(crate) fn unwrap_16(kek: &[u8], wrapped: &[u8; WRAPPED]) -> Option<Zeroizing<[u8; 16]>> {
    let key = AesKey::new(kek)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(wrapped.get(..8)?);
    let mut r = [[0u8; 8]; 2];
    for (slot, chunk) in r.iter_mut().zip(wrapped.get(8..)?.as_chunks::<8>().0) {
        slot.copy_from_slice(chunk);
    }
    for j in (0..6u64).rev() {
        for i in (1..=2u64).rev() {
            let t = j.checked_mul(2)?.checked_add(i)?;
            let mut block = [0u8; 16];
            for (dst, (x, y)) in block.iter_mut().zip(a.iter().zip(t.to_be_bytes())) {
                *dst = x ^ y;
            }
            let slot = r.get_mut(usize::try_from(i.checked_sub(1)?).ok()?)?;
            block.get_mut(8..)?.copy_from_slice(slot);
            key.decrypt(&mut block);
            a.copy_from_slice(block.get(..8)?);
            slot.copy_from_slice(block.get(8..)?);
        }
    }
    if !ct_eq(&a, &IV) {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 16]);
    out.get_mut(..8)?.copy_from_slice(r.first()?);
    out.get_mut(8..)?.copy_from_slice(r.get(1)?);
    Some(out)
}

/// RFC 3394 wrap of a 16-byte key (the inverse of [`unwrap_16`]; the test
/// builder uses it).
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn wrap_16(kek: &[u8], plain: &[u8; 16]) -> [u8; WRAPPED] {
    let key = AesKey::new(kek).expect("a 16-byte KEK");
    let mut a = IV;
    let mut r = [[0u8; 8]; 2];
    r[0].copy_from_slice(&plain[..8]);
    r[1].copy_from_slice(&plain[8..]);
    for j in 0..6u64 {
        for i in 1..=2u64 {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(&r[(i - 1) as usize]);
            key.encrypt(&mut block);
            let t = (j * 2 + i).to_be_bytes();
            for (x, y) in block[..8].iter_mut().zip(t) {
                *x ^= y;
            }
            a.copy_from_slice(&block[..8]);
            r[(i - 1) as usize].copy_from_slice(&block[8..]);
        }
    }
    let mut out = [0u8; WRAPPED];
    out[..8].copy_from_slice(&a);
    out[8..16].copy_from_slice(&r[0]);
    out[16..].copy_from_slice(&r[1]);
    out
}

/// The XTS key of a volume from its master key and its family's UUID.
pub(crate) fn volume_xts(master: &[u8; 16], family: &[u8; 16]) -> Option<Xts> {
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.get_mut(..16)?.copy_from_slice(master);
    seed.get_mut(16..)?.copy_from_slice(family);
    let mut digest = Zeroizing::new([0u8; 32]);
    digest_into(Hash::Sha256, &*seed, &mut *digest);
    let mut key = Zeroizing::new([0u8; 32]);
    key.get_mut(..16)?.copy_from_slice(master);
    key.get_mut(16..)?.copy_from_slice(digest.get(..16)?);
    Xts::new(&*key)
}

/// The spellings of `secret` an unlock tries: as typed; with the dashes of a
/// recovery key taken out; and, for 24 letters and digits, with the dashes of
/// a recovery key (`AAAA-BBBB-CCCC-DDDD-EEEE-FFFF`) put in.
fn spellings(secret: &str) -> Vec<Zeroizing<Vec<u8>>> {
    let mut out: Vec<Zeroizing<Vec<u8>>> = vec![Zeroizing::new(secret.as_bytes().to_vec())];
    let plain: Vec<u8> = secret.bytes().filter(|b| *b != b'-').collect();
    let normal = plain.len() == 24 && plain.iter().all(u8::is_ascii_alphanumeric);
    if normal {
        if plain != secret.as_bytes() {
            out.push(Zeroizing::new(plain.clone()));
        }
        let mut dashed = Zeroizing::new(Vec::with_capacity(29));
        for (i, chunk) in plain.chunks(4).enumerate() {
            if i > 0 {
                dashed.push(b'-');
            }
            dashed.extend_from_slice(chunk);
        }
        if dashed.as_slice() != secret.as_bytes() {
            out.push(dashed);
        }
    }
    out
}

/// The master key that `secret` opens, trying every user against every wrapped
/// volume key. `Error::WrongPassword` when none opens; `Error::Unsupported`
/// when the work the keys ask for is over the limits.
pub(crate) fn unlock_master(
    users: &[User],
    volume_keys: &[WrappedVolumeKey],
    secret: &str,
    limits: Limits,
) -> Result<Zeroizing<[u8; 16]>> {
    let mut budget = limits.pbkdf2_total;
    let mut skipped = false;
    for spelling in spellings(secret) {
        for user in users {
            let cost = u64::from(user.iterations.max(1));
            if user.iterations > limits.pbkdf2_iterations || cost > budget {
                skipped = true;
                continue;
            }
            budget = budget.saturating_sub(cost);
            let mut derived = Zeroizing::new([0u8; 16]);
            pbkdf2(
                Hash::Sha256,
                &spelling,
                &user.salt,
                user.iterations,
                &mut *derived,
            );
            let Some(kek) = unwrap_16(&*derived, &user.wrapped_kek) else {
                continue;
            };
            for wrapped in volume_keys {
                if let Some(master) = unwrap_16(&*kek, &wrapped.wrapped) {
                    return Ok(master);
                }
            }
        }
    }
    if skipped {
        return Err(Error::unsupported("key derivation too expensive"));
    }
    Err(Error::WrongPassword)
}

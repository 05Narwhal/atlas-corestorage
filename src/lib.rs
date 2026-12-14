// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Apple Core Storage volumes: the physical volume, its transaction log of
//! metadata, the logical volumes in it, and the key chain of FileVault 2 and
//! "Mac OS Extended (Journaled, Encrypted)" volumes.
//!
//! [`open`] reads a physical volume (the partition of type `Apple_CoreStorage`,
//! or a bare image of one) and lists its logical volumes. A volume that is not
//! encrypted gives its bytes straight away ([`Volume::open_plain`]); an
//! encrypted one is unlocked with a passphrase or a recovery key
//! ([`Volume::unlock`]) and gives a [`LogicalVolume`], a
//! [`BlockSource`](atlas_fs_core::io::block::BlockSource) that maps logical
//! to physical blocks and decrypts as it reads. The HFS+ volume inside opens
//! on it unchanged. [`mount`] does all of it for the file explorer: one
//! container volume per logical volume, locked or ready.
//!
//! What is read: a single physical volume, the newest committed transaction of
//! the metadata log (older ones are used only to find objects it did not
//! rewrite), the passphrase users of the encryption context, AES-XTS volume
//! keys. What is refused with a clear message: volumes whose keys live in
//! `EncryptedRoot.plist.wipekey` on the Recovery HD, compressed or chained
//! encryption contexts, a conversion in progress, volume groups of several
//! disks, and the `0x0505` extent table of boot volumes. Nothing is ever
//! written.
//!
//! Secrets (passphrase, derived keys, the volume master key) live in
//! [`zeroize::Zeroizing`] buffers and are wiped when dropped. No type that
//! holds one derives `Debug`. They are not locked into memory: this crate
//! forbids `unsafe`.
//!
//! The format is documented by the libfvde project's *FileVault Drive
//! Encryption (FVDE)* specification (Choudary and Metz) and was measured on
//! published sample volumes; where the two differ the measurement is used (the
//! PBKDF2 iteration count sits at byte 168 of the passphrase struct).

#![forbid(unsafe_code)]
// On-disk bytes are hostile. These lints make the usual ways of trusting
// them (unchecked indexing, arithmetic and casts, panicking shortcuts) fail
// the clippy gate. Unit tests and the test fixtures are exempt.
#![warn(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
#![cfg_attr(
    any(test, feature = "test-util"),
    allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location};

mod crc;
mod header;
mod keys;
mod log;
mod mount;
mod plist;
mod source;
mod volume;

#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub mod testkit;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod write_tests;

pub use header::{PvHeader, is_core_storage};
pub use keys::Limits;
pub use mount::{Mounter, mount};
pub use source::LogicalVolume;
pub use volume::{
    CoreStorage, Volume, VolumeKind, open, open_with_limits, open_writable,
    open_writable_with_limits,
};

/// A damaged-structure error for `structure`, with no location.
pub(crate) fn corrupt(structure: &'static str, kind: CorruptKind) -> Error {
    Error::Corrupt(Corruption::new(structure, Location::Unspecified, kind))
}

/// A field that is missing or holds a value the format does not allow.
pub(crate) fn bad_field(structure: &'static str, field: &'static str, value: u64) -> Error {
    corrupt(structure, CorruptKind::InvalidValue { field, value })
}

/// A field that points or counts past `limit`.
pub(crate) fn out_of_range(
    structure: &'static str,
    field: &'static str,
    value: u64,
    limit_name: &'static str,
    limit: u64,
) -> Error {
    corrupt(
        structure,
        CorruptKind::OutOfRange {
            field,
            value,
            limit_name,
            limit,
        },
    )
}

/// A structure that is damaged in a way the text names.
pub(crate) fn damaged(structure: &'static str, what: &'static str) -> Error {
    corrupt(structure, CorruptKind::Other(what))
}

/// `text` shortened and stripped of control characters, for a message that
/// names something found on disk.
pub(crate) fn clip(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect::<String>()
}

/// Little-endian reads that return `None` instead of indexing past the end.
pub(crate) fn le16(buf: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(buf.get(at..end)?.try_into().ok()?))
}

pub(crate) fn le32(buf: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(buf.get(at..end)?.try_into().ok()?))
}

pub(crate) fn le64(buf: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_le_bytes(buf.get(at..end)?.try_into().ok()?))
}

/// A 48-bit little-endian block number and the 16-bit physical volume index
/// after it.
pub(crate) fn le48_idx(buf: &[u8], at: usize) -> Option<(u64, u16)> {
    let word = le64(buf, at)?;
    Some((
        word & 0x0000_ffff_ffff_ffff,
        u16::try_from(word >> 48).ok()?,
    ))
}

/// `buf[at..at + len]`, or `None`.
pub(crate) fn slice(buf: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    buf.get(at..at.checked_add(len)?)
}

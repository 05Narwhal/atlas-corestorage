// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The physical volume header and the 64-byte header of every metadata block.

use zeroize::Zeroizing;

use crate::crc::block_crc;
use crate::{bad_field, damaged, le16, le32, le64, out_of_range, slice};
use atlas_fs_core::error::Result;

const STRUCTURE: &str = "Core Storage volume header";

/// Bytes of the physical volume header.
pub(crate) const PV_HEADER_LEN: usize = 512;
/// Bytes of a metadata block (the unit the encrypted metadata is encrypted in).
pub(crate) const META_BLOCK: usize = 8192;
/// Bytes of the header every metadata block starts with.
pub(crate) const BLOCK_HEADER: usize = 64;

const BLOCK_TYPE_PV_HEADER: u16 = 0x0010;
/// The most metadata copies a header can name.
const MAX_COPIES: usize = 8;
/// The largest metadata copy accepted (the real ones are 4 MiB).
const MAX_METADATA_SIZE: u32 = 256 << 20;

/// True when `head` (the first bytes of a volume) is a Core Storage physical
/// volume header with a good checksum.
pub fn is_core_storage(head: &[u8]) -> bool {
    head.get(..PV_HEADER_LEN)
        .is_some_and(|h| PvHeader::parse(h).is_ok())
}

/// The physical volume header (512 bytes at the start of the volume, and a
/// copy in its last block).
pub struct PvHeader {
    /// Bytes per sector of the logical volumes' encryption units (512).
    pub bytes_per_sector: u32,
    /// Size of the physical volume, in bytes.
    pub volume_size: u64,
    /// Bytes per block (4096); every block number of the format counts in it.
    pub block_size: u32,
    /// Bytes of one copy of the metadata (4 MiB).
    pub metadata_size: u32,
    /// The block numbers of the metadata copies.
    pub metadata_blocks: Vec<u64>,
    /// The key of the encrypted metadata (with the volume's UUID as tweak key).
    pub(crate) key_data: Zeroizing<[u8; 16]>,
    /// The physical volume's UUID (the tweak key of the encrypted metadata).
    pub volume_uuid: [u8; 16],
    /// The logical volume group's UUID.
    pub group_uuid: [u8; 16],
}

impl PvHeader {
    /// Parses and checks the first 512 bytes of a physical volume.
    pub fn parse(h: &[u8]) -> Result<Self> {
        let h = h
            .get(..PV_HEADER_LEN)
            .ok_or_else(|| damaged(STRUCTURE, "shorter than 512 bytes"))?;
        let stored = le32(h, 0).unwrap_or(0);
        let seed = le32(h, 4).unwrap_or(0);
        if seed != 0xffff_ffff || le16(h, 8) != Some(1) || le16(h, 10) != Some(BLOCK_TYPE_PV_HEADER)
        {
            return Err(damaged(STRUCTURE, "not a Core Storage header"));
        }
        if h.get(88..90) != Some(b"CS") {
            return Err(damaged(STRUCTURE, "no CS signature"));
        }
        if h.get(8..).map(block_crc) != Some(stored) {
            return Err(damaged(STRUCTURE, "checksum mismatch"));
        }
        let checksum_kind = le32(h, 90).unwrap_or(0);
        if checksum_kind != 1 {
            return Err(bad_field(
                STRUCTURE,
                "checksum algorithm",
                checksum_kind.into(),
            ));
        }
        let bytes_per_sector = le32(h, 48).unwrap_or(0);
        if !(512..=65536).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(bad_field(
                STRUCTURE,
                "bytes per sector",
                bytes_per_sector.into(),
            ));
        }
        let block_size = le32(h, 96).unwrap_or(0);
        if !(512..=(1 << 20)).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(bad_field(STRUCTURE, "block size", block_size.into()));
        }
        let metadata_size = le32(h, 100).unwrap_or(0);
        let meta_unit = u32::try_from(META_BLOCK).unwrap_or(8192);
        if metadata_size < meta_unit
            || metadata_size > MAX_METADATA_SIZE
            || !metadata_size.is_multiple_of(meta_unit)
        {
            return Err(bad_field(STRUCTURE, "metadata size", metadata_size.into()));
        }
        let copies = usize::from(le16(h, 94).unwrap_or(0));
        if copies == 0 || copies > MAX_COPIES {
            return Err(out_of_range(
                STRUCTURE,
                "metadata copies",
                copies as u64,
                "most copies",
                MAX_COPIES as u64,
            ));
        }
        let mut metadata_blocks = Vec::with_capacity(copies);
        for i in 0..copies {
            let at = i.checked_mul(8).and_then(|o| o.checked_add(104));
            metadata_blocks.push(at.and_then(|at| le64(h, at)).unwrap_or(0));
        }
        let key_size = le32(h, 168).unwrap_or(0);
        let method = le32(h, 172).unwrap_or(0);
        let mut key_data = Zeroizing::new([0u8; 16]);
        if key_size == 16 && method == 2 {
            if let Some(k) = slice(h, 176, 16) {
                key_data.copy_from_slice(k);
            }
        } else if key_size != 0 || method != 0 {
            return Err(crate::bad_field(
                STRUCTURE,
                "encryption method",
                method.into(),
            ));
        }
        Ok(Self {
            bytes_per_sector,
            volume_size: le64(h, 64).unwrap_or(0),
            block_size,
            metadata_size,
            metadata_blocks,
            key_data,
            volume_uuid: uuid_at(h, 304),
            group_uuid: uuid_at(h, 320),
        })
    }
}

fn uuid_at(h: &[u8], at: usize) -> [u8; 16] {
    let mut u = [0u8; 16];
    if let Some(s) = slice(h, at, 16) {
        u.copy_from_slice(s);
    }
    u
}

/// The 64-byte header of a metadata block.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockHeader {
    pub block_type: u16,
    pub tx: u64,
    pub oid: u64,
}

impl BlockHeader {
    /// The header of `block` when its size field fits `block` and its checksum
    /// (over bytes 8 to size) matches.
    pub fn check(block: &[u8]) -> Option<Self> {
        let stored = le32(block, 0)?;
        if le32(block, 4)? != 0xffff_ffff || le16(block, 8)? != 1 {
            return None;
        }
        let size = le32(block, 48)?;
        let end = usize::try_from(size).ok()?;
        if end < BLOCK_HEADER || end > block.len() {
            return None;
        }
        if block_crc(block.get(8..end)?) != stored {
            return None;
        }
        Some(Self {
            block_type: le16(block, 10)?,
            tx: le64(block, 16)?,
            oid: le64(block, 24)?,
        })
    }

    /// True for the "LVFwiped" marker where the checksum would be.
    pub fn is_wiped(block: &[u8]) -> bool {
        block.get(..8) == Some(b"LVFwiped")
    }
}

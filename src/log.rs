// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The metadata of a physical volume: copies of a header block in the clear
//! (each tells the newest transaction it knows), and the transaction log in
//! the encrypted metadata area.
//!
//! The rule that picks what counts: the *committed* transaction is the newest
//! one that an intact clear copy names and whose closing `0x0011` block is in
//! the encrypted area (a transaction cut short, as the FileVault 2 sample has
//! at its end, is ignored). Each object is then its newest version in a
//! transaction up to the committed one.

use atlas_luks::xts::Xts;
use zeroize::Zeroizing;

use crate::header::{BLOCK_HEADER, BlockHeader, META_BLOCK, PvHeader};
use crate::{damaged, le32, le48_idx, le64, out_of_range};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "Core Storage metadata";

pub(crate) const TYPE_COMMIT: u16 = 0x0011;
pub(crate) const TYPE_LV_LIST: u16 = 0x0105;
pub(crate) const TYPE_SEGMENTS: u16 = 0x0305;
pub(crate) const TYPE_AREAS: u16 = 0x0405;
pub(crate) const TYPE_BOOT_EXTENTS: u16 = 0x0505;
pub(crate) const TYPE_CONTEXT: u16 = 0x0019;
pub(crate) const TYPE_LV_INFO: u16 = 0x001a;
pub(crate) const TYPE_CHAIN: u16 = 0x0024;

/// The data area owner of the encrypted metadata, as 64-bit `-3`.
const AREA_ENCRYPTED_METADATA: u64 = 0xffff_ffff_ffff_fffd;
/// The largest encrypted metadata area read (the FileVault 2 sample has
/// 24 MiB; this is the whole of it for a very large volume).
const MAX_AREA: u64 = 512 << 20;
/// The most objects kept.
const MAX_OBJECTS: usize = 8192;
/// Where the entries of a table start in a block: after the header and the
/// 8-byte count.
const TABLE_AT: u64 = 72;
/// Bytes read and decrypted in one go.
const RUN: usize = 1 << 20;

/// One object of the log: a whole metadata block.
pub(crate) struct Object {
    pub block_type: u16,
    pub tx: u64,
    pub oid: u64,
    /// The `LVFwiped` marker: the block carries no data (system volumes).
    pub wiped: bool,
    /// The 8192 bytes, header included (empty when wiped).
    pub data: Vec<u8>,
}

/// The objects as of the committed transaction.
pub(crate) struct Log {
    pub committed: u64,
    objects: Vec<Object>,
    /// The encrypted metadata areas (the primary and the copy), as byte
    /// `(start, length)` on the physical volume.
    pub meta_areas: Vec<(u64, u64)>,
    /// Every extent the `0x0405` table names: block, block count, owner.
    pub table: Vec<(u64, u64, u64)>,
}

impl Log {
    /// The newest version of object `oid`.
    pub fn find(&self, oid: u64, block_type: u16) -> Option<&Object> {
        self.objects
            .iter()
            .find(|o| o.oid == oid && o.block_type == block_type)
    }

    /// The newest object of `block_type` (the logical volume list, say).
    pub fn newest(&self, block_type: u16) -> Option<&Object> {
        self.objects
            .iter()
            .filter(|o| o.block_type == block_type)
            .max_by_key(|o| o.tx)
    }

    /// Every object of `block_type`.
    pub fn of_type(&self, block_type: u16) -> impl Iterator<Item = &Object> {
        self.objects
            .iter()
            .filter(move |o| o.block_type == block_type)
    }
}

fn wanted(block_type: u16) -> bool {
    matches!(
        block_type,
        TYPE_LV_LIST
            | TYPE_SEGMENTS
            | TYPE_AREAS
            | TYPE_BOOT_EXTENTS
            | TYPE_CONTEXT
            | TYPE_LV_INFO
            | TYPE_CHAIN
    )
}

/// Reads the log of the physical volume `pv` in `source`.
pub(crate) fn load(source: &dyn BlockSource, pv: &PvHeader) -> Result<Log> {
    let block_size = u64::from(pv.block_size);
    let mut copies: Vec<(u64, u64)> = Vec::new();
    for &block in &pv.metadata_blocks {
        let Some(start) = block.checked_mul(block_size) else {
            continue;
        };
        let mut head = vec![0u8; META_BLOCK];
        match source.read_at(start, &mut head) {
            Ok(()) => {}
            Err(Error::OutOfBounds { .. }) => continue,
            Err(e) => return Err(e),
        }
        if let Some(h) = BlockHeader::check(&head)
            && h.block_type == TYPE_COMMIT
        {
            copies.push((h.tx, start));
        }
    }
    copies.sort_by(|a, b| b.cmp(a));
    copies.dedup_by_key(|c| c.0);
    let mut last = damaged(STRUCTURE, "no intact copy of the metadata header");
    for (tx, start) in copies {
        match try_copy(source, pv, tx, start) {
            Ok(log) => return Ok(log),
            Err(e @ (Error::Io { .. } | Error::AccessDenied { .. })) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Where the encrypted metadata is, from the volume group descriptor of the
/// copy at `start`.
struct Area {
    primary: u64,
    secondary: Option<u64>,
    blocks: u64,
}

fn read_area(source: &dyn BlockSource, pv: &PvHeader, start: u64) -> Result<Area> {
    let mut head = vec![0u8; META_BLOCK];
    source.read_at(start, &mut head)?;
    let at = le32(&head, BLOCK_HEADER.saturating_add(156)).unwrap_or(0);
    let meta = u64::from(pv.metadata_size);
    let at64 = u64::from(at);
    if at64 < META_BLOCK as u64 || at64.saturating_add(64) > meta {
        return Err(out_of_range(
            STRUCTURE,
            "volume group descriptor",
            at64,
            "metadata size",
            meta,
        ));
    }
    let mut desc = [0u8; 64];
    source.read_at(
        start
            .checked_add(at64)
            .ok_or_else(|| damaged(STRUCTURE, "overflow"))?,
        &mut desc,
    )?;
    let blocks = le64(&desc, 8).unwrap_or(0);
    let (primary, primary_pv) = le48_idx(&desc, 32).unwrap_or((0, 0));
    let (secondary, secondary_pv) = le48_idx(&desc, 40).unwrap_or((0, 0));
    if primary_pv != 0 {
        return Err(Error::unsupported(
            "a volume group over several physical volumes (a Fusion Drive)",
        ));
    }
    let bytes = blocks
        .checked_mul(u64::from(pv.block_size))
        .filter(|b| *b > 0 && *b <= MAX_AREA && b.is_multiple_of(META_BLOCK as u64))
        .ok_or_else(|| {
            out_of_range(
                STRUCTURE,
                "encrypted metadata blocks",
                blocks,
                "limit",
                MAX_AREA,
            )
        })?;
    let total = source.len();
    let fits = |first: u64| {
        first
            .checked_mul(u64::from(pv.block_size))
            .and_then(|s| s.checked_add(bytes))
            .is_some_and(|end| end <= total)
    };
    if !fits(primary) {
        return Err(out_of_range(
            STRUCTURE,
            "encrypted metadata block",
            primary,
            "volume size",
            total,
        ));
    }
    Ok(Area {
        primary,
        secondary: (secondary_pv == 0 && secondary != 0 && fits(secondary)).then_some(secondary),
        blocks,
    })
}

fn try_copy(source: &dyn BlockSource, pv: &PvHeader, tx: u64, start: u64) -> Result<Log> {
    let area = read_area(source, pv, start)?;
    let key = metadata_key(pv)?;
    let mut tried = vec![area.primary];
    tried.extend(area.secondary);
    let mut last = damaged(STRUCTURE, "the transaction is not complete");
    for first in tried {
        match scan(source, pv, &key, first, area.blocks, tx) {
            Ok(objects) => {
                check_areas(&objects, area.primary, area.blocks)?;
                let bs = u64::from(pv.block_size);
                let len = area.blocks.saturating_mul(bs);
                let mut meta_areas = vec![(area.primary.saturating_mul(bs), len)];
                meta_areas.extend(area.secondary.map(|s| (s.saturating_mul(bs), len)));
                let table = area_table(&objects);
                return Ok(Log {
                    committed: tx,
                    objects,
                    meta_areas,
                    table,
                });
            }
            Err(e @ (Error::Io { .. } | Error::AccessDenied { .. })) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The cipher of the encrypted metadata: the header's key data and the
/// volume's UUID, a tweak of the 8192-byte unit's number.
fn metadata_key(pv: &PvHeader) -> Result<Xts> {
    let mut key = Zeroizing::new([0u8; 32]);
    if let Some(k) = key.get_mut(..16) {
        k.copy_from_slice(&*pv.key_data);
    }
    if let Some(k) = key.get_mut(16..) {
        k.copy_from_slice(&pv.volume_uuid);
    }
    Xts::new(&*key).ok_or_else(|| damaged(STRUCTURE, "metadata key"))
}

/// Decrypts the area from block `first` and collects the objects up to the
/// closing block of transaction `tx`. Fails when that block is not there.
fn scan(
    source: &dyn BlockSource,
    pv: &PvHeader,
    xts: &Xts,
    first: u64,
    blocks: u64,
    tx: u64,
) -> Result<Vec<Object>> {
    let start = first
        .checked_mul(u64::from(pv.block_size))
        .ok_or_else(|| damaged(STRUCTURE, "overflow"))?;
    let total = blocks
        .checked_mul(u64::from(pv.block_size))
        .ok_or_else(|| damaged(STRUCTURE, "overflow"))?;
    let mut objects: Vec<Object> = Vec::new();
    let mut buf = vec![0u8; RUN];
    let mut done = 0u64;
    let mut unit_no = 0u64;
    while done < total {
        let want = usize::try_from(total.saturating_sub(done)).map_or(RUN, |n| n.min(RUN));
        let run = buf
            .get_mut(..want)
            .ok_or_else(|| damaged(STRUCTURE, "run"))?;
        source.read_bulk(
            start
                .checked_add(done)
                .ok_or_else(|| damaged(STRUCTURE, "overflow"))?,
            run,
        )?;
        for unit in run.as_chunks_mut::<META_BLOCK>().0 {
            let this = unit_no;
            unit_no = unit_no.saturating_add(1);
            if unit.iter().all(|b| *b == 0) {
                continue;
            }
            xts.decrypt_sector(this, unit);
            let Some(h) = BlockHeader::check(unit) else {
                if BlockHeader::is_wiped(unit) {
                    keep_wiped(&mut objects, unit, tx);
                }
                continue;
            };
            if h.block_type == TYPE_COMMIT && h.tx == tx {
                return Ok(objects);
            }
            if h.oid != 0 && h.tx <= tx && wanted(h.block_type) {
                if objects.len() >= MAX_OBJECTS {
                    return Err(damaged(STRUCTURE, "too many objects"));
                }
                put(
                    &mut objects,
                    Object {
                        block_type: h.block_type,
                        tx: h.tx,
                        oid: h.oid,
                        wiped: false,
                        data: unit.to_vec(),
                    },
                );
            }
        }
        done = done.saturating_add(want as u64);
    }
    Err(damaged(STRUCTURE, "the transaction is not complete"))
}

/// A wiped block keeps its header fields past the marker.
fn keep_wiped(objects: &mut Vec<Object>, unit: &[u8], tx: u64) {
    let block_type = unit
        .get(10..12)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(u16::from_le_bytes);
    let (Some(block_type), Some(btx), Some(oid)) = (block_type, le64(unit, 16), le64(unit, 24))
    else {
        return;
    };
    if matches!(block_type, TYPE_CONTEXT | TYPE_CHAIN)
        && oid != 0
        && btx <= tx
        && objects.len() < MAX_OBJECTS
    {
        put(
            objects,
            Object {
                block_type,
                tx: btx,
                oid,
                wiped: true,
                data: Vec::new(),
            },
        );
    }
}

/// Adds `new`, replacing an older version of the same object.
fn put(objects: &mut Vec<Object>, new: Object) {
    match objects
        .iter_mut()
        .find(|o| o.oid == new.oid && o.block_type == new.block_type)
    {
        Some(old) => {
            if new.tx >= old.tx {
                *old = new;
            }
        }
        None => objects.push(new),
    }
}

/// The extents of the newest `0x0405` table: block, block count, owner.
fn area_table(objects: &[Object]) -> Vec<(u64, u64, u64)> {
    let Some(table) = objects
        .iter()
        .filter(|o| o.block_type == TYPE_AREAS)
        .max_by_key(|o| o.tx)
    else {
        return Vec::new();
    };
    let count = le32(&table.data, BLOCK_HEADER).unwrap_or(0);
    let mut out = Vec::new();
    for i in 0..u64::from(count).min(330) {
        let Some(at) = i
            .checked_mul(48)
            .and_then(|o| o.checked_add(TABLE_AT))
            .and_then(|o| usize::try_from(o).ok())
        else {
            break;
        };
        if let (Some(b), Some(n), Some(owner)) = (
            le64(&table.data, at),
            le64(&table.data, at.saturating_add(8)),
            le64(&table.data, at.saturating_add(16)),
        ) {
            out.push((b, n, owner));
        }
    }
    out
}

/// The `0x0405` table names the encrypted metadata too; when it names exactly
/// one copy-0 area it must be the one the descriptor gave.
fn check_areas(objects: &[Object], primary: u64, blocks: u64) -> Result<()> {
    let Some(table) = objects
        .iter()
        .filter(|o| o.block_type == TYPE_AREAS)
        .max_by_key(|o| o.tx)
    else {
        return Ok(());
    };
    let count = le32(&table.data, BLOCK_HEADER).unwrap_or(0);
    let mut seen: Vec<(u64, u64)> = Vec::new();
    for i in 0..u64::from(count).min(330) {
        let Some(at) = i
            .checked_mul(48)
            .and_then(|o| o.checked_add(TABLE_AT))
            .and_then(|o| usize::try_from(o).ok())
        else {
            break;
        };
        if le64(&table.data, at.saturating_add(16)) == Some(AREA_ENCRYPTED_METADATA)
            && le64(&table.data, at.saturating_add(24)) == Some(0)
            && let (Some(b), Some(n)) = (
                le64(&table.data, at),
                le64(&table.data, at.saturating_add(8)),
            )
        {
            seen.push((b, n));
        }
    }
    match seen.as_slice() {
        [(b, n)] if *b != primary || *n != blocks => Err(damaged(
            STRUCTURE,
            "the encrypted metadata is not where the volume group says",
        )),
        _ => Ok(()),
    }
}

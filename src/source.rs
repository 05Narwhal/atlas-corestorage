// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

//! [`LogicalVolume`]: a logical volume as a block source, mapped from the
//! physical volume and decrypted as it is read.

use std::sync::Arc;

use atlas_luks::xts::Xts;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, check_range};

use crate::damaged;

/// The most bytes read from the physical volume in one call.
const MAX_RUN: u64 = 4 << 20;

/// A run of the logical volume and where it is on the physical volume, in
/// bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Segment {
    pub logical: u64,
    pub len: u64,
    pub physical: u64,
}

/// A logical volume of a physical volume. Reads map through the segments
/// (a range no segment covers is an error) and, for an encrypted volume,
/// decrypt whole sectors with AES-XTS, the tweak being the sector's number
/// from the start of the logical volume.
pub struct LogicalVolume {
    inner: Arc<dyn BlockSource>,
    segments: Vec<Segment>,
    size: u64,
    sector: u32,
    cipher: Option<Xts>,
}

impl LogicalVolume {
    pub(crate) fn new(
        inner: Arc<dyn BlockSource>,
        segments: Vec<Segment>,
        size: u64,
        sector: u32,
        cipher: Option<Xts>,
    ) -> Self {
        Self {
            inner,
            segments,
            size,
            sector,
            cipher,
        }
    }

    /// True when reads are decrypted.
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// The segment holding logical byte `pos`.
    fn segment_at(&self, pos: u64) -> Option<&Segment> {
        let i = self.segments.partition_point(|s| s.logical <= pos);
        let seg = self.segments.get(i.checked_sub(1)?)?;
        (pos < seg.logical.saturating_add(seg.len)).then_some(seg)
    }

    /// Reads `out` from physical byte `physical`, which is logical byte
    /// `logical`, and decrypts it.
    fn read_run(&self, physical: u64, logical: u64, out: &mut [u8]) -> Result<()> {
        let Some(xts) = &self.cipher else {
            return self.inner.read_at(physical, out);
        };
        let sector = u64::from(self.sector);
        let lead = logical.checked_rem(sector).unwrap_or(0);
        let first = logical.checked_div(sector).unwrap_or(0);
        let len = u64::try_from(out.len()).unwrap_or(u64::MAX);
        if lead == 0 && len.checked_rem(sector) == Some(0) {
            self.inner.read_at(physical, out)?;
            decrypt(xts, first, self.sector, out);
            return Ok(());
        }
        // An unaligned range: read the sectors around it.
        let from = lead;
        let end = lead.saturating_add(len);
        let span = end.div_ceil(sector).saturating_mul(sector);
        let mut tmp =
            vec![0u8; usize::try_from(span).map_err(|_| damaged("logical volume", "run"))?];
        self.inner
            .read_at(physical.saturating_sub(from), &mut tmp)?;
        decrypt(xts, first, self.sector, &mut tmp);
        let from = usize::try_from(from).map_err(|_| damaged("logical volume", "run"))?;
        let src = tmp
            .get(from..from.saturating_add(out.len()))
            .ok_or_else(|| damaged("logical volume", "run"))?;
        out.copy_from_slice(src);
        Ok(())
    }
}

/// Buffers from this size up are split over threads: one core decrypts about
/// 1.4 GB/s, a copy or a scan can use more.
const SPLIT_FROM: usize = 512 << 10;
/// The most threads one read uses.
const MAX_THREADS: usize = 4;

fn decrypt(xts: &Xts, first_sector: u64, sector: u32, data: &mut [u8]) {
    let size = usize::try_from(sector).unwrap_or(512).max(16);
    if data.len() < SPLIT_FROM {
        decrypt_run(xts, first_sector, size, data);
        return;
    }
    let sectors = data.len().div_ceil(size);
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, MAX_THREADS);
    let per = sectors.div_ceil(threads).saturating_mul(size).max(size);
    std::thread::scope(|scope| {
        for (i, part) in data.chunks_mut(per).enumerate() {
            let per_part = (per.checked_div(size).unwrap_or(0)) as u64;
            let first = first_sector.saturating_add((i as u64).saturating_mul(per_part));
            scope.spawn(move || decrypt_run(xts, first, size, part));
        }
    });
}

fn decrypt_run(xts: &Xts, first_sector: u64, size: usize, data: &mut [u8]) {
    for (i, unit) in data.chunks_mut(size).enumerate() {
        xts.decrypt_sector(first_sector.saturating_add(i as u64), unit);
    }
}

impl BlockSource for LogicalVolume {
    fn len(&self) -> u64 {
        self.size
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.size)?;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset.saturating_add(done as u64);
            let seg = self.segment_at(pos).ok_or_else(|| {
                Error::unsupported(format!("logical volume byte {pos} is not mapped"))
            })?;
            let into = pos.saturating_sub(seg.logical);
            let left = seg.len.saturating_sub(into);
            let want = u64::try_from(buf.len().saturating_sub(done)).unwrap_or(u64::MAX);
            let n = left.min(want).min(MAX_RUN);
            let n_usize = usize::try_from(n).map_err(|_| damaged("logical volume", "run"))?;
            let chunk = buf
                .get_mut(done..done.saturating_add(n_usize))
                .ok_or_else(|| damaged("logical volume", "run"))?;
            self.read_run(seg.physical.saturating_add(into), pos, chunk)?;
            done = done.saturating_add(n_usize);
        }
        Ok(())
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! [`LogicalVolume`]: a logical volume as a block source, mapped from the
//! physical volume and decrypted as it is read, and, when it was opened for
//! writing, a block target that encrypts as it writes.

use std::sync::Arc;

use atlas_luks::xts::Xts;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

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
///
/// Writes (only when the volume was opened for writing and the map allows it,
/// see [`Volume::unlock_writable`](crate::Volume::unlock_writable)) go to the
/// mapped bytes only: the whole range is mapped before the first byte is
/// written, so a refused write writes nothing, and nothing outside the
/// segments, the physical volume's own metadata included, is ever touched.
pub struct LogicalVolume {
    inner: Arc<dyn BlockSource>,
    target: Option<Arc<dyn BlockTarget>>,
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
        target: Option<Arc<dyn BlockTarget>>,
    ) -> Self {
        Self {
            inner,
            target,
            segments,
            size,
            sector,
            cipher,
        }
    }

    pub(crate) fn set_target(&mut self, target: Option<Arc<dyn BlockTarget>>) {
        self.target = target;
    }

    /// True when this volume takes writes.
    pub fn is_writable(&self) -> bool {
        self.target.is_some()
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

/// Which way a run goes through the cipher.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Decrypt,
    Encrypt,
}

fn decrypt(xts: &Xts, first_sector: u64, sector: u32, data: &mut [u8]) {
    crypt(xts, Way::Decrypt, first_sector, sector, data);
}

fn encrypt(xts: &Xts, first_sector: u64, sector: u32, data: &mut [u8]) {
    crypt(xts, Way::Encrypt, first_sector, sector, data);
}

fn crypt(xts: &Xts, way: Way, first_sector: u64, sector: u32, data: &mut [u8]) {
    let size = usize::try_from(sector).unwrap_or(512).max(16);
    if data.len() < SPLIT_FROM {
        crypt_run(xts, way, first_sector, size, data);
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
            scope.spawn(move || crypt_run(xts, way, first, size, part));
        }
    });
}

fn crypt_run(xts: &Xts, way: Way, first_sector: u64, size: usize, data: &mut [u8]) {
    for (i, unit) in data.chunks_mut(size).enumerate() {
        let n = first_sector.saturating_add(i as u64);
        match way {
            Way::Decrypt => xts.decrypt_sector(n, unit),
            Way::Encrypt => xts.encrypt_with_tweak(atlas_luks::xts::tweak_of(n), unit),
        }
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

fn read_only(why: &'static str) -> Error {
    Error::ReadOnly { reason: why.into() }
}

impl LogicalVolume {
    /// The runs of a write of `len` bytes at logical byte `offset`, as
    /// `(logical, physical, bytes)`. Every run lies in one segment, is at most
    /// [`MAX_RUN`] long and, unless it is the last, ends on a sector boundary.
    /// Fails, with nothing planned, when any byte of the range is not mapped.
    fn plan(&self, offset: u64, len: usize) -> Result<Vec<(u64, u64, usize)>> {
        let total = u64::try_from(len).map_err(|_| damaged("logical volume", "write"))?;
        let end = offset
            .checked_add(total)
            .ok_or_else(|| damaged("logical volume", "write"))?;
        let sector = u64::from(self.sector).max(1);
        let mut runs = Vec::new();
        let mut pos = offset;
        while pos < end {
            let seg = self.segment_at(pos).ok_or_else(|| {
                read_only(
                    "part of this volume is not mapped to disk, which Disk Atlas cannot write",
                )
            })?;
            let into = pos.saturating_sub(seg.logical);
            let mut stop = pos
                .saturating_add(seg.len.saturating_sub(into))
                .min(pos.saturating_add(MAX_RUN))
                .min(end);
            if stop < end {
                let aligned = stop.saturating_sub(stop.checked_rem(sector).unwrap_or(0));
                if aligned > pos {
                    stop = aligned;
                }
            }
            let n = usize::try_from(stop.saturating_sub(pos))
                .map_err(|_| damaged("logical volume", "run"))?;
            runs.push((pos, seg.physical.saturating_add(into), n));
            pos = stop;
        }
        Ok(runs)
    }

    /// Writes `data`, which is logical bytes `logical..` and lies at
    /// physical byte `physical`, encrypted.
    fn write_run(
        &self,
        target: &dyn BlockTarget,
        physical: u64,
        logical: u64,
        data: &[u8],
    ) -> Result<()> {
        let Some(xts) = &self.cipher else {
            return target.write_at(physical, data);
        };
        let sector = u64::from(self.sector);
        let lead = logical.checked_rem(sector).unwrap_or(0);
        let first = logical.checked_div(sector).unwrap_or(0);
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let end = lead.saturating_add(len);
        let span = end.div_ceil(sector).saturating_mul(sector);
        let span_len = usize::try_from(span).map_err(|_| damaged("logical volume", "run"))?;
        let lead_len = usize::try_from(lead).map_err(|_| damaged("logical volume", "run"))?;
        let mut buf = vec![0u8; span_len];
        let sector_len = usize::try_from(sector).map_err(|_| damaged("logical volume", "run"))?;
        // The sectors the run only partly covers keep their other bytes.
        let tail_part = end.checked_rem(sector).unwrap_or(0) != 0;
        let base = physical.saturating_sub(lead);
        if lead != 0 {
            let head = buf
                .get_mut(..sector_len)
                .ok_or_else(|| damaged("logical volume", "run"))?;
            target.read_at(base, head)?;
            decrypt(xts, first, self.sector, head);
        }
        if tail_part && (lead == 0 || span > sector) {
            let at = span_len.saturating_sub(sector_len);
            let tail = buf
                .get_mut(at..)
                .ok_or_else(|| damaged("logical volume", "run"))?;
            target.read_at(base.saturating_add(at as u64), tail)?;
            decrypt(
                xts,
                first.saturating_add(
                    u64::try_from(at.checked_div(sector_len).unwrap_or(0)).unwrap_or(0),
                ),
                self.sector,
                tail,
            );
        }
        buf.get_mut(lead_len..lead_len.saturating_add(data.len()))
            .ok_or_else(|| damaged("logical volume", "run"))?
            .copy_from_slice(data);
        encrypt(xts, first, self.sector, &mut buf);
        target.write_at(base, &buf)
    }
}

impl BlockTarget for LogicalVolume {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let Some(target) = &self.target else {
            return Err(read_only("this volume was opened for reading only"));
        };
        check_range(offset, buf.len(), self.size)?;
        if buf.is_empty() {
            return Ok(());
        }
        // Everything is mapped before the first byte is written.
        let runs = self.plan(offset, buf.len())?;
        let mut done = 0usize;
        for (logical, physical, n) in runs {
            let end = done.saturating_add(n);
            let part = buf
                .get(done..end)
                .ok_or_else(|| damaged("logical volume", "run"))?;
            self.write_run(&**target, physical, logical, part)?;
            done = end;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        match &self.target {
            Some(t) => t.flush(),
            None => Ok(()),
        }
    }
}

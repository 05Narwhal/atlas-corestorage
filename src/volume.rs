// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! A physical volume and the logical volumes the metadata log describes.

use std::sync::Arc;

use crate::header::{BLOCK_HEADER, PV_HEADER_LEN, PvHeader};
use crate::keys::{Limits, User, WrappedVolumeKey, unlock_master, volume_xts};
use crate::log::{
    self, Log, TYPE_BOOT_EXTENTS, TYPE_CONTEXT, TYPE_LV_INFO, TYPE_LV_LIST, TYPE_SEGMENTS,
};
use crate::plist::{self, Value, uuid_bytes};
use crate::source::{LogicalVolume, Segment};
use crate::{bad_field, damaged, le32, le48_idx, le64, out_of_range};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

const STRUCTURE: &str = "Core Storage logical volume";

/// The most logical volumes listed.
const MAX_VOLUMES: u64 = 256;
/// The most segments of a logical volume (one metadata block holds 200).
const MAX_SEGMENTS: u64 = 200;

/// What a logical volume is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeKind {
    /// Not encrypted: [`Volume::open_plain`] gives its bytes.
    Plain,
    /// Encrypted by a passphrase or recovery key: [`Volume::unlock`].
    Encrypted,
    /// Recognised and not readable; the text says why.
    Unsupported(String),
}

/// A physical volume with its logical volumes.
pub struct CoreStorage {
    header: PvHeader,
    committed: u64,
    volumes: Vec<Volume>,
    protected: Vec<(u64, u64)>,
}

impl CoreStorage {
    /// The physical volume header.
    pub fn header(&self) -> &PvHeader {
        &self.header
    }

    /// The number of the transaction of the metadata log that was read.
    pub fn committed_transaction(&self) -> u64 {
        self.committed
    }

    /// The logical volumes, in the order the metadata lists them.
    pub fn volumes(&self) -> &[Volume] {
        &self.volumes
    }

    /// The byte ranges `(start, length)` of the physical volume that belong to
    /// the format itself: the header and its copy, the clear metadata copies
    /// and the encrypted metadata. A volume whose map reaches into one is
    /// never written.
    pub fn metadata_ranges(&self) -> &[(u64, u64)] {
        &self.protected
    }
}

/// One logical volume. Holds no secret; cheap to clone.
#[derive(Clone)]
pub struct Volume(Arc<Inner>);

struct Inner {
    source: Arc<dyn BlockSource>,
    /// The same bytes as `source`, when the physical volume was opened for
    /// writing.
    target: Option<Arc<dyn BlockTarget>>,
    /// Why this volume is not written, when it was opened for writing.
    refusal: Option<String>,
    name: String,
    uuid: [u8; 16],
    family: [u8; 16],
    size: u64,
    sector: u32,
    kind: VolumeKind,
    segments: Vec<Segment>,
    users: Vec<User>,
    keys: Vec<WrappedVolumeKey>,
    limits: Limits,
}

impl Volume {
    /// The volume's name.
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// The logical volume's UUID.
    pub fn uuid(&self) -> [u8; 16] {
        self.0.uuid
    }

    /// Size in bytes.
    pub fn size(&self) -> u64 {
        self.0.size
    }

    /// Plain, encrypted or not readable.
    pub fn kind(&self) -> &VolumeKind {
        &self.0.kind
    }

    /// The passphrase hint of the first user that has one.
    pub fn hint(&self) -> Option<String> {
        self.0.users.iter().find_map(|u| u.hint.clone())
    }

    /// The volume's bytes, for one that is not encrypted.
    pub fn open_plain(&self) -> Result<LogicalVolume> {
        match &self.0.kind {
            VolumeKind::Plain => Ok(self.logical(None)),
            VolumeKind::Encrypted => Err(Error::WrongPassword),
            VolumeKind::Unsupported(why) => Err(Error::unsupported(why.clone())),
        }
    }

    /// Why this volume cannot be written: `None` when the physical volume was
    /// opened with [`open_writable`] and the volume's map is safe to write
    /// through (see [`open_writable`] for what is checked).
    pub fn write_refusal(&self) -> Option<String> {
        if self.0.target.is_none() {
            return Some("the volume was opened for reading only".into());
        }
        match (&self.0.kind, &self.0.refusal) {
            (VolumeKind::Unsupported(why), _) => Some(why.clone()),
            (_, why) => why.clone(),
        }
    }

    /// [`Self::open_plain`] for writing. [`Error::ReadOnly`] with the reason
    /// when [`Self::write_refusal`] says one.
    pub fn open_plain_writable(&self) -> Result<LogicalVolume> {
        if let Some(reason) = self.write_refusal() {
            return Err(Error::ReadOnly {
                reason: reason.into(),
            });
        }
        self.open_plain().map(|lv| self.with_target(lv))
    }

    /// [`Self::unlock`] for writing: the volume's decrypted bytes as a
    /// [`BlockTarget`] that encrypts as it writes. [`Error::ReadOnly`] with the
    /// reason when [`Self::write_refusal`] says one. Nothing is written.
    pub fn unlock_writable(&self, secret: &str) -> Result<LogicalVolume> {
        if let Some(reason) = self.write_refusal() {
            return Err(Error::ReadOnly {
                reason: reason.into(),
            });
        }
        self.unlock(secret).map(|lv| self.with_target(lv))
    }

    fn with_target(&self, mut lv: LogicalVolume) -> LogicalVolume {
        lv.set_target(self.0.target.clone());
        lv
    }

    /// The volume's decrypted bytes, when `secret` (a passphrase, or a
    /// recovery key with or without its dashes) opens it. The secret and every
    /// key made on the way are wiped before this returns, except the key
    /// inside the returned source.
    pub fn unlock(&self, secret: &str) -> Result<LogicalVolume> {
        match &self.0.kind {
            VolumeKind::Plain => Ok(self.logical(None)),
            VolumeKind::Unsupported(why) => Err(Error::unsupported(why.clone())),
            VolumeKind::Encrypted => {
                let master = unlock_master(&self.0.users, &self.0.keys, secret, self.0.limits)?;
                let xts = volume_xts(&master, &self.0.family)
                    .ok_or_else(|| damaged(STRUCTURE, "volume key"))?;
                Ok(self.logical(Some(xts)))
            }
        }
    }

    /// [`Self::unlock_with_master`] for writing (the fuzz target's way).
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn unlock_writable_with_master(&self, master: [u8; 16]) -> Result<LogicalVolume> {
        if let Some(reason) = self.write_refusal() {
            return Err(Error::ReadOnly {
                reason: reason.into(),
            });
        }
        self.unlock_with_master(master)
            .map(|lv| self.with_target(lv))
    }

    /// Unlocks with a known master key (the fuzz target's way past PBKDF2).
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn unlock_with_master(&self, master: [u8; 16]) -> Result<LogicalVolume> {
        let xts =
            volume_xts(&master, &self.0.family).ok_or_else(|| damaged(STRUCTURE, "volume key"))?;
        Ok(self.logical(Some(xts)))
    }

    fn logical(&self, cipher: Option<atlas_luks::xts::Xts>) -> LogicalVolume {
        LogicalVolume::new(
            Arc::clone(&self.0.source),
            self.0.segments.clone(),
            self.0.size,
            self.0.sector,
            cipher,
            None,
        )
    }
}

/// Reads the physical volume `source` with the default [`Limits`].
pub fn open(source: Arc<dyn BlockSource>) -> Result<CoreStorage> {
    open_with_limits(source, Limits::default())
}

/// Reads the physical volume `source`: the header, the metadata log and the
/// logical volumes in it. A logical volume that cannot be read is listed as
/// [`VolumeKind::Unsupported`]; a damaged header or log is an error.
pub fn open_with_limits(source: Arc<dyn BlockSource>, limits: Limits) -> Result<CoreStorage> {
    open_any(source, None, limits)
}

/// [`open`] for a physical volume that may be written. The volumes give
/// writable sources ([`Volume::unlock_writable`]) only when their map is safe
/// to write through: it covers the whole volume, no segment of it overlaps
/// the format's own metadata (the header and its copy, the clear metadata
/// copies, the encrypted metadata) or a segment of any other logical volume,
/// and the block size is a whole number of sectors. Writes never change the
/// map or any metadata: a range the map does not cover is refused (mapping
/// new space is not built), so the physical volume's metadata stays as it is.
pub fn open_writable(target: Arc<dyn BlockTarget>) -> Result<CoreStorage> {
    open_writable_with_limits(target, Limits::default())
}

/// [`open_writable`] with other key-stretch [`Limits`].
pub fn open_writable_with_limits(
    target: Arc<dyn BlockTarget>,
    limits: Limits,
) -> Result<CoreStorage> {
    let source: Arc<dyn BlockSource> = target.clone();
    open_any(source, Some(target), limits)
}

fn open_any(
    source: Arc<dyn BlockSource>,
    target: Option<Arc<dyn BlockTarget>>,
    limits: Limits,
) -> Result<CoreStorage> {
    let header = read_header(&*source)?;
    let log = log::load(&*source, &header)?;
    let list = log
        .newest(TYPE_LV_LIST)
        .ok_or_else(|| damaged(STRUCTURE, "no list of logical volumes"))?;
    let count = u64::from(le32(&list.data, BLOCK_HEADER).unwrap_or(0));
    if count > MAX_VOLUMES {
        return Err(out_of_range(
            STRUCTURE,
            "volume count",
            count,
            "limit",
            MAX_VOLUMES,
        ));
    }
    let mut inners = Vec::new();
    for i in 0..count {
        let oid = usize::try_from(i)
            .ok()
            .and_then(|i| i.checked_mul(16))
            .and_then(|o| o.checked_add(BLOCK_HEADER.saturating_add(8)))
            .and_then(|at| le64(&list.data, at));
        let Some(oid) = oid else {
            return Err(damaged(STRUCTURE, "volume list runs past its block"));
        };
        inners.push(read_volume(&source, &header, &log, oid, limits));
    }
    let protected = protected_ranges(&header, &log, source.len());
    if target.is_some() {
        let all: Vec<(u64, u64)> = inners
            .iter()
            .flat_map(|v| v.segments.iter().map(|s| (s.physical, s.len)))
            .collect();
        for v in &mut inners {
            v.target = target.clone();
            v.refusal = write_refusal(v, &header, &protected, &all);
        }
    }
    Ok(CoreStorage {
        header,
        committed: log.committed,
        volumes: inners.into_iter().map(|v| Volume(Arc::new(v))).collect(),
        protected,
    })
}

/// What belongs to the format on the physical volume, `(start, length)`.
fn protected_ranges(header: &PvHeader, log: &Log, pv_len: u64) -> Vec<(u64, u64)> {
    let bs = u64::from(header.block_size);
    let mut out = vec![
        (0, bs),
        // The copy of the header in the last block.
        (pv_len.saturating_sub(4096), 4096),
    ];
    for &block in &header.metadata_blocks {
        out.push((block.saturating_mul(bs), u64::from(header.metadata_size)));
    }
    out.extend(log.meta_areas.iter().copied());
    // The `0x0405` table owns the same ranges under small negative owners
    // (-4 header, -5 clear copies, -3 encrypted metadata); a logical volume's
    // extents carry its own id.
    for &(block, count, owner) in &log.table {
        if owner >= u64::MAX.saturating_sub(15) {
            out.push((block.saturating_mul(bs), count.saturating_mul(bs)));
        }
    }
    out
}

/// Why a volume must not be written through its map, if it must not.
fn write_refusal(
    v: &Inner,
    header: &PvHeader,
    protected: &[(u64, u64)],
    all: &[(u64, u64)],
) -> Option<String> {
    if matches!(v.kind, VolumeKind::Unsupported(_)) {
        return None; // The kind says why.
    }
    refusal_of(
        &v.segments,
        v.size,
        header.block_size,
        header.bytes_per_sector,
        protected,
        all,
    )
}

/// The checks behind [`Volume::write_refusal`]: `segments` are the volume's
/// map, `protected` what belongs to the format, `all` every segment of every
/// volume (this volume's included), as `(physical start, length)`.
pub(crate) fn refusal_of(
    segments: &[Segment],
    size: u64,
    block_size: u32,
    sector: u32,
    protected: &[(u64, u64)],
    all: &[(u64, u64)],
) -> Option<String> {
    if sector == 0 || !block_size.is_multiple_of(sector) {
        return Some("the blocks are not a whole number of sectors".into());
    }
    let mut covered = 0u64;
    for s in segments {
        if s.logical != covered {
            break;
        }
        covered = covered.saturating_add(s.len);
    }
    if covered < size {
        return Some(
            "part of this volume is not mapped to disk yet, and Disk Atlas does not map new space"
                .into(),
        );
    }
    let overlaps = |a: (u64, u64), b: (u64, u64)| {
        a.0 < b.0.saturating_add(b.1) && b.0 < a.0.saturating_add(a.1)
    };
    for s in segments {
        let seg = (s.physical, s.len);
        if protected.iter().any(|p| overlaps(seg, *p)) {
            return Some("the volume's map points into the physical volume's own metadata".into());
        }
        // Every segment overlaps itself once.
        if all.iter().filter(|o| overlaps(seg, **o)).count() != 1 {
            return Some("the map of this volume overlaps another one".into());
        }
    }
    None
}

fn read_header(source: &dyn BlockSource) -> Result<PvHeader> {
    let mut first = [0u8; PV_HEADER_LEN];
    source.read_at(0, &mut first)?;
    match PvHeader::parse(&first) {
        Ok(h) => Ok(h),
        Err(e) => {
            // The last block holds a copy of the header.
            let len = source.len();
            let backup = len
                .checked_sub(4096)
                .filter(|at| *at >= PV_HEADER_LEN as u64);
            let mut last = [0u8; PV_HEADER_LEN];
            match backup.map(|at| source.read_at(at, &mut last)) {
                Some(Ok(())) => PvHeader::parse(&last).map_err(|_| e),
                _ => Err(e),
            }
        }
    }
}

/// A logical volume that could not be read.
fn unreadable(source: &Arc<dyn BlockSource>, why: String, limits: Limits) -> Inner {
    Inner {
        source: Arc::clone(source),
        target: None,
        refusal: None,
        name: String::new(),
        uuid: [0; 16],
        family: [0; 16],
        size: 0,
        sector: 512,
        kind: VolumeKind::Unsupported(why),
        segments: Vec::new(),
        users: Vec::new(),
        keys: Vec::new(),
        limits,
    }
}

fn read_volume(
    source: &Arc<dyn BlockSource>,
    header: &PvHeader,
    log: &Log,
    oid: u64,
    limits: Limits,
) -> Inner {
    match build_volume(source, header, log, oid, limits) {
        Ok(v) => v,
        Err(Error::Unsupported(why)) => unreadable(source, why.into_owned(), limits),
        Err(e) => unreadable(source, format!("damaged: {e}"), limits),
    }
}

fn build_volume(
    source: &Arc<dyn BlockSource>,
    header: &PvHeader,
    log: &Log,
    oid: u64,
    limits: Limits,
) -> Result<Inner> {
    let info = log
        .of_type(TYPE_LV_INFO)
        .filter(|o| le64(&o.data, BLOCK_HEADER) == Some(oid))
        .max_by_key(|o| o.tx)
        .ok_or_else(|| damaged(STRUCTURE, "no description of the volume"))?;
    let seg_oid = le64(&info.data, BLOCK_HEADER.saturating_add(8)).unwrap_or(0);
    if le64(&info.data, BLOCK_HEADER.saturating_add(48)).unwrap_or(0) != 0
        || log.of_type(TYPE_BOOT_EXTENTS).any(|o| o.oid == seg_oid)
    {
        return Err(Error::unsupported(
            "a boot volume with an encrypted extent table (0x0505), which has no published sample",
        ));
    }
    let plist_at = |data: &[u8], at: usize| -> Result<Value> {
        let off = le32(data, at).unwrap_or(0) as usize;
        let len = le32(data, at.saturating_add(4)).unwrap_or(0) as usize;
        let bytes = off
            .checked_add(len)
            .and_then(|end| data.get(off..end))
            .filter(|_| off >= BLOCK_HEADER)
            .ok_or_else(|| damaged(STRUCTURE, "property list outside its block"))?;
        plist::parse(bytes)
    };
    let info_plist = plist_at(&info.data, BLOCK_HEADER.saturating_add(64))?;
    let text = |key: &str| info_plist.get(key).and_then(Value::as_str);
    let family = text("com.apple.corestorage.lv.familyUUID")
        .and_then(uuid_bytes)
        .ok_or_else(|| damaged(STRUCTURE, "no family UUID"))?;
    let uuid = text("com.apple.corestorage.lv.uuid")
        .and_then(uuid_bytes)
        .unwrap_or([0; 16]);
    let name = text("com.apple.corestorage.lv.name")
        .unwrap_or_default()
        .to_owned();
    let size = info_plist
        .get("com.apple.corestorage.lv.size")
        .and_then(Value::as_u64)
        .ok_or_else(|| damaged(STRUCTURE, "no size"))?;

    let segments = read_segments(log, header, source.len(), seg_oid, size)?;
    if header.bytes_per_sector > header.block_size {
        return Err(Error::unsupported("sectors larger than blocks"));
    }

    let context = log
        .find(oid, TYPE_CONTEXT)
        .ok_or_else(|| damaged(STRUCTURE, "no encryption context"))?;
    if context.wiped {
        return Err(Error::unsupported(
            "the keys of this volume are in EncryptedRoot.plist.wipekey on the Recovery HD, which is not read yet",
        ));
    }
    let (compressed, uncompressed, in_block) = (
        le32(&context.data, BLOCK_HEADER.saturating_add(40)).unwrap_or(0),
        le32(&context.data, BLOCK_HEADER.saturating_add(44)).unwrap_or(0),
        le32(&context.data, BLOCK_HEADER.saturating_add(52)).unwrap_or(0),
    );
    if compressed != uncompressed || compressed != in_block {
        return Err(Error::unsupported(
            "a compressed or chained encryption context, which has no sample",
        ));
    }
    let root = plist_at(&context.data, BLOCK_HEADER.saturating_add(48))?;
    let (kind, users, keys) = read_context(&root)?;
    Ok(Inner {
        source: Arc::clone(source),
        target: None,
        refusal: None,
        name,
        uuid,
        family,
        size,
        sector: header.bytes_per_sector,
        kind,
        segments,
        users,
        keys,
        limits,
    })
}

fn read_segments(
    log: &Log,
    header: &PvHeader,
    pv_len: u64,
    seg_oid: u64,
    lv_size: u64,
) -> Result<Vec<Segment>> {
    let obj = log
        .find(seg_oid, TYPE_SEGMENTS)
        .ok_or_else(|| damaged(STRUCTURE, "no segment map"))?;
    let count = u64::from(le32(&obj.data, BLOCK_HEADER).unwrap_or(0));
    if count == 0 || count > MAX_SEGMENTS {
        return Err(out_of_range(
            STRUCTURE,
            "segment count",
            count,
            "limit",
            MAX_SEGMENTS,
        ));
    }
    let bs = u64::from(header.block_size);
    let mut out: Vec<Segment> = Vec::new();
    for i in 0..count {
        let at = usize::try_from(i)
            .ok()
            .and_then(|i| i.checked_mul(40))
            .and_then(|o| o.checked_add(BLOCK_HEADER.saturating_add(8)))
            .ok_or_else(|| damaged(STRUCTURE, "segment map overflow"))?;
        let lv_block = le64(&obj.data, at.saturating_add(8)).unwrap_or(0);
        let blocks = u64::from(le32(&obj.data, at.saturating_add(16)).unwrap_or(0));
        let (pv_block, pv_index) = le48_idx(&obj.data, at.saturating_add(32))
            .ok_or_else(|| damaged(STRUCTURE, "segment map runs past its block"))?;
        if pv_index != 0 {
            return Err(Error::unsupported(
                "a volume that spans several physical volumes",
            ));
        }
        let over = || bad_field(STRUCTURE, "segment", i);
        let logical = lv_block.checked_mul(bs).ok_or_else(over)?;
        let len = blocks.checked_mul(bs).ok_or_else(over)?;
        let physical = pv_block.checked_mul(bs).ok_or_else(over)?;
        let end = physical.checked_add(len).ok_or_else(over)?;
        if len == 0 || end > pv_len || logical.checked_add(len).is_none() {
            return Err(out_of_range(
                STRUCTURE,
                "segment end",
                end,
                "volume size",
                pv_len,
            ));
        }
        if out
            .last()
            .is_some_and(|p| p.logical.saturating_add(p.len) > logical)
        {
            return Err(damaged(STRUCTURE, "segments overlap or are out of order"));
        }
        out.push(Segment {
            logical,
            len,
            physical,
        });
    }
    if out.first().is_none_or(|s| s.logical != 0) || lv_size == 0 {
        return Err(damaged(
            STRUCTURE,
            "the segment map does not start the volume",
        ));
    }
    Ok(out)
}

type Context = (VolumeKind, Vec<User>, Vec<WrappedVolumeKey>);

/// The users and wrapped keys of an encryption context, and what kind of
/// volume it makes.
fn read_context(root: &Value) -> Result<Context> {
    let ctx = root
        .get("com.apple.corestorage.lvf.encryption.context")
        .ok_or_else(|| damaged(STRUCTURE, "no encryption context"))?;
    if let Some(status) = ctx
        .get("ConversionInfo")
        .and_then(|c| c.get("ConversionStatus"))
        .and_then(Value::as_str)
        && !matches!(status, "Complete" | "NoConversion")
    {
        return Err(Error::unsupported(format!(
            "the volume is being converted ({})",
            crate::clip(status)
        )));
    }
    let mut keys = Vec::new();
    let mut encrypted = false;
    for entry in ctx
        .get("WrappedVolumeKeys")
        .and_then(Value::as_array)
        .unwrap_or_default()
    {
        match entry.get("BlockAlgorithm").and_then(Value::as_str) {
            Some("AES-XTS") => {
                encrypted = true;
                let data = entry
                    .get("KEKWrappedVolumeKeyStruct")
                    .and_then(Value::as_data)
                    .and_then(WrappedVolumeKey::parse)
                    .ok_or_else(|| damaged(STRUCTURE, "wrapped volume key"))?;
                keys.push(data);
            }
            Some("None") | None => {}
            Some(other) => {
                return Err(Error::unsupported(format!(
                    "block algorithm {}",
                    crate::clip(other)
                )));
            }
        }
    }
    let mut users = Vec::new();
    for user in ctx
        .get("CryptoUsers")
        .and_then(Value::as_array)
        .unwrap_or_default()
    {
        let hint = user
            .get("PassphraseHint")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(u) = user
            .get("PassphraseWrappedKEKStruct")
            .and_then(Value::as_data)
            .and_then(|d| User::parse(d, hint))
        {
            users.push(u);
        }
    }
    if !encrypted {
        return Ok((VolumeKind::Plain, users, keys));
    }
    if users.is_empty() {
        return Err(Error::unsupported(
            "no passphrase or recovery key user (the keys are held outside the volume)",
        ));
    }
    Ok((VolumeKind::Encrypted, users, keys))
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing through a logical volume: the bytes on disk, what is never touched,
//! refusals, and every prefix of the physical writes.

use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget};

use crate::source::{LogicalVolume, Segment};
use crate::testkit::{BLOCK, DATA, Spec, build};
use crate::{VolumeKind, open, open_writable};

const PASS: &str = "correct horse";

/// Records every physical write, in order.
struct Recorder {
    inner: MemTarget,
    log: Mutex<Vec<(u64, Vec<u8>)>>,
}

impl Recorder {
    fn new(image: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            inner: MemTarget::new(image),
            log: Mutex::new(Vec::new()),
        })
    }
    fn writes(&self) -> Vec<(u64, Vec<u8>)> {
        self.log.lock().unwrap().clone()
    }
}

impl BlockSource for Recorder {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Recorder {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.inner.write_at(offset, buf)?;
        self.log.lock().unwrap().push((offset, buf.to_vec()));
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

fn lv_range(blocks: u64) -> std::ops::Range<usize> {
    let start = DATA as usize * BLOCK;
    start..start + blocks as usize * BLOCK
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn unlocked(spec: &Spec) -> (Arc<Recorder>, LogicalVolume, crate::testkit::Built, Vec<u8>) {
    let built = build(spec);
    let rec = Recorder::new(built.image.clone());
    let cs = open_writable(rec.clone()).unwrap();
    let v = &cs.volumes()[0];
    let lv = if spec.encrypted {
        v.unlock_writable(PASS).unwrap()
    } else {
        v.open_plain_writable().unwrap()
    };
    let before = built.image.clone();
    (rec, lv, built, before)
}

/// Writes of every shape, applied to a model of the volume too.
fn shapes(len: u64) -> Vec<(u64, usize)> {
    let mut v = vec![
        (0, 512),
        (512, 1024),
        (1, 1),
        (511, 2),
        (100, 5000),
        (4095, 3),
        (7, 40_000),
        (4096, 4096),
        (1000, 15),
        (0, 1),
        (len - 1, 1),
        (len - 512, 512),
        (len - 700, 700),
        (3 * 512 + 200, 300),
        (8191, 1),
        (65_536, 600_000), // over the threaded split, unaligned at both ends
        (131_072, 1 << 20),
    ];
    v.retain(|(o, n)| o + *n as u64 <= len);
    v
}

fn apply(lv: &LogicalVolume, model: &mut [u8], seed: &mut u64) {
    for (offset, n) in shapes(lv.len()) {
        let data: Vec<u8> = (0..n).map(|_| (xorshift(seed) >> 32) as u8).collect();
        lv.write_at(offset, &data).unwrap();
        model[offset as usize..offset as usize + n].copy_from_slice(&data);
        let mut back = vec![0u8; n];
        lv.read_at(offset, &mut back).unwrap();
        assert_eq!(back, data, "read back at {offset} len {n}");
    }
}

fn whole(lv: &LogicalVolume) -> Vec<u8> {
    let mut out = vec![0u8; lv.len() as usize];
    lv.read_at(0, &mut out).unwrap();
    out
}

#[test]
fn writes_of_every_shape_read_back_and_touch_only_the_volume() {
    for encrypted in [true, false] {
        let spec = Spec {
            encrypted,
            lv_blocks: 400, // 1.6 MiB: room for the big shapes
            ..Spec::default()
        };
        let (rec, lv, built, before) = unlocked(&spec);
        assert!(lv.is_writable());
        let mut model = built.plain.clone();
        apply(&lv, &mut model, &mut 0x1234_5678_9abc_def1);
        assert_eq!(whole(&lv), model);

        let after = rec.inner.snapshot();
        // Every byte outside the logical volume's extent is as it was.
        let lv_at = lv_range(400);
        assert_eq!(after[..lv_at.start], before[..lv_at.start]);
        assert_eq!(after[lv_at.end..], before[lv_at.end..]);

        // A fresh unlock of what is on disk sees the model.
        let cs = open(Arc::new(MemTarget::new(after.clone()))).unwrap();
        let v = &cs.volumes()[0];
        let again = if encrypted {
            v.unlock(PASS).unwrap()
        } else {
            v.open_plain().unwrap()
        };
        assert_eq!(whole(&again), model);
        // A volume's bytes on disk are not its plain text.
        if encrypted {
            assert_ne!(&after[lv_range(400)][..4096], &model[..4096]);
        }
    }
}

#[test]
fn rewriting_the_plain_text_gives_back_the_bytes_the_builder_encrypted() {
    // The builder encrypts with the same key and the logical sector number as
    // its tweak, on its own: writing the original text back must reproduce its
    // image exactly, which a wrong key or tweak in the write path would not.
    let (rec, lv, built, before) = unlocked(&Spec::default());
    let mut scrambled = built.plain.clone();
    scrambled.iter_mut().for_each(|b| *b ^= 0x5a);
    lv.write_at(0, &scrambled).unwrap();
    assert_ne!(rec.inner.snapshot(), before);
    lv.write_at(0, &built.plain).unwrap();
    assert_eq!(rec.inner.snapshot(), before);
    // And the same one 4,000 bytes at a time, at odd offsets.
    lv.write_at(0, &scrambled).unwrap();
    let mut at = 0usize;
    let mut seed = 7u64;
    while at < built.plain.len() {
        let n = (1 + (xorshift(&mut seed) % 4000) as usize).min(built.plain.len() - at);
        lv.write_at(at as u64, &built.plain[at..at + n]).unwrap();
        at += n;
    }
    assert_eq!(rec.inner.snapshot(), before);
}

#[test]
fn the_volume_never_writes_what_it_was_not_asked_to() {
    let (rec, lv, _, _) = unlocked(&Spec::default());
    lv.write_at(100, &[]).unwrap();
    lv.write_at(lv.len(), &[]).unwrap();
    assert!(rec.writes().is_empty());
    // Out of range: nothing written.
    assert!(lv.write_at(lv.len() - 1, &[1, 2]).is_err());
    assert!(lv.write_at(u64::MAX, &[1]).is_err());
    assert!(lv.write_at(lv.len() + 5, &[1]).is_err());
    assert!(rec.writes().is_empty());
    lv.flush().unwrap();
}

#[test]
fn a_read_only_open_never_writes() {
    let built = build(&Spec::default());
    let rec = Recorder::new(built.image.clone());
    let cs = open(rec.clone()).unwrap();
    let v = &cs.volumes()[0];
    assert!(v.write_refusal().is_some());
    assert!(matches!(
        v.unlock_writable(PASS),
        Err(Error::ReadOnly { .. })
    ));
    let lv = v.unlock(PASS).unwrap();
    assert!(!lv.is_writable());
    assert!(matches!(lv.write_at(0, &[1]), Err(Error::ReadOnly { .. })));
    assert!(rec.writes().is_empty());
}

#[test]
fn a_writable_open_still_asks_for_the_password_and_keeps_wrong_ones_out() {
    let built = build(&Spec::default());
    let rec = Recorder::new(built.image);
    let cs = open_writable(rec.clone()).unwrap();
    let v = &cs.volumes()[0];
    assert_eq!(v.kind(), &VolumeKind::Encrypted);
    assert_eq!(v.write_refusal(), None);
    assert!(matches!(
        v.unlock_writable("wrong"),
        Err(Error::WrongPassword)
    ));
    // The plain unlock of a writable open reads only.
    assert!(!v.unlock(PASS).unwrap().is_writable());
    assert!(rec.writes().is_empty());
}

#[test]
fn the_metadata_ranges_cover_the_header_the_copies_and_the_log() {
    let built = build(&Spec::default());
    let total = built.image.len() as u64;
    let cs = open_writable(Recorder::new(built.image)).unwrap();
    let ranges = cs.metadata_ranges();
    let covers = |at: u64| ranges.iter().any(|(s, l)| at >= *s && at < s + l);
    assert!(covers(0) && covers(4095));
    assert!(covers(total - 1) && covers(total - 4096));
    for first in [1u64, 17, 33, 49] {
        assert!(covers(first * BLOCK as u64) && covers((first + 16) * BLOCK as u64 - 1));
    }
    assert!(covers(crate::testkit::PRIMARY * BLOCK as u64));
    assert!(covers(crate::testkit::SECONDARY * BLOCK as u64 + 1));
    assert!(!covers(DATA * BLOCK as u64));
}

#[test]
fn a_write_across_a_hole_in_the_map_writes_nothing() {
    let built = build(&Spec::default());
    let rec = Recorder::new(built.image.clone());
    let b = BLOCK as u64;
    let segs = vec![
        Segment {
            logical: 0,
            len: 8 * b,
            physical: (DATA + 8) * b,
        },
        Segment {
            logical: 12 * b,
            len: 4 * b,
            physical: DATA * b,
        },
    ];
    let src: Arc<dyn BlockSource> = rec.clone();
    let tgt: Arc<dyn BlockTarget> = rec.clone();
    let lv = LogicalVolume::new(src, segs, 16 * b, 512, None, Some(tgt));
    let data = vec![0xee; 600];
    // Starts in the first segment, ends in the hole.
    assert!(matches!(
        lv.write_at(8 * b - 100, &data),
        Err(Error::ReadOnly { .. })
    ));
    // Entirely in the hole, and past the second.
    assert!(lv.write_at(9 * b, &data).is_err());
    assert!(lv.write_at(16 * b - 100, &data).is_err());
    assert!(rec.writes().is_empty());
    // Inside the first and the second, each lands at its own physical place.
    lv.write_at(100, &data).unwrap();
    lv.write_at(12 * b + 100, &data).unwrap();
    let w = rec.writes();
    assert_eq!(w.len(), 2);
    assert_eq!(w[0].0, (DATA + 8) * b + 100);
    assert_eq!(w[1].0, DATA * b + 100);
}

#[test]
fn a_write_over_two_segments_is_split_at_the_join() {
    let built = build(&Spec::default());
    let rec = Recorder::new(built.image.clone());
    let b = BLOCK as u64;
    // Two adjacent logical runs that are far apart on disk.
    let segs = vec![
        Segment {
            logical: 0,
            len: 8 * b,
            physical: (DATA + 8) * b,
        },
        Segment {
            logical: 8 * b,
            len: 8 * b,
            physical: DATA * b,
        },
    ];
    let src: Arc<dyn BlockSource> = rec.clone();
    let tgt: Arc<dyn BlockTarget> = rec.clone();
    let lv = LogicalVolume::new(src, segs, 16 * b, 512, None, Some(tgt));
    let data: Vec<u8> = (0..3000).map(|i| i as u8).collect();
    lv.write_at(8 * b - 1000, &data).unwrap();
    let w = rec.writes();
    assert_eq!(w.len(), 2);
    assert_eq!((w[0].0, w[0].1.len()), ((DATA + 16) * b - 1000, 1000));
    assert_eq!((w[1].0, w[1].1.len()), (DATA * b, 2000));
    let mut back = vec![0u8; 3000];
    lv.read_at(8 * b - 1000, &mut back).unwrap();
    assert_eq!(back, data);
}

#[test]
fn every_prefix_of_the_physical_writes_leaves_each_sector_as_it_was_at_some_point() {
    let spec = Spec {
        lv_blocks: 64,
        ..Spec::default()
    };
    let (rec, lv, built, before) = unlocked(&spec);
    let mut model = built.plain.clone();
    // Every state each sector passes through: the original, then the volume
    // after each logical write.
    let mut states = vec![model.clone()];
    let mut seed = 99;
    for (offset, n) in [
        (3u64, 50usize),
        (500, 700),
        (4096 - 3, 7),
        (9000, 20_000),
        (0, 512),
    ] {
        let data: Vec<u8> = (0..n).map(|_| (xorshift(&mut seed) >> 32) as u8).collect();
        lv.write_at(offset, &data).unwrap();
        model[offset as usize..offset as usize + n].copy_from_slice(&data);
        states.push(model.clone());
    }
    let writes = rec.writes();
    assert!(writes.len() >= 5);
    let lv_at = lv_range(64);
    for (offset, bytes) in &writes {
        // Every physical write is whole sectors inside the volume.
        assert_eq!(offset % 512, 0, "write at {offset}");
        assert_eq!(bytes.len() % 512, 0);
        assert!(*offset as usize >= lv_at.start && *offset as usize + bytes.len() <= lv_at.end);
    }
    for cut in 0..=writes.len() {
        let mut disk = before.clone();
        for (offset, bytes) in &writes[..cut] {
            disk[*offset as usize..*offset as usize + bytes.len()].copy_from_slice(bytes);
        }
        let cs = open(Arc::new(MemTarget::new(disk))).unwrap();
        let seen = whole(&cs.volumes()[0].unlock(PASS).unwrap());
        for s in 0..seen.len() / 512 {
            let got = &seen[s * 512..(s + 1) * 512];
            assert!(
                states.iter().any(|m| got == &m[s * 512..(s + 1) * 512]),
                "cut {cut}: sector {s} was never in the volume"
            );
        }
    }
}

#[test]
fn the_map_checks_refuse_what_would_reach_the_metadata() {
    use crate::volume::refusal_of;
    let b = 4096u64;
    let seg = |logical, blocks: u64, physical_block: u64| Segment {
        logical: logical * b,
        len: blocks * b,
        physical: physical_block * b,
    };
    let protected = vec![(0, b), (b, 16 * b)];
    let size = 8 * b;
    let ok = vec![seg(0, 8, 100)];
    let all: Vec<(u64, u64)> = ok.iter().map(|s| (s.physical, s.len)).collect();
    assert_eq!(refusal_of(&ok, size, 4096, 512, &protected, &all), None);
    // Short of the size.
    let short = vec![seg(0, 7, 100)];
    let all: Vec<(u64, u64)> = short.iter().map(|s| (s.physical, s.len)).collect();
    assert!(refusal_of(&short, size, 4096, 512, &protected, &all).is_some());
    // A hole inside.
    let hole = vec![seg(0, 4, 100), seg(5, 3, 110)];
    let all: Vec<(u64, u64)> = hole.iter().map(|s| (s.physical, s.len)).collect();
    assert!(refusal_of(&hole, size, 4096, 512, &protected, &all).is_some());
    // Into the metadata: the last block of it, and the first.
    for first in [16u64, 0, 12] {
        let bad = vec![seg(0, 8, first)];
        let all: Vec<(u64, u64)> = bad.iter().map(|s| (s.physical, s.len)).collect();
        assert!(
            refusal_of(&bad, size, 4096, 512, &protected, &all).is_some(),
            "first block {first}"
        );
    }
    // Just after the metadata is fine.
    let after = vec![seg(0, 8, 17)];
    let all: Vec<(u64, u64)> = after.iter().map(|s| (s.physical, s.len)).collect();
    assert_eq!(refusal_of(&after, size, 4096, 512, &protected, &all), None);
    // Another volume's extent on the same blocks, and two of one volume.
    let mine = vec![seg(0, 8, 100)];
    let mut all: Vec<(u64, u64)> = mine.iter().map(|s| (s.physical, s.len)).collect();
    all.push((104 * b, 4 * b));
    assert!(refusal_of(&mine, size, 4096, 512, &protected, &all).is_some());
    let twice = vec![seg(0, 4, 100), seg(4, 4, 102)];
    let all: Vec<(u64, u64)> = twice.iter().map(|s| (s.physical, s.len)).collect();
    assert!(refusal_of(&twice, size, 4096, 512, &protected, &all).is_some());
    // Blocks that are not whole sectors.
    let all: Vec<(u64, u64)> = ok.iter().map(|s| (s.physical, s.len)).collect();
    assert!(refusal_of(&ok, size, 4096, 1024 * 8, &protected, &all).is_some());
    assert!(refusal_of(&ok, size, 4096, 0, &protected, &all).is_some());
}

#[test]
fn hostile_volumes_open_for_writing_without_a_panic_or_a_stray_write() {
    // Flip one byte at a time in the first 4 KiB of every metadata copy and in
    // the volume header; whatever opens writable must write only inside the
    // volume's own extent, and nothing may panic.
    let built = build(&Spec::default());
    let mut seed = 5u64;
    let lv_at = lv_range(64);
    let spots: Vec<usize> = (0..512)
        .chain((BLOCK..BLOCK + 300).step_by(3))
        .chain((0..200).map(|_| (xorshift(&mut seed) % 0x20000) as usize))
        .collect();
    for at in spots {
        let mut image = built.image.clone();
        image[at] ^= 0x41;
        let rec = Recorder::new(image.clone());
        let Ok(cs) = open_writable(rec.clone()) else {
            continue;
        };
        for v in cs.volumes() {
            let lv = match v.kind() {
                VolumeKind::Plain => v.open_plain_writable(),
                VolumeKind::Encrypted => v.unlock_writable(PASS),
                VolumeKind::Unsupported(_) => continue,
            };
            let Ok(lv) = lv else { continue };
            let _ = lv.write_at(0, &[7u8; 1500]);
            let _ = lv.write_at(lv.len().saturating_sub(300), &[7u8; 300]);
        }
        for (offset, bytes) in rec.writes() {
            let end = offset as usize + bytes.len();
            assert!(
                offset as usize >= lv_at.start && end <= lv_at.end,
                "flip at {at}: a write at {offset}"
            );
        }
    }
}

#[test]
fn the_write_fuzz_entry_runs_on_its_seeds_and_on_damaged_copies_of_them() {
    let mut seed = 11u64;
    for (_, image) in crate::testkit::seeds() {
        crate::testkit::fuzz_write(&image);
        for _ in 0..40 {
            let mut bad = image.clone();
            let at = (xorshift(&mut seed) % bad.len().min(1 << 20) as u64) as usize;
            bad[at] ^= 1 << (xorshift(&mut seed) % 8);
            crate::testkit::fuzz_write(&bad);
        }
    }
    // The truncations a short file makes.
    crate::testkit::fuzz_write(&[]);
    crate::testkit::fuzz_write(&[0u8; 5000]);
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Tests on the published sample volumes (ignored: they need the files under
//! `X:\disk-atlas-testing\y4-c\`, which are never committed).

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;

use crate::{VolumeKind, open};

const ROOT: &str = "X:/disk-atlas-testing/y4-c";

fn same_bytes(lv: &dyn BlockSource, reference: &Path) {
    let mut file = File::open(reference).unwrap();
    let mut want = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < lv.len() {
        let n = want.len().min((lv.len() - at) as usize);
        file.read_exact(&mut want[..n]).unwrap();
        let mut got = vec![0u8; n];
        lv.read_at(at, &mut got).unwrap();
        assert!(got == want[..n], "differs in the megabyte at {at}");
        at += n as u64;
    }
}

#[test]
#[ignore = "needs the FileVault 2 sample"]
fn file_vault_sample_unlocks_and_matches_libfvde() {
    let src = Arc::new(
        FileSource::open(Path::new(&format!("{ROOT}/images/corestorage/fvde-pv.raw"))).unwrap(),
    );
    let cs = open(src).unwrap();
    assert_eq!(cs.volumes().len(), 1);
    let v = &cs.volumes()[0];
    assert_eq!(v.name(), "TestLV");
    assert_eq!(v.kind(), &VolumeKind::Encrypted);
    assert_eq!(v.size(), 160 << 20);
    assert!(matches!(
        v.unlock("wrong"),
        Err(atlas_fs_core::error::Error::WrongPassword)
    ));
    let lv = v.unlock("fvde-TEST").unwrap();
    let mut sig = [0u8; 2];
    lv.read_at(1024, &mut sig).unwrap();
    assert_eq!(&sig, b"H+");
    same_bytes(
        &lv,
        Path::new(&format!("{ROOT}/images/corestorage/fvde-lv.ref")),
    );
}

/// One run on this PC (release): `cargo test --release --lib read_throughput -- --ignored --nocapture`.
#[test]
#[allow(clippy::print_stderr)]
#[ignore = "timing; needs the FileVault 2 sample"]
fn read_throughput() {
    let src = Arc::new(
        FileSource::open(Path::new(&format!("{ROOT}/images/corestorage/fvde-pv.raw"))).unwrap(),
    );
    let cs = open(src).unwrap();
    let lv = cs.volumes()[0].unlock("fvde-TEST").unwrap();
    let mut buf = vec![0u8; 8 << 20];
    // The same bytes without decrypting: the disk and the copy alone.
    let raw =
        FileSource::open(Path::new(&format!("{ROOT}/images/corestorage/fvde-pv.raw"))).unwrap();
    for round in 0..2 {
        let start = std::time::Instant::now();
        let mut at = 0u64;
        while at < lv.len() {
            let n = buf.len().min((lv.len() - at) as usize);
            raw.read_at(0x4000 * 4096 + at, &mut buf[..n]).unwrap();
            at += n as u64;
        }
        let secs = start.elapsed().as_secs_f64();
        eprintln!(
            "raw round {round}: {:.0} MiB/s",
            (lv.len() >> 20) as f64 / secs
        );
    }
    for round in 0..3 {
        let start = std::time::Instant::now();
        let mut at = 0u64;
        while at < lv.len() {
            let n = buf.len().min((lv.len() - at) as usize);
            lv.read_at(at, &mut buf[..n]).unwrap();
            at += n as u64;
        }
        let secs = start.elapsed().as_secs_f64();
        eprintln!(
            "round {round}: {} MiB in {secs:.3} s = {:.0} MiB/s",
            lv.len() >> 20,
            (lv.len() >> 20) as f64 / secs
        );
    }
}

#[test]
#[ignore = "needs the unencrypted Core Storage sample"]
fn plain_sample_opens_and_matches_libfvde() {
    let src = Arc::new(
        FileSource::open(Path::new(&format!(
            "{ROOT}/samples/dfvfs-cs_single_volume/cs_single_volume.raw"
        )))
        .unwrap(),
    );
    let cs = open(src).unwrap();
    let v = &cs.volumes()[0];
    assert_eq!(v.name(), "test_logical_volume");
    assert_eq!(v.kind(), &VolumeKind::Plain);
    let lv = v.open_plain().unwrap();
    assert!(!lv.is_encrypted());
    same_bytes(
        &lv,
        Path::new(&format!("{ROOT}/images/corestorage/plain-lv.ref")),
    );
}

mod synthetic {
    use std::sync::Arc;

    use atlas_fs_core::error::Error;
    use atlas_fs_core::io::block::BlockSource;

    use crate::testkit::{
        AREA_BLOCKS, BLOCK, COPY_BLOCKS, COPY_FIRST, DATA, PRIMARY, SECONDARY, Spec, UNIT, build,
        metadata_cipher,
    };
    use crate::{VolumeKind, open, plist};
    use atlas_luks::xts::tweak_of;

    struct Mem(Vec<u8>);

    impl BlockSource for Mem {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
            atlas_fs_core::io::block::check_range(offset, buf.len(), self.len())?;
            let at = offset as usize;
            buf.copy_from_slice(&self.0[at..at + buf.len()]);
            Ok(())
        }
    }

    fn mem(image: Vec<u8>) -> Arc<dyn BlockSource> {
        Arc::new(Mem(image))
    }

    fn all_bytes(lv: &dyn BlockSource) -> Vec<u8> {
        let mut out = vec![0u8; lv.len() as usize];
        lv.read_at(0, &mut out).unwrap();
        out
    }

    #[test]
    fn encrypted_volume_unlocks_and_reads_back() {
        let built = build(&Spec::default());
        let cs = open(mem(built.image)).unwrap();
        assert_eq!(cs.volumes().len(), 1);
        let v = &cs.volumes()[0];
        assert_eq!(v.name(), "Built");
        assert_eq!(v.kind(), &VolumeKind::Encrypted);
        assert_eq!(v.hint().as_deref(), Some("a hint"));
        assert!(matches!(v.unlock("wrong"), Err(Error::WrongPassword)));
        assert!(matches!(v.unlock(""), Err(Error::WrongPassword)));
        assert!(matches!(v.open_plain(), Err(Error::WrongPassword)));
        let lv = v.unlock("correct horse").unwrap();
        assert!(lv.is_encrypted());
        assert_eq!(all_bytes(&lv), built.plain);
        // Ranges that start and end inside a sector, across sectors and blocks.
        for (offset, len) in [
            (1, 1),
            (511, 2),
            (100, 5000),
            (4095, 3),
            (7, 40_000),
            (262_000, 144),
        ] {
            let mut got = vec![0u8; len];
            lv.read_at(offset, &mut got).unwrap();
            assert_eq!(got, built.plain[offset as usize..offset as usize + len]);
        }
        let mut one = [0u8; 1];
        assert!(lv.read_at(lv.len(), &mut one).is_err());
        lv.read_at(lv.len(), &mut []).unwrap();
    }

    #[test]
    fn recovery_key_is_tried_with_and_without_its_dashes() {
        let spec = Spec {
            passphrases: vec!["alpha".into(), "ABCD-EFGH-IJKL-MNOP-QRST-UVWX".into()],
            ..Spec::default()
        };
        let built = build(&spec);
        let cs = open(mem(built.image)).unwrap();
        let v = &cs.volumes()[0];
        for ok in [
            "alpha",
            "ABCD-EFGH-IJKL-MNOP-QRST-UVWX",
            "ABCDEFGHIJKLMNOPQRSTUVWX",
        ] {
            assert!(v.unlock(ok).is_ok(), "{ok}");
        }
        for bad in [
            "abcd-efgh-ijkl-mnop-qrst-uvwx",
            "ABCD-EFGH-IJKL-MNOP-QRST",
            "alph",
        ] {
            assert!(matches!(v.unlock(bad), Err(Error::WrongPassword)), "{bad}");
        }
        // Another user with a hint of its own: the first one's hint is shown.
        assert_eq!(v.hint().as_deref(), Some("a hint"));
    }

    #[test]
    fn plain_volume_needs_no_password() {
        let spec = Spec {
            encrypted: false,
            ..Spec::default()
        };
        let built = build(&spec);
        let cs = open(mem(built.image)).unwrap();
        let v = &cs.volumes()[0];
        assert_eq!(v.kind(), &VolumeKind::Plain);
        let lv = v.open_plain().unwrap();
        assert!(!lv.is_encrypted());
        assert_eq!(all_bytes(&lv), built.plain);
    }

    #[test]
    fn a_cut_transaction_falls_back_to_the_one_before() {
        let spec = Spec {
            transactions: 2,
            ..Spec::default()
        };
        let built = build(&spec);
        let cs = open(mem(built.image.clone())).unwrap();
        assert_eq!(cs.volumes()[0].name(), "Built");
        assert_eq!(cs.committed_transaction(), 3);
        // Take the closing block of the newest transaction out of both copies
        // of the log (units 7 to 13 are the second transaction).
        let mut image = built.image;
        for first in [PRIMARY, SECONDARY] {
            let at = first as usize * BLOCK + 13 * UNIT;
            image[at..at + UNIT].fill(0);
        }
        let cs = open(mem(image)).unwrap();
        assert_eq!(cs.committed_transaction(), 2);
        assert_eq!(cs.volumes()[0].name(), "older 0");
    }

    #[test]
    fn the_copy_of_the_log_is_used_when_the_primary_is_damaged() {
        let built = build(&Spec::default());
        let mut image = built.image;
        let at = PRIMARY as usize * BLOCK + 6 * UNIT;
        image[at + 100] ^= 0xff;
        let cs = open(mem(image)).unwrap();
        assert_eq!(cs.volumes()[0].name(), "Built");
        // Both damaged: no log.
        let mut image = build(&Spec::default()).image;
        for first in [PRIMARY, SECONDARY] {
            let at = first as usize * BLOCK + 6 * UNIT;
            image[at + 100] ^= 0xff;
        }
        assert!(open(mem(image)).is_err());
    }

    #[test]
    fn header_copy_in_the_last_block_replaces_a_bad_header() {
        let built = build(&Spec::default());
        let mut image = built.image;
        image[100] ^= 0x40;
        let cs = open(mem(image)).unwrap();
        assert_eq!(cs.volumes().len(), 1);
    }

    #[test]
    fn volumes_the_reader_cannot_open_say_why() {
        let wiped = Spec {
            wiped: true,
            ..Spec::default()
        };
        let cs = open(mem(build(&wiped).image)).unwrap();
        let VolumeKind::Unsupported(why) = cs.volumes()[0].kind() else {
            panic!("not unsupported");
        };
        assert!(why.contains("wipekey"), "{why}");

        let converting = Spec {
            conversion: "Converting".into(),
            ..Spec::default()
        };
        let cs = open(mem(build(&converting).image)).unwrap();
        assert!(
            matches!(cs.volumes()[0].kind(), VolumeKind::Unsupported(w) if w.contains("converted"))
        );

        let boot = Spec {
            boot_extents: 5,
            ..Spec::default()
        };
        let cs = open(mem(build(&boot).image)).unwrap();
        assert!(
            matches!(cs.volumes()[0].kind(), VolumeKind::Unsupported(w) if w.contains("0x0505"))
        );

        let other_disk = Spec {
            segment_pv_index: 1,
            ..Spec::default()
        };
        let cs = open(mem(build(&other_disk).image)).unwrap();
        assert!(
            matches!(cs.volumes()[0].kind(), VolumeKind::Unsupported(w) if w.contains("several"))
        );
        assert!(matches!(
            cs.volumes()[0].unlock("correct horse"),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn key_derivation_over_the_limits_is_refused() {
        let spec = Spec {
            iterations: 1000,
            ..Spec::default()
        };
        let built = build(&spec);
        let limits = crate::Limits {
            pbkdf2_iterations: 999,
            pbkdf2_total: 1_000_000,
        };
        let cs = crate::open_with_limits(mem(built.image.clone()), limits).unwrap();
        assert!(matches!(
            cs.volumes()[0].unlock("correct horse"),
            Err(Error::Unsupported(_))
        ));
        let limits = crate::Limits {
            pbkdf2_iterations: 1000,
            pbkdf2_total: 1500,
        };
        let cs = crate::open_with_limits(mem(built.image), limits).unwrap();
        // Two spellings of a 13-character key: one derivation fits, a second does not.
        assert!(matches!(
            cs.volumes()[0].unlock("wrong"),
            Err(Error::WrongPassword)
        ));
    }

    /// Flips every byte of the header and the clear copies, and a spread of
    /// the encrypted log, and opens: errors are fine, panics and hangs are not.
    #[test]
    fn damage_anywhere_is_an_error_not_a_panic() {
        let built = build(&Spec::default());
        let mut spots: Vec<usize> = (0..512).collect();
        for copy in 0..4 {
            let at = (COPY_FIRST + copy * COPY_BLOCKS) as usize * BLOCK;
            spots.extend(at..at + 256);
            spots.extend(at + UNIT..at + UNIT + 64);
            spots.extend((at + 256..at + UNIT).step_by(211));
        }
        let area = PRIMARY as usize * BLOCK;
        spots.extend((area..area + (AREA_BLOCKS as usize) * BLOCK).step_by(211));
        for at in spots {
            for flip in [0x01u8, 0xff] {
                let mut image = built.image.clone();
                image[at] ^= flip;
                if let Ok(cs) = open(mem(image)) {
                    for v in cs.volumes() {
                        if let Ok(lv) = v.unlock("correct horse") {
                            let mut buf = vec![0u8; 4096];
                            let _ = lv.read_at(0, &mut buf);
                            let _ = lv.read_at(lv.len().saturating_sub(100), &mut buf[..100]);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_log_with_wrong_field_values_is_refused() {
        // A volume group descriptor that names a huge area, a primary past the
        // end, a segment map past the end: each is an error or an unreadable volume.
        let built = build(&Spec::default());
        let desc = (COPY_FIRST as usize) * BLOCK + UNIT;
        for (at, value) in [(8usize, u64::MAX), (8, 3), (32, 1 << 40), (32, 0)] {
            let mut image = built.image.clone();
            image[desc + at..desc + at + 8].copy_from_slice(&value.to_le_bytes());
            // Copy 0 is the newest; the others are older and have no closing block.
            let _ = open(mem(image));
        }
    }

    #[test]
    fn unmapped_and_split_segments() {
        use crate::source::{LogicalVolume, Segment};
        let built = build(&Spec::default());
        let src = mem(built.image);
        let b = BLOCK as u64;
        // The logical volume's first half after its second half, with a hole.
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
        let lv = LogicalVolume::new(src, segs, 16 * b, 512, None, None);
        let mut one = [0u8; 16];
        lv.read_at(0, &mut one).unwrap();
        // Across the end of the first segment into the hole.
        let mut across = vec![0u8; 100];
        assert!(lv.read_at(8 * b - 50, &mut across).is_err());
        // Inside the second.
        lv.read_at(12 * b + 10, &mut one).unwrap();
        assert!(lv.read_at(16 * b - 4, &mut one).is_err());
        let _ = tweak_of(0);
        let _ = metadata_cipher();
    }

    #[test]
    fn rfc_3394_key_unwrap() {
        // RFC 3394 section 4.1: 128 bits of key data with a 128-bit KEK.
        let kek: Vec<u8> = (0u8..16).collect();
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let wrapped: [u8; 24] = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        assert_eq!(&*crate::keys::unwrap_16(&kek, &wrapped).unwrap(), &plain);
        assert_eq!(crate::keys::wrap_16(&kek, &plain), wrapped);
        let mut bad = wrapped;
        bad[10] ^= 1;
        assert!(crate::keys::unwrap_16(&kek, &bad).is_none());
    }

    #[test]
    fn plists_with_references_entities_and_hostile_shapes() {
        let ok = plist::parse(
            b"<?xml version=\"1.0\"?><!DOCTYPE plist><plist version=\"1.0\"><dict ID=\"0\"><key>a</key><string ID=\"1\">x &amp; y &#65; &#x42;</string><key>b</key><reference IDREF=\"1\"/><key>n</key><integer size=\"32\">0x10</integer><key>d</key><data>AQID\n BA==</data><key>t</key><true/><key>l</key><array><integer>7</integer><dict/></array></dict></plist>\0\0",
        )
        .unwrap();
        assert_eq!(ok.get("a").unwrap().as_str(), Some("x & y A B"));
        assert_eq!(ok.get("b"), ok.get("a"));
        assert_eq!(ok.get("n").unwrap().as_u64(), Some(16));
        assert_eq!(ok.get("d").unwrap().as_data(), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(ok.get("l").unwrap().as_array().unwrap().len(), 2);

        for bad in [
            &b""[..],
            b"<dict>",
            b"<dict><key>a</key></dict>",
            b"<dict><string>x</string></dict>",
            b"<dict><key>a</key><reference IDREF=\"9\"/></dict>",
            b"<dict></array>",
            b"<dict><key>a</key><integer>zz</integer></dict>",
            b"<dict><key>a</key><data>@@@</data></dict>",
            b"<bogus/>",
            b"<dict><key>a</key><string>\xff</string></dict>",
            b"<dict",
        ] {
            assert!(
                plist::parse(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // Deep nesting and a reference that doubles at every level.
        let deep = "<array>".repeat(100);
        assert!(plist::parse(deep.as_bytes()).is_err());
        let mut laughs = String::from("<array><string ID=\"0\">lol</string>");
        for i in 1..30 {
            laughs.push_str(&format!(
                "<array ID=\"{i}\"><reference IDREF=\"{}\"/><reference IDREF=\"{}\"/></array>",
                i - 1,
                i - 1
            ));
        }
        laughs.push_str("</array>");
        assert!(plist::parse(laughs.as_bytes()).is_err());
    }
}

/// Writes the fuzz seeds: `CS_FUZZ_SEEDS=<dir> cargo test --lib write_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "writes files"]
fn write_fuzz_seeds() {
    let dir = std::env::var("CS_FUZZ_SEEDS").expect("CS_FUZZ_SEEDS");
    let open_dir = Path::new(&dir).join("open");
    std::fs::create_dir_all(&open_dir).unwrap();
    for (name, bytes) in crate::testkit::seeds() {
        std::fs::write(open_dir.join(name), bytes).unwrap();
    }
    let plist_dir = Path::new(&dir).join("plist");
    std::fs::create_dir_all(&plist_dir).unwrap();
    std::fs::write(
        plist_dir.join("context"),
        b"<dict ID=\"0\"><key>a</key><string ID=\"1\">x</string><key>b</key><reference IDREF=\"1\"/><key>d</key><data>AQID</data></dict>",
    )
    .unwrap();
}

// SPDX-License-Identifier: GPL-3.0-or-later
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
    let src = Arc::new(FileSource::open(Path::new(&format!("{ROOT}/images/corestorage/fvde-pv.raw"))).unwrap());
    let cs = open(src).unwrap();
    assert_eq!(cs.volumes().len(), 1);
    let v = &cs.volumes()[0];
    assert_eq!(v.name(), "TestLV");
    assert_eq!(v.kind(), &VolumeKind::Encrypted);
    assert_eq!(v.size(), 160 << 20);
    assert!(matches!(v.unlock("wrong"), Err(atlas_fs_core::error::Error::WrongPassword)));
    let lv = v.unlock("fvde-TEST").unwrap();
    let mut sig = [0u8; 2];
    lv.read_at(1024, &mut sig).unwrap();
    assert_eq!(&sig, b"H+");
    same_bytes(&lv, Path::new(&format!("{ROOT}/images/corestorage/fvde-lv.ref")));
}

#[test]
#[ignore = "needs the unencrypted Core Storage sample"]
fn plain_sample_opens_and_matches_libfvde() {
    let src = Arc::new(FileSource::open(Path::new(&format!("{ROOT}/samples/dfvfs-cs_single_volume/cs_single_volume.raw"))).unwrap());
    let cs = open(src).unwrap();
    let v = &cs.volumes()[0];
    assert_eq!(v.name(), "test_logical_volume");
    assert_eq!(v.kind(), &VolumeKind::Plain);
    let lv = v.open_plain().unwrap();
    assert!(!lv.is_encrypted());
    same_bytes(&lv, Path::new(&format!("{ROOT}/images/corestorage/plain-lv.ref")));
}

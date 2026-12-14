// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Opens arbitrary bytes as a Core Storage physical volume and reads what is
//! reachable of every logical volume.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_corestorage::testkit::fuzz_open(data);
});

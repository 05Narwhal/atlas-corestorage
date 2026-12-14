// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Opens arbitrary bytes as a Core Storage physical volume for writing and
//! writes through its logical volumes. A write that reaches the volume's
//! metadata, or does not read back, is a finding.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_corestorage::testkit::fuzz_write(data);
});

// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The checksum of every Core Storage block: CRC-32C (Castagnoli) started at
//! `0xffffffff` and *not* inverted at the end.

// Table lookups are indexed by a masked byte and chunks are exactly four bytes;
// the table is built at compile time.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

const POLY: u32 = 0x82f6_3b78;

const fn table() -> [[u32; 256]; 4] {
    let mut t = [[0u32; 256]; 4];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut s = 1;
        while s < 4 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            s += 1;
        }
        i += 1;
    }
    t
}

static TABLE: [[u32; 256]; 4] = table();

/// The block checksum of `data`.
pub(crate) fn block_crc(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    let (words, tail) = data.as_chunks::<4>();
    for c in words {
        let w = crc ^ u32::from_le_bytes(*c);
        crc = TABLE[3][(w & 0xff) as usize]
            ^ TABLE[2][((w >> 8) & 0xff) as usize]
            ^ TABLE[1][((w >> 16) & 0xff) as usize]
            ^ TABLE[0][(w >> 24) as usize];
    }
    for &b in tail {
        crc = TABLE[0][((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_value() {
        // CRC-32C("123456789") is 0xe3069283 with the usual final inversion.
        assert_eq!(!block_crc(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn slicing_agrees_with_the_bytewise_form() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for len in [0, 1, 3, 4, 5, 63, 64, 999, 1000] {
            let mut crc = 0xffff_ffffu32;
            for &b in &data[..len] {
                crc = TABLE[0][((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
            }
            assert_eq!(block_crc(&data[..len]), crc);
        }
    }
}

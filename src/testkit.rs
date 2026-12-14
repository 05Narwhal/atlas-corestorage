// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! A builder of small synthetic physical volumes, in the layout measured on
//! the published samples (clear metadata copies, an encrypted transaction log
//! of 8192-byte blocks, one logical volume). `test-util` only.
//!
//! Layout, in 4096-byte blocks: the header at 0, four 16-block metadata
//! copies from block 1 ([`COPY_FIRST`], [`COPY_BLOCKS`]), the encrypted
//! metadata at [`PRIMARY`] and its copy at [`SECONDARY`] ([`AREA_BLOCKS`] each), the
//! logical volume from [`DATA`], and a copy of the header in the last block.

use atlas_luks::kdf::{Hash, pbkdf2};
use atlas_luks::xts::{Xts, tweak_of};

use crate::crc::block_crc;
use crate::keys::{volume_xts, wrap_16};

pub const BLOCK: usize = 4096;
pub const UNIT: usize = 8192;
pub const COPY_FIRST: u64 = 1;
pub const COPY_BLOCKS: u64 = 16;
pub const PRIMARY: u64 = 65;
pub const SECONDARY: u64 = 97;
pub const AREA_BLOCKS: u64 = 32;
pub const DATA: u64 = 130;

pub const PV_UUID: [u8; 16] = *b"PHYSICALVOLUME01";
pub const GROUP_UUID: [u8; 16] = *b"GROUPUUID0000001";
pub const FAMILY_UUID: [u8; 16] = [
    0x1f, 0x01, 0xca, 0x34, 0x5f, 0x6c, 0x41, 0x23, 0xac, 0x0c, 0xb0, 0xa2, 0x56, 0x88, 0x9d, 0xb2,
];
pub const MASTER: [u8; 16] = *b"VOLUMEMASTERKEY1";
pub const KEK: [u8; 16] = *b"KEYENCRYPTINGKEY";
pub const HEADER_KEY: [u8; 16] = *b"PVHEADERKEYDATA1";
pub const LV_OID: u64 = 0xa;

/// What to build.
#[derive(Clone)]
pub struct Spec {
    /// One user per passphrase (a recovery key is just another one).
    pub passphrases: Vec<String>,
    /// The hint of the first user.
    pub hint: String,
    /// PBKDF2 rounds (kept small: tests run in debug builds).
    pub iterations: u32,
    /// Whether the logical volume is encrypted.
    pub encrypted: bool,
    /// Blocks of the logical volume.
    pub lv_blocks: u64,
    /// The volume's name.
    pub name: String,
    /// Transactions: each is written whole; the last is the newest. A copy of
    /// the clear metadata carries the number of the newest and the others the
    /// one before it.
    pub transactions: u64,
    /// The context says the keys are on the Recovery HD.
    pub wiped: bool,
    /// The conversion status the context carries.
    pub conversion: String,
    /// The `0x0505` object id of the volume's description.
    pub boot_extents: u64,
    /// Physical volume index of the segment.
    pub segment_pv_index: u16,
    /// What the logical volume holds, from its first byte (zeros after it);
    /// empty: a pattern that differs in every sector.
    pub payload: Vec<u8>,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            passphrases: vec!["correct horse".into()],
            hint: "a hint".into(),
            iterations: 3,
            encrypted: true,
            lv_blocks: 64,
            name: "Built".into(),
            transactions: 1,
            wiped: false,
            conversion: "NoConversion".into(),
            boot_extents: 0,
            segment_pv_index: 0,
            payload: Vec::new(),
        }
    }
}

/// A built volume.
pub struct Built {
    /// The physical volume.
    pub image: Vec<u8>,
    /// What the logical volume holds in the clear.
    pub plain: Vec<u8>,
}

/// The bytes of logical volume sector `n` in the clear.
fn pattern(n: u64) -> [u8; 512] {
    let mut out = [0u8; 512];
    let mut x = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for b in &mut out {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 24) as u8;
    }
    out
}

/// A metadata block of `block_type` with `body` after the header, checksummed.
pub fn block(block_type: u16, tx: u64, oid: u64, index: u64, body: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; UNIT];
    b[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    b[8..10].copy_from_slice(&1u16.to_le_bytes());
    b[10..12].copy_from_slice(&block_type.to_le_bytes());
    b[16..24].copy_from_slice(&tx.to_le_bytes());
    b[24..32].copy_from_slice(&oid.to_le_bytes());
    b[32..40].copy_from_slice(&index.to_le_bytes());
    b[40..48].copy_from_slice(&oid.to_le_bytes());
    b[48..52].copy_from_slice(&(UNIT as u32).to_le_bytes());
    b[64..64 + body.len()].copy_from_slice(body);
    seal(&mut b);
    b
}

/// Writes the checksum of `block` after its size field.
pub fn seal(block: &mut [u8]) {
    let size = u32::from_le_bytes(block[48..52].try_into().unwrap()) as usize;
    let crc = block_crc(&block[8..size]);
    block[0..4].copy_from_slice(&crc.to_le_bytes());
}

fn plist_block(
    block_type: u16,
    tx: u64,
    oid: u64,
    index: u64,
    head: &[u8],
    at: usize,
    xml: &str,
) -> Vec<u8> {
    let mut body = vec![0u8; UNIT - 64];
    body[..head.len()].copy_from_slice(head);
    let mut b = block(block_type, tx, oid, index, &body);
    b[at..at + xml.len()].copy_from_slice(xml.as_bytes());
    seal(&mut b);
    b
}

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn user_struct(passphrase: &str, salt: [u8; 16], iterations: u32) -> Vec<u8> {
    let mut derived = [0u8; 16];
    pbkdf2(
        Hash::Sha256,
        passphrase.as_bytes(),
        &salt,
        iterations,
        &mut derived,
    );
    let wrapped = wrap_16(&derived, &KEK);
    let mut s = vec![0u8; 284];
    s[0..4].copy_from_slice(&3u32.to_le_bytes());
    s[4..8].copy_from_slice(&16u32.to_le_bytes());
    s[8..24].copy_from_slice(&salt);
    s[24..28].copy_from_slice(&16u32.to_le_bytes());
    s[28..32].copy_from_slice(&24u32.to_le_bytes());
    s[32..56].copy_from_slice(&wrapped);
    s[168..172].copy_from_slice(&iterations.to_le_bytes());
    s
}

fn key_struct() -> Vec<u8> {
    let mut s = vec![0u8; 256];
    s[0..4].copy_from_slice(&2u32.to_le_bytes());
    s[4..8].copy_from_slice(&24u32.to_le_bytes());
    s[8..32].copy_from_slice(&wrap_16(&KEK, &MASTER));
    s
}

fn context_xml(spec: &Spec) -> String {
    let mut users = String::new();
    for (i, p) in spec.passphrases.iter().enumerate() {
        let mut salt = [0u8; 16];
        salt.iter_mut()
            .enumerate()
            .for_each(|(k, b)| *b = (i * 16 + k) as u8 ^ 0x5a);
        let hint = if i == 0 {
            format!("<string ID=\"8\">{}</string>", spec.hint)
        } else {
            "<reference IDREF=\"8\"/>".to_string()
        };
        users.push_str(&format!(
            "<dict><key>PassphraseWrappedKEKStruct</key><data>{}</data><key>PassphraseHint</key>{hint}</dict>",
            b64(&user_struct(p, salt, spec.iterations)),
        ));
    }
    let key = if spec.encrypted {
        format!(
            "<dict><key>BlockAlgorithm</key><string>AES-XTS</string><key>KEKWrappedVolumeKeyStruct</key><data>{}</data></dict>",
            b64(&key_struct())
        )
    } else {
        "<dict><key>BlockAlgorithm</key><string>None</string><key>KEKWrappedVolumeKeyStruct</key><data></data></dict>"
            .to_string()
    };
    let users = if spec.encrypted { users } else { String::new() };
    format!(
        "<dict ID=\"0\"><key>com.apple.corestorage.lvf.encryption.context</key><dict ID=\"1\"><key>CryptoUsers</key><array ID=\"2\">{users}</array><key>WrappedVolumeKeys</key><array ID=\"3\">{key}</array><key>ConversionInfo</key><dict><key>ConversionStatus</key><string>{}</string></dict></dict></dict>",
        spec.conversion
    )
}

fn info_xml(spec: &Spec) -> String {
    format!(
        "<dict ID=\"0\"><key>com.apple.corestorage.lv.familyUUID</key><string>1F01CA34-5F6C-4123-AC0C-B0A256889DB2</string><key>com.apple.corestorage.lv.name</key><string>{}</string><key>com.apple.corestorage.lv.size</key><integer size=\"64\">{:#x}</integer><key>com.apple.corestorage.lv.uuid</key><string>420AF122-CF73-4A30-8B0A-A593A65FBEF5</string></dict>",
        spec.name,
        spec.lv_blocks * BLOCK as u64
    )
}

/// The blocks of one transaction, ending with its commit block.
pub fn transaction(spec: &Spec, tx: u64, name: &str, first_index: u64) -> Vec<Vec<u8>> {
    let mut spec = spec.clone();
    spec.name = name.to_string();
    let mut list = vec![0u8; 16];
    list[0..4].copy_from_slice(&1u32.to_le_bytes());
    list[8..16].copy_from_slice(&LV_OID.to_le_bytes());
    let mut areas = vec![0u8; 8 + 48];
    areas[0..4].copy_from_slice(&1u32.to_le_bytes());
    areas[8..16].copy_from_slice(&PRIMARY.to_le_bytes());
    areas[16..24].copy_from_slice(&AREA_BLOCKS.to_le_bytes());
    areas[24..32].copy_from_slice(&0xffff_ffff_ffff_fffdu64.to_le_bytes());
    let mut segs = vec![0u8; 8 + 40];
    segs[0..4].copy_from_slice(&1u32.to_le_bytes());
    segs[16..24].copy_from_slice(&0u64.to_le_bytes());
    segs[24..28].copy_from_slice(&(spec.lv_blocks as u32).to_le_bytes());
    let phys = DATA | (u64::from(spec.segment_pv_index) << 48);
    segs[40..48].copy_from_slice(&phys.to_le_bytes());
    let mut info_head = vec![0u8; 72];
    info_head[0..8].copy_from_slice(&LV_OID.to_le_bytes());
    info_head[8..16].copy_from_slice(&8u64.to_le_bytes());
    info_head[48..56].copy_from_slice(&spec.boot_extents.to_le_bytes());
    let info = info_xml(&spec);
    info_head[64..68].copy_from_slice(&184u32.to_le_bytes());
    info_head[68..72].copy_from_slice(&(info.len() as u32).to_le_bytes());
    let ctx = context_xml(&spec);
    let mut ctx_head = vec![0u8; 56];
    ctx_head[40..44].copy_from_slice(&(ctx.len() as u32).to_le_bytes());
    ctx_head[44..48].copy_from_slice(&(ctx.len() as u32).to_le_bytes());
    ctx_head[48..52].copy_from_slice(&944u32.to_le_bytes());
    ctx_head[52..56].copy_from_slice(&(ctx.len() as u32).to_le_bytes());
    let mut out = vec![
        block(0x0013, tx, 0, first_index, &[]),
        block(0x0105, tx, 2, first_index + 1, &list),
        block(0x0405, tx, 7, first_index + 2, &areas),
        block(0x0305, tx, 8, first_index + 3, &segs),
    ];
    if spec.wiped {
        let mut w = vec![0u8; UNIT];
        w[0..8].copy_from_slice(b"LVFwiped");
        w[10..12].copy_from_slice(&0x0019u16.to_le_bytes());
        w[16..24].copy_from_slice(&tx.to_le_bytes());
        w[24..32].copy_from_slice(&LV_OID.to_le_bytes());
        out.push(w);
    } else {
        out.push(plist_block(
            0x0019,
            tx,
            LV_OID,
            first_index + 4,
            &ctx_head,
            944,
            &ctx,
        ));
    }
    out.push(plist_block(
        0x001a,
        tx,
        0xb,
        first_index + 5,
        &info_head,
        184,
        &info,
    ));
    out.push(block(0x0011, tx, 0, first_index + 6, &[]));
    out
}

fn pv_header(blocks_total: u64, copies: &[u64]) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    h[8..10].copy_from_slice(&1u16.to_le_bytes());
    h[10..12].copy_from_slice(&0x10u16.to_le_bytes());
    h[48..52].copy_from_slice(&512u32.to_le_bytes());
    h[64..72].copy_from_slice(&(blocks_total * BLOCK as u64).to_le_bytes());
    h[88..90].copy_from_slice(b"CS");
    h[90..94].copy_from_slice(&1u32.to_le_bytes());
    h[94..96].copy_from_slice(&(copies.len() as u16).to_le_bytes());
    h[96..100].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    h[100..104].copy_from_slice(&((COPY_BLOCKS * BLOCK as u64) as u32).to_le_bytes());
    for (i, c) in copies.iter().enumerate() {
        h[104 + 8 * i..112 + 8 * i].copy_from_slice(&c.to_le_bytes());
    }
    h[168..172].copy_from_slice(&16u32.to_le_bytes());
    h[172..176].copy_from_slice(&2u32.to_le_bytes());
    h[176..192].copy_from_slice(&HEADER_KEY);
    h[304..320].copy_from_slice(&PV_UUID);
    h[320..336].copy_from_slice(&GROUP_UUID);
    let crc = block_crc(&h[8..]);
    h[0..4].copy_from_slice(&crc.to_le_bytes());
    h
}

/// The cipher of the encrypted metadata, as the format has it.
pub fn metadata_cipher() -> Xts {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&HEADER_KEY);
    key[16..].copy_from_slice(&PV_UUID);
    Xts::new(&key).unwrap()
}

/// Builds the volume `spec` describes.
pub fn build(spec: &Spec) -> Built {
    let total = DATA + spec.lv_blocks + 1;
    let mut image = vec![0u8; usize::try_from(total).unwrap() * BLOCK];
    let copies: Vec<u64> = (0..4).map(|i| COPY_FIRST + i * COPY_BLOCKS).collect();
    let header = pv_header(total, &copies);
    image[..512].copy_from_slice(&header);
    let last = (total as usize - 1) * BLOCK;
    image[last..last + 512].copy_from_slice(&header);

    // The encrypted log: every transaction whole, then the area is encrypted.
    let mut units: Vec<Vec<u8>> = Vec::new();
    for t in 0..spec.transactions {
        let tx = 2 + t;
        let name = if t + 1 == spec.transactions {
            spec.name.clone()
        } else {
            format!("older {t}")
        };
        let blocks = transaction(spec, tx, &name, units.len() as u64);
        units.extend(blocks);
    }
    let newest = 1 + spec.transactions;
    let xts = metadata_cipher();
    let mut area = vec![0u8; (AREA_BLOCKS as usize) * BLOCK];
    for (i, u) in units.iter().enumerate() {
        let mut enc = u.clone();
        xts.encrypt_with_tweak(tweak_of(i as u64), &mut enc);
        area[i * UNIT..(i + 1) * UNIT].copy_from_slice(&enc);
    }
    for first in [PRIMARY, SECONDARY] {
        let at = first as usize * BLOCK;
        image[at..at + area.len()].copy_from_slice(&area);
    }

    // The clear copies: a header block and the volume group descriptor.
    for (i, first) in copies.iter().enumerate() {
        let tx = if i == 0 {
            newest
        } else {
            newest.saturating_sub(1).max(1)
        };
        let mut body = vec![0u8; UNIT - 64];
        body[156..160].copy_from_slice(&(UNIT as u32).to_le_bytes());
        let b = block(0x0011, tx, 0, 0, &body);
        let at = *first as usize * BLOCK;
        image[at..at + UNIT].copy_from_slice(&b);
        let d = at + UNIT;
        image[d + 8..d + 16].copy_from_slice(&AREA_BLOCKS.to_le_bytes());
        image[d + 32..d + 40].copy_from_slice(&PRIMARY.to_le_bytes());
        image[d + 40..d + 48].copy_from_slice(&SECONDARY.to_le_bytes());
    }

    // The logical volume.
    let lv_key = volume_xts(&MASTER, &FAMILY_UUID).unwrap();
    let mut plain = Vec::with_capacity(spec.lv_blocks as usize * BLOCK);
    for n in 0..spec.lv_blocks * 8 {
        let mut s = if spec.payload.is_empty() {
            pattern(n)
        } else {
            let mut sector = [0u8; 512];
            let from = (n as usize * 512).min(spec.payload.len());
            let to = (from + 512).min(spec.payload.len());
            sector[..to - from].copy_from_slice(&spec.payload[from..to]);
            sector
        };
        plain.extend_from_slice(&s);
        if spec.encrypted {
            lv_key.encrypt_with_tweak(tweak_of(n), &mut s);
        }
        let at = DATA as usize * BLOCK + n as usize * 512;
        image[at..at + 512].copy_from_slice(&s);
    }
    Built { image, plain }
}

/// Entry point of the `open` fuzz target: opens `data` as a physical volume
/// and reads what is reachable. Encrypted volumes are read with the master key
/// of [`build`] (a passphrase would put PBKDF2 into the hot loop).
pub fn fuzz_open(data: &[u8]) {
    use atlas_fs_core::io::block::BlockSource;
    use std::sync::Arc;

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
            let at = usize::try_from(offset).unwrap_or(usize::MAX);
            buf.copy_from_slice(&self.0[at..at + buf.len()]);
            Ok(())
        }
    }
    let Ok(cs) = crate::open(Arc::new(Mem(data.to_vec()))) else {
        return;
    };
    for v in cs.volumes() {
        let lv = match v.kind() {
            crate::VolumeKind::Plain => v.open_plain(),
            crate::VolumeKind::Encrypted => v.unlock_with_master(MASTER),
            crate::VolumeKind::Unsupported(_) => continue,
        };
        let Ok(lv) = lv else { continue };
        use atlas_fs_core::io::block::BlockSource as _;
        let len = lv.len();
        let mut buf = vec![0u8; 3000];
        for at in [0, 1, 511, len / 2, len.saturating_sub(1500)] {
            let n = buf
                .len()
                .min(usize::try_from(len.saturating_sub(at)).unwrap_or(0));
            let _ = lv.read_at(at, &mut buf[..n]);
        }
    }
}

/// Entry point of the `plist` fuzz target.
pub fn fuzz_plist(data: &[u8]) {
    let _ = crate::plist::parse(data);
}

/// The seed inputs of the `open` fuzz target.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("encrypted", build(&Spec::default()).image),
        (
            "plain",
            build(&Spec {
                encrypted: false,
                ..Spec::default()
            })
            .image,
        ),
        (
            "two-transactions",
            build(&Spec {
                transactions: 2,
                passphrases: vec!["a".into(), "ABCD-EFGH-IJKL-MNOP-QRST-UVWX".into()],
                ..Spec::default()
            })
            .image,
        ),
    ]
}

/// Entry point of the `write` fuzz target: opens `data` as a physical volume
/// for writing, unlocks its volumes with the master key of [`build`] and
/// writes through them. A write that lands outside the volume's own extent
/// (the format's metadata, another volume) panics, which is the finding; so
/// does a successful write that does not read back.
pub fn fuzz_write(data: &[u8]) {
    use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget};
    use std::sync::{Arc, Mutex};

    /// A target that checks every write against the ranges the volume says
    /// are its own metadata.
    struct Guard {
        inner: MemTarget,
        protected: Mutex<Vec<(u64, u64)>>,
    }
    impl BlockSource for Guard {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
            self.inner.read_at(offset, buf)
        }
    }
    impl BlockTarget for Guard {
        fn write_at(&self, offset: u64, buf: &[u8]) -> atlas_fs_core::error::Result<()> {
            let end = offset.saturating_add(buf.len() as u64);
            for (s, l) in self.protected.lock().unwrap().iter() {
                assert!(
                    end <= *s || offset >= s.saturating_add(*l),
                    "a write at {offset} of {} bytes reaches the metadata at {s}",
                    buf.len()
                );
            }
            self.inner.write_at(offset, buf)
        }
        fn flush(&self) -> atlas_fs_core::error::Result<()> {
            Ok(())
        }
    }
    let guard = Arc::new(Guard {
        inner: MemTarget::new(data.to_vec()),
        protected: Mutex::new(Vec::new()),
    });
    let Ok(cs) = crate::open_writable(guard.clone()) else {
        return;
    };
    *guard.protected.lock().unwrap() = cs.metadata_ranges().to_vec();
    let mut state = data.iter().take(64).fold(0x9e37_79b9u64, |a, b| {
        a.rotate_left(5) ^ u64::from(*b).wrapping_mul(0x100_0000_01b3)
    }) | 1;
    for v in cs.volumes() {
        let lv = match v.kind() {
            crate::VolumeKind::Plain => v.open_plain_writable(),
            crate::VolumeKind::Encrypted => v.unlock_writable_with_master(MASTER),
            crate::VolumeKind::Unsupported(_) => continue,
        };
        let Ok(lv) = lv else { continue };
        let len = lv.len();
        for _ in 0..6 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let n = usize::try_from(state % 5000).unwrap_or(0) + 1;
            let at = (state >> 20) % len.saturating_add(100).max(1);
            let bytes = vec![(state >> 40) as u8; n];
            if lv.write_at(at, &bytes).is_ok() {
                let mut back = vec![0u8; n];
                lv.read_at(at, &mut back).unwrap();
                assert!(back == bytes, "a write at {at} does not read back");
            }
        }
    }
}

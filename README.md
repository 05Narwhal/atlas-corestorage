# atlas-corestorage

Read Apple Core Storage volumes in pure Rust, with no driver, no mounting and no `unsafe`: FileVault 2 and "Mac OS Extended (Journaled, Encrypted)" volumes unlocked by passphrase or recovery key, and unencrypted Core Storage volumes (converted volumes, the single-disk part of a Fusion Drive). Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family; the logical volume is an `atlas-fs-core` `BlockSource`, so the HFS+ reader opens it unchanged.

## Quick start

```rust,no_run
use std::sync::Arc;
use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open("partition.img".as_ref())?);
let storage = atlas_corestorage::open(source)?;
let volume = &storage.volumes()[0];
let bytes = volume.unlock("passphrase")?; // a BlockSource over the decrypted volume
println!("{} bytes", bytes.len());
// For writing: open the physical volume with `open_writable(target)` (an
// `Arc<dyn BlockTarget>`) and use `volume.unlock_writable("passphrase")?`.
# Ok::<(), atlas_fs_core::error::Error>(())
```

## Features

| Area | Supported |
|---|---|
| Physical volume | header with checksum (and the copy in the last block), the clear metadata copies, the encrypted transaction log (AES-XTS), newest committed transaction |
| Logical volumes | name, size, family UUID, segment map (logical to physical blocks), one physical volume |
| Keys | passphrase users (PBKDF2-HMAC-SHA256, AES key wrap), recovery key as typed or with its dashes added or removed |
| Reading | decrypts 512-byte sectors (the header's sector size) with AES-XTS-128 as they are read; unencrypted volumes pass straight through |
| Writing | `open_writable` and `Volume::unlock_writable` give a `BlockTarget` that encrypts as it writes (the HFS+ writer runs on it unchanged), inside the extents the volume already maps; a range the map does not cover is refused before anything is written, and the physical volume's metadata is never touched |

Not supported (each is reported with a clear message and the other volumes still open): volumes whose keys are in `EncryptedRoot.plist.wipekey` on the Recovery HD, compressed or chained encryption contexts, a conversion in progress, volume groups of several disks (Fusion Drives), the `0x0505` extent table of boot volumes. Writing never maps new space or changes the metadata: a volume whose map has holes, reaches into the format's own metadata or overlaps another volume is not written at all.

## Safety on hostile input

Every length, offset, count and block number from the volume is validated; parsers return errors and never panic. Keys and the passphrase live in `zeroize`d buffers and no key-holding type is `Debug`. `fuzz/` holds a `cargo-fuzz` target that opens arbitrary bytes and reads what is reachable, with a published sample as its seed.

## How it was verified

On two published sample volumes (the `log2timeline/dfvfs` test data: a FileVault 2 volume with passphrase `fvde-TEST` and an unencrypted Core Storage volume), the whole logical volume read through this crate is byte for byte what libfvde's Python bindings export, and `fsck.hfsplus -n` finds nothing in it.

## Format notes

The layout follows the libfvde project's *FileVault Drive Encryption (FVDE)* specification (Choudary, Metz), checked on the samples. Differences found: the PBKDF2 iteration count of a passphrase struct is at byte 168, not 172; the encrypted metadata is encrypted per 8192-byte unit with the unit's number as the tweak; the committed transaction is the newest one an intact clear copy names whose closing `0x0011` block is in the log.

## Install

```toml
[dependencies]
atlas-corestorage = "26.1.1-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

## Licence

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license ([LICENSE-MIT](LICENSE-MIT)) at your option.

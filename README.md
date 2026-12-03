# atlas-corestorage

Read Apple Core Storage volumes in pure Rust, with no driver, no mounting and no `unsafe`: FileVault 2 and "Mac OS Extended (Journaled, Encrypted)" volumes unlocked by passphrase or recovery key, and unencrypted Core Storage volumes (converted volumes, the single-disk part of a Fusion Drive). Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family; the logical volume is an `atlas-fs-core` `BlockSource`, so the HFS+ reader opens it unchanged.

```rust,no_run
use std::sync::Arc;
use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open("partition.img".as_ref())?);
let storage = atlas_corestorage::open(source)?;
let volume = &storage.volumes()[0];
let bytes = volume.unlock("passphrase")?; // a BlockSource over the decrypted volume
println!("{} bytes", bytes.len());
# Ok::<(), atlas_fs_core::error::Error>(())
```

## Features

| Area | Supported |
|---|---|
| Physical volume | header with checksum (and the copy in the last block), the clear metadata copies, the encrypted transaction log (AES-XTS), newest committed transaction |
| Logical volumes | name, size, family UUID, segment map (logical to physical blocks), one physical volume |
| Keys | passphrase users (PBKDF2-HMAC-SHA256, AES key wrap), recovery key as typed or with its dashes added or removed |
| Reading | decrypts 512-byte sectors (the header's sector size) with AES-XTS-128 as they are read; unencrypted volumes pass straight through |

Not supported (each is reported with a clear message and the other volumes still open): volumes whose keys are in `EncryptedRoot.plist.wipekey` on the Recovery HD, compressed or chained encryption contexts, a conversion in progress, volume groups of several disks (Fusion Drives), the `0x0505` extent table of boot volumes. Nothing is written yet.

## Safety on hostile input

Every length, offset, count and block number from the volume is validated; parsers return errors and never panic. Keys and the passphrase live in `zeroize`d buffers and no key-holding type is `Debug`. `fuzz/` holds a `cargo-fuzz` target that opens arbitrary bytes and reads what is reachable, with a published sample as its seed.

## How it was verified

On two published sample volumes (the `log2timeline/dfvfs` test data: a FileVault 2 volume with passphrase `fvde-TEST` and an unencrypted Core Storage volume), the whole logical volume read through this crate is byte for byte what libfvde's Python bindings export, and `fsck.hfsplus -n` finds nothing in it.

## Format notes

The layout follows the libfvde project's *FileVault Drive Encryption (FVDE)* specification (Choudary, Metz), checked on the samples. Differences found: the PBKDF2 iteration count of a passphrase struct is at byte 168, not 172; the encrypted metadata is encrypted per 8192-byte unit with the unit's number as the tweak; the committed transaction is the newest one an intact clear copy names whose closing `0x0011` block is in the log.

## Licence

GPL-3.0-or-later.

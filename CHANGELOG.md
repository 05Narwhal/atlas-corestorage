# Changelog

## 26.1.1-a

- Licence: MIT OR Apache-2.0 (was GPL-3.0-or-later). The version moves to 26.1.1-a so the new licence is on crates.io; earlier releases keep theirs.

## 26.1.0-a

First release: Core Storage physical volumes of Disk Atlas as their own crate.

- Reads the physical volume header, the clear metadata copies and the encrypted transaction log; lists the logical volumes.
- Unlocks FileVault 2 and Mac OS Extended (Journaled, Encrypted) volumes by passphrase or recovery key; unencrypted volumes open at once.
- `LogicalVolume` maps logical to physical blocks and decrypts as it reads.

# Changelog

## 26.1.1-a

- Licence: MIT OR Apache-2.0.

## 26.1.0-a

First release: Core Storage physical volumes of Disk Atlas as their own crate.

- Reads the physical volume header, the clear metadata copies and the encrypted transaction log; lists the logical volumes.
- Unlocks FileVault 2 and Mac OS Extended (Journaled, Encrypted) volumes by passphrase or recovery key; unencrypted volumes open at once.
- `LogicalVolume` maps logical to physical blocks and decrypts as it reads.

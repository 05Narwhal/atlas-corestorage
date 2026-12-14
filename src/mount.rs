// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! [`mount`]: a physical volume as a container of logical volumes, each ready
//! or waiting for its passphrase.

use std::sync::Arc;

use crate::volume::{Volume, VolumeKind, open};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{ContainerVolume, FileSystem, LockedVolume, VolumeState};
use atlas_fs_core::io::block::BlockSource;

/// What opens the file system inside a logical volume: given its bytes,
/// the mounted file system (HFS+, in practice).
pub type Mounter = fn(Arc<dyn BlockSource>) -> Result<Arc<dyn FileSystem>>;

/// Mounts a source that holds a Core Storage physical volume: one container
/// volume per logical volume. An unencrypted one is mounted at once with
/// `mounter`; an encrypted one is locked until `unlock` is given its
/// passphrase or recovery key. A volume that cannot be read is in the `Failed`
/// state; a header or log that cannot be read at all is one failed volume; a
/// read error is an error.
pub fn mount(source: Arc<dyn BlockSource>, mounter: Mounter) -> Result<Vec<ContainerVolume>> {
    let volumes = match open(source) {
        Ok(cs) => cs.volumes().to_vec(),
        Err(e @ (Error::Io { .. } | Error::AccessDenied { .. })) => return Err(e),
        Err(e) => return Ok(vec![ContainerVolume::new("", None, VolumeState::Failed(e))]),
    };
    Ok(volumes
        .into_iter()
        .map(|volume| {
            let name = volume.name().to_owned();
            let state = match volume.kind() {
                VolumeKind::Plain => match volume.open_plain() {
                    Ok(lv) => match mounter(Arc::new(lv)) {
                        Ok(fs) => VolumeState::Ready(fs),
                        Err(e) => VolumeState::Failed(e),
                    },
                    Err(e) => VolumeState::Failed(e),
                },
                VolumeKind::Encrypted => VolumeState::Locked(Arc::new(Locked { volume, mounter })),
                VolumeKind::Unsupported(why) => {
                    VolumeState::Failed(Error::unsupported(why.clone()))
                }
            };
            ContainerVolume::new(name, None, state)
        })
        .collect())
}

struct Locked {
    volume: Volume,
    mounter: Mounter,
}

impl LockedVolume for Locked {
    fn hint(&self) -> Option<String> {
        self.volume.hint()
    }

    fn unlock(&self, password: &str) -> Result<Arc<dyn FileSystem>> {
        let lv = self.volume.unlock(password)?;
        (self.mounter)(Arc::new(lv))
    }
}

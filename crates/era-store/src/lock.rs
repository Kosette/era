//! Process-wide non-blocking exclusive lock for mutating local state operations
//! (install, repair, import, move, uninstall, cleanup).

use std::fs::{File, OpenOptions};
use std::path::Path;

use fs2::FileExt;

use crate::error::{Result, StoreError};
use crate::paths::EraPaths;

/// RAII exclusive lock guard backed by `<data_dir>/ops.lock`.
///
/// Prevents concurrent mutating `era` invocations from racing on installation
/// directories, manifest blobs, or the resume journal. Automatically released
/// on drop or process exit.
pub struct OpsLock {
    file: File,
}

impl OpsLock {
    /// Attempts to acquire the exclusive operation lock without blocking.
    ///
    /// Returns [`StoreError::OperationInProgress`] immediately if another
    /// `era` process currently holds the lock.
    pub fn try_acquire(paths: &EraPaths) -> Result<Self> {
        Self::try_acquire_at(&paths.ops_lock_file)
    }

    pub fn try_acquire_at(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;

        match file.try_lock_exclusive() {
            Ok(()) => Ok(Self { file }),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                Err(StoreError::OperationInProgress(lock_path.to_path_buf()))
            }
            // fs2 maps contention errors to OS-specific codes (e.g. ERROR_LOCK_VIOLATION on Windows).
            Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                Err(StoreError::OperationInProgress(lock_path.to_path_buf()))
            }
            Err(e) => Err(e.into()),
        }
    }
}

impl Drop for OpsLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

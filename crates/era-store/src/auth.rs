//! Atomic, file-locked, 0600-permissioned OAuth session persistence.
//!
//! Fixes the lock-ordering race present in Legendary's `LockedJSONData` by keeping the
//! OS file lock held throughout temp-file creation, `fsync`, and atomic `rename`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use era_api::AuthSession;
use fs2::FileExt;
use tempfile::Builder;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::paths::EraPaths;

pub struct AuthStore<'a> {
    paths: &'a EraPaths,
}

impl<'a> AuthStore<'a> {
    pub fn new(paths: &'a EraPaths) -> Self {
        Self { paths }
    }

    fn open_lock(&self) -> Result<fs::File> {
        if let Some(parent) = self.paths.auth_lock_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.paths.auth_lock_file)?;
        Ok(f)
    }

    pub fn load(&self) -> Result<Option<AuthSession>> {
        let lock = self.open_lock()?;
        lock.lock_shared()?;
        let res = if !self.paths.auth_file.exists() {
            Ok(None)
        } else {
            let bytes = Zeroizing::new(fs::read(&self.paths.auth_file)?);
            let session: AuthSession = serde_json::from_slice(&bytes)?;
            Ok(Some(session))
        };
        let _ = lock.unlock();
        res
    }

    pub fn save(&self, session: &AuthSession) -> Result<()> {
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;
        let res = write_secret_json_atomic(&self.paths.auth_file, session);
        let _ = lock.unlock();
        res
    }

    pub fn delete(&self) -> Result<()> {
        let lock = self.open_lock()?;
        lock.lock_exclusive()?;
        let res = match fs::remove_file(&self.paths.auth_file) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        };
        let _ = lock.unlock();
        res
    }
}

fn write_secret_json_atomic<T: serde::Serialize>(target: &Path, value: &T) -> Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let serialized = Zeroizing::new(serde_json::to_vec_pretty(value)?);

    let mut tmp = Builder::new()
        .prefix(".auth.")
        .suffix(".tmp")
        .tempfile_in(parent)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    tmp.write_all(&serialized)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

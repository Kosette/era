use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use era_manifest::{Manifest, validate_relative_path};
use tracing::{debug, warn};

use crate::error::{DownloaderError, Result};

/// Clears the read-only permission bit on a path if it exists so overwrite/removal succeeds.
/// On Unix, only adds owner-write (`0o200`) rather than making the file world-writable.
pub fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o200);
            }
            #[cfg(not(unix))]
            {
                perms.set_readonly(false);
            }
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// Checks whether the filesystem containing `target_dir` (or its nearest existing ancestor)
/// has at least `required_bytes` available.
pub fn check_free_space(target_dir: &Path, required_bytes: u64) -> Result<()> {
    if required_bytes == 0 {
        return Ok(());
    }
    let mut probe = target_dir;
    while !probe.exists() {
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p,
            _ => break,
        }
    }
    let available = fs2::available_space(probe)?;
    if available < required_bytes {
        return Err(DownloaderError::InsufficientDiskSpace {
            path: probe.to_path_buf(),
            required: required_bytes,
            available,
        });
    }
    Ok(())
}

/// Safely removes all files listed in `manifest` inside `install_dir` and prunes empty directories.
pub fn uninstall_manifest_files(install_dir: &Path, manifest: &Manifest) -> Result<usize> {
    let mut dirs_to_prune: BTreeSet<PathBuf> = BTreeSet::new();
    let mut removed = 0usize;

    for fm in &manifest.files {
        let rel = match validate_relative_path(&fm.filename) {
            Ok(p) => p,
            Err(e) => {
                warn!(filename = %fm.filename, error = %e, "Skipping unsafe path during uninstall");
                continue;
            }
        };
        let full = install_dir.join(&rel);
        if let Some(parent) = rel.parent() {
            let mut cur = parent.to_path_buf();
            while !cur.as_os_str().is_empty() {
                dirs_to_prune.insert(cur.clone());
                if !cur.pop() {
                    break;
                }
            }
        }
        clear_readonly(&full);
        match fs::remove_file(&full) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!(path = %full.display(), error = %e, "Failed to remove file"),
        }
    }

    // Prune deepest directories first.
    let mut sorted_dirs: Vec<PathBuf> = dirs_to_prune.into_iter().collect();
    sorted_dirs.sort_by_key(|a| std::cmp::Reverse(a.as_os_str().len()));
    for rel_dir in sorted_dirs {
        let full_dir = install_dir.join(&rel_dir);
        let _ = fs::remove_dir(&full_dir);
    }
    let _ = fs::remove_dir(install_dir);

    debug!(removed, dir = %install_dir.display(), "Uninstalled manifest files");
    Ok(removed)
}

/// Moves a game directory from `src` to `dst`.
/// Uses atomic `fs::rename` on the same filesystem, falling back to recursive copy + remove on `EXDEV`.
pub fn move_directory(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_cross_device(&e) => {
            copy_dir_recursive(src, dst)?;
            fs::remove_dir_all(src)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn is_cross_device(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(18) // EXDEV
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(17) // ERROR_NOT_SAME_DEVICE
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(entry.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &dst_path)?;
            #[cfg(windows)]
            {
                let _ = target;
                fs::copy(entry.path(), &dst_path)?;
            }
        } else {
            fs::copy(entry.path(), &dst_path)?;
        }
    }
    Ok(())
}

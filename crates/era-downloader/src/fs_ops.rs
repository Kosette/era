use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use era_manifest::{Manifest, validate_relative_path};
use tracing::{debug, warn};

use crate::error::{DownloaderError, Result};

/// Clears the read-only permission bit on a path if it exists so overwrite/removal succeeds.
/// Skips symlinks so the symlink target's permissions are never altered.
/// On Unix, only adds owner-write (`0o200`) rather than making the file world-writable.
pub fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o200);
            }
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            {
                // On Windows, `set_readonly(false)` only clears FILE_ATTRIBUTE_READONLY;
                // Unix is handled safely above via `PermissionsExt::set_mode`.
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
            _ => {
                probe = Path::new(".");
                break;
            }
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
/// Rejects moving a directory into itself or its own descendant.
/// Uses atomic `fs::rename` on the same filesystem, falling back to space-checked
/// recursive copy + remove on `EXDEV`.
pub fn move_directory(src: &Path, dst: &Path) -> Result<()> {
    let canon_src = fs::canonicalize(src)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let resolved_dst = if dst.exists() {
        fs::canonicalize(dst)?
    } else if let (Some(parent), Some(name)) = (dst.parent(), dst.file_name()) {
        fs::canonicalize(parent)?.join(name)
    } else {
        dst.to_path_buf()
    };

    if resolved_dst == canon_src {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "source and destination directories are identical",
        )
        .into());
    }
    if resolved_dst.starts_with(&canon_src) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot move a directory inside itself",
        )
        .into());
    }

    match fs::rename(&canon_src, &resolved_dst) {
        Ok(()) => Ok(()),
        Err(e) if is_cross_device(&e) => {
            let needed = dir_disk_size(&canon_src);
            let target_parent = resolved_dst.parent().unwrap_or(&resolved_dst);
            check_free_space(target_parent, needed)?;
            copy_dir_recursive(&canon_src, &resolved_dst)?;
            fs::remove_dir_all(&canon_src)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn dir_disk_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                total = total.saturating_add(dir_disk_size(&e.path()));
            }
        }
        return total;
    }
    0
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn move_directory_rejects_self_and_descendant() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("GameA");
        fs::create_dir_all(&src).unwrap();

        assert!(move_directory(&src, &src).is_err());
        assert!(move_directory(&src, &src.join("nested").join("GameA")).is_err());
    }

    #[test]
    fn check_free_space_handles_nonexistent_relative_path() {
        assert!(check_free_space(Path::new("nonexistent_rel_a/b/c"), 1).is_ok());
    }
}

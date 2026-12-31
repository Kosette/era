use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use era_manifest::{Manifest, ManifestError, validate_relative_path, validate_symlink_target};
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

/// Rejects `path` if it exists on disk as a symbolic link.
pub fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ManifestError::UnsafePath {
            path: path.display().to_string(),
            reason: "refusing to follow symlink target",
        }
        .into()),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Safely removes a single file or symbolic link (including Windows directory symlinks)
/// without following it. Returns `Ok(true)` if removed or `Ok(false)` if not found.
pub fn remove_entry_nofollow(path: &Path) -> std::io::Result<bool> {
    clear_readonly(path);
    let remove_res = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && meta.file_type().is_symlink() => fs::remove_dir(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    match remove_res {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Shared symlink-safe ancestor traversal under `root`.
/// When `create_missing` is true, creates missing parent components one level at a time.
/// When `create_missing` is false, returns `Ok(None)` as soon as a missing parent is encountered.
fn walk_safe_parent_dirs(root: &Path, rel: &Path, create_missing: bool) -> Result<Option<PathBuf>> {
    if create_missing {
        fs::create_dir_all(root)?;
    } else if !root.exists() {
        return Ok(None);
    }

    let canon_root = fs::canonicalize(root)?;
    let mut cur = canon_root.clone();

    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            let Component::Normal(seg) = comp else {
                return Err(ManifestError::UnsafePath {
                    path: rel.display().to_string(),
                    reason: "non-normal parent directory component",
                }
                .into());
            };
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(ManifestError::UnsafePath {
                        path: cur.display().to_string(),
                        reason: "symlink directory component is forbidden",
                    }
                    .into());
                }
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(ManifestError::UnsafePath {
                        path: cur.display().to_string(),
                        reason: "parent path component is not a directory",
                    }
                    .into());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !create_missing {
                        return Ok(None);
                    }
                    if let Err(create_err) = fs::create_dir(&cur) {
                        // Concurrent workers may create the same directory simultaneously; re-validate.
                        if create_err.kind() == std::io::ErrorKind::AlreadyExists {
                            let meta = fs::symlink_metadata(&cur)?;
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                return Err(ManifestError::UnsafePath {
                                    path: cur.display().to_string(),
                                    reason: "concurrently created parent is not a real directory",
                                }
                                .into());
                            }
                        } else {
                            return Err(create_err.into());
                        }
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    let canon_parent = fs::canonicalize(&cur)?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(ManifestError::UnsafePath {
            path: rel.display().to_string(),
            reason: "resolved parent directory escapes target root",
        }
        .into());
    }
    Ok(Some(canon_parent))
}

/// Safely ensures all parent directories for relative path `rel` exist under `root`
/// without traversing or creating through any symbolic link / junction component.
/// Returns the canonicalized parent directory verified to remain inside `canonicalize(root)`.
pub fn ensure_safe_parent_dirs(root: &Path, rel: &Path) -> Result<PathBuf> {
    walk_safe_parent_dirs(root, rel, true)?
        .ok_or_else(|| std::io::Error::other("failed to resolve created parent directory").into())
}

/// Validates that an existing path `root.join(rel)` has no symbolic link / junction
/// ancestor directory components and stays within `canonicalize(root)`.
/// When `allow_leaf_symlink` is false, also rejects if the final leaf entry is a symlink.
pub fn check_existing_path_contained(
    root: &Path,
    rel: &Path,
    allow_leaf_symlink: bool,
) -> Result<PathBuf> {
    let Some(canon_parent) = walk_safe_parent_dirs(root, rel, false)? else {
        return Ok(root.join(rel));
    };

    let full = match rel.file_name() {
        Some(name) => canon_parent.join(name),
        None => {
            return Err(ManifestError::UnsafePath {
                path: rel.display().to_string(),
                reason: "path missing filename",
            }
            .into());
        }
    };

    if !allow_leaf_symlink {
        reject_if_symlink(&full)?;
    }

    Ok(full)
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
/// Rejects removing through symlinked ancestor directories so uninstall can never delete files outside `install_dir`.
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
        let full = match check_existing_path_contained(install_dir, &rel, true) {
            Ok(p) => p,
            Err(e) => {
                warn!(filename = %fm.filename, error = %e, "Skipping symlink-escaping path during uninstall");
                continue;
            }
        };
        if let Some(parent) = rel.parent() {
            let mut cur = parent.to_path_buf();
            while !cur.as_os_str().is_empty() {
                dirs_to_prune.insert(cur.clone());
                if !cur.pop() {
                    break;
                }
            }
        }
        match remove_entry_nofollow(&full) {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(e) => warn!(path = %full.display(), error = %e, "Failed to remove file"),
        }
    }

    // Prune deepest real directories first (never following symlinked directories).
    let mut sorted_dirs: Vec<PathBuf> = dirs_to_prune.into_iter().collect();
    sorted_dirs.sort_by_key(|a| std::cmp::Reverse(a.as_os_str().len()));
    for rel_dir in sorted_dirs {
        if let Ok(full_dir) = check_existing_path_contained(install_dir, &rel_dir, false) {
            let _ = fs::remove_dir(&full_dir);
        }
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
            let needed = entry_disk_size(&canon_src);
            let target_parent = resolved_dst.parent().unwrap_or(&resolved_dst);
            check_free_space(target_parent, needed)?;
            copy_dir_recursive(&canon_src, &resolved_dst)?;
            fs::remove_dir_all(&canon_src)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Recursively computes disk usage in bytes for a file or directory without following symlinks.
pub fn entry_disk_size(path: &Path) -> u64 {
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
                total = total.saturating_add(entry_disk_size(&e.path()));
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
    copy_dir_recursive_inner(src, src, dst)
}

fn copy_dir_recursive_inner(src_root: &Path, cur_src: &Path, cur_dst: &Path) -> Result<()> {
    fs::create_dir_all(cur_dst)?;
    for entry in fs::read_dir(cur_src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = cur_dst.join(entry.file_name());
        if ty.is_symlink() {
            let raw_target = fs::read_link(&src_path)?;
            let rel_link =
                src_path
                    .strip_prefix(src_root)
                    .map_err(|_| ManifestError::UnsafePath {
                        path: src_path.display().to_string(),
                        reason: "symlink path outside source directory",
                    })?;
            let target_str = raw_target
                .to_str()
                .ok_or_else(|| ManifestError::UnsafePath {
                    path: raw_target.display().to_string(),
                    reason: "non-UTF-8 symlink target",
                })?;
            let validated_target = validate_symlink_target(rel_link, target_str)?;

            #[cfg(unix)]
            std::os::unix::fs::symlink(&validated_target, &dst_path)?;

            #[cfg(windows)]
            {
                let win_target =
                    PathBuf::from(validated_target.to_string_lossy().replace('/', "\\"));
                let is_dir_link = fs::metadata(&src_path).map(|m| m.is_dir()).unwrap_or(false);
                let res = if is_dir_link {
                    std::os::windows::fs::symlink_dir(&win_target, &dst_path)
                } else {
                    std::os::windows::fs::symlink_file(&win_target, &dst_path)
                };
                if let Err(e) = res {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!(
                            "failed to recreate Windows symlink '{}' -> '{}' during move: {e} (enable Windows Developer Mode or run as Administrator)",
                            dst_path.display(),
                            win_target.display()
                        ),
                    )
                    .into());
                }
            }
        } else if ty.is_dir() {
            copy_dir_recursive_inner(src_root, &src_path, &dst_path)?;
        } else if ty.is_file() {
            fs::copy(&src_path, &dst_path)?;
        } else {
            warn!(path = %src_path.display(), "Skipping non-regular filesystem entry during move");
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

    #[cfg(unix)]
    #[test]
    fn copy_dir_recursive_preserves_contained_symlink_and_rejects_escape() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();

        let src = tmp.path().join("src_ok");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(src.join("lib")).unwrap();
        fs::write(src.join("lib/real.so"), b"elf").unwrap();
        std::os::unix::fs::symlink("../lib/real.so", src.join("bin/link.so")).unwrap();

        let dst = tmp.path().join("dst_ok");
        copy_dir_recursive(&src, &dst).unwrap();
        assert_eq!(
            fs::read_link(dst.join("bin/link.so")).unwrap(),
            PathBuf::from("../lib/real.so")
        );

        // Escaping symlink must be rejected without copying outside data.
        let bad_src = tmp.path().join("src_bad");
        fs::create_dir_all(&bad_src).unwrap();
        std::os::unix::fs::symlink("../outside.txt", bad_src.join("escape.txt")).unwrap();
        let bad_dst = tmp.path().join("dst_bad");
        let err = copy_dir_recursive(&bad_src, &bad_dst).unwrap_err();
        assert!(matches!(
            err,
            DownloaderError::Manifest(ManifestError::UnsafePath { .. })
        ));
    }
}

//! Thread-safe bounded file-descriptor pool & positional scatter-writer.
//!
//! Uses `pwrite` (`write_all_at` on Unix, `seek_write` on Windows) over an `Arc<File>`
//! LRU cache so multiple worker threads can scatter-write non-overlapping slices concurrently
//! while keeping open file descriptors strictly bounded (default 64).

use std::fs::{self, File, OpenOptions};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use era_manifest::ManifestError;
use lru::LruCache;

use crate::error::{DownloaderError, Result};
use crate::fs_ops::{
    check_existing_path_contained, clear_readonly, ensure_safe_parent_dirs, reject_if_symlink,
};
use crate::planner::{LocalCopySlice, PlannedFile, WriteSlice};

struct FileSlot {
    plan: PlannedFile,
    initialized: AtomicBool,
    init_lock: Mutex<()>,
    remaining_slices: AtomicUsize,
}

pub struct ScatterWriter {
    install_dir: PathBuf,
    slots: Vec<FileSlot>,
    fd_cache: Mutex<LruCache<usize, Arc<File>>>,
    files_completed: AtomicUsize,
}

impl ScatterWriter {
    pub fn new(install_dir: PathBuf, files: Vec<PlannedFile>, max_open_files: usize) -> Self {
        let cap = NonZeroUsize::new(max_open_files.max(4)).unwrap();
        let slots = files
            .into_iter()
            .map(|plan| {
                let rem = plan.total_slices;
                FileSlot {
                    plan,
                    initialized: AtomicBool::new(false),
                    init_lock: Mutex::new(()),
                    remaining_slices: AtomicUsize::new(rem),
                }
            })
            .collect();

        Self {
            install_dir,
            slots,
            fd_cache: Mutex::new(LruCache::new(cap)),
            files_completed: AtomicUsize::new(0),
        }
    }

    pub fn files_completed(&self) -> usize {
        self.files_completed.load(Ordering::Relaxed)
    }

    pub fn total_files(&self) -> usize {
        self.slots.len()
    }

    /// Finalizes any files that had 0 remaining slices (e.g., fully resumed or 0-slice).
    pub fn finalize_already_complete(&self) -> Result<()> {
        for (id, slot) in self.slots.iter().enumerate() {
            if slot.remaining_slices.load(Ordering::Acquire) == 0 {
                self.finalize_file(id)?;
            }
        }
        Ok(())
    }

    /// Copies all locally reusable chunk slices from existing files into their staging files.
    /// Returns total bytes copied from disk.
    pub fn execute_local_copies(&self, file_id: usize) -> Result<u64> {
        let slot = &self.slots[file_id];
        if slot.plan.local_copies.is_empty() {
            return Ok(0);
        }
        let dst = self.get_or_open(file_id)?;
        let mut total_copied = 0u64;
        let mut buf = Vec::new();

        // Validate source file stays strictly within `install_dir` and is not a symlink.
        let safe_src =
            check_existing_path_contained(&self.install_dir, &slot.plan.rel_path, false)?;
        let src = open_existing_regular_file(&safe_src)?;

        for LocalCopySlice {
            src_offset,
            dst_offset,
            len,
            ..
        } in &slot.plan.local_copies
        {
            let n = *len as usize;
            buf.resize(n, 0);
            read_exact_at(&src, &mut buf, *src_offset)?;
            write_all_at(&dst, &buf, *dst_offset)?;
            total_copied += u64::from(*len);

            if slot.remaining_slices.fetch_sub(1, Ordering::AcqRel) == 1 {
                drop(dst);
                drop(src);
                self.finalize_file(file_id)?;
                return Ok(total_copied);
            }
        }

        Ok(total_copied)
    }

    /// Scatter-writes every slice referencing `chunk_data` directly to its target file offsets.
    /// Returns total bytes written.
    pub fn write_chunk_slices(
        &self,
        chunk_guid: &str,
        chunk_data: &[u8],
        slices: &[WriteSlice],
    ) -> Result<u64> {
        let mut total_written = 0u64;

        for ws in slices {
            let start = ws.chunk_offset as usize;
            let end = start.checked_add(ws.len as usize).ok_or_else(|| {
                DownloaderError::ChunkPartOutOfBounds {
                    guid: chunk_guid.to_string(),
                    offset: ws.chunk_offset,
                    size: ws.len,
                    window: chunk_data.len(),
                }
            })?;
            if end > chunk_data.len() {
                return Err(DownloaderError::ChunkPartOutOfBounds {
                    guid: chunk_guid.to_string(),
                    offset: ws.chunk_offset,
                    size: ws.len,
                    window: chunk_data.len(),
                });
            }

            let file = self.get_or_open(ws.file_id)?;
            write_all_at(&file, &chunk_data[start..end], ws.file_offset)?;
            drop(file);
            total_written += u64::from(ws.len);

            let slot = &self.slots[ws.file_id];
            if slot.remaining_slices.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.finalize_file(ws.file_id)?;
            }
        }

        Ok(total_written)
    }

    fn resolve_safe_staging(&self, plan: &PlannedFile) -> Result<(PathBuf, PathBuf)> {
        let safe_parent = ensure_safe_parent_dirs(&self.install_dir, &plan.rel_path)?;
        let target_name = plan
            .rel_path
            .file_name()
            .ok_or_else(|| ManifestError::UnsafePath {
                path: plan.filename.clone(),
                reason: "missing filename",
            })?;
        let safe_target = safe_parent.join(target_name);
        let mut staging_name = target_name.to_os_string();
        staging_name.push(".era.tmp");
        let safe_staging = safe_parent.join(staging_name);
        Ok((safe_staging, safe_target))
    }

    fn get_or_open(&self, file_id: usize) -> Result<Arc<File>> {
        // Fast path: check LRU cache.
        {
            let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = cache.get(&file_id) {
                return Ok(Arc::clone(f));
            }
        }

        let slot = &self.slots[file_id];
        let (safe_staging, _) = self.resolve_safe_staging(&slot.plan)?;

        // One-time file initialization (symlink-safe mkdir + create_new/resume + set_len).
        if !slot.initialized.load(Ordering::Acquire) {
            let _guard = slot.init_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !slot.initialized.load(Ordering::Relaxed) {
                reject_if_symlink(&safe_staging)?;

                let f = if slot.plan.resume_existing_staging
                    && fs::symlink_metadata(&safe_staging)
                        .map(|m| m.file_type().is_file() && m.len() == slot.plan.file_size)
                        .unwrap_or(false)
                {
                    clear_readonly(&safe_staging);
                    open_existing_regular_file_rw(&safe_staging)?
                } else {
                    if let Ok(meta) = fs::symlink_metadata(&safe_staging) {
                        if meta.file_type().is_symlink() {
                            return Err(ManifestError::UnsafePath {
                                path: safe_staging.display().to_string(),
                                reason: "refusing to overwrite symlink staging file",
                            }
                            .into());
                        }
                        clear_readonly(&safe_staging);
                        fs::remove_file(&safe_staging)?;
                    }
                    // `create_new(true)` uses O_CREAT|O_EXCL / CREATE_NEW, never following symlinks.
                    let f = OpenOptions::new()
                        .create_new(true)
                        .read(true)
                        .write(true)
                        .open(&safe_staging)?;
                    f.set_len(slot.plan.file_size)?;
                    f
                };

                slot.initialized.store(true, Ordering::Release);
                let arc = Arc::new(f);
                let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.put(file_id, Arc::clone(&arc));
                return Ok(arc);
            }
        }

        let f = open_existing_regular_file_rw(&safe_staging)?;
        let arc = Arc::new(f);
        let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.put(file_id, Arc::clone(&arc));
        Ok(arc)
    }

    fn finalize_file(&self, file_id: usize) -> Result<()> {
        // Evict open handle from LRU cache before chmod/rename (crucial on Windows & clean on Unix).
        {
            let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            let _ = cache.pop(&file_id);
        }

        let plan = &self.slots[file_id].plan;
        let (safe_staging, safe_target) = self.resolve_safe_staging(plan)?;

        if plan.use_staging && safe_staging.symlink_metadata().is_ok() {
            reject_if_symlink(&safe_staging)?;

            #[cfg(unix)]
            if plan.executable {
                use std::os::unix::fs::PermissionsExt;
                let meta = fs::symlink_metadata(&safe_staging)?;
                if meta.file_type().is_file() {
                    let mut perms = meta.permissions();
                    perms.set_mode(perms.mode() | 0o111);
                    fs::set_permissions(&safe_staging, perms)?;
                }
            }

            clear_readonly(&safe_target);
            rename_replace(&safe_staging, &safe_target)?;
        }

        self.files_completed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn open_existing_regular_file(path: &Path) -> Result<File> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ManifestError::UnsafePath {
            path: path.display().to_string(),
            reason: "expected regular file, found symlink or non-file",
        }
        .into());
    }
    let f = File::open(path)?;
    verify_same_regular_file(&f, &lmeta, path)?;
    Ok(f)
}

fn open_existing_regular_file_rw(path: &Path) -> Result<File> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ManifestError::UnsafePath {
            path: path.display().to_string(),
            reason: "expected regular staging file, found symlink or non-file",
        }
        .into());
    }
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    verify_same_regular_file(&f, &lmeta, path)?;
    Ok(f)
}

fn verify_same_regular_file(f: &File, lmeta: &fs::Metadata, path: &Path) -> Result<()> {
    let fmeta = f.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(ManifestError::UnsafePath {
            path: path.display().to_string(),
            reason: "opened descriptor is not a regular file",
        }
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(ManifestError::UnsafePath {
                path: path.display().to_string(),
                reason: "file changed concurrently during open",
            }
            .into());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = lmeta;
    }
    Ok(())
}

fn rename_replace(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        // Retry briefly in case antivirus or indexing briefly holds a handle on `.era.tmp` or target.
        let mut last_err = None;
        for attempt in 0u64..5 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(50 * attempt));
            }
            if let Ok(meta) = fs::symlink_metadata(dst) {
                clear_readonly(dst);
                let rm_res = if meta.is_dir() && meta.file_type().is_symlink() {
                    fs::remove_dir(dst)
                } else {
                    fs::remove_file(dst)
                };
                if let Err(e) = rm_res
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    last_err = Some(e);
                    continue;
                }
            }
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err
            .unwrap_or_else(|| std::io::Error::other("rename failed"))
            .into())
    }
}

/// Safely creates empty files (via atomic staging), validated symlinks, and removes obsolete files,
/// rejecting any operation that would traverse a symbolic link directory outside `install_dir`.
pub fn apply_metadata_file_ops(
    install_dir: &Path,
    empty_files: &[impl AsRef<Path>],
    symlinks: &[(impl AsRef<Path>, impl AsRef<Path>)],
    files_to_delete: &[impl AsRef<Path>],
) -> Result<()> {
    for rel in empty_files {
        let rel = rel.as_ref();
        let safe_parent = ensure_safe_parent_dirs(install_dir, rel)?;
        let fname = rel.file_name().ok_or_else(|| ManifestError::UnsafePath {
            path: rel.display().to_string(),
            reason: "empty file path missing filename",
        })?;
        let safe_target = safe_parent.join(fname);
        let mut tmp_name = fname.to_os_string();
        tmp_name.push(".era.tmp");
        let safe_tmp = safe_parent.join(tmp_name);

        reject_if_symlink(&safe_tmp)?;
        if safe_tmp.symlink_metadata().is_ok() {
            clear_readonly(&safe_tmp);
            fs::remove_file(&safe_tmp)?;
        }
        // Create empty staging file with O_CREAT|O_EXCL / CREATE_NEW and atomically rename.
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&safe_tmp)?;
        clear_readonly(&safe_target);
        rename_replace(&safe_tmp, &safe_target)?;
    }

    for (rel_link, rel_target) in symlinks {
        let rel_link = rel_link.as_ref();
        let rel_target = rel_target.as_ref();
        let safe_parent = ensure_safe_parent_dirs(install_dir, rel_link)?;
        let fname = rel_link
            .file_name()
            .ok_or_else(|| ManifestError::UnsafePath {
                path: rel_link.display().to_string(),
                reason: "symlink path missing filename",
            })?;
        let safe_link = safe_parent.join(fname);

        if let Ok(meta) = fs::symlink_metadata(&safe_link) {
            clear_readonly(&safe_link);
            if meta.is_dir() && meta.file_type().is_symlink() {
                fs::remove_dir(&safe_link)?;
            } else {
                fs::remove_file(&safe_link)?;
            }
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(rel_target, &safe_link)?;
        #[cfg(windows)]
        {
            let win_target = PathBuf::from(rel_target.to_string_lossy().replace('/', "\\"));
            let resolved_target = safe_parent.join(&win_target);
            let res = if resolved_target.is_dir() {
                std::os::windows::fs::symlink_dir(&win_target, &safe_link)
            } else {
                std::os::windows::fs::symlink_file(&win_target, &safe_link)
            };
            if let Err(e) = res {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to create Windows symlink '{}' -> '{}': {e} (enable Windows Developer Mode or run as Administrator)",
                        safe_link.display(),
                        win_target.display()
                    ),
                )
                .into());
            }
        }
    }

    for rel_del in files_to_delete {
        let rel_del = rel_del.as_ref();
        let safe_path = check_existing_path_contained(install_dir, rel_del, true)?;
        clear_readonly(&safe_path);
        match fs::symlink_metadata(&safe_path) {
            Ok(meta) if meta.is_dir() && meta.file_type().is_symlink() => {
                let _ = fs::remove_dir(&safe_path);
            }
            Ok(_) => {
                let _ = fs::remove_file(&safe_path);
            }
            Err(_) => {}
        }
    }

    Ok(())
}

#[cfg(unix)]
fn write_all_at(file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading reused chunk slice",
            ));
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

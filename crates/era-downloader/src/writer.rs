//! Thread-safe bounded file-descriptor pool & positional scatter-writer.
//!
//! Uses `pwrite` (`write_all_at` on Unix, `seek_write` on Windows) over an `Arc<File>`
//! LRU cache so multiple worker threads can scatter-write non-overlapping slices concurrently
//! while keeping open file descriptors strictly bounded (default 64).

use std::fs::{self, File, OpenOptions};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use lru::LruCache;

use crate::error::{DownloaderError, Result};
use crate::fs_ops::clear_readonly;
use crate::planner::{LocalCopySlice, PlannedFile, WriteSlice};

struct FileSlot {
    plan: PlannedFile,
    initialized: AtomicBool,
    init_lock: Mutex<()>,
    remaining_slices: AtomicUsize,
}

pub struct ScatterWriter {
    slots: Vec<FileSlot>,
    fd_cache: Mutex<LruCache<usize, Arc<File>>>,
    files_completed: AtomicUsize,
}

impl ScatterWriter {
    pub fn new(files: Vec<PlannedFile>, max_open_files: usize) -> Self {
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

        // Open source file once per PlannedFile (all local_copies for a file share the same src_path).
        let src_path = &slot.plan.local_copies[0].src_path;
        let src = File::open(src_path)?;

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

    fn get_or_open(&self, file_id: usize) -> Result<Arc<File>> {
        // Fast path: check LRU cache.
        {
            let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = cache.get(&file_id) {
                return Ok(Arc::clone(f));
            }
        }

        let slot = &self.slots[file_id];
        let write_path = &slot.plan.staging_path;

        // One-time file initialization (mkdir + create + set_len).
        if !slot.initialized.load(Ordering::Acquire) {
            let _guard = slot.init_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !slot.initialized.load(Ordering::Relaxed) {
                if let Some(parent) = write_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                clear_readonly(write_path);
                let already_sized = !slot.plan.use_staging
                    && fs::metadata(write_path)
                        .map(|m| m.len() == slot.plan.file_size)
                        .unwrap_or(false);
                let f = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(slot.plan.use_staging)
                    .open(write_path)?;
                if !already_sized {
                    f.set_len(slot.plan.file_size)?;
                }
                slot.initialized.store(true, Ordering::Release);
                let arc = Arc::new(f);
                let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.put(file_id, Arc::clone(&arc));
                return Ok(arc);
            }
        }

        let f = OpenOptions::new().read(true).write(true).open(write_path)?;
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

        if plan.use_staging && plan.staging_path.exists() {
            clear_readonly(&plan.target_path);
            rename_replace(&plan.staging_path, &plan.target_path)?;
        }

        #[cfg(unix)]
        if plan.executable && plan.target_path.exists() {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&plan.target_path)?;
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o111);
            fs::set_permissions(&plan.target_path, perms)?;
        }

        self.files_completed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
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
        for attempt in 0..5 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(50 * attempt as u64));
            }
            if dst.exists() {
                clear_readonly(dst);
                if let Err(e) = fs::remove_file(dst)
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

/// Creates empty files, validated symlinks, and removes obsolete files.
pub fn apply_metadata_file_ops(
    empty_files: &[impl AsRef<Path>],
    symlinks: &[(impl AsRef<Path>, impl AsRef<Path>)],
    files_to_delete: &[impl AsRef<Path>],
) -> Result<()> {
    for p in empty_files {
        let path = p.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        clear_readonly(path);
        File::create(path)?;
    }

    for (link_path, target) in symlinks {
        let link = link_path.as_ref();
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent)?;
        }
        if link.symlink_metadata().is_ok() {
            clear_readonly(link);
            let _ = fs::remove_file(link);
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target.as_ref(), link)?;
        #[cfg(windows)]
        {
            if let Err(e) = std::os::windows::fs::symlink_file(target.as_ref(), link) {
                tracing::warn!(
                    link = %link.display(),
                    target = %target.as_ref().display(),
                    error = %e,
                    "Failed to create symlink on Windows (enable Developer Mode or run elevated)"
                );
            }
        }
    }

    for del in files_to_delete {
        let p = del.as_ref();
        clear_readonly(p);
        let _ = fs::remove_file(p);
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

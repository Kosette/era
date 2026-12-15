//! High-speed parallel file verifier powered by Rayon + hardware-accelerated SHA-1.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use era_manifest::{FileManifest, Manifest, validate_relative_path};
use rayon::prelude::*;
use sha1::{Digest, Sha1};

use crate::error::Result;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum FileVerifyStatus {
    Ok,
    Missing,
    SizeMismatch { expected: u64, actual: u64 },
    HashMismatch { expected: String, actual: String },
    UnsafePath(String),
    IoError(String),
}

#[derive(Debug, Clone)]
pub struct FileVerifyEntry {
    pub filename: String,
    pub status: FileVerifyStatus,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub total_files: usize,
    pub ok_files: usize,
    pub missing_files: Vec<String>,
    pub corrupted_files: Vec<String>,
    pub bytes_verified: u64,
    pub entries: Vec<FileVerifyEntry>,
}

impl VerifyReport {
    pub fn is_valid(&self) -> bool {
        self.missing_files.is_empty() && self.corrupted_files.is_empty()
    }

    pub fn failed_filenames(&self) -> std::collections::HashSet<String> {
        self.missing_files
            .iter()
            .chain(self.corrupted_files.iter())
            .cloned()
            .collect()
    }
}

#[derive(Default)]
pub struct VerifyProgress {
    pub bytes_hashed: AtomicU64,
    pub files_done: AtomicUsize,
}

/// Verifies every file in `manifest` under `install_dir` in parallel across all CPU cores.
pub fn verify_manifest_files(
    install_dir: &Path,
    manifest: &Manifest,
    progress: Option<Arc<VerifyProgress>>,
) -> Result<VerifyReport> {
    let entries: Vec<FileVerifyEntry> = manifest
        .files
        .par_iter()
        .map(|fm| {
            let entry = verify_single_file(install_dir, fm, progress.as_deref());
            if let Some(p) = &progress {
                p.files_done.fetch_add(1, Ordering::Relaxed);
            }
            entry
        })
        .collect();

    let mut ok_files = 0usize;
    let mut missing_files = Vec::new();
    let mut corrupted_files = Vec::new();
    let mut bytes_verified = 0u64;

    for e in &entries {
        match &e.status {
            FileVerifyStatus::Ok => {
                ok_files += 1;
                bytes_verified += e.size;
            }
            FileVerifyStatus::Missing => {
                missing_files.push(e.filename.clone());
            }
            FileVerifyStatus::SizeMismatch { .. }
            | FileVerifyStatus::HashMismatch { .. }
            | FileVerifyStatus::UnsafePath(_)
            | FileVerifyStatus::IoError(_) => {
                corrupted_files.push(e.filename.clone());
            }
        }
    }

    Ok(VerifyReport {
        total_files: entries.len(),
        ok_files,
        missing_files,
        corrupted_files,
        bytes_verified,
        entries,
    })
}

fn verify_single_file(
    install_dir: &Path,
    fm: &FileManifest,
    progress: Option<&VerifyProgress>,
) -> FileVerifyEntry {
    let rel = match validate_relative_path(&fm.filename) {
        Ok(p) => p,
        Err(e) => {
            return FileVerifyEntry {
                filename: fm.filename.clone(),
                status: FileVerifyStatus::UnsafePath(e.to_string()),
                size: fm.file_size,
            };
        }
    };

    let full =
        match crate::fs_ops::check_existing_path_contained(install_dir, &rel, fm.is_symlink()) {
            Ok(p) => p,
            Err(e) => {
                return FileVerifyEntry {
                    filename: fm.filename.clone(),
                    status: FileVerifyStatus::UnsafePath(e.to_string()),
                    size: fm.file_size,
                };
            }
        };

    if fm.is_symlink() {
        let status = match std::fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let expected = normalize_symlink_target_for_cmp(&fm.symlink_target);
                match std::fs::read_link(&full) {
                    Ok(actual) => {
                        let actual_norm =
                            normalize_symlink_target_for_cmp(&actual.to_string_lossy());
                        if actual_norm == expected {
                            FileVerifyStatus::Ok
                        } else {
                            FileVerifyStatus::IoError(format!(
                                "symlink target mismatch: expected '{}', got '{}'",
                                expected, actual_norm
                            ))
                        }
                    }
                    Err(e) => FileVerifyStatus::IoError(e.to_string()),
                }
            }
            Ok(_) => FileVerifyStatus::IoError("expected symlink, found regular entry".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileVerifyStatus::Missing,
            Err(e) => FileVerifyStatus::IoError(e.to_string()),
        };
        return FileVerifyEntry {
            filename: fm.filename.clone(),
            status,
            size: 0,
        };
    }

    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) if m.file_type().is_symlink() => {
            return FileVerifyEntry {
                filename: fm.filename.clone(),
                status: FileVerifyStatus::UnsafePath(
                    "expected regular file, found symbolic link".into(),
                ),
                size: fm.file_size,
            };
        }
        Ok(m) if !m.file_type().is_file() => {
            return FileVerifyEntry {
                filename: fm.filename.clone(),
                status: FileVerifyStatus::IoError(
                    "expected regular file, found directory or special file".into(),
                ),
                size: fm.file_size,
            };
        }
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return FileVerifyEntry {
                filename: fm.filename.clone(),
                status: FileVerifyStatus::Missing,
                size: fm.file_size,
            };
        }
        Err(e) => {
            return FileVerifyEntry {
                filename: fm.filename.clone(),
                status: FileVerifyStatus::IoError(e.to_string()),
                size: fm.file_size,
            };
        }
    };

    // Fast-path size check before reading potentially multi-gigabyte files.
    if meta.len() != fm.file_size {
        return FileVerifyEntry {
            filename: fm.filename.clone(),
            status: FileVerifyStatus::SizeMismatch {
                expected: fm.file_size,
                actual: meta.len(),
            },
            size: fm.file_size,
        };
    }

    let mut file = match File::open(&full) {
        Ok(f) => f,
        Err(e) => {
            return FileVerifyEntry {
                filename: fm.filename.clone(),
                status: FileVerifyStatus::IoError(e.to_string()),
                size: fm.file_size,
            };
        }
    };

    // Guard against concurrent symlink swap between symlink_metadata() and open().
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match file.metadata() {
            Ok(fmeta) if fmeta.dev() == meta.dev() && fmeta.ino() == meta.ino() => {}
            Ok(_) => {
                return FileVerifyEntry {
                    filename: fm.filename.clone(),
                    status: FileVerifyStatus::UnsafePath(
                        "file changed concurrently during verify open".into(),
                    ),
                    size: fm.file_size,
                };
            }
            Err(e) => {
                return FileVerifyEntry {
                    filename: fm.filename.clone(),
                    status: FileVerifyStatus::IoError(e.to_string()),
                    size: fm.file_size,
                };
            }
        }
    }

    let mut hasher = Sha1::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                if let Some(p) = progress {
                    p.bytes_hashed.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            Err(e) => {
                return FileVerifyEntry {
                    filename: fm.filename.clone(),
                    status: FileVerifyStatus::IoError(e.to_string()),
                    size: fm.file_size,
                };
            }
        }
    }

    let digest: [u8; 20] = hasher.finalize().into();
    if digest == fm.sha_hash {
        FileVerifyEntry {
            filename: fm.filename.clone(),
            status: FileVerifyStatus::Ok,
            size: fm.file_size,
        }
    } else {
        FileVerifyEntry {
            filename: fm.filename.clone(),
            status: FileVerifyStatus::HashMismatch {
                expected: hex::encode(fm.sha_hash),
                actual: hex::encode(digest),
            },
            size: fm.file_size,
        }
    }
}

fn normalize_symlink_target_for_cmp(raw: &str) -> String {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let norm = stripped.replace('\\', "/");
    norm.strip_prefix("./").unwrap_or(&norm).to_string()
}

//! Local storage maintenance: remove stale manifests, clean tmp/ leftovers,
//! prune stale chunk resume records, and reclaim SQLite space.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use era_downloader::{entry_disk_size, remove_entry_nofollow};
use era_manifest::Manifest;
use era_store::load_manifest_blob;
use serde::Serialize;
use tracing::{debug, warn};

use crate::cli::CleanupArgs;
use crate::context::{AppContext, format_bytes};

#[derive(Debug, Default, Serialize)]
pub struct CleanupReport {
    pub dry_run: bool,
    pub tmp_files_removed: usize,
    pub stale_manifests_removed: usize,
    pub resume_entries_removed: usize,
    pub bytes_freed: u64,
    pub vacuumed: bool,
    pub removed_paths: Vec<PathBuf>,
}

pub fn cmd_cleanup(ctx: &mut AppContext, args: CleanupArgs) -> Result<()> {
    let _ops_lock = if !args.dry_run {
        Some(ctx.acquire_ops_lock()?)
    } else {
        None
    };

    let mut report = CleanupReport {
        dry_run: args.dry_run,
        ..Default::default()
    };

    let installed_games = ctx.db.list_installed_games(true)?;

    // 1. Collect files/directories in tmp/
    let mut tmp_entries = Vec::new();
    if ctx.paths.tmp_dir.is_dir() {
        for entry in fs::read_dir(&ctx.paths.tmp_dir)? {
            let entry = entry?;
            let path = entry.path();
            let size = entry_disk_size(&path);
            tmp_entries.push((path, size));
        }
    }

    // 2. Collect unreferenced manifest files (preserving all manifests used by installed games + DLCs)
    let mut stale_manifests = Vec::new();
    if !args.keep_manifests && ctx.paths.manifests_dir.is_dir() {
        let active_manifests: HashSet<String> = installed_games
            .iter()
            .filter_map(|g| {
                if g.manifest_file.is_empty() {
                    None
                } else {
                    Some(
                        Path::new(&g.manifest_file)
                            .file_name()
                            .map(|f| f.to_string_lossy().into_owned())
                            .unwrap_or_else(|| g.manifest_file.clone()),
                    )
                }
            })
            .collect();

        for entry in fs::read_dir(&ctx.paths.manifests_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !active_manifests.contains(&fname) {
                stale_manifests.push((path, meta.len()));
            }
        }
    }

    // Resolve installed (app_name, build_id) pairs so orphan resume cleanup only removes
    // completed builds and preserves in-progress updates targeting a newer build_id.
    let installed_builds: Vec<(String, String)> = if args.clear_resume {
        Vec::new()
    } else {
        installed_games
            .iter()
            .filter_map(|g| {
                if g.manifest_file.is_empty() {
                    return None;
                }
                let raw = load_manifest_blob(&ctx.paths, &g.manifest_file).ok()??;
                let manifest = Manifest::parse(&raw).ok()?;
                Some((g.app_name.clone(), manifest.meta.effective_build_id()))
            })
            .collect()
    };

    // 3. Apply or preview cleanup
    for (path, size) in tmp_entries {
        if args.dry_run {
            report.tmp_files_removed += 1;
            report.bytes_freed += size;
            report.removed_paths.push(path);
        } else {
            debug!(path = %path.display(), "Removing temporary entry");
            let res = remove_tmp_entry_safe(&path);
            match res {
                Ok(()) => {
                    report.tmp_files_removed += 1;
                    report.bytes_freed += size;
                    report.removed_paths.push(path);
                }
                Err(e) => warn!(path = %path.display(), error = %e, "Failed to remove tmp entry"),
            }
        }
    }

    for (path, size) in stale_manifests {
        if args.dry_run {
            report.stale_manifests_removed += 1;
            report.bytes_freed += size;
            report.removed_paths.push(path);
        } else {
            debug!(path = %path.display(), "Removing stale manifest");
            match remove_entry_nofollow(&path) {
                Ok(_) => {
                    report.stale_manifests_removed += 1;
                    report.bytes_freed += size;
                    report.removed_paths.push(path);
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "Failed to remove stale manifest")
                }
            }
        }
    }

    report.resume_entries_removed = if args.dry_run {
        if args.clear_resume {
            ctx.db.count_all_resume()?
        } else {
            ctx.db.count_orphan_resume(&installed_builds)?
        }
    } else if args.clear_resume {
        ctx.db.clear_all_resume()?
    } else {
        ctx.db.clear_orphan_resume(&installed_builds)?
    };

    if !args.dry_run {
        let db_before = db_files_size(&ctx.paths.db_file);
        ctx.db.vacuum()?;
        let db_after = db_files_size(&ctx.paths.db_file);
        report.bytes_freed += db_before.saturating_sub(db_after);
        report.vacuumed = true;
    }

    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let verb = if args.dry_run {
            "Would remove"
        } else {
            "Removed"
        };
        println!(
            "Cleanup {}:",
            if args.dry_run { "preview" } else { "complete" }
        );
        println!(
            "  Temporary entries:  {} ({verb})",
            report.tmp_files_removed
        );
        println!(
            "  Stale manifests:    {} ({})",
            report.stale_manifests_removed,
            if args.keep_manifests { "kept" } else { verb }
        );
        println!(
            "  Resume records:     {} ({})",
            report.resume_entries_removed,
            if args.clear_resume {
                "all cleared"
            } else {
                "orphaned only"
            }
        );
        println!("  Disk space freed:   {}", format_bytes(report.bytes_freed));
        if report.vacuumed {
            println!("  Database:           checkpointed & vacuumed");
        }
    }

    Ok(())
}

fn remove_tmp_entry_safe(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
            fs::remove_dir_all(path)
        }
        Ok(_) => remove_entry_nofollow(path).map(|_| ()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn db_files_size(db_path: &Path) -> u64 {
    let base = db_path.as_os_str();
    let mut wal = base.to_os_string();
    wal.push("-wal");
    let mut shm = base.to_os_string();
    shm.push("-shm");

    [
        db_path.to_path_buf(),
        PathBuf::from(wal),
        PathBuf::from(shm),
    ]
    .into_iter()
    .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
    .sum()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn cleanup_does_not_follow_symlinks_in_tmp_or_manifests() {
        let root = TempDir::new().unwrap();
        let data_dir = root.path().join("era_data");
        let outside_dir = root.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let sentinel = outside_dir.join("keep.txt");
        fs::write(&sentinel, b"do not delete").unwrap();

        let outside_file = root.path().join("outside.manifest");
        fs::write(&outside_file, b"keep manifest").unwrap();

        let mut ctx = AppContext::open(Some(&data_dir), None, true, true).unwrap();
        std::os::unix::fs::symlink(&outside_dir, ctx.paths.tmp_dir.join("linked_dir")).unwrap();
        std::os::unix::fs::symlink(
            &outside_file,
            ctx.paths.manifests_dir.join("linked.manifest"),
        )
        .unwrap();

        cmd_cleanup(
            &mut ctx,
            CleanupArgs {
                keep_manifests: false,
                clear_resume: false,
                dry_run: false,
            },
        )
        .unwrap();

        // Symlink inside tmp/ is unlinked, but target outside_dir + sentinel are untouched.
        assert!(fs::symlink_metadata(ctx.paths.tmp_dir.join("linked_dir")).is_err());
        assert!(sentinel.is_file());
        // Symlink inside manifests/ is skipped and outside_file is untouched.
        assert!(outside_file.is_file());
    }
}

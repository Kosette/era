//! Local storage maintenance: remove stale manifests, clean tmp/ leftovers,
//! prune stale chunk resume records, and reclaim SQLite space.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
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
    let mut report = CleanupReport {
        dry_run: args.dry_run,
        ..Default::default()
    };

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
        let active_manifests: HashSet<String> = ctx
            .db
            .list_installed_games(true)?
            .into_iter()
            .filter_map(|g| {
                if g.manifest_file.is_empty() {
                    None
                } else {
                    Some(
                        Path::new(&g.manifest_file)
                            .file_name()
                            .map(|f| f.to_string_lossy().into_owned())
                            .unwrap_or(g.manifest_file),
                    )
                }
            })
            .collect();

        for entry in fs::read_dir(&ctx.paths.manifests_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !active_manifests.contains(&fname) {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                stale_manifests.push((path, size));
            }
        }
    }

    // 3. Apply or preview cleanup
    for (path, size) in tmp_entries {
        if args.dry_run {
            report.tmp_files_removed += 1;
            report.bytes_freed += size;
            report.removed_paths.push(path);
        } else {
            debug!(path = %path.display(), "Removing temporary entry");
            let res = if path.is_dir() {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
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
            match fs::remove_file(&path) {
                Ok(()) => {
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
            ctx.db.count_orphan_resume()?
        }
    } else if args.clear_resume {
        ctx.db.clear_all_resume()?
    } else {
        ctx.db.clear_orphan_resume()?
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

fn entry_disk_size(path: &Path) -> u64 {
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

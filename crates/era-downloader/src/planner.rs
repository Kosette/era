//! Chunk-centric installation & delta-patching planner.
//!
//! Instead of file-by-file sequential streaming (which forces Legendary to pin up to
//! 1–2 GiB of shared chunks in RAM), `era` builds a chunk-to-file-slice fan-out plan:
//! each downloaded chunk immediately scatter-writes all referencing slices across all
//! target files and frees its 1 MiB buffer instantly.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use era_manifest::{
    ChunkInfo, Guid, Manifest, ManifestComparison, validate_relative_path, validate_symlink_target,
};
use tracing::debug;

use crate::error::{DownloaderError, Result};
use crate::fs_ops::check_existing_path_contained;

#[derive(Debug, Clone, Default)]
pub struct PlanOptions {
    pub force: bool,
    pub disable_patching: bool,
    pub install_tags: Vec<String>,
    pub include_prefixes: Vec<String>,
    pub exclude_prefixes: Vec<String>,
    /// If set (repair mode), ONLY these manifest filenames will be downloaded/rewritten.
    pub only_files: Option<HashSet<String>>,
    /// Chunk GUIDs (dashed lowercase) recorded as completed in the resume journal.
    pub resumed_chunks: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct LocalCopySlice {
    pub src_path: PathBuf,
    pub src_offset: u64,
    pub dst_offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone)]
pub struct WriteSlice {
    pub file_id: usize,
    pub file_offset: u64,
    pub chunk_offset: u32,
    pub len: u32,
}

#[derive(Debug, Clone)]
pub struct PlannedFile {
    pub id: usize,
    pub filename: String,
    pub rel_path: PathBuf,
    pub target_path: PathBuf,
    /// All writes land in `staging_path` (`<target>.era.tmp`) and atomically rename to
    /// `target_path` once all slices finish, so existing files are never corrupted mid-write.
    pub staging_path: PathBuf,
    pub use_staging: bool,
    /// True when resuming an interrupted download whose pre-allocated `.era.tmp` staging
    /// file already contains verified chunks from the resume journal.
    pub resume_existing_staging: bool,
    pub file_size: u64,
    pub executable: bool,
    pub read_only: bool,
    pub sha_hash: [u8; 20],
    pub local_copies: Vec<LocalCopySlice>,
    /// Total number of slices (local copies + downloaded chunk slices) needed to finalize this file.
    pub total_slices: usize,
}

#[derive(Debug, Clone)]
pub struct PlannedChunk {
    pub info: ChunkInfo,
    pub cdn_path: String,
    pub targets: Vec<WriteSlice>,
}

#[derive(Debug, Clone)]
pub struct InstallPlan {
    pub install_dir: PathBuf,
    pub files: Vec<PlannedFile>,
    pub chunks: Vec<PlannedChunk>,
    /// Relative paths (under `install_dir`) for 0-byte files.
    pub empty_files: Vec<PathBuf>,
    /// `(rel_link_path, rel_target_path)` pairs under `install_dir`.
    pub symlinks: Vec<(PathBuf, PathBuf)>,
    /// Relative paths (under `install_dir`) to remove.
    pub files_to_delete: Vec<PathBuf>,
    pub summary: PlanSummary,
}

#[derive(Debug, Clone, Default)]
pub struct PlanSummary {
    pub total_install_size: u64,
    pub download_size_compressed: u64,
    pub download_size_uncompressed: u64,
    pub reuse_size: u64,
    pub disk_space_required: u64,
    pub files_added: usize,
    pub files_changed: usize,
    pub files_unchanged: usize,
    pub files_removed: usize,
    pub chunks_to_download: usize,
    pub chunks_resumed: usize,
}

fn staging_path_for(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(".era.tmp");
    PathBuf::from(os)
}

fn staging_rel_path_for(rel_path: &Path) -> PathBuf {
    let mut os = rel_path.as_os_str().to_os_string();
    os.push(".era.tmp");
    PathBuf::from(os)
}

/// Returns the byte length of `rel` under `install_dir` ONLY if it is a regular,
/// non-symlink file contained within `install_dir` (no symlink ancestor directories).
fn regular_file_len_contained(install_dir: &Path, rel: &Path) -> Result<Option<u64>> {
    let full = check_existing_path_contained(install_dir, rel, false)?;
    match std::fs::symlink_metadata(&full) {
        Ok(m) if m.file_type().is_file() => Ok(Some(m.len())),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn build_install_plan(
    install_dir: &Path,
    new_manifest: &Manifest,
    old_manifest: Option<&Manifest>,
    opts: &PlanOptions,
) -> Result<InstallPlan> {
    let chunk_map = new_manifest.chunk_map();
    let old_file_map = old_manifest.map(|m| m.file_map());

    let mut comp = if let Some(only) = &opts.only_files {
        let mut c = ManifestComparison::default();
        for fm in &new_manifest.files {
            if only.contains(&fm.filename) {
                c.added.insert(fm.filename.clone());
            } else {
                c.unchanged.insert(fm.filename.clone());
            }
        }
        c
    } else if opts.force {
        ManifestComparison::diff(new_manifest, None)
    } else {
        ManifestComparison::diff(new_manifest, old_manifest)
    };

    // Promote missing or size-mismatched unchanged files back to `added` (unless repair mode).
    if !opts.force && opts.only_files.is_none() {
        let mut missing = Vec::new();
        for fm in &new_manifest.files {
            if !comp.unchanged.contains(&fm.filename) {
                continue;
            }
            let rel = validate_relative_path(&fm.filename)?;
            let exists_ok = if fm.is_symlink() {
                let full = check_existing_path_contained(install_dir, &rel, true)?;
                full.symlink_metadata()
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
            } else {
                regular_file_len_contained(install_dir, &rel)? == Some(fm.file_size)
            };
            if !exists_ok {
                missing.push(fm.filename.clone());
            }
        }
        for name in missing {
            comp.unchanged.remove(&name);
            comp.added.insert(name);
        }
    }

    // Apply install tag / prefix / exclude filters.
    let mut extra_deletes: Vec<PathBuf> = Vec::new();
    let inc_lower: Vec<String> = opts
        .include_prefixes
        .iter()
        .map(|s| s.to_lowercase())
        .collect();
    let exc_lower: Vec<String> = opts
        .exclude_prefixes
        .iter()
        .map(|s| s.to_lowercase())
        .collect();

    for fm in &new_manifest.files {
        let mut skip = false;
        if !opts.install_tags.is_empty() {
            let tag_match = opts.install_tags.iter().any(|wanted| {
                (wanted.is_empty() && fm.install_tags.is_empty())
                    || fm.install_tags.iter().any(|t| t == wanted)
            });
            if !tag_match {
                skip = true;
                if let Ok(rel) = validate_relative_path(&fm.filename) {
                    extra_deletes.push(rel);
                }
            }
        }
        let fname_lower = fm.filename.to_lowercase();
        if !skip && !exc_lower.is_empty() && exc_lower.iter().any(|p| fname_lower.starts_with(p)) {
            skip = true;
        }
        if !skip && !inc_lower.is_empty() && !inc_lower.iter().any(|p| fname_lower.starts_with(p)) {
            skip = true;
        }
        if skip {
            comp.added.remove(&fm.filename);
            comp.changed.remove(&fm.filename);
            comp.unchanged.insert(fm.filename.clone());
        }
    }

    let mut summary = PlanSummary {
        total_install_size: new_manifest.total_install_size(),
        files_added: comp.added.len(),
        files_changed: comp.changed.len(),
        files_unchanged: comp.unchanged.len(),
        files_removed: comp.removed.len(),
        ..Default::default()
    };

    let mut planned_files: Vec<PlannedFile> = Vec::new();
    let mut empty_files: Vec<PathBuf> = Vec::new();
    let mut symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut chunk_slices: HashMap<Guid, Vec<WriteSlice>> = HashMap::new();
    let mut chunk_order: Vec<Guid> = Vec::new();
    let mut chunk_seen: HashSet<Guid> = HashSet::new();
    let mut resumed_finalized_chunks: HashSet<Guid> = HashSet::new();

    // Sort files deterministically for predictable I/O locality.
    let mut sorted_files: Vec<&era_manifest::FileManifest> = new_manifest.files.iter().collect();
    sorted_files.sort_by_cached_key(|a| a.filename.to_lowercase());

    for fm in sorted_files {
        // Validate every path upfront even if unchanged, so poisoned manifests fail immediately.
        let rel = validate_relative_path(&fm.filename)?;
        if fm.is_symlink() {
            let target = validate_symlink_target(&rel, &fm.symlink_target)?;
            let _ = check_existing_path_contained(install_dir, &rel, true)?;
            if !comp.unchanged.contains(&fm.filename) {
                symlinks.push((rel, target));
            }
            continue;
        }

        // Reject symlinked ancestor directories upfront for all regular files.
        let _ = check_existing_path_contained(install_dir, &rel, true)?;

        if comp.unchanged.contains(&fm.filename) {
            continue;
        }

        if fm.chunk_parts.is_empty() || fm.file_size == 0 {
            empty_files.push(rel);
            continue;
        }

        let target_path = install_dir.join(&rel);
        let staging_path = staging_path_for(&target_path);
        let staging_rel = staging_rel_path_for(&rel);
        let is_changed = comp.changed.contains(&fm.filename);

        // If a previous interrupted session of the same build already finished and atomically
        // renamed this file to `target_path` (all its chunks are in the resume journal and
        // no `.era.tmp` remains), skip redownloading it.
        if !opts.force
            && !is_changed
            && !opts.resumed_chunks.is_empty()
            && regular_file_len_contained(install_dir, &staging_rel)?.is_none()
            && regular_file_len_contained(install_dir, &rel)? == Some(fm.file_size)
            && fm
                .chunk_parts
                .iter()
                .all(|cp| opts.resumed_chunks.contains(&cp.guid.to_dashed_lower()))
        {
            for cp in &fm.chunk_parts {
                resumed_finalized_chunks.insert(cp.guid);
            }
            continue;
        }

        // Check local chunk reuse from existing file when patching a changed file.
        let mut local_copies: Vec<LocalCopySlice> = Vec::new();
        let mut reused_part_indices: HashSet<usize> = HashSet::new();

        if is_changed
            && !opts.disable_patching
            && let Some(old_map) = &old_file_map
            && let Some(old_fm) = old_map.get(fm.filename.as_str())
            && regular_file_len_contained(install_dir, &rel)?
                .map(|len| len >= old_fm.file_size)
                .unwrap_or(false)
        {
            let mut old_by_guid: HashMap<Guid, Vec<(u64, u32, u32)>> = HashMap::new();
            for ocp in &old_fm.chunk_parts {
                let end = ocp.offset.saturating_add(ocp.size);
                old_by_guid
                    .entry(ocp.guid)
                    .or_default()
                    .push((ocp.file_offset, ocp.offset, end));
            }

            for (idx, ncp) in fm.chunk_parts.iter().enumerate() {
                let nend = ncp.offset.saturating_add(ncp.size);
                if let Some(cands) = old_by_guid.get(&ncp.guid) {
                    for &(old_file_off, old_cp_off, old_cp_end) in cands {
                        if old_cp_off <= ncp.offset && nend <= old_cp_end {
                            let src_offset = old_file_off + u64::from(ncp.offset - old_cp_off);
                            local_copies.push(LocalCopySlice {
                                src_path: target_path.clone(),
                                src_offset,
                                dst_offset: ncp.file_offset,
                                len: ncp.size,
                            });
                            reused_part_indices.insert(idx);
                            summary.reuse_size += u64::from(ncp.size);
                            break;
                        }
                    }
                }
            }
        }

        let file_id = planned_files.len();
        let mut download_slices_for_file = 0usize;

        for (idx, cp) in fm.chunk_parts.iter().enumerate() {
            if reused_part_indices.contains(&idx) {
                continue;
            }
            if !chunk_map.contains_key(&cp.guid) {
                return Err(DownloaderError::MissingChunkInManifest {
                    guid: cp.guid.to_dashed_lower(),
                    file: fm.filename.clone(),
                });
            }
            if chunk_seen.insert(cp.guid) {
                chunk_order.push(cp.guid);
            }
            chunk_slices.entry(cp.guid).or_default().push(WriteSlice {
                file_id,
                file_offset: cp.file_offset,
                chunk_offset: cp.offset,
                len: cp.size,
            });
            download_slices_for_file += 1;
        }

        let total_slices = local_copies.len() + download_slices_for_file;
        planned_files.push(PlannedFile {
            id: file_id,
            filename: fm.filename.clone(),
            rel_path: rel,
            target_path,
            staging_path,
            use_staging: true,
            resume_existing_staging: false,
            file_size: fm.file_size,
            executable: fm.is_executable(),
            read_only: fm.is_read_only(),
            sha_hash: fm.sha_hash,
            local_copies,
            total_slices,
        });
    }

    // Filter out chunks safely resumable from the SQLite resume journal:
    // A chunk is skipped ONLY if every target PlannedFile has no local_copies and already has
    // an intact, non-symlink `.era.tmp` staging file of exact expected `file_size`.
    let staging_intact: Vec<bool> = planned_files
        .iter()
        .map(|pf| {
            if opts.force || !pf.local_copies.is_empty() {
                return Ok(false);
            }
            let staging_rel = staging_rel_path_for(&pf.rel_path);
            Ok(regular_file_len_contained(install_dir, &staging_rel)? == Some(pf.file_size))
        })
        .collect::<Result<Vec<bool>>>()?;

    let mut chunks: Vec<PlannedChunk> = Vec::with_capacity(chunk_order.len());
    for guid in chunk_order {
        let targets = chunk_slices.remove(&guid).unwrap_or_default();
        let guid_str = guid.to_dashed_lower();

        let can_skip = !opts.force
            && opts.resumed_chunks.contains(&guid_str)
            && targets.iter().all(|ws| staging_intact[ws.file_id]);

        if can_skip {
            summary.chunks_resumed += 1;
            for ws in &targets {
                planned_files[ws.file_id].total_slices =
                    planned_files[ws.file_id].total_slices.saturating_sub(1);
                planned_files[ws.file_id].resume_existing_staging = true;
            }
            continue;
        }

        let info = (*chunk_map.get(&guid).expect("validated chunk exists")).clone();
        let cdn_path = info.cdn_path(new_manifest.meta.feature_level);
        summary.download_size_compressed += info.file_size.max(0) as u64;
        summary.download_size_uncompressed += u64::from(info.window_size);
        chunks.push(PlannedChunk {
            info,
            cdn_path,
            targets,
        });
    }

    for g in resumed_finalized_chunks {
        if !chunk_seen.contains(&g) {
            summary.chunks_resumed += 1;
        }
    }

    // In concurrent scatter-write mode, all staged files may exist on disk simultaneously
    // before old files are replaced. Resumed `.era.tmp` files already occupy their bytes.
    let mut concurrent_peak_bytes = 0u64;
    for pf in &planned_files {
        if !pf.resume_existing_staging {
            concurrent_peak_bytes = concurrent_peak_bytes.saturating_add(pf.file_size);
        }
    }

    summary.chunks_to_download = chunks.len();
    summary.disk_space_required = concurrent_peak_bytes;

    let mut files_to_delete: Vec<PathBuf> = Vec::new();
    for rem in &comp.removed {
        if let Ok(rel) = validate_relative_path(rem) {
            files_to_delete.push(rel);
        }
    }
    files_to_delete.extend(extra_deletes);

    debug!(
        files = planned_files.len(),
        chunks = chunks.len(),
        resumed = summary.chunks_resumed,
        dl_bytes = summary.download_size_compressed,
        reuse_bytes = summary.reuse_size,
        "Install plan built"
    );

    Ok(InstallPlan {
        install_dir: install_dir.to_path_buf(),
        files: planned_files,
        chunks,
        empty_files,
        symlinks,
        files_to_delete,
        summary,
    })
}

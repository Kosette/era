//! Epic Cloud Saves synchronization (list, download, package & upload).
//!
//! Security & edge-case guarantees:
//! - Every remote file inside a cloud save manifest is validated with `validate_relative_path`
//!   so poisoned cloud manifests can never write outside the local save directory.
//! - Every downloaded cloud save chunk is verified via SHA-1 / rolling hash before extraction.
//! - File writes are performed atomically via temp file + rename.
//! - Uploads strictly respect `CloudIncludeList` / `CloudExcludeList` glob filters unless disabled.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDateTime, Utc};
use era_api::{ApiError, EpicClient};
use era_downloader::clear_readonly;
use era_manifest::{
    Chunk, ChunkInfo, ChunkPart, DEFAULT_CHUNK_WINDOW, FileManifest, Manifest,
    sanitize_filename_component, validate_relative_path,
};
use era_store::{InstalledGame, LibraryGame};
use futures::stream::{self, StreamExt};
use glob_match::glob_match;
use serde::Serialize;
use sha1::{Digest, Sha1};
use tempfile::NamedTempFile;
use tracing::{debug, info, warn};

use crate::cli::{CleanSavesArgs, DownloadSavesArgs, ListSavesArgs, SyncSavesArgs};
use crate::context::AppContext;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SaveSyncState {
    NoSave,
    SameAge,
    LocalNewer,
    RemoteNewer,
}

pub async fn cmd_list_saves(ctx: &mut AppContext, args: ListSavesArgs) -> Result<()> {
    let (client, _) = ctx.authenticated_client().await?;
    let app_filter = args
        .app
        .as_ref()
        .map(|q| ctx.resolve_app(q).unwrap_or_else(|_| q.clone()));

    let saves = client
        .list_cloud_save_manifests(app_filter.as_deref())
        .await?;
    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&saves)?);
    } else if saves.is_empty() {
        println!("No cloud saves found.");
    } else {
        println!("Cloud saves ({}):", saves.len());
        for s in &saves {
            println!(
                " * {} | {} (modified {})",
                s.app_name,
                s.manifest_name,
                s.last_modified.format("%Y-%m-%d %H:%M:%S UTC")
            );
        }
    }
    Ok(())
}

pub async fn cmd_download_saves(ctx: &mut AppContext, args: DownloadSavesArgs) -> Result<()> {
    let (client, _) = ctx.authenticated_client().await?;
    let app_filter = args
        .app
        .as_ref()
        .map(|q| ctx.resolve_app(q).unwrap_or_else(|_| q.clone()));

    let base_out = args
        .output_dir
        .unwrap_or_else(|| ctx.config.general.install_dir.join(".saves"));
    fs::create_dir_all(&base_out)?;

    let resp = client.get_cloud_saves(app_filter.as_deref(), false).await?;
    let mut downloaded = 0usize;

    for (remote_path, entry) in &resp.files {
        if !remote_path.ends_with(".manifest") {
            continue;
        }
        let parts: Vec<&str> = remote_path.split('/').collect();
        if parts.len() < 5 {
            continue;
        }
        let app = sanitize_filename_component(parts[2]);
        let manifest_name = parts[4];
        let stamp_dir = sanitize_filename_component(manifest_name.trim_end_matches(".manifest"));
        let dest = base_out.join(&app).join(&stamp_dir);
        let Some(read_link) = &entry.read_link else {
            continue;
        };

        println!(
            "Downloading cloud save {app}/{manifest_name} -> {}",
            dest.display()
        );
        download_single_save(&client, remote_path, read_link, &resp.files, &dest).await?;
        downloaded += 1;
    }

    println!("Downloaded {downloaded} cloud save snapshot(s).");
    Ok(())
}

pub async fn cmd_sync_saves(ctx: &mut AppContext, args: SyncSavesArgs) -> Result<()> {
    if args.save_path.is_some() && args.app.is_none() {
        bail!("--save-path requires specifying a single app name.");
    }
    if args.force_upload && args.force_download {
        bail!("Cannot specify both --force-upload and --force-download.");
    }

    let (client, session) = ctx.authenticated_client().await?;

    let targets: Vec<InstalledGame> = if let Some(q) = &args.app {
        let app = ctx.resolve_app(q)?;
        let ig = ctx
            .db
            .get_installed_game(&app)?
            .with_context(|| format!("Game '{app}' is not installed."))?;
        vec![ig]
    } else {
        ctx.db.list_installed_games(false)?
    };

    for ig in targets {
        let Some(lg) = ctx.db.get_library_game(&ig.app_name, &ig.platform)? else {
            continue;
        };
        if lg.cloud_save_folder.is_none() && lg.cloud_save_folder_mac.is_none() {
            if args.app.is_some() {
                println!("'{}' does not support Epic Cloud Saves.", ig.title);
            }
            continue;
        }

        let save_dir = resolve_save_dir(
            ctx,
            &ig,
            &lg,
            &session.account_id,
            args.save_path.as_deref(),
        )?;
        if let Some(sp) = &args.save_path {
            let _ = ctx.db.set_save_path(&ig.app_name, sp);
        }

        let resp = client.get_cloud_saves(Some(&ig.app_name), false).await?;
        let latest_remote = find_latest_save_manifest(&resp.files);
        let (state, local_dt, remote_dt) = compute_save_state(&save_dir, latest_remote.as_ref());

        println!("=== Cloud Saves: {} ({}) ===", ig.title, ig.app_name);
        println!("  Save path: {}", save_dir.display());
        println!(
            "  Local:     {}",
            local_dt
                .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "<none>".into())
        );
        println!(
            "  Cloud:     {}",
            remote_dt
                .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "<none>".into())
        );

        let action = if args.force_upload {
            SaveSyncState::LocalNewer
        } else if args.force_download {
            SaveSyncState::RemoteNewer
        } else {
            state
        };

        match action {
            SaveSyncState::NoSave => println!("  Status: No local or cloud save data."),
            SaveSyncState::SameAge => println!("  Status: Already up to date."),
            SaveSyncState::LocalNewer => {
                if args.skip_upload {
                    println!("  Status: Local is newer (skipped upload due to --skip-upload).");
                    continue;
                }
                if !save_dir.is_dir() {
                    warn!(
                        "Local save directory '{}' does not exist; skipping upload.",
                        save_dir.display()
                    );
                    continue;
                }
                println!("  Action: Uploading local saves to Epic Cloud...");
                upload_single_save(
                    &client,
                    &lg,
                    &session.account_id,
                    &save_dir,
                    local_dt.unwrap_or_else(Utc::now),
                    args.disable_filters,
                )
                .await?;
                println!("  Done: Upload complete.");
            }
            SaveSyncState::RemoteNewer => {
                if args.skip_download {
                    println!("  Status: Cloud is newer (skipped download due to --skip-download).");
                    continue;
                }
                let Some((remote_path, read_link, _)) = latest_remote else {
                    println!("  Status: No remote save available to download.");
                    continue;
                };
                println!("  Action: Downloading cloud saves...");
                download_single_save(&client, &remote_path, &read_link, &resp.files, &save_dir)
                    .await?;
                println!("  Done: Download complete.");
            }
        }
    }

    Ok(())
}

fn resolve_save_dir(
    ctx: &AppContext,
    ig: &InstalledGame,
    lg: &LibraryGame,
    account_id: &str,
    cli_override: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(p) = cli_override {
        return Ok(p.to_path_buf());
    }
    if let Some(cfg_p) = ctx
        .config
        .games
        .get(&ig.app_name)
        .and_then(|g| g.save_path.clone())
    {
        return Ok(cfg_p);
    }
    if let Some(db_p) = &ig.save_path {
        return Ok(db_p.clone());
    }

    let raw_template = if ig.platform.eq_ignore_ascii_case("Mac") {
        lg.cloud_save_folder_mac
            .as_deref()
            .or(lg.cloud_save_folder.as_deref())
    } else {
        lg.cloud_save_folder.as_deref()
    }
    .context("Game metadata missing CloudSaveFolder")?;

    let normalized = raw_template.replace('\\', "/");
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let local_appdata = dirs::data_local_dir().unwrap_or_else(|| home.join(".local/share"));
    let documents = dirs::document_dir().unwrap_or_else(|| home.join("Documents"));

    let mut vars: HashMap<&str, String> = HashMap::new();
    vars.insert(
        "{installdir}",
        ig.install_path.to_string_lossy().into_owned(),
    );
    vars.insert("{epicid}", account_id.to_string());
    vars.insert("{appdata}", local_appdata.to_string_lossy().into_owned());
    vars.insert("{userdir}", documents.to_string_lossy().into_owned());
    vars.insert("{userprofile}", home.to_string_lossy().into_owned());
    vars.insert(
        "{usersavedgames}",
        home.join("Saved Games").to_string_lossy().into_owned(),
    );
    vars.insert(
        "{userlibrary}",
        home.join("Library").to_string_lossy().into_owned(),
    );

    let mut resolved = if normalized.starts_with('/') {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };
    for (idx, seg) in normalized.split('/').enumerate() {
        if seg.is_empty() {
            continue;
        }
        if idx == 0 && seg == "~" {
            resolved.push(&home);
            continue;
        }
        let lower = seg.to_lowercase();
        if let Some(val) = vars.get(lower.as_str()) {
            resolved.push(val);
        } else {
            resolved.push(seg);
        }
    }
    Ok(resolved)
}

fn find_latest_save_manifest(
    files: &HashMap<String, era_api::CloudSaveEntry>,
) -> Option<(String, String, DateTime<Utc>)> {
    let mut best: Option<(String, String, DateTime<Utc>)> = None;
    for (remote_path, entry) in files {
        if !remote_path.ends_with(".manifest") {
            continue;
        }
        let Some(link) = &entry.read_link else {
            continue;
        };
        let dt = parse_manifest_timestamp(remote_path)
            .or_else(|| {
                DateTime::parse_from_rfc3339(&entry.last_modified)
                    .ok()
                    .map(|d| d.with_timezone(&Utc))
            })
            .unwrap_or_else(|| {
                warn!(
                    path = %remote_path,
                    raw = %entry.last_modified,
                    "Failed to parse cloud save timestamp; falling back to UNIX epoch"
                );
                DateTime::UNIX_EPOCH
            });
        if best.as_ref().map(|b| dt > b.2).unwrap_or(true) {
            best = Some((remote_path.clone(), link.clone(), dt));
        }
    }
    best
}

fn parse_manifest_timestamp(remote_path: &str) -> Option<DateTime<Utc>> {
    let fname = remote_path.rsplit('/').next()?;
    let stem = fname.strip_suffix(".manifest")?;
    let naive = NaiveDateTime::parse_from_str(stem, "%Y.%m.%d-%H.%M.%S").ok()?;
    Some(DateTime::from_naive_utc_and_offset(naive, Utc))
}

pub fn compute_save_state(
    save_dir: &Path,
    remote: Option<&(String, String, DateTime<Utc>)>,
) -> (SaveSyncState, Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let local_dt = latest_mtime_in_dir(save_dir);
    let remote_dt = remote.map(|r| r.2);

    match (local_dt, remote_dt) {
        (None, None) => (SaveSyncState::NoSave, None, None),
        (Some(l), None) => (SaveSyncState::LocalNewer, Some(l), None),
        (None, Some(r)) => (SaveSyncState::RemoteNewer, None, Some(r)),
        (Some(l), Some(r)) => {
            if (l - r).num_seconds().abs() < 60 {
                (SaveSyncState::SameAge, Some(l), Some(r))
            } else if l > r {
                (SaveSyncState::LocalNewer, Some(l), Some(r))
            } else {
                (SaveSyncState::RemoteNewer, Some(l), Some(r))
            }
        }
    }
}

fn latest_mtime_in_dir(dir: &Path) -> Option<DateTime<Utc>> {
    if !dir.is_dir() {
        return None;
    }
    let mut latest: Option<DateTime<Utc>> = None;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ty) = entry.file_type() else {
                continue;
            };
            if ty.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ty.is_dir() {
                stack.push(p);
            } else if ty.is_file()
                && let Ok(meta) = entry.metadata()
                && let Ok(modified) = meta.modified()
                && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
            {
                let dt = DateTime::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos())?;
                if latest.map(|l| dt > l).unwrap_or(true) {
                    latest = Some(dt);
                }
            }
        }
    }
    latest
}

async fn download_single_save(
    client: &EpicClient,
    manifest_remote_path: &str,
    manifest_read_link: &str,
    all_files: &HashMap<String, era_api::CloudSaveEntry>,
    dest_dir: &Path,
) -> Result<()> {
    let manifest_bytes = client.download_presigned(manifest_read_link).await?;
    if manifest_bytes.is_empty() {
        bail!("Cloud save manifest is empty");
    }
    let manifest = Manifest::parse(&manifest_bytes)?;
    let prefix: String = manifest_remote_path
        .split('/')
        .take(3)
        .collect::<Vec<_>>()
        .join("/");

    // Download & cryptographically verify all chunks concurrently.
    let chunk_jobs: Vec<(era_manifest::Guid, [u8; 20], u64, String)> = manifest
        .chunks
        .iter()
        .filter_map(|ci| {
            let cpath = format!("{prefix}/{}", ci.cdn_path(manifest.meta.feature_level));
            let link = all_files.get(&cpath)?.read_link.clone()?;
            Some((ci.guid, ci.sha_hash, ci.rolling_hash, link))
        })
        .collect();

    if chunk_jobs.is_empty() && !manifest.files.is_empty() {
        bail!("No cloud save chunks available for manifest '{manifest_remote_path}'");
    }

    let empty_secrets = HashMap::new();
    let downloaded_chunks: Vec<Result<(era_manifest::Guid, Vec<u8>)>> =
        stream::iter(chunk_jobs.into_iter().map(|(guid, sha, rhash, link)| {
            let secrets = &empty_secrets;
            async move {
                let raw = client.download_presigned(&link).await?;
                let chunk = Chunk::parse_and_verify(&raw, secrets, Some(sha), Some(rhash))?;
                Ok((guid, chunk.data))
            }
        }))
        .buffer_unordered(8)
        .collect()
        .await;

    let mut chunk_data_map = HashMap::new();
    for res in downloaded_chunks {
        let (guid, data) = res?;
        chunk_data_map.insert(guid, data);
    }

    fs::create_dir_all(dest_dir)?;

    for fm in &manifest.files {
        // Strictly validate every path from remote cloud save manifest and block symlink escapes!
        let rel = validate_relative_path(&fm.filename)
            .with_context(|| format!("Rejected unsafe cloud save path '{}'", fm.filename))?;
        let safe_parent = era_downloader::ensure_safe_parent_dirs(dest_dir, &rel)
            .with_context(|| format!("Rejected symlink escape in save path '{}'", fm.filename))?;
        let fname = rel
            .file_name()
            .with_context(|| format!("Cloud save path missing filename: '{}'", fm.filename))?;
        let target = safe_parent.join(fname);
        era_downloader::reject_if_symlink(&target).with_context(|| {
            format!("Refusing to overwrite symlink save file '{}'", fm.filename)
        })?;

        let mut hasher = Sha1::new();
        let mut tmp = NamedTempFile::new_in(&safe_parent)?;
        for cp in &fm.chunk_parts {
            let data = chunk_data_map.get(&cp.guid).with_context(|| {
                format!("Missing cloud save chunk {} for {}", cp.guid, fm.filename)
            })?;
            let start = cp.offset as usize;
            let end = start
                .checked_add(cp.size as usize)
                .context("Cloud save chunk slice overflow")?;
            if end > data.len() {
                bail!("Cloud save chunk slice out of bounds for {}", fm.filename);
            }
            let slice = &data[start..end];
            hasher.update(slice);
            tmp.write_all(slice)?;
        }
        if fm.sha_hash != [0u8; 20] {
            let actual: [u8; 20] = hasher.finalize().into();
            if actual != fm.sha_hash {
                bail!(
                    "Cloud save file '{}' SHA-1 mismatch: expected {}, got {}",
                    fm.filename,
                    hex::encode(fm.sha_hash),
                    hex::encode(actual)
                );
            }
        }
        tmp.as_file().sync_all()?;
        clear_readonly(&target);
        tmp.persist(&target).map_err(|e| e.error)?;
    }

    info!(files = manifest.files.len(), dir = %dest_dir.display(), "Extracted cloud save");
    Ok(())
}

async fn upload_single_save(
    client: &EpicClient,
    lg: &LibraryGame,
    account_id: &str,
    save_dir: &Path,
    timestamp: DateTime<Utc>,
    disable_filters: bool,
) -> Result<()> {
    let include = if disable_filters {
        &[][..]
    } else {
        &lg.cloud_include[..]
    };
    let exclude = if disable_filters {
        &[][..]
    } else {
        &lg.cloud_exclude[..]
    };

    let packaged = package_savegame_blobs(
        save_dir,
        &lg.app_name,
        account_id,
        lg.cloud_save_folder.as_deref().unwrap_or_default(),
        lg.cloud_save_folder_mac.as_deref(),
        include,
        exclude,
        timestamp,
    )?;

    if packaged.is_empty() {
        println!("No matching save files found to upload.");
        return Ok(());
    }

    let names: Vec<String> = packaged.keys().cloned().collect();
    let resp = client
        .create_cloud_save_upload(&lg.app_name, &names)
        .await?;

    let mut chunk_uploads = Vec::new();
    let mut manifest_uploads = Vec::new();
    let mut matched_keys = HashSet::new();

    for (remote_key, entry) in resp.files {
        let Some(write_link) = entry.write_link else {
            continue;
        };
        // Match returned remote key suffix to packaged map key.
        if let Some((key, data)) = packaged
            .iter()
            .find(|(k, _)| remote_key.ends_with(k.as_str()))
        {
            matched_keys.insert(key.clone());
            if key.ends_with(".manifest") {
                manifest_uploads.push((write_link, data.clone()));
            } else {
                chunk_uploads.push((write_link, data.clone()));
            }
        }
    }

    if matched_keys.len() != packaged.len() {
        bail!(
            "Epic cloud storage only returned upload links for {}/{} save blobs; aborting upload to avoid creating an incomplete snapshot.",
            matched_keys.len(),
            packaged.len()
        );
    }

    // Phase 1: Upload all chunks first so a failed chunk upload never leaves a broken manifest behind.
    let chunk_results: Vec<Result<()>> =
        stream::iter(chunk_uploads.into_iter().map(|(url, data)| async move {
            client.upload_presigned(&url, data).await?;
            Ok(())
        }))
        .buffer_unordered(8)
        .collect()
        .await;
    for r in chunk_results {
        r?;
    }

    // Phase 2: Commit by uploading the manifest only after every chunk succeeded.
    for (url, data) in manifest_uploads {
        client.upload_presigned(&url, data).await?;
    }

    Ok(())
}

/// Packages a local savegame directory into Epic-compatible binary chunks + binary manifest blobs.
#[allow(clippy::too_many_arguments)]
pub fn package_savegame_blobs(
    input_dir: &Path,
    app_name: &str,
    account_id: &str,
    cloud_folder: &str,
    cloud_folder_mac: Option<&str>,
    include_filters: &[String],
    exclude_filters: &[String],
    timestamp: DateTime<Utc>,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut files_to_pack: Vec<(String, PathBuf)> = Vec::new();
    let mut stack = vec![input_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let p = entry.path();
            if ty.is_symlink() {
                warn!(path = %p.display(), "Skipping symlink in local save directory");
                continue;
            }
            if ty.is_dir() {
                stack.push(p);
            } else if ty.is_file() {
                let rel = p
                    .strip_prefix(input_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if !include_filters.is_empty() && !matches_any_pattern(&rel, include_filters) {
                    continue;
                }
                if !exclude_filters.is_empty() && matches_any_pattern(&rel, exclude_filters) {
                    continue;
                }
                files_to_pack.push((rel, p));
            }
        }
    }

    if files_to_pack.is_empty() {
        return Ok(HashMap::new());
    }

    files_to_pack.sort_by_cached_key(|a| a.0.to_lowercase());

    let mut manifest = Manifest::default();
    manifest.meta.feature_level = 18;
    manifest.meta.app_name = format!("{app_name}{account_id}");
    manifest.meta.build_version = timestamp.format("%Y.%m.%d-%H.%M.%S").to_string();
    manifest
        .custom_fields
        .insert("CloudSaveFolder".into(), cloud_folder.to_string());
    if let Some(mac) = cloud_folder_mac {
        manifest
            .custom_fields
            .insert("CloudSaveFolder_MAC".into(), mac.to_string());
    }

    let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut cur_buf: Vec<u8> = Vec::with_capacity(DEFAULT_CHUNK_WINDOW);
    let mut cur_guid = era_manifest::Guid::random();

    let flush_chunk = |buf: &mut Vec<u8>,
                       guid: &mut era_manifest::Guid,
                       manifest: &mut Manifest,
                       blobs: &mut HashMap<String, Vec<u8>>|
     -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let mut chunk = Chunk::from_data(std::mem::take(buf), true)?;
        chunk.header.guid = *guid;
        let wire = chunk.serialize(true)?;
        let ci = ChunkInfo {
            guid: chunk.header.guid,
            rolling_hash: chunk.header.rolling_hash,
            sha_hash: chunk.header.sha_hash.unwrap(),
            group_num: chunk.header.guid.computed_group_num(),
            window_size: chunk.data.len() as u32,
            file_size: wire.len() as i64,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        };
        let path = ci.cdn_path(manifest.meta.feature_level);
        blobs.insert(path, wire);
        manifest.chunks.push(ci);
        *guid = era_manifest::Guid::random();
        Ok(())
    };

    for (rel, path) in files_to_pack {
        let data = fs::read(&path)?;
        let file_sha: [u8; 20] = Sha1::digest(&data).into();
        let mut fm = FileManifest {
            filename: rel,
            sha_hash: file_sha,
            file_size: data.len() as u64,
            ..Default::default()
        };

        let mut offset = 0usize;
        while offset < data.len() {
            let space = DEFAULT_CHUNK_WINDOW - cur_buf.len();
            let take = (data.len() - offset).min(space);
            let chunk_off = cur_buf.len() as u32;
            cur_buf.extend_from_slice(&data[offset..offset + take]);
            fm.chunk_parts.push(ChunkPart {
                guid: cur_guid,
                offset: chunk_off,
                size: take as u32,
                file_offset: offset as u64,
            });
            offset += take;
            if cur_buf.len() >= DEFAULT_CHUNK_WINDOW {
                flush_chunk(&mut cur_buf, &mut cur_guid, &mut manifest, &mut blobs)?;
            }
        }

        manifest.files.push(fm);
    }

    flush_chunk(&mut cur_buf, &mut cur_guid, &mut manifest, &mut blobs)?;

    let manifest_key = format!("manifests/{}.manifest", manifest.meta.build_version);
    let manifest_bytes = manifest.to_bytes(true)?;
    blobs.insert(manifest_key, manifest_bytes);

    Ok(blobs)
}

fn matches_any_pattern(filename: &str, patterns: &[String]) -> bool {
    let basename = filename.rsplit('/').next().unwrap_or(filename);
    patterns.iter().any(|p| {
        let p_norm = p.replace('\\', "/");
        if p_norm.ends_with('/') && filename.starts_with(p_norm.as_str()) {
            return true;
        }
        if filename.ends_with(p_norm.as_str()) {
            return true;
        }
        if glob_match(&p_norm, filename) {
            return true;
        }
        if !p_norm.contains('/') && glob_match(&p_norm, basename) {
            return true;
        }
        false
    })
}

#[derive(Debug, Clone)]
enum ManifestInspectOutcome {
    /// Successfully downloaded & parsed manifest with all its referenced chunk remote paths.
    Parsed { chunk_paths: Vec<String> },
    /// Manifest is definitively missing (404), has no readLink, is empty, or failed binary parse.
    Broken { reason: String },
    /// Transient fetch failure (5xx / network error): app must be protected from orphan deletion.
    TransientError { reason: String },
}

#[derive(Debug, Default, Serialize)]
pub struct CloudSaveCleanupPlan {
    pub broken_manifests: Vec<String>,
    pub incomplete_manifests_kept: Vec<String>,
    pub orphan_chunks: Vec<String>,
    pub protected_apps: Vec<String>,
}

impl CloudSaveCleanupPlan {
    pub fn deletion_targets(&self) -> Vec<String> {
        let mut targets =
            Vec::with_capacity(self.broken_manifests.len() + self.orphan_chunks.len());
        targets.extend(self.broken_manifests.iter().cloned());
        targets.extend(self.orphan_chunks.iter().cloned());
        targets
    }
}

#[derive(Debug, Default, Serialize)]
pub struct CloudSaveCleanupReport {
    pub dry_run: bool,
    pub broken_manifests: Vec<String>,
    pub incomplete_manifests_kept: Vec<String>,
    pub orphan_chunks: Vec<String>,
    pub protected_apps: Vec<String>,
    pub deleted_count: usize,
    pub failed_deletions: Vec<String>,
}

fn cloud_save_app_name(remote_path: &str) -> Option<&str> {
    remote_path.split('/').nth(2)
}

fn cloud_save_prefix(remote_path: &str) -> Option<String> {
    let parts: Vec<&str> = remote_path.split('/').take(3).collect();
    if parts.len() == 3 {
        Some(parts.join("/"))
    } else {
        None
    }
}

fn plan_cloud_save_cleanup(
    all_remote_paths: &HashSet<String>,
    inspected_manifests: Vec<(String, ManifestInspectOutcome)>,
    delete_incomplete: bool,
) -> CloudSaveCleanupPlan {
    let mut broken_manifests = Vec::new();
    let mut incomplete_manifests_kept = Vec::new();
    let mut used_chunks: HashSet<String> = HashSet::new();
    let mut protected_apps: HashSet<String> = HashSet::new();

    for (manifest_path, outcome) in inspected_manifests {
        let app = cloud_save_app_name(&manifest_path)
            .unwrap_or_default()
            .to_string();

        match outcome {
            ManifestInspectOutcome::Broken { reason } => {
                warn!(manifest = %manifest_path, %reason, "Marking broken cloud save manifest for deletion");
                broken_manifests.push(manifest_path);
            }
            ManifestInspectOutcome::TransientError { reason } => {
                warn!(
                    manifest = %manifest_path,
                    app = %app,
                    %reason,
                    "Transient error reading manifest; protecting app chunks from deletion"
                );
                if !app.is_empty() {
                    protected_apps.insert(app);
                }
            }
            ManifestInspectOutcome::Parsed { chunk_paths } => {
                let total_chunks = chunk_paths.len();
                let missing_chunks = chunk_paths
                    .iter()
                    .filter(|p| !all_remote_paths.contains(*p))
                    .count();

                // Guard: `total_chunks == 0` is a valid empty save snapshot, never treat as missing all chunks.
                if total_chunks > 0 && missing_chunks == total_chunks {
                    warn!(
                        manifest = %manifest_path,
                        total_chunks,
                        "All chunks missing for cloud save manifest; marking for deletion"
                    );
                    broken_manifests.push(manifest_path);
                } else if missing_chunks > 0 && missing_chunks < total_chunks {
                    if delete_incomplete {
                        warn!(
                            manifest = %manifest_path,
                            missing_chunks,
                            total_chunks,
                            "Incomplete cloud save manifest marked for deletion (--delete-incomplete)"
                        );
                        broken_manifests.push(manifest_path);
                    } else {
                        warn!(
                            manifest = %manifest_path,
                            missing_chunks,
                            total_chunks,
                            "Incomplete cloud save kept (run `era download-saves` then re-run with `--delete-incomplete`)"
                        );
                        incomplete_manifests_kept.push(manifest_path);
                        for cp in chunk_paths {
                            used_chunks.insert(cp);
                        }
                    }
                } else {
                    for cp in chunk_paths {
                        used_chunks.insert(cp);
                    }
                }
            }
        }
    }

    let mut orphan_chunks = Vec::new();
    for remote_path in all_remote_paths {
        if remote_path.ends_with(".manifest") || used_chunks.contains(remote_path) {
            continue;
        }
        if let Some(app) = cloud_save_app_name(remote_path)
            && protected_apps.contains(app)
        {
            debug!(
                path = %remote_path,
                app,
                "Skipping chunk for protected app due to transient manifest error"
            );
            continue;
        }
        orphan_chunks.push(remote_path.clone());
    }

    broken_manifests.sort();
    incomplete_manifests_kept.sort();
    orphan_chunks.sort();
    let mut protected_sorted: Vec<String> = protected_apps.into_iter().collect();
    protected_sorted.sort();

    CloudSaveCleanupPlan {
        broken_manifests,
        incomplete_manifests_kept,
        orphan_chunks,
        protected_apps: protected_sorted,
    }
}

pub async fn cmd_clean_saves(ctx: &mut AppContext, args: CleanSavesArgs) -> Result<()> {
    let (client, _) = ctx.authenticated_client().await?;
    let app_filter = args
        .app
        .as_ref()
        .map(|q| ctx.resolve_app(q).unwrap_or_else(|_| q.clone()));

    let resp = client.get_cloud_saves(app_filter.as_deref(), false).await?;
    let all_remote_paths: HashSet<String> = resp.files.keys().cloned().collect();

    let manifest_entries: Vec<(String, Option<String>)> = resp
        .files
        .iter()
        .filter(|(p, _)| p.ends_with(".manifest"))
        .map(|(p, e)| (p.clone(), e.read_link.clone()))
        .collect();

    // Concurrently fetch & inspect all cloud save manifests (bounded to 8 concurrent requests).
    let inspected: Vec<(String, ManifestInspectOutcome)> =
        stream::iter(manifest_entries.into_iter().map(|(mpath, read_link)| {
            let client = client.clone();
            async move {
                let outcome = match read_link {
                    None => ManifestInspectOutcome::Broken {
                        reason: "missing readLink".into(),
                    },
                    Some(link) => match client.download_presigned(&link).await {
                        Ok(bytes) if bytes.is_empty() => ManifestInspectOutcome::Broken {
                            reason: "manifest is empty".into(),
                        },
                        Ok(bytes) => match Manifest::parse(&bytes) {
                            Ok(manifest) => {
                                let prefix = cloud_save_prefix(&mpath).unwrap_or_default();
                                let chunk_paths = manifest
                                    .chunks
                                    .iter()
                                    .map(|ci| {
                                        format!(
                                            "{prefix}/{}",
                                            ci.cdn_path(manifest.meta.feature_level)
                                        )
                                    })
                                    .collect();
                                ManifestInspectOutcome::Parsed { chunk_paths }
                            }
                            Err(e) => ManifestInspectOutcome::Broken {
                                reason: format!("corrupted manifest: {e}"),
                            },
                        },
                        Err(ApiError::HttpStatus { status: 404, .. }) => {
                            ManifestInspectOutcome::Broken {
                                reason: "HTTP 404 Not Found".into(),
                            }
                        }
                        Err(e) => ManifestInspectOutcome::TransientError {
                            reason: e.to_string(),
                        },
                    },
                };
                (mpath, outcome)
            }
        }))
        .buffer_unordered(8)
        .collect()
        .await;

    let plan = plan_cloud_save_cleanup(&all_remote_paths, inspected, args.delete_incomplete);
    let targets = plan.deletion_targets();

    let mut report = CloudSaveCleanupReport {
        dry_run: args.dry_run,
        broken_manifests: plan.broken_manifests,
        incomplete_manifests_kept: plan.incomplete_manifests_kept,
        orphan_chunks: plan.orphan_chunks,
        protected_apps: plan.protected_apps,
        deleted_count: 0,
        failed_deletions: Vec::new(),
    };

    if !args.dry_run && !targets.is_empty() {
        if !ctx.confirm(&format!(
            "Delete {} broken manifest(s) and {} orphaned chunk(s) ({} cloud file(s) total)?",
            report.broken_manifests.len(),
            report.orphan_chunks.len(),
            targets.len()
        ))? {
            println!("Aborted.");
            return Ok(());
        }

        let results: Vec<(String, Result<(), ApiError>)> =
            stream::iter(targets.into_iter().map(|remote_path| {
                let client = client.clone();
                async move {
                    let res = client.delete_cloud_save_file(&remote_path).await;
                    (remote_path, res)
                }
            }))
            .buffer_unordered(8)
            .collect()
            .await;

        for (path, res) in results {
            match res {
                Ok(()) => report.deleted_count += 1,
                Err(e) => {
                    warn!(path = %path, error = %e, "Failed to delete cloud save file");
                    report.failed_deletions.push(path);
                }
            }
        }
    }

    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if !report.incomplete_manifests_kept.is_empty() {
            println!(
                "Incomplete cloud saves kept ({}) — run `era download-saves` to back up, then re-run with `--delete-incomplete` to remove:",
                report.incomplete_manifests_kept.len()
            );
            for m in &report.incomplete_manifests_kept {
                println!("  [INCOMPLETE] {m}");
            }
        }
        if !report.protected_apps.is_empty() {
            println!(
                "Skipped orphan cleanup for app(s) with transient manifest errors: {}",
                report.protected_apps.join(", ")
            );
        }
        if report.broken_manifests.is_empty() && report.orphan_chunks.is_empty() {
            println!("Cloud saves are clean; nothing to delete.");
        } else if args.dry_run {
            println!(
                "Dry run: would delete {} broken manifest(s) and {} orphaned chunk(s).",
                report.broken_manifests.len(),
                report.orphan_chunks.len()
            );
        } else {
            println!(
                "Deleted {} cloud file(s) ({} broken manifest(s), {} orphaned chunk(s)).",
                report.deleted_count,
                report.broken_manifests.len(),
                report.orphan_chunks.len()
            );
            if !report.failed_deletions.is_empty() {
                println!(
                    "Failed to delete {} file(s): {}",
                    report.failed_deletions.len(),
                    report.failed_deletions.join(", ")
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn cloud_save_packaging_and_glob_filters() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("secret.sav"), b"top_secret").unwrap();
        fs::create_dir_all(dir.path().join("slots")).unwrap();
        fs::write(dir.path().join("slots/save1.sav"), b"hero_level_99").unwrap();
        fs::write(dir.path().join("debug.log"), b"ignore me").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside.path().join("secret.sav"),
            dir.path().join("slots/linked.sav"),
        )
        .unwrap();

        let blobs = package_savegame_blobs(
            dir.path(),
            "DemoGame",
            "acc123",
            "{appdata}/DemoGame",
            None,
            &["*.sav".to_string()],
            &["*.log".to_string()],
            Utc::now(),
        )
        .unwrap();

        // Must contain exactly 1 chunk + 1 manifest
        assert_eq!(blobs.len(), 2);
        let manifest_bytes = blobs
            .iter()
            .find(|(k, _)| k.ends_with(".manifest"))
            .map(|(_, v)| v)
            .unwrap();
        let parsed = Manifest::parse(manifest_bytes).unwrap();
        assert_eq!(parsed.files.len(), 1);
        assert_eq!(parsed.files[0].filename, "slots/save1.sav");
        assert_eq!(parsed.chunks.len(), 1);

        // Verify the chunk parses & passes SHA-1 + rolling hash checks!
        let chunk_bytes = blobs
            .iter()
            .find(|(k, _)| k.ends_with(".chunk"))
            .map(|(_, v)| v)
            .unwrap();
        let chunk = Chunk::parse_and_verify(
            chunk_bytes,
            &HashMap::new(),
            Some(parsed.chunks[0].sha_hash),
            Some(parsed.chunks[0].rolling_hash),
        )
        .unwrap();
        assert!(chunk.data.starts_with(b"hero_level_99"));
    }

    #[test]
    fn clean_saves_planner_handles_orphans_incomplete_transient_and_empty() {
        let all_files: HashSet<String> = [
            // AppA: healthy save + 1 orphan chunk
            "savesync/u1/AppA/manifests/2026.01.01-00.00.00.manifest",
            "savesync/u1/AppA/ChunksV4/01/good.chunk",
            "savesync/u1/AppA/ChunksV4/01/orphan.chunk",
            // AppB: partial save (1 of 2 chunks missing)
            "savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest",
            "savesync/u1/AppB/ChunksV4/02/present.chunk",
            // AppC: transient 500 error -> its unreferenced chunk MUST be protected!
            "savesync/u1/AppC/manifests/2026.01.03-00.00.00.manifest",
            "savesync/u1/AppC/ChunksV4/03/must_not_delete.chunk",
            // AppD: 404/empty broken manifest + totally missing chunks manifest + valid empty (0-chunk) manifest
            "savesync/u1/AppD/manifests/broken.manifest",
            "savesync/u1/AppD/manifests/all_missing.manifest",
            "savesync/u1/AppD/manifests/valid_empty.manifest",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let make_inspected = || {
            vec![
                (
                    "savesync/u1/AppA/manifests/2026.01.01-00.00.00.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec!["savesync/u1/AppA/ChunksV4/01/good.chunk".into()],
                    },
                ),
                (
                    "savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec![
                            "savesync/u1/AppB/ChunksV4/02/present.chunk".into(),
                            "savesync/u1/AppB/ChunksV4/02/missing.chunk".into(),
                        ],
                    },
                ),
                (
                    "savesync/u1/AppC/manifests/2026.01.03-00.00.00.manifest".into(),
                    ManifestInspectOutcome::TransientError {
                        reason: "HTTP 503".into(),
                    },
                ),
                (
                    "savesync/u1/AppD/manifests/broken.manifest".into(),
                    ManifestInspectOutcome::Broken {
                        reason: "HTTP 404".into(),
                    },
                ),
                (
                    "savesync/u1/AppD/manifests/all_missing.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec!["savesync/u1/AppD/ChunksV4/04/gone.chunk".into()],
                    },
                ),
                (
                    "savesync/u1/AppD/manifests/valid_empty.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec![],
                    },
                ),
            ]
        };

        // Case 1: delete_incomplete = false
        let plan_safe = plan_cloud_save_cleanup(&all_files, make_inspected(), false);
        assert_eq!(plan_safe.protected_apps, vec!["AppC"]);
        assert_eq!(
            plan_safe.broken_manifests,
            vec![
                "savesync/u1/AppD/manifests/all_missing.manifest",
                "savesync/u1/AppD/manifests/broken.manifest",
            ]
        );
        assert_eq!(
            plan_safe.incomplete_manifests_kept,
            vec!["savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest"]
        );
        // Only AppA's orphan chunk deleted; AppB's surviving chunk & AppC's protected chunk are kept!
        assert_eq!(
            plan_safe.orphan_chunks,
            vec!["savesync/u1/AppA/ChunksV4/01/orphan.chunk"]
        );

        // Case 2: delete_incomplete = true
        let plan_del = plan_cloud_save_cleanup(&all_files, make_inspected(), true);
        assert!(plan_del.incomplete_manifests_kept.is_empty());
        assert!(
            plan_del
                .broken_manifests
                .contains(&"savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest".to_string())
        );
        // AppB's remaining chunk now becomes an orphan and gets cleaned up too!
        assert_eq!(
            plan_del.orphan_chunks,
            vec![
                "savesync/u1/AppA/ChunksV4/01/orphan.chunk",
                "savesync/u1/AppB/ChunksV4/02/present.chunk",
            ]
        );
        // Valid 0-chunk manifest & AppC's protected chunk are STILL safe!
        assert!(
            !plan_del
                .broken_manifests
                .contains(&"savesync/u1/AppD/manifests/valid_empty.manifest".to_string())
        );
        assert!(
            !plan_del
                .orphan_chunks
                .contains(&"savesync/u1/AppC/ChunksV4/03/must_not_delete.chunk".to_string())
        );
    }
}

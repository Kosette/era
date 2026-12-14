//! Epic Cloud Saves synchronization (list, download, package & upload).
//!
//! Security & edge-case guarantees:
//! - Every remote file inside a cloud save manifest is validated with `validate_relative_path`
//!   so poisoned cloud manifests can never write outside the local save directory.
//! - Every downloaded cloud save chunk is verified via SHA-1 / rolling hash before extraction.
//! - File writes are performed atomically via temp file + rename.
//! - Uploads strictly respect `CloudIncludeList` / `CloudExcludeList` glob filters unless disabled.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDateTime, Utc};
use era_api::EpicClient;
use era_manifest::{
    Chunk, ChunkInfo, ChunkPart, DEFAULT_CHUNK_WINDOW, FileManifest, Manifest,
    validate_relative_path,
};
use era_store::{InstalledGame, LibraryGame};
use futures::stream::{self, StreamExt};
use glob_match::glob_match;
use sha1::{Digest, Sha1};
use tempfile::NamedTempFile;
use tracing::{info, warn};

use crate::cli::{DownloadSavesArgs, ListSavesArgs, SyncSavesArgs};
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
        let app = parts[2];
        let manifest_name = parts[4];
        let stamp_dir = manifest_name.trim_end_matches(".manifest");
        let dest = base_out.join(app).join(stamp_dir);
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

    let mut resolved = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() {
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
            .unwrap_or_else(Utc::now);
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
            let p = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file()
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
        // Strictly validate every path from remote cloud save manifest!
        let rel = validate_relative_path(&fm.filename)
            .with_context(|| format!("Rejected unsafe cloud save path '{}'", fm.filename))?;
        let target = dest_dir.join(&rel);
        let parent = target.parent().unwrap_or(dest_dir);
        fs::create_dir_all(parent)?;

        let mut tmp = NamedTempFile::new_in(parent)?;
        for cp in &fm.chunk_parts {
            let data = chunk_data_map.get(&cp.guid).with_context(|| {
                format!("Missing cloud save chunk {} for {}", cp.guid, fm.filename)
            })?;
            let start = cp.offset as usize;
            let end = start + cp.size as usize;
            if end > data.len() {
                bail!("Cloud save chunk slice out of bounds for {}", fm.filename);
            }
            tmp.write_all(&data[start..end])?;
        }
        tmp.as_file().sync_all()?;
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

    let mut uploads = Vec::new();
    for (remote_key, entry) in resp.files {
        let Some(write_link) = entry.write_link else {
            continue;
        };
        // Match returned remote key suffix to packaged map key.
        if let Some((_, data)) = packaged
            .iter()
            .find(|(k, _)| remote_key.ends_with(k.as_str()))
        {
            uploads.push((write_link, data.clone()));
        }
    }

    let results: Vec<Result<()>> =
        stream::iter(uploads.into_iter().map(|(url, data)| async move {
            client.upload_presigned(&url, data).await?;
            Ok(())
        }))
        .buffer_unordered(8)
        .collect()
        .await;

    for r in results {
        r?;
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
            let p = entry.path();
            let meta = entry.metadata()?;
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn cloud_save_packaging_and_glob_filters() {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("slots")).unwrap();
        fs::write(dir.path().join("slots/save1.sav"), b"hero_level_99").unwrap();
        fs::write(dir.path().join("debug.log"), b"ignore me").unwrap();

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
}

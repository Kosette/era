//! Cloud save bi-directional sync, download extraction, and atomic two-phase upload.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDateTime, Utc};
use era_api::EpicClient;
use era_downloader::clear_readonly;
use era_manifest::{Chunk, Manifest, validate_relative_path};
use era_store::{InstalledGame, LibraryGame};
use futures::stream::{self, StreamExt};
use sha1::{Digest, Sha1};
use tempfile::NamedTempFile;
use tracing::{info, warn};

use crate::cli::SyncSavesArgs;
use crate::context::AppContext;

use super::package::{SavePackageRequest, package_savegame_blobs, should_include_save_file};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SaveSyncState {
    NoSave,
    SameAge,
    LocalNewer,
    RemoteNewer,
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

        let include_filters = if args.disable_filters {
            &[][..]
        } else {
            &lg.cloud_include[..]
        };
        let exclude_filters = if args.disable_filters {
            &[][..]
        } else {
            &lg.cloud_exclude[..]
        };

        let resp = client.get_cloud_saves(Some(&ig.app_name), false).await?;
        let latest_remote = find_latest_save_manifest(&resp.files);
        let (state, local_dt, remote_dt) = compute_save_state(
            &save_dir,
            latest_remote.as_ref(),
            include_filters,
            exclude_filters,
        );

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
    include_filters: &[String],
    exclude_filters: &[String],
) -> (SaveSyncState, Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let local_dt = latest_mtime_in_dir(save_dir, include_filters, exclude_filters);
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

fn latest_mtime_in_dir(
    dir: &Path,
    include_filters: &[String],
    exclude_filters: &[String],
) -> Option<DateTime<Utc>> {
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
            } else if ty.is_file() {
                let Ok(rel_path) = p.strip_prefix(dir) else {
                    continue;
                };
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                if !should_include_save_file(&rel, include_filters, exclude_filters) {
                    continue;
                }
                if let Ok(meta) = entry.metadata()
                    && let Ok(modified) = meta.modified()
                    && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
                    && let Some(dt) =
                        DateTime::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos())
                    && latest.map(|l| dt > l).unwrap_or(true)
                {
                    latest = Some(dt);
                }
            }
        }
    }
    latest
}

pub(super) async fn download_single_save(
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
        // Strictly validate every path from remote cloud save manifest and block symlink escapes.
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

    let packaged = package_savegame_blobs(&SavePackageRequest {
        input_dir: save_dir,
        app_name: &lg.app_name,
        account_id,
        cloud_folder: lg.cloud_save_folder.as_deref().unwrap_or_default(),
        cloud_folder_mac: lg.cloud_save_folder_mac.as_deref(),
        include_filters: include,
        exclude_filters: exclude,
        timestamp,
    })?;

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
        if let Some((key, data)) = packaged.iter().find(|(k, _)| {
            remote_key == k.as_str()
                || remote_key
                    .strip_suffix(k.as_str())
                    .is_some_and(|prefix| prefix.ends_with('/'))
        }) {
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

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn compute_save_state_respects_include_and_exclude_filters() {
        let dir = TempDir::new().unwrap();
        // Write only a debug log file that should be excluded by filters.
        fs::write(dir.path().join("debug.log"), b"log line").unwrap();

        let remote_time = Utc::now() - Duration::hours(1);
        let remote = (
            "savesync/acc/App/manifests/2026.01.01-00.00.00.manifest".to_string(),
            "https://example.invalid/manifest".to_string(),
            remote_time,
        );
        let include = vec!["*.sav".to_string()];
        let exclude = vec!["*.log".to_string()];

        // Because no `.sav` file exists locally, local_dt must be None -> RemoteNewer!
        let (state, local_dt, _) =
            compute_save_state(dir.path(), Some(&remote), &include, &exclude);
        assert_eq!(state, SaveSyncState::RemoteNewer);
        assert!(local_dt.is_none());

        // Once a matching `.sav` file is written now, local_dt becomes Some(now) -> LocalNewer!
        fs::write(dir.path().join("slot1.sav"), b"save payload").unwrap();
        let (state2, local_dt2, _) =
            compute_save_state(dir.path(), Some(&remote), &include, &exclude);
        assert_eq!(state2, SaveSyncState::LocalNewer);
        assert!(local_dt2.is_some());
    }
}

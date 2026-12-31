//! Local savegame packaging into Epic-compatible binary chunks + manifest blobs.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use era_manifest::{Chunk, ChunkInfo, ChunkPart, DEFAULT_CHUNK_WINDOW, FileManifest, Manifest};
use glob_match::glob_match;
use sha1::{Digest, Sha1};
use tracing::warn;

/// Upper bound on total uncompressed local save data packaged into RAM for a single upload.
pub const MAX_CLOUD_SAVE_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;

/// Parameters for packaging a local save directory into Epic cloud save blobs.
pub struct SavePackageRequest<'a> {
    pub input_dir: &'a Path,
    pub app_name: &'a str,
    pub account_id: &'a str,
    pub cloud_folder: &'a str,
    pub cloud_folder_mac: Option<&'a str>,
    pub include_filters: &'a [String],
    pub exclude_filters: &'a [String],
    pub timestamp: DateTime<Utc>,
}

/// Packages a local savegame directory into Epic-compatible binary chunks + binary manifest blobs.
pub fn package_savegame_blobs(req: &SavePackageRequest<'_>) -> Result<HashMap<String, Vec<u8>>> {
    package_savegame_blobs_with_limit(req, MAX_CLOUD_SAVE_PACKAGE_BYTES)
}

pub(super) fn package_savegame_blobs_with_limit(
    req: &SavePackageRequest<'_>,
    max_total_bytes: u64,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut files_to_pack: Vec<(String, PathBuf)> = Vec::new();
    let mut planned_bytes: u64 = 0;
    let mut stack = vec![req.input_dir.to_path_buf()];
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
                    .strip_prefix(req.input_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if !should_include_save_file(&rel, req.include_filters, req.exclude_filters) {
                    continue;
                }
                let file_len = entry.metadata()?.len();
                planned_bytes = planned_bytes.saturating_add(file_len);
                if planned_bytes > max_total_bytes {
                    bail!(
                        "Local save directory '{}' exceeds maximum cloud save package limit ({} bytes); verify --save-path or cloud filters.",
                        req.input_dir.display(),
                        max_total_bytes
                    );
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
    manifest.meta.app_name = format!("{}{}", req.app_name, req.account_id);
    manifest.meta.build_version = req.timestamp.format("%Y.%m.%d-%H.%M.%S").to_string();
    manifest
        .custom_fields
        .insert("CloudSaveFolder".into(), req.cloud_folder.to_string());
    if let Some(mac) = req.cloud_folder_mac {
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

    let mut actual_bytes: u64 = 0;
    for (rel, path) in files_to_pack {
        let data = fs::read(&path)?;
        actual_bytes = actual_bytes.saturating_add(data.len() as u64);
        if actual_bytes > max_total_bytes {
            bail!(
                "Local save directory '{}' exceeded maximum cloud save package limit ({} bytes) while reading.",
                req.input_dir.display(),
                max_total_bytes
            );
        }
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

pub(super) fn should_include_save_file(
    rel: &str,
    include_filters: &[String],
    exclude_filters: &[String],
) -> bool {
    if !include_filters.is_empty() && !matches_any_pattern(rel, include_filters) {
        return false;
    }
    if !exclude_filters.is_empty() && matches_any_pattern(rel, exclude_filters) {
        return false;
    }
    true
}

pub(super) fn matches_any_pattern(filename: &str, patterns: &[String]) -> bool {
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
    use tempfile::TempDir;

    use super::*;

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

        let include = vec!["*.sav".to_string()];
        let exclude = vec!["*.log".to_string()];
        let blobs = package_savegame_blobs(&SavePackageRequest {
            input_dir: dir.path(),
            app_name: "DemoGame",
            account_id: "acc123",
            cloud_folder: "{appdata}/DemoGame",
            cloud_folder_mac: None,
            include_filters: &include,
            exclude_filters: &exclude,
            timestamp: Utc::now(),
        })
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
    fn cloud_save_packaging_enforces_size_limit() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("huge.sav"), vec![0xABu8; 64]).unwrap();

        let err = package_savegame_blobs_with_limit(
            &SavePackageRequest {
                input_dir: dir.path(),
                app_name: "DemoGame",
                account_id: "acc123",
                cloud_folder: "{appdata}/DemoGame",
                cloud_folder_mac: None,
                include_filters: &[],
                exclude_filters: &[],
                timestamp: Utc::now(),
            },
            32,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("exceeds maximum cloud save package limit")
        );
    }
}

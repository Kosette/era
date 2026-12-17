//! Legacy Epic JSON manifest parser (used by older EGS titles).

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;

use crate::binary::{
    ChunkInfo, ChunkPart, FILE_FLAG_COMPRESSED, FILE_FLAG_EXECUTABLE, FILE_FLAG_READ_ONLY,
    FileManifest, Manifest, ManifestMeta,
};
use crate::chunk::DEFAULT_CHUNK_WINDOW;
use crate::error::{ManifestError, Result};
use crate::guid::Guid;

/// Decodes Epic's quirky 3-digit decimal byte-encoded little-endian integer string
/// (e.g. `"013000000000"` -> `13`).
pub fn blob_to_u64(s: &str) -> Result<u64> {
    if !s.len().is_multiple_of(3) || s.len() > 24 {
        return Err(ManifestError::InvalidJson(format!(
            "invalid decimal blob length: '{s}'"
        )));
    }
    let mut num = 0u64;
    let mut shift = 0u32;
    for chunk in s.as_bytes().as_chunks::<3>().0 {
        let part = std::str::from_utf8(chunk)
            .map_err(|_| ManifestError::InvalidJson(format!("non-utf8 blob '{s}'")))?;
        let byte: u8 = part
            .parse()
            .map_err(|_| ManifestError::InvalidJson(format!("invalid byte '{part}' in '{s}'")))?;
        num |= (byte as u64) << shift;
        shift += 8;
    }
    Ok(num)
}

/// Decodes a 60-character (20-byte) decimal-encoded SHA-1 blob into `[u8; 20]`.
pub fn blob_to_sha1(s: &str) -> Result<[u8; 20]> {
    if s.len() != 60 {
        return Err(ManifestError::InvalidJson(format!(
            "expected 60-char FileHash blob, got len {}",
            s.len()
        )));
    }
    let mut out = [0u8; 20];
    for (idx, chunk) in s.as_bytes().as_chunks::<3>().0.iter().enumerate() {
        let part = std::str::from_utf8(chunk)
            .map_err(|_| ManifestError::InvalidJson("non-utf8 FileHash".into()))?;
        out[idx] = part
            .parse()
            .map_err(|_| ManifestError::InvalidJson(format!("invalid byte '{part}'")))?;
    }
    Ok(out)
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct RawJsonManifest {
    #[serde(rename = "ManifestFileVersion", default)]
    manifest_file_version: Option<String>,
    #[serde(
        rename = "bIsFileData",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    is_file_data: bool,
    #[serde(rename = "AppID", default)]
    app_id: Option<String>,
    #[serde(
        rename = "AppNameString",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    app_name: String,
    #[serde(
        rename = "BuildVersionString",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    build_version: String,
    #[serde(
        rename = "LaunchExeString",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    launch_exe: String,
    #[serde(
        rename = "LaunchCommand",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    launch_command: String,
    #[serde(
        rename = "PrereqIds",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    prereq_ids: Vec<String>,
    #[serde(
        rename = "PrereqName",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    prereq_name: String,
    #[serde(
        rename = "PrereqPath",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    prereq_path: String,
    #[serde(
        rename = "PrereqArgs",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    prereq_args: String,
    #[serde(
        rename = "ChunkFilesizeList",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    chunk_filesize_list: HashMap<String, String>,
    #[serde(
        rename = "ChunkHashList",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    chunk_hash_list: HashMap<String, String>,
    #[serde(
        rename = "ChunkShaList",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    chunk_sha_list: HashMap<String, String>,
    #[serde(
        rename = "DataGroupList",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    data_group_list: HashMap<String, String>,
    #[serde(
        rename = "FileManifestList",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    file_manifest_list: Vec<RawJsonFile>,
    #[serde(
        rename = "CustomFields",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    custom_fields: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RawJsonFile {
    #[serde(
        rename = "Filename",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    filename: String,
    #[serde(
        rename = "FileHash",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    file_hash: String,
    #[serde(
        rename = "bIsReadOnly",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    is_read_only: bool,
    #[serde(
        rename = "bIsCompressed",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    is_compressed: bool,
    #[serde(
        rename = "bIsUnixExecutable",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    is_unix_executable: bool,
    #[serde(
        rename = "InstallTags",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    install_tags: Vec<String>,
    #[serde(
        rename = "FileChunkParts",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    file_chunk_parts: Vec<RawJsonChunkPart>,
}

#[derive(Deserialize)]
struct RawJsonChunkPart {
    #[serde(rename = "Guid")]
    guid: String,
    #[serde(rename = "Offset")]
    offset: String,
    #[serde(rename = "Size")]
    size: String,
}

pub fn parse_json_manifest(raw: &[u8]) -> Result<Manifest> {
    let jm: RawJsonManifest =
        serde_json::from_slice(raw).map_err(|e| ManifestError::InvalidJson(e.to_string()))?;

    let feature_level = match jm.manifest_file_version.as_deref() {
        Some(v) => blob_to_u64(v)? as u32,
        None => 13,
    };
    let app_id = match jm.app_id.as_deref() {
        Some(v) => blob_to_u64(v)? as u32,
        None => 0,
    };

    let meta = ManifestMeta {
        data_version: 0,
        feature_level,
        is_file_data: jm.is_file_data,
        app_id,
        app_name: jm.app_name,
        build_version: jm.build_version,
        launch_exe: jm.launch_exe,
        launch_command: jm.launch_command,
        prereq_ids: jm.prereq_ids,
        prereq_name: jm.prereq_name,
        prereq_path: jm.prereq_path,
        prereq_args: jm.prereq_args,
        build_id: String::new(),
        uninstall_action_path: String::new(),
        uninstall_action_args: String::new(),
    };

    let mut chunks = Vec::with_capacity(jm.chunk_filesize_list.len());
    for (guid_str, fsize_blob) in &jm.chunk_filesize_list {
        let guid = Guid::from_hex_str(guid_str)?;
        let file_size = blob_to_u64(fsize_blob)? as i64;
        let rolling_hash = jm
            .chunk_hash_list
            .get(guid_str)
            .map(|v| blob_to_u64(v))
            .transpose()?
            .unwrap_or(0);
        let sha_hash = match jm.chunk_sha_list.get(guid_str) {
            Some(hex_str) => {
                let b = hex::decode(hex_str)
                    .map_err(|e| ManifestError::InvalidJson(format!("bad chunk sha: {e}")))?;
                if b.len() != 20 {
                    return Err(ManifestError::InvalidJson(
                        "chunk sha must be 20 bytes".into(),
                    ));
                }
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&b);
                arr
            }
            None => [0u8; 20],
        };
        let group_num = jm
            .data_group_list
            .get(guid_str)
            .map(|v| blob_to_u64(v))
            .transpose()?
            .map(|v| v as u8)
            .unwrap_or_else(|| guid.computed_group_num());

        chunks.push(ChunkInfo {
            guid,
            rolling_hash,
            sha_hash,
            group_num,
            window_size: DEFAULT_CHUNK_WINDOW as u32,
            file_size,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        });
    }

    let mut files = Vec::with_capacity(jm.file_manifest_list.len());
    for jf in jm.file_manifest_list {
        let mut flags = 0u8;
        if jf.is_read_only {
            flags |= FILE_FLAG_READ_ONLY;
        }
        if jf.is_compressed {
            flags |= FILE_FLAG_COMPRESSED;
        }
        if jf.is_unix_executable {
            flags |= FILE_FLAG_EXECUTABLE;
        }
        let sha_hash = if jf.file_hash.is_empty() {
            [0u8; 20]
        } else {
            blob_to_sha1(&jf.file_hash)?
        };
        let mut chunk_parts = Vec::with_capacity(jf.file_chunk_parts.len());
        let mut file_offset = 0u64;
        for cp in jf.file_chunk_parts {
            let guid = Guid::from_hex_str(&cp.guid)?;
            let offset = blob_to_u64(&cp.offset)? as u32;
            let size = blob_to_u64(&cp.size)? as u32;
            chunk_parts.push(ChunkPart {
                guid,
                offset,
                size,
                file_offset,
            });
            file_offset =
                file_offset
                    .checked_add(u64::from(size))
                    .ok_or(ManifestError::BoundsError {
                        context: "json file_offset",
                    })?;
        }
        files.push(FileManifest {
            filename: jf.filename,
            symlink_target: String::new(),
            sha_hash,
            flags,
            install_tags: jf.install_tags,
            chunk_parts,
            md5_hash: None,
            mime_type: String::new(),
            sha256_hash: None,
            file_size: file_offset,
        });
    }

    Ok(Manifest {
        version: feature_level,
        stored_as: 0,
        secret_guid: Guid::ZERO,
        encryption_tag: [0u8; 16],
        meta,
        chunks,
        files,
        custom_fields: jm.custom_fields,
        encrypted_data: None,
        fml_version: 0,
        cdl_version: 0,
    })
}

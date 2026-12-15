use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::chunk::{
    STORED_COMPRESSED, STORED_ENCRYPTED, decompress_zlib_bounded, decrypt_aes_gcm_in_place,
    read_fixed, read_i32_le, read_i64_le, read_slice, read_u8, read_u32_le, read_u64_le,
};
use crate::error::{ManifestError, Result};
use crate::guid::Guid;

pub const MANIFEST_MAGIC: u32 = 0x44BE_C00C;
/// Safety cap on decompressed manifest body size (512 MiB).
pub const MAX_MANIFEST_UNCOMPRESSED_SIZE: usize = 512 * 1024 * 1024;
/// Safety cap on vector pre-allocations to defend against OOM DoS from corrupted headers.
const MAX_SAFE_ELEMENT_COUNT: usize = 5_000_000;

pub const FILE_FLAG_READ_ONLY: u8 = 0x1;
pub const FILE_FLAG_COMPRESSED: u8 = 0x2;
pub const FILE_FLAG_EXECUTABLE: u8 = 0x4;

pub fn chunk_dir_for_version(feature_level: u32) -> &'static str {
    if feature_level >= 22 {
        "ChunksV5"
    } else if feature_level >= 15 {
        "ChunksV4"
    } else if feature_level >= 6 {
        "ChunksV3"
    } else if feature_level >= 3 {
        "ChunksV2"
    } else {
        "Chunks"
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManifestMeta {
    pub data_version: u8,
    pub feature_level: u32,
    pub is_file_data: bool,
    pub app_id: u32,
    pub app_name: String,
    pub build_version: String,
    pub launch_exe: String,
    pub launch_command: String,
    pub prereq_ids: Vec<String>,
    pub prereq_name: String,
    pub prereq_path: String,
    pub prereq_args: String,
    pub build_id: String,
    pub uninstall_action_path: String,
    pub uninstall_action_args: String,
}

impl ManifestMeta {
    /// Returns the build ID (or derives the legacy SHA-1 Base64URL build ID if absent).
    pub fn effective_build_id(&self) -> String {
        if !self.build_id.is_empty() {
            return self.build_id.clone();
        }
        let mut h = Sha1::new();
        h.update(self.app_id.to_le_bytes());
        h.update(self.app_name.as_bytes());
        h.update(self.build_version.as_bytes());
        h.update(self.launch_exe.as_bytes());
        h.update(self.launch_command.as_bytes());
        URL_SAFE_NO_PAD.encode(h.finalize())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkInfo {
    pub guid: Guid,
    pub rolling_hash: u64,
    pub sha_hash: [u8; 20],
    pub group_num: u8,
    pub window_size: u32,
    pub file_size: i64,
    pub secret_guid: Option<Guid>,
    pub window_size_compressed: u32,
    pub encryption_tag: Option<[u8; 16]>,
}

impl ChunkInfo {
    /// Constructs the relative CDN path for this chunk given the manifest's `feature_level`.
    pub fn cdn_path(&self, feature_level: u32) -> String {
        let dir = chunk_dir_for_version(feature_level);
        if feature_level >= 22 {
            let secret_part = match self.secret_guid {
                Some(sg) if !sg.is_zero() => URL_SAFE_NO_PAD.encode(sg.to_le_bytes()),
                _ => "plain".to_string(),
            };
            let hash_b64 = URL_SAFE_NO_PAD.encode(self.rolling_hash.to_le_bytes());
            let guid_b64 = URL_SAFE_NO_PAD.encode(self.guid.to_le_bytes());
            format!(
                "{dir}/{secret_part}/{:02}/{hash_b64}_{guid_b64}.chunk",
                self.group_num
            )
        } else {
            format!(
                "{dir}/{:02}/{:016X}_{}.chunk",
                self.group_num,
                self.rolling_hash,
                self.guid.to_hex_upper()
            )
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ChunkPart {
    pub guid: Guid,
    pub offset: u32,
    pub size: u32,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileManifest {
    pub filename: String,
    pub symlink_target: String,
    pub sha_hash: [u8; 20],
    pub flags: u8,
    pub install_tags: Vec<String>,
    pub chunk_parts: Vec<ChunkPart>,
    pub md5_hash: Option<[u8; 16]>,
    pub mime_type: String,
    pub sha256_hash: Option<[u8; 32]>,
    pub file_size: u64,
}

impl FileManifest {
    #[inline]
    pub fn is_read_only(&self) -> bool {
        (self.flags & FILE_FLAG_READ_ONLY) != 0
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        (self.flags & FILE_FLAG_COMPRESSED) != 0
    }

    #[inline]
    pub fn is_executable(&self) -> bool {
        (self.flags & FILE_FLAG_EXECUTABLE) != 0
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        !self.symlink_target.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct EncryptedDataHeader {
    pub version: u32,
    pub stored_as: u8,
    pub data_uncompressed: u32,
    pub data_compressed: u32,
    pub iv: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct EncryptedData {
    pub version: u8,
    pub header: EncryptedDataHeader,
    pub ciphertext: Vec<u8>,
}

/// Complete parsed Epic Games Manifest (supports both Binary v12–v24 and legacy JSON formats).
#[derive(Debug, Clone)]
pub struct Manifest {
    pub version: u32,
    pub stored_as: u8,
    pub secret_guid: Guid,
    pub encryption_tag: [u8; 16],
    pub meta: ManifestMeta,
    pub chunks: Vec<ChunkInfo>,
    pub files: Vec<FileManifest>,
    pub custom_fields: BTreeMap<String, String>,
    pub encrypted_data: Option<EncryptedData>,
    pub fml_version: u8,
    pub cdl_version: u8,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            version: 18,
            stored_as: 0,
            secret_guid: Guid::ZERO,
            encryption_tag: [0u8; 16],
            meta: ManifestMeta {
                feature_level: 18,
                ..Default::default()
            },
            chunks: Vec::new(),
            files: Vec::new(),
            custom_fields: BTreeMap::new(),
            encrypted_data: None,
            fml_version: 0,
            cdl_version: 0,
        }
    }
}

impl Manifest {
    /// Auto-detects binary vs legacy JSON manifest and parses it.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.first() == Some(&b'{') {
            crate::json::parse_json_manifest(raw)
        } else {
            Self::parse_binary(raw)
        }
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        (self.stored_as & STORED_ENCRYPTED) != 0
    }

    /// Parses a binary Epic Games manifest (magic `0x44BEC00C`).
    pub fn parse_binary(raw: &[u8]) -> Result<Self> {
        let mut pos = 0usize;

        let magic = read_u32_le(raw, &mut pos, "manifest magic")?;
        if magic != MANIFEST_MAGIC {
            return Err(ManifestError::InvalidMagic {
                expected: MANIFEST_MAGIC,
                actual: magic,
            });
        }

        let header_size = read_u32_le(raw, &mut pos, "manifest header_size")? as usize;
        let size_uncompressed = read_u32_le(raw, &mut pos, "manifest size_uncompressed")? as usize;
        let _size_compressed = read_u32_le(raw, &mut pos, "manifest size_compressed")? as usize;
        let header_sha = read_fixed::<20>(raw, &mut pos, "manifest sha_hash")?;
        let stored_as = read_u8(raw, &mut pos, "manifest stored_as")?;
        let version = read_u32_le(raw, &mut pos, "manifest version")?;

        let mut secret_guid = Guid::ZERO;
        let mut encryption_tag = [0u8; 16];
        if version >= 22 {
            secret_guid =
                Guid::from_le_bytes(read_fixed::<16>(raw, &mut pos, "manifest secret_guid")?);
            encryption_tag = read_fixed::<16>(raw, &mut pos, "manifest encryption_tag")?;
        }

        if header_size > raw.len() || header_size < pos {
            return Err(ManifestError::HeaderSizeMismatch {
                declared: header_size,
                read: pos,
            });
        }
        pos = header_size;

        let body_raw = &raw[pos..];
        let body_owned: Vec<u8>;
        let body: &[u8] = if (stored_as & STORED_COMPRESSED) != 0 {
            let limit = size_uncompressed.clamp(1024 * 1024, MAX_MANIFEST_UNCOMPRESSED_SIZE);
            body_owned = decompress_zlib_bounded(body_raw, limit)?;
            let actual_sha: [u8; 20] = Sha1::digest(&body_owned).into();
            if actual_sha != header_sha {
                return Err(ManifestError::Sha1Mismatch {
                    expected: hex::encode(header_sha),
                    actual: hex::encode(actual_sha),
                });
            }
            &body_owned
        } else {
            if header_sha != [0u8; 20] {
                let actual_sha: [u8; 20] = Sha1::digest(body_raw).into();
                if actual_sha != header_sha {
                    return Err(ManifestError::Sha1Mismatch {
                        expected: hex::encode(header_sha),
                        actual: hex::encode(actual_sha),
                    });
                }
            }
            body_raw
        };

        let mut bpos = 0usize;
        let meta = read_meta(body, &mut bpos)?;
        let (cdl_version, chunks) = read_cdl(body, &mut bpos, meta.feature_level)?;
        let (fml_version, files) = read_fml(body, &mut bpos)?;
        let custom_fields = read_custom_fields(body, &mut bpos)?;

        let encrypted_data = if (stored_as & STORED_ENCRYPTED) != 0 && bpos < body.len() {
            read_encrypted_data(body, &mut bpos, meta.feature_level)?
        } else {
            None
        };

        Ok(Self {
            version,
            stored_as,
            secret_guid,
            encryption_tag,
            meta,
            chunks,
            files,
            custom_fields,
            encrypted_data,
            fml_version,
            cdl_version,
        })
    }

    /// Decrypts v22+/v24 encrypted manifest metadata and filenames using the provided secrets map.
    pub fn decrypt(&mut self, secrets: &HashMap<String, Zeroizing<String>>) -> Result<()> {
        if !self.is_encrypted() {
            return Ok(());
        }
        let ed = self
            .encrypted_data
            .as_ref()
            .ok_or(ManifestError::DecryptionFailed)?;
        let key_id = self.secret_guid.to_hex_upper();
        let secret_hex = secrets
            .get(&key_id)
            .ok_or_else(|| ManifestError::MissingSecret {
                guid: key_id.clone(),
            })?;

        let mut buf = ed.ciphertext.clone();
        decrypt_aes_gcm_in_place(
            secret_hex.as_str(),
            &key_id,
            &ed.header.iv,
            &self.encryption_tag,
            &mut buf,
        )?;

        let plain = if (ed.header.stored_as & STORED_COMPRESSED) != 0 {
            let limit = (ed.header.data_uncompressed as usize)
                .clamp(1024 * 1024, MAX_MANIFEST_UNCOMPRESSED_SIZE);
            decompress_zlib_bounded(&buf, limit)?
        } else {
            buf
        };

        let mut p = 0usize;
        self.meta.launch_exe = read_fstring(&plain, &mut p)?;
        self.meta.launch_command = read_fstring(&plain, &mut p)?;
        let prereq_count = read_u32_le(&plain, &mut p, "encrypted prereq_count")? as usize;
        if prereq_count > MAX_SAFE_ELEMENT_COUNT {
            return Err(ManifestError::BoundsError {
                context: "encrypted prereq_count",
            });
        }
        let mut prereq_ids = Vec::with_capacity(prereq_count);
        for _ in 0..prereq_count {
            prereq_ids.push(read_fstring(&plain, &mut p)?);
        }
        self.meta.prereq_ids = prereq_ids;
        self.meta.prereq_name = read_fstring(&plain, &mut p)?;
        self.meta.prereq_path = read_fstring(&plain, &mut p)?;
        self.meta.prereq_args = read_fstring(&plain, &mut p)?;
        self.meta.uninstall_action_path = read_fstring(&plain, &mut p)?;
        self.meta.uninstall_action_args = read_fstring(&plain, &mut p)?;

        for file in &mut self.files {
            file.filename = read_fstring(&plain, &mut p)?;
            file.symlink_target = read_fstring(&plain, &mut p)?;
        }

        self.stored_as &= !STORED_ENCRYPTED;
        self.secret_guid = Guid::ZERO;
        self.encryption_tag = [0u8; 16];
        self.encrypted_data = None;
        Ok(())
    }

    /// Serializes this manifest into Epic's binary format (v17–v24).
    pub fn to_bytes(&self, compress: bool) -> Result<Vec<u8>> {
        let mut target_version = self.meta.feature_level.max(17);
        if self.meta.data_version >= 2 {
            target_version = target_version.max(21);
        } else if self.fml_version >= 2 {
            target_version = target_version.max(20);
        } else if self.fml_version >= 1 {
            target_version = target_version.max(19);
        } else if self.meta.data_version >= 1 {
            target_version = target_version.max(18);
        }
        target_version = target_version.min(24);

        let mut body = Vec::new();
        write_meta(&self.meta, target_version, &mut body);
        write_cdl(self.cdl_version, &self.chunks, target_version, &mut body);
        write_fml(self.fml_version, &self.files, &mut body);
        write_custom_fields(&self.custom_fields, &mut body);

        let uncompressed_size = body.len() as u32;
        let sha_hash: [u8; 20] = Sha1::digest(&body).into();

        let mut stored_as = self.stored_as & !STORED_COMPRESSED;
        let payload = if compress {
            stored_as |= STORED_COMPRESSED;
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&body)?;
            enc.finish()?
        } else {
            body
        };

        let header_size: u32 = if target_version >= 22 { 41 + 32 } else { 41 };
        let mut out = Vec::with_capacity(header_size as usize + payload.len());
        out.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&sha_hash);
        out.push(stored_as);
        out.extend_from_slice(&target_version.to_le_bytes());
        if target_version >= 22 {
            out.extend_from_slice(&self.secret_guid.to_le_bytes());
            out.extend_from_slice(&self.encryption_tag);
        }
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Merges an Epic optimized delta manifest into this manifest.
    pub fn apply_delta(&mut self, delta: Manifest) {
        let mut delta_files: HashMap<String, FileManifest> = delta
            .files
            .into_iter()
            .map(|f| (f.filename.clone(), f))
            .collect();

        for file in &mut self.files {
            if let Some(replacement) = delta_files.remove(&file.filename) {
                *file = replacement;
            }
        }
        for (_, extra) in delta_files {
            self.files.push(extra);
        }

        let existing_guids: HashSet<Guid> = self.chunks.iter().map(|c| c.guid).collect();
        for chunk in delta.chunks {
            if !existing_guids.contains(&chunk.guid) {
                self.chunks.push(chunk);
            }
        }
    }

    /// Builds a fast lookup table of `Guid -> &ChunkInfo`.
    pub fn chunk_map(&self) -> HashMap<Guid, &ChunkInfo> {
        self.chunks.iter().map(|c| (c.guid, c)).collect()
    }

    /// Builds a fast lookup table of `filename -> &FileManifest`.
    pub fn file_map(&self) -> HashMap<&str, &FileManifest> {
        self.files
            .iter()
            .map(|f| (f.filename.as_str(), f))
            .collect()
    }

    /// Total uncompressed size of all files in the manifest.
    pub fn total_install_size(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.file_size))
    }

    /// Total compressed download size across all chunks in the manifest.
    pub fn total_download_size(&self) -> u64 {
        self.chunks
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.file_size.max(0) as u64))
    }

    /// Sorted, deduplicated list of non-empty optional install tags present in this manifest.
    pub fn install_tags(&self) -> Vec<String> {
        let mut tags = std::collections::BTreeSet::new();
        for f in &self.files {
            for t in &f.install_tags {
                if !t.is_empty() {
                    tags.insert(t.as_str());
                }
            }
        }
        tags.into_iter().map(String::from).collect()
    }
}

/// Result of comparing a target manifest against an optional previously installed manifest.
#[derive(Debug, Clone, Default)]
pub struct ManifestComparison {
    pub added: HashSet<String>,
    pub removed: HashSet<String>,
    pub changed: HashSet<String>,
    pub unchanged: HashSet<String>,
}

impl ManifestComparison {
    pub fn diff(new_manifest: &Manifest, old_manifest: Option<&Manifest>) -> Self {
        let mut comp = Self::default();
        let Some(old) = old_manifest else {
            comp.added = new_manifest
                .files
                .iter()
                .map(|f| f.filename.clone())
                .collect();
            return comp;
        };

        let mut old_hashes: HashMap<&str, [u8; 20]> = old
            .files
            .iter()
            .map(|f| (f.filename.as_str(), f.sha_hash))
            .collect();

        for f in &new_manifest.files {
            if let Some(old_hash) = old_hashes.remove(f.filename.as_str()) {
                if old_hash == f.sha_hash {
                    comp.unchanged.insert(f.filename.clone());
                } else {
                    comp.changed.insert(f.filename.clone());
                }
            } else {
                comp.added.insert(f.filename.clone());
            }
        }

        for (rem, _) in old_hashes {
            comp.removed.insert(rem.to_string());
        }

        comp
    }
}

fn read_meta(buf: &[u8], pos: &mut usize) -> Result<ManifestMeta> {
    let start = *pos;
    let size = read_u32_le(buf, pos, "meta size")? as usize;
    let end = start.checked_add(size).ok_or(ManifestError::BoundsError {
        context: "meta end",
    })?;
    if end > buf.len() {
        return Err(ManifestError::TruncatedData {
            context: "manifest meta section",
        });
    }

    let data_version = read_u8(buf, pos, "meta data_version")?;
    let feature_level = read_u32_le(buf, pos, "meta feature_level")?;
    let is_file_data = read_u8(buf, pos, "meta is_file_data")? == 1;
    let app_id = read_u32_le(buf, pos, "meta app_id")?;
    let app_name = read_fstring(buf, pos)?;
    let build_version = read_fstring(buf, pos)?;
    let launch_exe = read_fstring(buf, pos)?;
    let launch_command = read_fstring(buf, pos)?;

    let prereq_count = read_u32_le(buf, pos, "meta prereq_count")? as usize;
    validate_count(prereq_count, end - *pos, 4, "meta prereq_count")?;
    let mut prereq_ids = Vec::with_capacity(prereq_count);
    for _ in 0..prereq_count {
        prereq_ids.push(read_fstring(buf, pos)?);
    }

    let prereq_name = read_fstring(buf, pos)?;
    let prereq_path = read_fstring(buf, pos)?;
    let prereq_args = read_fstring(buf, pos)?;

    let build_id = if data_version >= 1 && *pos < end {
        read_fstring(buf, pos)?
    } else {
        String::new()
    };

    let (uninstall_action_path, uninstall_action_args) = if data_version >= 2 && *pos < end {
        (read_fstring(buf, pos)?, read_fstring(buf, pos)?)
    } else {
        (String::new(), String::new())
    };

    // Always advance cleanly to declared section end for forward compatibility.
    *pos = end;

    Ok(ManifestMeta {
        data_version,
        feature_level,
        is_file_data,
        app_id,
        app_name,
        build_version,
        launch_exe,
        launch_command,
        prereq_ids,
        prereq_name,
        prereq_path,
        prereq_args,
        build_id,
        uninstall_action_path,
        uninstall_action_args,
    })
}

fn validate_count(
    count: usize,
    remaining_bytes: usize,
    min_item_bytes: usize,
    context: &'static str,
) -> Result<()> {
    if count > MAX_SAFE_ELEMENT_COUNT {
        return Err(ManifestError::BoundsError { context });
    }
    let min_required = count
        .checked_mul(min_item_bytes)
        .ok_or(ManifestError::BoundsError { context })?;
    if min_required > remaining_bytes {
        return Err(ManifestError::TruncatedData { context });
    }
    Ok(())
}

fn write_meta(meta: &ManifestMeta, target_version: u32, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(meta.data_version);
    out.extend_from_slice(&target_version.to_le_bytes());
    out.push(u8::from(meta.is_file_data));
    out.extend_from_slice(&meta.app_id.to_le_bytes());
    write_fstring(&meta.app_name, out);
    write_fstring(&meta.build_version, out);
    write_fstring(&meta.launch_exe, out);
    write_fstring(&meta.launch_command, out);
    out.extend_from_slice(&(meta.prereq_ids.len() as u32).to_le_bytes());
    for id in &meta.prereq_ids {
        write_fstring(id, out);
    }
    write_fstring(&meta.prereq_name, out);
    write_fstring(&meta.prereq_path, out);
    write_fstring(&meta.prereq_args, out);
    if meta.data_version >= 1 {
        write_fstring(&meta.effective_build_id(), out);
    }
    if meta.data_version >= 2 {
        write_fstring(&meta.uninstall_action_path, out);
        write_fstring(&meta.uninstall_action_args, out);
    }
    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
}

fn read_cdl(buf: &[u8], pos: &mut usize, feature_level: u32) -> Result<(u8, Vec<ChunkInfo>)> {
    let start = *pos;
    let size = read_u32_le(buf, pos, "cdl size")? as usize;
    let end = start
        .checked_add(size)
        .ok_or(ManifestError::BoundsError { context: "cdl end" })?;
    if end > buf.len() {
        return Err(ManifestError::TruncatedData {
            context: "CDL section",
        });
    }

    let version = read_u8(buf, pos, "cdl version")?;
    let count = read_u32_le(buf, pos, "cdl count")? as usize;
    validate_count(count, end - *pos, 57, "cdl count")?;

    let mut chunks = Vec::with_capacity(count);
    for _ in 0..count {
        chunks.push(ChunkInfo {
            guid: Guid::from_le_bytes(read_fixed::<16>(buf, pos, "cdl guid")?),
            rolling_hash: 0,
            sha_hash: [0u8; 20],
            group_num: 0,
            window_size: 0,
            file_size: 0,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        });
    }
    for c in &mut chunks {
        c.rolling_hash = read_u64_le(buf, pos, "cdl hash")?;
    }
    for c in &mut chunks {
        c.sha_hash = read_fixed::<20>(buf, pos, "cdl sha_hash")?;
    }
    for c in &mut chunks {
        c.group_num = read_u8(buf, pos, "cdl group_num")?;
    }
    for c in &mut chunks {
        c.window_size = read_u32_le(buf, pos, "cdl window_size")?;
    }
    for c in &mut chunks {
        c.file_size = read_i64_le(buf, pos, "cdl file_size")?;
    }

    if feature_level >= 22 && *pos < end {
        for c in &mut chunks {
            c.secret_guid = Some(Guid::from_le_bytes(read_fixed::<16>(
                buf,
                pos,
                "cdl secret_guid",
            )?));
        }
        for c in &mut chunks {
            c.window_size_compressed = read_u32_le(buf, pos, "cdl window_size_compressed")?;
        }
        for c in &mut chunks {
            c.encryption_tag = Some(read_fixed::<16>(buf, pos, "cdl encryption_tag")?);
        }
    }

    *pos = end;
    Ok((version, chunks))
}

fn write_cdl(version: u8, chunks: &[ChunkInfo], feature_level: u32, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(version);
    out.extend_from_slice(&(chunks.len() as u32).to_le_bytes());

    for c in chunks {
        out.extend_from_slice(&c.guid.to_le_bytes());
    }
    for c in chunks {
        out.extend_from_slice(&c.rolling_hash.to_le_bytes());
    }
    for c in chunks {
        out.extend_from_slice(&c.sha_hash);
    }
    for c in chunks {
        out.push(c.group_num);
    }
    for c in chunks {
        out.extend_from_slice(&c.window_size.to_le_bytes());
    }
    for c in chunks {
        out.extend_from_slice(&c.file_size.to_le_bytes());
    }
    if feature_level >= 22 {
        for c in chunks {
            out.extend_from_slice(&c.secret_guid.unwrap_or(Guid::ZERO).to_le_bytes());
        }
        for c in chunks {
            out.extend_from_slice(&c.window_size_compressed.to_le_bytes());
        }
        for c in chunks {
            out.extend_from_slice(&c.encryption_tag.unwrap_or([0u8; 16]));
        }
    }

    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
}

fn read_fml(buf: &[u8], pos: &mut usize) -> Result<(u8, Vec<FileManifest>)> {
    let start = *pos;
    let size = read_u32_le(buf, pos, "fml size")? as usize;
    let end = start
        .checked_add(size)
        .ok_or(ManifestError::BoundsError { context: "fml end" })?;
    if end > buf.len() {
        return Err(ManifestError::TruncatedData {
            context: "FML section",
        });
    }

    let version = read_u8(buf, pos, "fml version")?;
    let count = read_u32_le(buf, pos, "fml count")? as usize;
    validate_count(count, end - *pos, 37, "fml count")?;

    let mut files: Vec<FileManifest> = (0..count).map(|_| FileManifest::default()).collect();

    for f in &mut files {
        f.filename = read_fstring(buf, pos)?;
    }
    for f in &mut files {
        f.symlink_target = read_fstring(buf, pos)?;
    }
    for f in &mut files {
        f.sha_hash = read_fixed::<20>(buf, pos, "fml sha_hash")?;
    }
    for f in &mut files {
        f.flags = read_u8(buf, pos, "fml flags")?;
    }
    for f in &mut files {
        let tag_count = read_u32_le(buf, pos, "fml install_tags count")? as usize;
        validate_count(
            tag_count,
            end.saturating_sub(*pos),
            4,
            "fml install_tags count",
        )?;
        f.install_tags.reserve(tag_count);
        for _ in 0..tag_count {
            f.install_tags.push(read_fstring(buf, pos)?);
        }
    }
    for f in &mut files {
        let part_count = read_u32_le(buf, pos, "fml chunk_parts count")? as usize;
        validate_count(
            part_count,
            end.saturating_sub(*pos),
            28,
            "fml chunk_parts count",
        )?;
        f.chunk_parts.reserve(part_count);
        let mut file_offset = 0u64;
        for _ in 0..part_count {
            let p_start = *pos;
            let p_size = read_u32_le(buf, pos, "chunk_part size")? as usize;
            let guid = Guid::from_le_bytes(read_fixed::<16>(buf, pos, "chunk_part guid")?);
            let offset = read_u32_le(buf, pos, "chunk_part offset")?;
            let size = read_u32_le(buf, pos, "chunk_part data size")?;
            f.chunk_parts.push(ChunkPart {
                guid,
                offset,
                size,
                file_offset,
            });
            file_offset =
                file_offset
                    .checked_add(u64::from(size))
                    .ok_or(ManifestError::BoundsError {
                        context: "file_offset overflow",
                    })?;
            let p_end = p_start
                .checked_add(p_size)
                .ok_or(ManifestError::BoundsError {
                    context: "chunk_part end",
                })?;
            if p_end < *pos || p_end > end {
                return Err(ManifestError::BoundsError {
                    context: "chunk_part declared size",
                });
            }
            *pos = p_end;
        }
        f.file_size = file_offset;
    }

    if version >= 1 && *pos < end {
        for f in &mut files {
            let has_md5 = read_u32_le(buf, pos, "fml has_md5")?;
            if has_md5 != 0 {
                f.md5_hash = Some(read_fixed::<16>(buf, pos, "fml md5")?);
            }
        }
        for f in &mut files {
            f.mime_type = read_fstring(buf, pos)?;
        }
    }
    if version >= 2 && *pos < end {
        for f in &mut files {
            f.sha256_hash = Some(read_fixed::<32>(buf, pos, "fml sha256")?);
        }
    }

    *pos = end;
    Ok((version, files))
}

fn write_fml(version: u8, files: &[FileManifest], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(version);
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());

    for f in files {
        write_fstring(&f.filename, out);
    }
    for f in files {
        write_fstring(&f.symlink_target, out);
    }
    for f in files {
        out.extend_from_slice(&f.sha_hash);
    }
    for f in files {
        out.push(f.flags);
    }
    for f in files {
        out.extend_from_slice(&(f.install_tags.len() as u32).to_le_bytes());
        for t in &f.install_tags {
            write_fstring(t, out);
        }
    }
    for f in files {
        out.extend_from_slice(&(f.chunk_parts.len() as u32).to_le_bytes());
        for cp in &f.chunk_parts {
            out.extend_from_slice(&28u32.to_le_bytes());
            out.extend_from_slice(&cp.guid.to_le_bytes());
            out.extend_from_slice(&cp.offset.to_le_bytes());
            out.extend_from_slice(&cp.size.to_le_bytes());
        }
    }
    if version >= 1 {
        for f in files {
            if let Some(md5) = f.md5_hash {
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&md5);
            } else {
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        for f in files {
            write_fstring(&f.mime_type, out);
        }
    }
    if version >= 2 {
        for f in files {
            out.extend_from_slice(&f.sha256_hash.unwrap_or([0u8; 32]));
        }
    }

    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
}

fn read_custom_fields(buf: &[u8], pos: &mut usize) -> Result<BTreeMap<String, String>> {
    let start = *pos;
    let size = read_u32_le(buf, pos, "custom_fields size")? as usize;
    let end = start.checked_add(size).ok_or(ManifestError::BoundsError {
        context: "custom_fields end",
    })?;
    if end > buf.len() {
        return Err(ManifestError::TruncatedData {
            context: "custom_fields section",
        });
    }

    let _version = read_u8(buf, pos, "custom_fields version")?;
    let count = read_u32_le(buf, pos, "custom_fields count")? as usize;
    validate_count(count, end - *pos, 8, "custom_fields count")?;

    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        keys.push(read_fstring(buf, pos)?);
    }
    let mut map = BTreeMap::new();
    for key in keys {
        let val = read_fstring(buf, pos)?;
        map.insert(key, val);
    }

    *pos = end;
    Ok(map)
}

fn write_custom_fields(fields: &BTreeMap<String, String>, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(0u8); // version
    out.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    for k in fields.keys() {
        write_fstring(k, out);
    }
    for v in fields.values() {
        write_fstring(v, out);
    }
    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
}

fn read_encrypted_data(
    buf: &[u8],
    pos: &mut usize,
    feature_level: u32,
) -> Result<Option<EncryptedData>> {
    if feature_level < 24 {
        return Ok(None);
    }
    let start = *pos;
    let size = read_u32_le(buf, pos, "encrypted_data size")? as usize;
    let end = start.checked_add(size).ok_or(ManifestError::BoundsError {
        context: "encrypted_data end",
    })?;
    if end > buf.len() {
        return Err(ManifestError::TruncatedData {
            context: "encrypted_data section",
        });
    }

    let version = read_u8(buf, pos, "encrypted_data version")?;
    let cipher_size = read_u32_le(buf, pos, "encrypted_data cipher_size")? as usize;
    let inner = read_slice(buf, pos, cipher_size, "encrypted_data inner")?;

    let mut ipos = 0usize;
    let edh_start = ipos;
    let edh_size = read_u32_le(inner, &mut ipos, "edh size")? as usize;
    let edh_version = read_u32_le(inner, &mut ipos, "edh version")?;
    let stored_as = read_u8(inner, &mut ipos, "edh stored_as")?;
    let data_uncompressed = read_u32_le(inner, &mut ipos, "edh uncompressed")?;
    let data_compressed = read_u32_le(inner, &mut ipos, "edh compressed")?;
    let iv_len = read_u32_le(inner, &mut ipos, "edh iv_len")? as usize;
    let iv = read_slice(inner, &mut ipos, iv_len, "edh iv")?.to_vec();
    let edh_end = edh_start
        .checked_add(edh_size)
        .ok_or(ManifestError::BoundsError { context: "edh end" })?;
    if edh_end > inner.len() {
        return Err(ManifestError::TruncatedData { context: "edh" });
    }
    ipos = edh_end;

    let ct_len = read_u32_le(inner, &mut ipos, "encrypted ciphertext_size")? as usize;
    let ciphertext = read_slice(inner, &mut ipos, ct_len, "encrypted ciphertext")?.to_vec();

    *pos = end;
    Ok(Some(EncryptedData {
        version,
        header: EncryptedDataHeader {
            version: edh_version,
            stored_as,
            data_uncompressed,
            data_compressed,
            iv,
        },
        ciphertext,
    }))
}

pub(crate) fn read_fstring(buf: &[u8], pos: &mut usize) -> Result<String> {
    let length = read_i32_le(buf, pos, "fstring length")?;
    if length == 0 {
        return Ok(String::new());
    }
    if length > 0 {
        let byte_len = length as usize;
        let slice = read_slice(buf, pos, byte_len, "fstring ascii")?;
        // Trim trailing NUL terminator
        let body = slice.strip_suffix(&[0]).unwrap_or(slice);
        let s = std::str::from_utf8(body).map_err(|_| ManifestError::InvalidString)?;
        Ok(s.to_string())
    } else {
        // Negative length => UTF-16LE code units (including NUL terminator).
        let char_count = length.checked_neg().ok_or(ManifestError::BoundsError {
            context: "fstring utf16 length",
        })? as usize;
        let byte_len = char_count
            .checked_mul(2)
            .ok_or(ManifestError::BoundsError {
                context: "fstring utf16 byte_len",
            })?;
        let slice = read_slice(buf, pos, byte_len, "fstring utf16")?;
        let mut units = Vec::with_capacity(char_count);
        for chunk in slice.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes(*chunk));
        }
        if units.last() == Some(&0) {
            units.pop();
        }
        String::from_utf16(&units).map_err(|_| ManifestError::InvalidUtf16)
    }
}

pub(crate) fn write_fstring(s: &str, out: &mut Vec<u8>) {
    if s.is_empty() {
        out.extend_from_slice(&0i32.to_le_bytes());
        return;
    }
    if s.is_ascii() {
        let len = (s.len() + 1) as i32;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    } else {
        let units: Vec<u16> = s.encode_utf16().collect();
        let len = -((units.len() + 1) as i32);
        out.extend_from_slice(&len.to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
}

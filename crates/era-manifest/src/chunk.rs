use std::collections::HashMap;
use std::io::{Read, Write};

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce, Tag};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::error::{ManifestError, Result};
use crate::guid::Guid;
use crate::rolling_hash::rolling_hash;

pub const CHUNK_MAGIC: u32 = 0xB1FE_3AA2;
pub const DEFAULT_CHUNK_WINDOW: usize = 1024 * 1024;
/// Hard safety cap against malformed/zip-bomb chunks (16 MiB).
pub const MAX_CHUNK_UNCOMPRESSED_SIZE: usize = 16 * 1024 * 1024;

pub const STORED_COMPRESSED: u8 = 0x1;
pub const STORED_ENCRYPTED: u8 = 0x2;

pub const HASH_ROLLING: u8 = 0x1;
pub const HASH_SHA1: u8 = 0x2;

#[derive(Debug, Clone)]
pub struct ChunkHeader {
    pub header_version: u32,
    pub header_size: u32,
    pub compressed_size: u32,
    pub guid: Guid,
    pub rolling_hash: u64,
    pub stored_as: u8,
    pub sha_hash: Option<[u8; 20]>,
    pub hash_type: u8,
    pub uncompressed_size: u32,
    pub secret_guid: Option<Guid>,
    pub encryption_tag: Option<[u8; 16]>,
}

impl ChunkHeader {
    #[inline]
    pub fn is_compressed(&self) -> bool {
        (self.stored_as & STORED_COMPRESSED) != 0
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        (self.stored_as & STORED_ENCRYPTED) != 0
    }
}

/// Decoded and verified Epic chunk.
#[derive(Debug, Clone)]
pub struct Chunk {
    pub header: ChunkHeader,
    pub data: Vec<u8>,
}

impl Chunk {
    /// Creates a new uncompressed chunk from raw bytes (padded to 1 MiB if `pad_to_1mib` is true),
    /// computing both rolling hash and SHA-1.
    pub fn from_data(mut data: Vec<u8>, pad_to_1mib: bool) -> Result<Self> {
        if data.len() > DEFAULT_CHUNK_WINDOW {
            return Err(ManifestError::ChunkTooLarge { size: data.len() });
        }
        if pad_to_1mib && data.len() < DEFAULT_CHUNK_WINDOW {
            data.resize(DEFAULT_CHUNK_WINDOW, 0);
        }
        let rhash = rolling_hash(&data);
        let sha: [u8; 20] = Sha1::digest(&data).into();
        let len = data.len() as u32;
        Ok(Self {
            header: ChunkHeader {
                header_version: 3,
                header_size: 66,
                compressed_size: len,
                guid: Guid::random(),
                rolling_hash: rhash,
                stored_as: 0,
                sha_hash: Some(sha),
                hash_type: HASH_ROLLING | HASH_SHA1,
                uncompressed_size: len,
                secret_guid: None,
                encryption_tag: None,
            },
            data,
        })
    }

    /// Parses, decrypts (if encrypted), decompresses (with bounded zip-bomb protection),
    /// and strictly verifies integrity (SHA-1 and/or rolling hash) of a raw Epic chunk buffer.
    ///
    /// If `expected_sha1` is provided (from the manifest's CDL), the payload is also verified
    /// against it even for v1 chunks that lack an embedded SHA-1.
    pub fn parse_and_verify(
        raw: &[u8],
        secrets: &HashMap<String, Zeroizing<String>>,
        expected_sha1: Option<[u8; 20]>,
        expected_rolling_hash: Option<u64>,
    ) -> Result<Self> {
        let mut pos = 0usize;

        let magic = read_u32_le(raw, &mut pos, "chunk magic")?;
        if magic != CHUNK_MAGIC {
            return Err(ManifestError::InvalidMagic {
                expected: CHUNK_MAGIC,
                actual: magic,
            });
        }

        let header_version = read_u32_le(raw, &mut pos, "chunk header_version")?;
        let header_size = read_u32_le(raw, &mut pos, "chunk header_size")?;
        let compressed_size = read_u32_le(raw, &mut pos, "chunk compressed_size")?;
        let guid = Guid::from_le_bytes(read_fixed::<16>(raw, &mut pos, "chunk guid")?);
        let rhash = read_u64_le(raw, &mut pos, "chunk rolling_hash")?;
        let stored_as = read_u8(raw, &mut pos, "chunk stored_as")?;

        let mut sha_hash = None;
        let mut hash_type = HASH_ROLLING;
        let mut uncompressed_size = DEFAULT_CHUNK_WINDOW as u32;
        let mut secret_guid = None;
        let mut encryption_tag = None;

        if header_version >= 2 {
            sha_hash = Some(read_fixed::<20>(raw, &mut pos, "chunk sha_hash")?);
            hash_type = read_u8(raw, &mut pos, "chunk hash_type")?;
        }
        if header_version >= 3 {
            uncompressed_size = read_u32_le(raw, &mut pos, "chunk uncompressed_size")?;
        }
        if header_version >= 4 {
            secret_guid = Some(Guid::from_le_bytes(read_fixed::<16>(
                raw,
                &mut pos,
                "chunk secret_guid",
            )?));
            encryption_tag = Some(read_fixed::<16>(raw, &mut pos, "chunk encryption_tag")?);
        }

        if (header_size as usize) < pos || (header_size as usize) > raw.len() {
            return Err(ManifestError::HeaderSizeMismatch {
                declared: header_size as usize,
                read: pos,
            });
        }
        pos = header_size as usize;

        let header = ChunkHeader {
            header_version,
            header_size,
            compressed_size,
            guid,
            rolling_hash: rhash,
            stored_as,
            sha_hash,
            hash_type,
            uncompressed_size,
            secret_guid,
            encryption_tag,
        };

        let payload_end =
            pos.checked_add(compressed_size as usize)
                .ok_or(ManifestError::BoundsError {
                    context: "chunk payload end",
                })?;
        let raw_payload = if payload_end <= raw.len() {
            &raw[pos..payload_end]
        } else {
            // Some CDN chunks may have trailing/exact slices; ensure at least remaining data exists.
            return Err(ManifestError::TruncatedData {
                context: "chunk payload",
            });
        };

        let mut working: Vec<u8> = raw_payload.to_vec();

        if header.is_encrypted() {
            let sguid = header
                .secret_guid
                .ok_or_else(|| ManifestError::MissingSecret {
                    guid: "none".to_string(),
                })?;
            let key_id = sguid.to_hex_upper();
            let secret_hex = secrets
                .get(&key_id)
                .ok_or_else(|| ManifestError::MissingSecret {
                    guid: key_id.clone(),
                })?;
            let nonce_src = header.sha_hash.ok_or(ManifestError::DecryptionFailed)?;
            let tag = header
                .encryption_tag
                .ok_or(ManifestError::DecryptionFailed)?;

            decrypt_aes_gcm_in_place(
                secret_hex.as_str(),
                &key_id,
                &nonce_src[..12],
                &tag,
                &mut working,
            )?;
        }

        let max_len = (header.uncompressed_size as usize)
            .clamp(DEFAULT_CHUNK_WINDOW, MAX_CHUNK_UNCOMPRESSED_SIZE);

        let data = if header.is_compressed() {
            decompress_zlib_bounded(&working, max_len)?
        } else {
            if working.len() > MAX_CHUNK_UNCOMPRESSED_SIZE {
                return Err(ManifestError::DecompressionLimitExceeded {
                    limit: MAX_CHUNK_UNCOMPRESSED_SIZE,
                });
            }
            working
        };

        // Mandatory integrity verification before returning payload bytes.
        let need_sha1 = expected_sha1.is_some()
            || ((header.hash_type & HASH_SHA1) != 0 && header.sha_hash.is_some());
        if need_sha1 {
            let actual_sha: [u8; 20] = Sha1::digest(&data).into();
            if let Some(exp) = header
                .sha_hash
                .filter(|_| (header.hash_type & HASH_SHA1) != 0)
                && actual_sha != exp
            {
                return Err(ManifestError::Sha1Mismatch {
                    expected: hex::encode(exp),
                    actual: hex::encode(actual_sha),
                });
            }
            if let Some(exp) = expected_sha1
                && actual_sha != exp
            {
                return Err(ManifestError::Sha1Mismatch {
                    expected: hex::encode(exp),
                    actual: hex::encode(actual_sha),
                });
            }
        }

        let need_rolling =
            expected_rolling_hash.is_some() || (header.hash_type & HASH_ROLLING) != 0;
        if need_rolling {
            let actual_rolling = rolling_hash(&data);
            if (header.hash_type & HASH_ROLLING) != 0 && actual_rolling != header.rolling_hash {
                return Err(ManifestError::RollingHashMismatch {
                    expected: header.rolling_hash,
                    actual: actual_rolling,
                });
            }
            if let Some(exp) = expected_rolling_hash
                && actual_rolling != exp
            {
                return Err(ManifestError::RollingHashMismatch {
                    expected: exp,
                    actual: actual_rolling,
                });
            }
        }

        Ok(Self { header, data })
    }

    /// Serializes this chunk into Epic's binary chunk wire format (v3 by default).
    pub fn serialize(&self, compress: bool) -> Result<Vec<u8>> {
        let uncompressed_size = self.data.len() as u32;
        let mut stored_as = self.header.stored_as & !STORED_COMPRESSED;
        let payload = if compress {
            stored_as |= STORED_COMPRESSED;
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&self.data)?;
            enc.finish()?
        } else {
            self.data.clone()
        };

        let header_version: u32 = if self.header.header_version >= 4 {
            4
        } else {
            3
        };
        let header_size: u32 = if header_version >= 4 { 98 } else { 66 };
        let compressed_size = payload.len() as u32;

        let sha = self
            .header
            .sha_hash
            .unwrap_or_else(|| Sha1::digest(&self.data).into());
        let hash_type = if self.header.hash_type == 0 {
            HASH_ROLLING | HASH_SHA1
        } else {
            self.header.hash_type
        };

        let mut out = Vec::with_capacity(header_size as usize + payload.len());
        out.extend_from_slice(&CHUNK_MAGIC.to_le_bytes());
        out.extend_from_slice(&header_version.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&compressed_size.to_le_bytes());
        out.extend_from_slice(&self.header.guid.to_le_bytes());
        out.extend_from_slice(&self.header.rolling_hash.to_le_bytes());
        out.push(stored_as);
        out.extend_from_slice(&sha);
        out.push(hash_type);
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        if header_version >= 4 {
            let sguid = self.header.secret_guid.unwrap_or(Guid::ZERO);
            let tag = self.header.encryption_tag.unwrap_or([0u8; 16]);
            out.extend_from_slice(&sguid.to_le_bytes());
            out.extend_from_slice(&tag);
        }
        out.extend_from_slice(&payload);
        Ok(out)
    }
}

pub(crate) fn decompress_zlib_bounded(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let decoder = ZlibDecoder::new(input);
    let mut out = Vec::new();
    let mut limited = decoder.take((limit as u64).saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() > limit {
        return Err(ManifestError::DecompressionLimitExceeded { limit });
    }
    Ok(out)
}

pub(crate) fn decrypt_aes_gcm_in_place(
    secret_hex: &str,
    key_id: &str,
    nonce_bytes: &[u8],
    tag_bytes: &[u8; 16],
    buf: &mut [u8],
) -> Result<()> {
    if nonce_bytes.len() != 12 {
        return Err(ManifestError::DecryptionFailed);
    }
    let key_bytes = Zeroizing::new(hex::decode(secret_hex).map_err(|_| {
        ManifestError::InvalidSecretFormat {
            guid: key_id.to_string(),
        }
    })?);
    let nonce = Nonce::try_from(nonce_bytes).map_err(|_| ManifestError::DecryptionFailed)?;
    let tag = Tag::from(*tag_bytes);

    match key_bytes.len() {
        32 => {
            let cipher = Aes256Gcm::new_from_slice(&key_bytes)
                .map_err(|_| ManifestError::DecryptionFailed)?;
            cipher
                .decrypt_inout_detached(&nonce, b"", buf.into(), &tag)
                .map_err(|_| ManifestError::DecryptionFailed)?;
            Ok(())
        }
        16 => {
            let cipher = Aes128Gcm::new_from_slice(&key_bytes)
                .map_err(|_| ManifestError::DecryptionFailed)?;
            cipher
                .decrypt_inout_detached(&nonce, b"", buf.into(), &tag)
                .map_err(|_| ManifestError::DecryptionFailed)?;
            Ok(())
        }
        _ => Err(ManifestError::InvalidSecretFormat {
            guid: key_id.to_string(),
        }),
    }
}

pub(crate) fn read_u8(buf: &[u8], pos: &mut usize, ctx: &'static str) -> Result<u8> {
    let b = *buf
        .get(*pos)
        .ok_or(ManifestError::TruncatedData { context: ctx })?;
    *pos += 1;
    Ok(b)
}

pub(crate) fn read_u32_le(buf: &[u8], pos: &mut usize, ctx: &'static str) -> Result<u32> {
    let bytes = read_fixed::<4>(buf, pos, ctx)?;
    Ok(u32::from_le_bytes(bytes))
}

pub(crate) fn read_i32_le(buf: &[u8], pos: &mut usize, ctx: &'static str) -> Result<i32> {
    let bytes = read_fixed::<4>(buf, pos, ctx)?;
    Ok(i32::from_le_bytes(bytes))
}

pub(crate) fn read_u64_le(buf: &[u8], pos: &mut usize, ctx: &'static str) -> Result<u64> {
    let bytes = read_fixed::<8>(buf, pos, ctx)?;
    Ok(u64::from_le_bytes(bytes))
}

pub(crate) fn read_i64_le(buf: &[u8], pos: &mut usize, ctx: &'static str) -> Result<i64> {
    let bytes = read_fixed::<8>(buf, pos, ctx)?;
    Ok(i64::from_le_bytes(bytes))
}

pub(crate) fn read_fixed<const N: usize>(
    buf: &[u8],
    pos: &mut usize,
    ctx: &'static str,
) -> Result<[u8; N]> {
    let end = pos
        .checked_add(N)
        .ok_or(ManifestError::BoundsError { context: ctx })?;
    let slice = buf
        .get(*pos..end)
        .ok_or(ManifestError::TruncatedData { context: ctx })?;
    *pos = end;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

pub(crate) fn read_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    len: usize,
    ctx: &'static str,
) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or(ManifestError::BoundsError { context: ctx })?;
    let slice = buf
        .get(*pos..end)
        .ok_or(ManifestError::TruncatedData { context: ctx })?;
    *pos = end;
    Ok(slice)
}

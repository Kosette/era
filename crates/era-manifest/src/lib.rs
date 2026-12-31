pub mod binary;
pub mod chunk;
pub mod error;
pub mod guid;
pub mod json;
pub mod path_safety;
pub mod rolling_hash;

pub use binary::{
    ChunkInfo, ChunkPart, FILE_FLAG_COMPRESSED, FILE_FLAG_EXECUTABLE, FILE_FLAG_READ_ONLY,
    FileManifest, MANIFEST_MAGIC, Manifest, ManifestComparison, ManifestMeta,
    chunk_dir_for_version,
};
pub use chunk::{CHUNK_MAGIC, Chunk, ChunkHeader, DEFAULT_CHUNK_WINDOW};
pub use error::{ManifestError, Result};
pub use guid::Guid;
pub use path_safety::{
    sanitize_filename_component, validate_relative_path, validate_symlink_target,
};
pub use rolling_hash::rolling_hash;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use aes_gcm::aead::AeadInOut;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use sha1::{Digest, Sha1};
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn chunk_roundtrip_and_tamper_detection() {
        let payload = b"The quick brown fox jumps over the lazy dog!".to_vec();
        let chunk = Chunk::from_data(payload.clone(), false).unwrap();
        let wire = chunk.serialize(true).unwrap();

        let parsed = Chunk::parse_and_verify(
            &wire,
            &HashMap::new(),
            chunk.header.sha_hash,
            Some(chunk.header.rolling_hash),
        )
        .unwrap();
        assert_eq!(parsed.data, payload);

        // Corrupt expected SHA-1 -> must reject!
        let bad_sha = [0xAAu8; 20];
        let err = Chunk::parse_and_verify(&wire, &HashMap::new(), Some(bad_sha), None).unwrap_err();
        assert!(matches!(err, ManifestError::Sha1Mismatch { .. }));

        // Corrupt magic -> must reject!
        let mut bad_magic = wire.clone();
        bad_magic[0] ^= 0xFF;
        let err = Chunk::parse_and_verify(&bad_magic, &HashMap::new(), None, None).unwrap_err();
        assert!(matches!(err, ManifestError::InvalidMagic { .. }));
    }

    #[test]
    fn chunk_v4_aes_gcm_decryption() {
        let key = [0x42u8; 32];
        let key_hex = hex::encode(key);
        let secret_guid = Guid([0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10]);
        let mut secrets = HashMap::new();
        secrets.insert(secret_guid.to_hex_upper(), Zeroizing::new(key_hex));

        let plain = b"Encrypted Epic Chunk Data v4!".to_vec();
        let sha: [u8; 20] = Sha1::digest(&plain).into();
        let rhash = rolling_hash(&plain);

        // Compress then encrypt with nonce = sha[..12]
        let mut enc_buf = {
            use flate2::Compression;
            use flate2::write::ZlibEncoder;
            use std::io::Write;
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&plain).unwrap();
            enc.finish().unwrap()
        };
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::try_from(&sha[..12]).unwrap();
        let tag = cipher
            .encrypt_inout_detached(&nonce, b"", enc_buf.as_mut_slice().into())
            .unwrap();
        let tag_arr: [u8; 16] = tag.into();

        let chunk = Chunk {
            header: ChunkHeader {
                header_version: 4,
                header_size: 98,
                compressed_size: enc_buf.len() as u32,
                guid: Guid::random(),
                rolling_hash: rhash,
                stored_as: chunk::STORED_COMPRESSED | chunk::STORED_ENCRYPTED,
                sha_hash: Some(sha),
                hash_type: chunk::HASH_ROLLING | chunk::HASH_SHA1,
                uncompressed_size: plain.len() as u32,
                secret_guid: Some(secret_guid),
                encryption_tag: Some(tag_arr),
            },
            data: enc_buf,
        };
        // Serialize uncompressed (payload is already compressed+encrypted)
        let mut wire = Vec::new();
        wire.extend_from_slice(&CHUNK_MAGIC.to_le_bytes());
        wire.extend_from_slice(&4u32.to_le_bytes());
        wire.extend_from_slice(&98u32.to_le_bytes());
        wire.extend_from_slice(&(chunk.data.len() as u32).to_le_bytes());
        wire.extend_from_slice(&chunk.header.guid.to_le_bytes());
        wire.extend_from_slice(&rhash.to_le_bytes());
        wire.push(chunk::STORED_COMPRESSED | chunk::STORED_ENCRYPTED);
        wire.extend_from_slice(&sha);
        wire.push(chunk::HASH_ROLLING | chunk::HASH_SHA1);
        wire.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        wire.extend_from_slice(&secret_guid.to_le_bytes());
        wire.extend_from_slice(&tag_arr);
        wire.extend_from_slice(&chunk.data);

        let decoded = Chunk::parse_and_verify(&wire, &secrets, Some(sha), Some(rhash)).unwrap();
        assert_eq!(decoded.data, plain);

        // Missing secret must fail cleanly
        let err = Chunk::parse_and_verify(&wire, &HashMap::new(), None, None).unwrap_err();
        assert!(matches!(err, ManifestError::MissingSecret { .. }));
    }

    #[test]
    fn binary_manifest_roundtrip_unicode_and_delta() {
        let g1 = Guid::random();
        let g2 = Guid::random();
        let mut m = Manifest::default();
        m.meta.data_version = 2;
        m.meta.feature_level = 21;
        m.meta.app_name = "TestGame".into();
        m.meta.build_version = "1.0.0-测试".into();
        m.meta.launch_exe = "Binaries/Game.exe".into();
        m.meta.build_id = "build_v1".into();
        m.fml_version = 2;
        m.chunks.push(ChunkInfo {
            guid: g1,
            rolling_hash: 0x123456789ABCDEF0,
            sha_hash: [0x11; 20],
            group_num: g1.computed_group_num(),
            window_size: 1024 * 1024,
            file_size: 50000,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        });
        m.files.push(FileManifest {
            filename: "Data/文件.bin".into(),
            symlink_target: String::new(),
            sha_hash: [0x22; 20],
            flags: FILE_FLAG_EXECUTABLE,
            install_tags: vec!["core".into()],
            chunk_parts: vec![ChunkPart {
                guid: g1,
                offset: 0,
                size: 1234,
                file_offset: 0,
            }],
            md5_hash: Some([0x33; 16]),
            mime_type: "application/octet-stream".into(),
            sha256_hash: Some([0x44; 32]),
            file_size: 1234,
        });
        m.custom_fields
            .insert("CloudSaveFolder".into(), "{appdata}/TestGame".into());

        let encoded = m.to_bytes(true).unwrap();
        let decoded = Manifest::parse(&encoded).unwrap();
        assert_eq!(decoded.meta.app_name, "TestGame");
        assert_eq!(decoded.meta.build_version, "1.0.0-测试");
        assert_eq!(decoded.files.len(), 1);
        assert_eq!(decoded.files[0].filename, "Data/文件.bin");
        assert!(decoded.files[0].is_executable());
        assert_eq!(decoded.files[0].sha256_hash, Some([0x44; 32]));
        assert_eq!(decoded.total_install_size(), 1234);
        assert_eq!(decoded.total_download_size(), 50000);
        assert_eq!(decoded.install_tags(), vec!["core"]);
        assert_eq!(
            decoded
                .custom_fields
                .get("CloudSaveFolder")
                .map(String::as_str),
            Some("{appdata}/TestGame")
        );

        // Apply delta manifest
        let mut delta = Manifest::default();
        delta.chunks.push(ChunkInfo {
            guid: g2,
            rolling_hash: 0xCAFEBABE,
            sha_hash: [0x55; 20],
            group_num: 7,
            window_size: 1024 * 1024,
            file_size: 1000,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        });
        delta.files.push(FileManifest {
            filename: "Data/文件.bin".into(),
            sha_hash: [0x99; 20],
            file_size: 2048,
            chunk_parts: vec![ChunkPart {
                guid: g2,
                offset: 0,
                size: 2048,
                file_offset: 0,
            }],
            ..Default::default()
        });

        let mut merged = decoded.clone();
        merged.apply_delta(delta);
        assert_eq!(merged.chunks.len(), 2);
        assert_eq!(merged.files[0].sha_hash, [0x99; 20]);

        let diff = ManifestComparison::diff(&merged, Some(&decoded));
        assert!(diff.changed.contains("Data/文件.bin"));
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
    }

    #[test]
    fn json_manifest_parsing() {
        let json = r#"{
            "ManifestFileVersion": "013000000000",
            "bIsFileData": false,
            "AppID": "001000000000",
            "AppNameString": "LegacyGame",
            "BuildVersionString": "1.0",
            "LaunchExeString": "game.exe",
            "LaunchCommand": null,
            "PrereqIds": null,
            "CustomFields": null,
            "ChunkFilesizeList": {
                "0102030405060708090A0B0C0D0E0F10": "000004000000000000000000"
            },
            "ChunkHashList": {
                "0102030405060708090A0B0C0D0E0F10": "001000000000000000000000"
            },
            "ChunkShaList": {
                "0102030405060708090A0B0C0D0E0F10": "000102030405060708090a0b0c0d0e0f10111213"
            },
            "DataGroupList": {
                "0102030405060708090A0B0C0D0E0F10": "042"
            },
            "FileManifestList": [
                {
                    "Filename": "bin/game.exe",
                    "FileHash": "001002003004005006007008009010011012013014015016017018019020",
                    "bIsUnixExecutable": true,
                    "InstallTags": null,
                    "FileChunkParts": [
                        {
                            "Guid": "0102030405060708090A0B0C0D0E0F10",
                            "Offset": "000000000000",
                            "Size": "000004000000"
                        }
                    ]
                }
            ]
        }"#;
        let m = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(m.meta.app_name, "LegacyGame");
        assert_eq!(m.meta.feature_level, 13);
        assert_eq!(m.chunks.len(), 1);
        assert_eq!(m.chunks[0].group_num, 42);
        assert_eq!(m.files.len(), 1);
        assert_eq!(m.files[0].file_size, 1024);
        assert!(m.files[0].is_executable());
    }

    #[test]
    fn uncompressed_manifest_verifies_header_sha1() {
        let mut m = Manifest::default();
        m.meta.app_name = "PlainApp".into();
        m.meta.build_version = "1.0".into();
        let mut encoded = m.to_bytes(false).unwrap();
        assert!(Manifest::parse(&encoded).is_ok());

        // Flip a byte in the uncompressed body -> must fail SHA-1 check!
        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        let err = Manifest::parse(&encoded).unwrap_err();
        assert!(matches!(err, ManifestError::Sha1Mismatch { .. }));
    }

    #[test]
    fn truncated_count_bomb_rejected_without_oom() {
        let mut m = Manifest::default();
        m.meta.app_name = "Bomb".into();
        let mut encoded = m.to_bytes(false).unwrap();
        // Build a raw uncompressed manifest with a tiny CDL section claiming 900,000 chunks
        let header_size = u32::from_le_bytes(encoded[4..8].try_into().unwrap()) as usize;
        let mut body = encoded[header_size..].to_vec();
        // Zero header_sha so SHA check doesn't mask parser guard
        encoded[16..36].fill(0);
        // Locate CDL section right after meta section
        let meta_size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
        // Overwrite CDL count (meta_size + 4 size + 1 version) with 900_000
        let count_off = meta_size + 5;
        body[count_off..count_off + 4].copy_from_slice(&900_000u32.to_le_bytes());
        encoded.truncate(header_size);
        encoded.extend_from_slice(&body);

        let err = Manifest::parse(&encoded).unwrap_err();
        assert!(matches!(err, ManifestError::TruncatedData { .. }));
    }

    #[test]
    fn malformed_section_sizes_rejected_without_underflow_or_oom() {
        let mut m = Manifest::default();
        m.meta.app_name = "SectionGuard".into();
        m.meta.build_version = "1.0".into();
        let mut base = m.to_bytes(false).unwrap();
        let header_size = u32::from_le_bytes(base[4..8].try_into().unwrap()) as usize;
        // Zero header_sha so parser section guards are exercised directly.
        base[16..36].fill(0);

        let body_orig = base[header_size..].to_vec();
        let meta_size = u32::from_le_bytes(body_orig[0..4].try_into().unwrap()) as usize;
        let cdl_size =
            u32::from_le_bytes(body_orig[meta_size..meta_size + 4].try_into().unwrap()) as usize;
        let fml_off = meta_size + cdl_size;
        let fml_size =
            u32::from_le_bytes(body_orig[fml_off..fml_off + 4].try_into().unwrap()) as usize;
        let cf_off = fml_off + fml_size;

        // Every section with size 0 (< 4) or size 4 (empty payload) must return Err cleanly.
        for &(off, bad_size) in &[
            (0usize, 0u32),
            (0, 4),
            (meta_size, 0),
            (meta_size, 4),
            (fml_off, 0),
            (fml_off, 4),
            (cf_off, 0),
            (cf_off, 4),
        ] {
            let mut crafted = base.clone();
            crafted[header_size + off..header_size + off + 4]
                .copy_from_slice(&bad_size.to_le_bytes());
            let err = Manifest::parse(&crafted).unwrap_err();
            assert!(
                matches!(
                    err,
                    ManifestError::BoundsError { .. } | ManifestError::TruncatedData { .. }
                ),
                "unexpected error for off={off}, bad_size={bad_size}: {err:?}"
            );
        }
    }

    #[test]
    fn manifest_diff_detects_symlink_target_and_flag_changes() {
        let mut old = Manifest::default();
        old.files.push(FileManifest {
            filename: "bin/link".into(),
            symlink_target: "../lib/a.so".into(),
            sha_hash: [0u8; 20],
            ..Default::default()
        });
        old.files.push(FileManifest {
            filename: "bin/tool".into(),
            sha_hash: [0x11; 20],
            file_size: 128,
            flags: 0,
            ..Default::default()
        });

        let mut new = old.clone();
        new.files[0].symlink_target = "../lib/b.so".into();
        new.files[1].flags = FILE_FLAG_EXECUTABLE;

        let diff = ManifestComparison::diff(&new, Some(&old));
        assert!(diff.changed.contains("bin/link"));
        assert!(diff.changed.contains("bin/tool"));
        assert!(diff.unchanged.is_empty());
    }

    #[test]
    fn json_manifest_with_utf8_bom_and_whitespace_parses() {
        let mut raw = vec![0xEF, 0xBB, 0xBF, b' ', b'\n', b'\t'];
        raw.extend_from_slice(
            br#"{
                "ManifestFileVersion": "013000000000",
                "AppNameString": "BomGame",
                "BuildVersionString": "1.0",
                "FileManifestList": []
            }"#,
        );
        let parsed = Manifest::parse(&raw).unwrap();
        assert_eq!(parsed.meta.app_name, "BomGame");
    }
}

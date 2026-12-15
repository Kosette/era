pub mod engine;
pub mod error;
pub mod fs_ops;
pub mod planner;
pub mod verify;
pub mod writer;

pub use engine::{DiskMode, DownloadConfig, DownloadStats, StatsSnapshot, execute_install_plan};
pub use error::{DownloaderError, Result};
pub use fs_ops::{
    check_existing_path_contained, check_free_space, clear_readonly, ensure_safe_parent_dirs,
    entry_disk_size, move_directory, reject_if_symlink, remove_entry_nofollow,
    uninstall_manifest_files,
};
pub use planner::{InstallPlan, PlanOptions, PlanSummary, build_install_plan};
pub use verify::{
    FileVerifyEntry, FileVerifyStatus, VerifyProgress, VerifyReport, verify_manifest_files,
    verify_manifest_files_with_mode,
};

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::StatusCode;
    use axum::routing::get;
    use era_manifest::{Chunk, ChunkInfo, ChunkPart, FILE_FLAG_EXECUTABLE, FileManifest, Manifest};
    use sha1::{Digest, Sha1};
    use tempfile::TempDir;
    use tokio::sync::{mpsc, watch};

    use super::*;

    struct MockCdn {
        blobs: HashMap<String, Vec<u8>>,
        flaky_path: Option<String>,
        flaky_hits: AtomicUsize,
    }

    async fn start_cdn(state: Arc<MockCdn>) -> String {
        let app = Router::new()
            .route(
                "/{*rest}",
                get(
                    |AxumPath(rest): AxumPath<String>, State(st): State<Arc<MockCdn>>| async move {
                        if st.flaky_path.as_deref() == Some(rest.as_str()) {
                            let hit = st.flaky_hits.fetch_add(1, Ordering::SeqCst);
                            if hit == 0 {
                                // First hit returns corrupted chunk bytes to test tamper retry!
                                return (StatusCode::OK, b"corrupted_garbage".to_vec());
                            }
                        }
                        match st.blobs.get(&rest) {
                            Some(b) => (StatusCode::OK, b.clone()),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn build_test_game(
        files_spec: &[(&str, Vec<u8>, bool)],
        shared_chunk: Option<&Chunk>,
    ) -> (Manifest, HashMap<String, Vec<u8>>) {
        let mut m = Manifest::default();
        m.meta.app_name = "TestGame".into();
        m.meta.build_version = "1.0".into();
        m.meta.feature_level = 18;

        let mut blobs = HashMap::new();
        let mut seen_chunks = HashSet::new();

        if let Some(sc) = shared_chunk {
            let wire = sc.serialize(true).unwrap();
            let ci = ChunkInfo {
                guid: sc.header.guid,
                rolling_hash: sc.header.rolling_hash,
                sha_hash: sc.header.sha_hash.unwrap(),
                group_num: sc.header.guid.computed_group_num(),
                window_size: sc.data.len() as u32,
                file_size: wire.len() as i64,
                secret_guid: None,
                window_size_compressed: 0,
                encryption_tag: None,
            };
            blobs.insert(ci.cdn_path(18), wire);
            seen_chunks.insert(sc.header.guid);
            m.chunks.push(ci);
        }

        for (name, content, exec) in files_spec {
            let mut fm = FileManifest {
                filename: (*name).to_string(),
                sha_hash: Sha1::digest(content).into(),
                flags: if *exec { FILE_FLAG_EXECUTABLE } else { 0 },
                file_size: content.len() as u64,
                ..Default::default()
            };

            if let Some(sc) = shared_chunk
                && content.starts_with(&sc.data)
            {
                fm.chunk_parts.push(ChunkPart {
                    guid: sc.header.guid,
                    offset: 0,
                    size: sc.data.len() as u32,
                    file_offset: 0,
                });
                let tail = &content[sc.data.len()..];
                if !tail.is_empty() {
                    let c = Chunk::from_data(tail.to_vec(), false).unwrap();
                    let wire = c.serialize(true).unwrap();
                    let ci = ChunkInfo {
                        guid: c.header.guid,
                        rolling_hash: c.header.rolling_hash,
                        sha_hash: c.header.sha_hash.unwrap(),
                        group_num: c.header.guid.computed_group_num(),
                        window_size: c.data.len() as u32,
                        file_size: wire.len() as i64,
                        secret_guid: None,
                        window_size_compressed: 0,
                        encryption_tag: None,
                    };
                    fm.chunk_parts.push(ChunkPart {
                        guid: c.header.guid,
                        offset: 0,
                        size: tail.len() as u32,
                        file_offset: sc.data.len() as u64,
                    });
                    blobs.insert(ci.cdn_path(18), wire);
                    m.chunks.push(ci);
                }
            } else if !content.is_empty() {
                let c = Chunk::from_data(content.clone(), false).unwrap();
                let wire = c.serialize(true).unwrap();
                let ci = ChunkInfo {
                    guid: c.header.guid,
                    rolling_hash: c.header.rolling_hash,
                    sha_hash: c.header.sha_hash.unwrap(),
                    group_num: c.header.guid.computed_group_num(),
                    window_size: c.data.len() as u32,
                    file_size: wire.len() as i64,
                    secret_guid: None,
                    window_size_compressed: 0,
                    encryption_tag: None,
                };
                fm.chunk_parts.push(ChunkPart {
                    guid: c.header.guid,
                    offset: 0,
                    size: content.len() as u32,
                    file_offset: 0,
                });
                blobs.insert(ci.cdn_path(18), wire);
                m.chunks.push(ci);
            }

            m.files.push(fm);
        }

        (m, blobs)
    }

    #[tokio::test]
    async fn full_install_delta_patch_corrupt_retry_verify_and_repair() {
        let dir = TempDir::new().unwrap();
        let install_dir = dir.path().join("game");

        // Shared 64 KiB chunk reused across two files AND across versions!
        let shared_payload = vec![0x5Au8; 64 * 1024];
        let shared_chunk = Chunk::from_data(shared_payload.clone(), false).unwrap();

        let mut f1_v1 = shared_payload.clone();
        f1_v1.extend_from_slice(b"---version-1-tail---");
        let mut f2_v1 = shared_payload.clone();
        f2_v1.extend_from_slice(b"---file-two-content---");

        let (m_v1, blobs_v1) = build_test_game(
            &[
                ("bin/game.sh", f1_v1.clone(), true),
                ("data/shared.pak", f2_v1.clone(), false),
                ("empty.txt", Vec::new(), false),
            ],
            Some(&shared_chunk),
        );

        let flaky_path = m_v1.chunks[0].cdn_path(18);
        let cdn_v1 = start_cdn(Arc::new(MockCdn {
            blobs: blobs_v1,
            flaky_path: Some(flaky_path),
            flaky_hits: AtomicUsize::new(0),
        }))
        .await;

        // 1. Fresh install (with first chunk intentionally corrupted once -> must auto-retry!)
        let plan = build_install_plan(&install_dir, &m_v1, None, &PlanOptions::default()).unwrap();
        assert_eq!(plan.summary.files_added, 3);
        let stats = Arc::new(DownloadStats::default());
        let (resume_tx, mut resume_rx) = mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        execute_install_plan(
            plan,
            DownloadConfig {
                base_urls: vec![cdn_v1.clone()],
                max_concurrency: 4,
                max_open_files: 8,
                ..Default::default()
            },
            Arc::clone(&stats),
            Some(resume_tx),
            cancel_rx,
        )
        .await
        .unwrap();

        let mut recorded = Vec::new();
        while let Ok(g) = resume_rx.try_recv() {
            recorded.push(g);
        }
        assert_eq!(recorded.len(), m_v1.chunks.len());

        // Verify all files match SHA-1!
        let report = verify_manifest_files(&install_dir, &m_v1, None).unwrap();
        assert!(report.is_valid(), "v1 verify failed: {:?}", report);

        // 2. Delta update v1 -> v2: f1 keeps shared 64KiB chunk + new tail; f2 unchanged; empty removed.
        let mut f1_v2 = shared_payload.clone();
        f1_v2.extend_from_slice(b"===VERSION-2-PATCHED-TAIL===");
        let (m_v2, blobs_v2) = build_test_game(
            &[
                ("bin/game.sh", f1_v2.clone(), true),
                ("data/shared.pak", f2_v1.clone(), false),
            ],
            Some(&shared_chunk),
        );
        let cdn_v2 = start_cdn(Arc::new(MockCdn {
            blobs: blobs_v2,
            flaky_path: None,
            flaky_hits: AtomicUsize::new(0),
        }))
        .await;

        let plan_v2 =
            build_install_plan(&install_dir, &m_v2, Some(&m_v1), &PlanOptions::default()).unwrap();
        assert_eq!(plan_v2.summary.files_changed, 1);
        assert_eq!(plan_v2.summary.files_unchanged, 1);
        assert_eq!(plan_v2.summary.files_removed, 1);
        // Must reuse the 64 KiB shared chunk from disk without downloading it again!
        assert_eq!(plan_v2.summary.reuse_size, 64 * 1024);

        let (_ct2, cr2) = watch::channel(false);
        execute_install_plan(
            plan_v2,
            DownloadConfig {
                base_urls: vec![cdn_v2.clone()],
                ..Default::default()
            },
            Arc::new(DownloadStats::default()),
            None,
            cr2,
        )
        .await
        .unwrap();

        assert!(!install_dir.join("empty.txt").exists());
        let report_v2 = verify_manifest_files(&install_dir, &m_v2, None).unwrap();
        assert!(report_v2.is_valid(), "v2 verify failed: {:?}", report_v2);

        // 3. Corrupt a file on disk -> verify detects it -> repair restores ONLY that file!
        std::fs::write(install_dir.join("data/shared.pak"), b"corrupt").unwrap();
        let bad_report = verify_manifest_files(&install_dir, &m_v2, None).unwrap();
        assert!(!bad_report.is_valid());
        assert_eq!(bad_report.corrupted_files, vec!["data/shared.pak"]);

        let repair_plan = build_install_plan(
            &install_dir,
            &m_v2,
            None,
            &PlanOptions {
                only_files: Some(bad_report.failed_filenames()),
                ..Default::default()
            },
        )
        .unwrap();
        let (_ct3, cr3) = watch::channel(false);
        execute_install_plan(
            repair_plan,
            DownloadConfig {
                base_urls: vec![cdn_v2],
                ..Default::default()
            },
            Arc::new(DownloadStats::default()),
            None,
            cr3,
        )
        .await
        .unwrap();

        let repaired_report = verify_manifest_files(&install_dir, &m_v2, None).unwrap();
        assert!(repaired_report.is_valid());

        // 4. Safe uninstall removes all manifest files cleanly.
        let removed = uninstall_manifest_files(&install_dir, &m_v2).unwrap();
        assert_eq!(removed, 2);
        assert!(!install_dir.exists());
    }

    #[tokio::test]
    async fn unified_staging_protects_existing_files_and_resumes_chunks() {
        let tmp = TempDir::new().unwrap();
        let install_dir = tmp.path().join("game");
        std::fs::create_dir_all(&install_dir).unwrap();

        // Two 32 KiB chunks composing one 64 KiB file
        let part1 = vec![0x11u8; 32 * 1024];
        let part2 = vec![0x22u8; 32 * 1024];
        let mut full_content = Vec::new();
        full_content.extend_from_slice(&part1);
        full_content.extend_from_slice(&part2);

        let c1 = Chunk::from_data(part1.clone(), false).unwrap();
        let c2 = Chunk::from_data(part2.clone(), false).unwrap();
        let c1_wire = c1.serialize(true).unwrap();
        let c2_wire = c2.serialize(true).unwrap();

        let ci1 = ChunkInfo {
            guid: c1.header.guid,
            rolling_hash: c1.header.rolling_hash,
            sha_hash: c1.header.sha_hash.unwrap(),
            group_num: c1.header.guid.computed_group_num(),
            window_size: c1.data.len() as u32,
            file_size: c1_wire.len() as i64,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        };
        let ci2 = ChunkInfo {
            guid: c2.header.guid,
            rolling_hash: c2.header.rolling_hash,
            sha_hash: c2.header.sha_hash.unwrap(),
            group_num: c2.header.guid.computed_group_num(),
            window_size: c2.data.len() as u32,
            file_size: c2_wire.len() as i64,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        };

        let mut manifest = Manifest::default();
        manifest.meta.feature_level = 18;
        manifest.meta.app_name = "StageResume".into();
        manifest.chunks.push(ci1.clone());
        manifest.chunks.push(ci2.clone());
        manifest.files.push(FileManifest {
            filename: "data.bin".into(),
            sha_hash: Sha1::digest(&full_content).into(),
            file_size: full_content.len() as u64,
            chunk_parts: vec![
                ChunkPart {
                    guid: c1.header.guid,
                    offset: 0,
                    size: part1.len() as u32,
                    file_offset: 0,
                },
                ChunkPart {
                    guid: c2.header.guid,
                    offset: 0,
                    size: part2.len() as u32,
                    file_offset: part1.len() as u64,
                },
            ],
            ..Default::default()
        });

        // Pre-populate an existing file at target path (no old_manifest => treated as "added")
        std::fs::write(install_dir.join("data.bin"), b"original_untouched").unwrap();

        // Simulate prior interrupted run: chunk 1 already landed in `data.bin.era.tmp`
        let mut partial_staging = vec![0u8; full_content.len()];
        partial_staging[..part1.len()].copy_from_slice(&part1);
        std::fs::write(install_dir.join("data.bin.era.tmp"), &partial_staging).unwrap();

        let mut resumed = HashSet::new();
        resumed.insert(c1.header.guid.to_dashed_lower());

        let plan = build_install_plan(
            &install_dir,
            &manifest,
            None,
            &PlanOptions {
                resumed_chunks: resumed,
                ..Default::default()
            },
        )
        .unwrap();

        // All files unconditionally use `.era.tmp` staging and chunk 1 should be resumed.
        assert_eq!(plan.files.len(), 1);
        assert!(plan.files[0].resume_existing_staging);
        assert_eq!(plan.summary.chunks_resumed, 1);
        assert_eq!(plan.summary.chunks_to_download, 1);

        // Serve ONLY chunk 2 on CDN (chunk 1 would 404 if re-requested!)
        let mut blobs = HashMap::new();
        blobs.insert(ci2.cdn_path(18), c2_wire);
        let cdn = start_cdn(Arc::new(MockCdn {
            blobs,
            flaky_path: None,
            flaky_hits: AtomicUsize::new(0),
        }))
        .await;

        let (_ct, cr) = watch::channel(false);
        execute_install_plan(
            plan,
            DownloadConfig {
                base_urls: vec![cdn],
                ..Default::default()
            },
            Arc::new(DownloadStats::default()),
            None,
            cr,
        )
        .await
        .unwrap();

        assert!(!install_dir.join("data.bin.era.tmp").exists());
        let report = verify_manifest_files(&install_dir, &manifest, None).unwrap();
        assert!(
            report.is_valid(),
            "verify failed after resume: {:?}",
            report
        );
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_directory_escape_and_verifies_symlink_targets() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside");
        let install_dir = tmp.path().join("install");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&install_dir).unwrap();
        std::fs::write(outside.join("secret.txt"), b"do_not_touch").unwrap();

        // Pre-seed a symlinked directory inside `install_dir` pointing outside
        std::os::unix::fs::symlink(&outside, install_dir.join("escape")).unwrap();

        let mut manifest = Manifest::default();
        manifest.meta.feature_level = 18;
        manifest.files.push(FileManifest {
            filename: "escape/secret.txt".into(),
            sha_hash: Sha1::digest(b"do_not_touch").into(),
            file_size: 12,
            ..Default::default()
        });

        // 1. Planner must reject symlinked ancestor directory
        assert!(
            build_install_plan(&install_dir, &manifest, None, &PlanOptions::default()).is_err()
        );

        // 2. Verifier must flag symlinked ancestor directory as UnsafePath
        let rep = verify_manifest_files(&install_dir, &manifest, None).unwrap();
        assert!(!rep.is_valid());
        assert!(matches!(
            rep.entries[0].status,
            FileVerifyStatus::UnsafePath(_)
        ));

        // 3. Uninstall must NOT follow symlinked directory to delete outside/secret.txt
        let _ = uninstall_manifest_files(&install_dir, &manifest).unwrap();
        assert!(outside.join("secret.txt").exists());

        // 4. Verifier detects symlink where regular file is expected & wrong symlink targets
        let dir2 = tmp.path().join("install2");
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir2.join("real.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink("real.txt", dir2.join("fake_regular.txt")).unwrap();
        std::os::unix::fs::symlink("wrong.txt", dir2.join("bad_link")).unwrap();

        let mut m2 = Manifest::default();
        m2.files.push(FileManifest {
            filename: "fake_regular.txt".into(),
            sha_hash: Sha1::digest(b"hello").into(),
            file_size: 5,
            ..Default::default()
        });
        m2.files.push(FileManifest {
            filename: "bad_link".into(),
            symlink_target: "real.txt".into(),
            ..Default::default()
        });

        let rep2 = verify_manifest_files(&dir2, &m2, None).unwrap();
        assert!(!rep2.is_valid());
        assert_eq!(rep2.corrupted_files.len(), 2);
    }

    #[tokio::test]
    async fn cancellation_drains_cleanly_and_preserves_target_integrity() {
        let tmp = TempDir::new().unwrap();
        let install_dir = tmp.path().join("game");
        std::fs::create_dir_all(&install_dir).unwrap();

        let payload = vec![0x5Au8; 64 * 1024];
        let chunk = Chunk::from_data(payload.clone(), true).unwrap();
        let wire = chunk.serialize(true).unwrap();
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

        let mut manifest = Manifest::default();
        manifest.meta.feature_level = 18;
        manifest.meta.app_name = "CancelApp".into();
        manifest.chunks.push(ci.clone());
        manifest.files.push(FileManifest {
            filename: "important.dat".into(),
            sha_hash: Sha1::digest(&payload).into(),
            file_size: payload.len() as u64,
            chunk_parts: vec![ChunkPart {
                guid: ci.guid,
                offset: 0,
                size: payload.len() as u32,
                file_offset: 0,
            }],
            ..Default::default()
        });

        // Pre-populate an existing target file; cancellation must leave it untouched.
        std::fs::write(install_dir.join("important.dat"), b"keep_intact").unwrap();

        let plan =
            build_install_plan(&install_dir, &manifest, None, &PlanOptions::default()).unwrap();

        let mut blobs = HashMap::new();
        blobs.insert(ci.cdn_path(18), wire);
        let cdn = start_cdn(Arc::new(MockCdn {
            blobs,
            flaky_path: None,
            flaky_hits: AtomicUsize::new(0),
        }))
        .await;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        cancel_tx.send(true).unwrap();

        let err = execute_install_plan(
            plan,
            DownloadConfig {
                base_urls: vec![cdn],
                ..Default::default()
            },
            Arc::new(DownloadStats::default()),
            None,
            cancel_rx,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, DownloaderError::Cancelled));
        assert_eq!(
            std::fs::read(install_dir.join("important.dat")).unwrap(),
            b"keep_intact"
        );
    }

    #[tokio::test]
    async fn far_shared_chunk_splits_for_vdl_safety_hits_hot_cache_and_journals_once() {
        // Construct a 19 MiB file where `c_shared` appears at offset 0 and again at offset 18 MiB
        // (> 16 MiB MAX_INTRA_FILE_VDL_JUMP), plus a second file also referencing `c_shared`.
        let one_mib = 1024 * 1024usize;
        let shared_data = vec![0xA5u8; one_mib];
        let filler_data = vec![0x3Cu8; one_mib];

        let c_shared = Chunk::from_data(shared_data.clone(), true).unwrap();
        let c_filler = Chunk::from_data(filler_data.clone(), true).unwrap();
        let shared_wire = c_shared.serialize(true).unwrap();
        let filler_wire = c_filler.serialize(true).unwrap();

        let ci_shared = ChunkInfo {
            guid: c_shared.header.guid,
            rolling_hash: c_shared.header.rolling_hash,
            sha_hash: c_shared.header.sha_hash.unwrap(),
            group_num: c_shared.header.guid.computed_group_num(),
            window_size: c_shared.data.len() as u32,
            file_size: shared_wire.len() as i64,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        };
        let ci_filler = ChunkInfo {
            guid: c_filler.header.guid,
            rolling_hash: c_filler.header.rolling_hash,
            sha_hash: c_filler.header.sha_hash.unwrap(),
            group_num: c_filler.header.guid.computed_group_num(),
            window_size: c_filler.data.len() as u32,
            file_size: filler_wire.len() as i64,
            secret_guid: None,
            window_size_compressed: 0,
            encryption_tag: None,
        };

        let mut big_parts = Vec::with_capacity(19);
        let mut big_hasher = Sha1::new();
        big_parts.push(ChunkPart {
            guid: ci_shared.guid,
            offset: 0,
            size: one_mib as u32,
            file_offset: 0,
        });
        big_hasher.update(&shared_data);
        for i in 1..18u64 {
            big_parts.push(ChunkPart {
                guid: ci_filler.guid,
                offset: 0,
                size: one_mib as u32,
                file_offset: i * one_mib as u64,
            });
            big_hasher.update(&filler_data);
        }
        big_parts.push(ChunkPart {
            guid: ci_shared.guid,
            offset: 0,
            size: one_mib as u32,
            file_offset: 18 * one_mib as u64,
        });
        big_hasher.update(&shared_data);

        let mut manifest = Manifest::default();
        manifest.meta.feature_level = 18;
        manifest.meta.app_name = "VdlSafeApp".into();
        manifest.chunks.push(ci_shared.clone());
        manifest.chunks.push(ci_filler.clone());
        manifest.files.push(FileManifest {
            filename: "a_big.pak".into(),
            sha_hash: big_hasher.finalize().into(),
            file_size: (19 * one_mib) as u64,
            chunk_parts: big_parts,
            ..Default::default()
        });
        manifest.files.push(FileManifest {
            filename: "b_second.bin".into(),
            sha_hash: Sha1::digest(&shared_data).into(),
            file_size: one_mib as u64,
            chunk_parts: vec![ChunkPart {
                guid: ci_shared.guid,
                offset: 0,
                size: one_mib as u32,
                file_offset: 0,
            }],
            ..Default::default()
        });

        let shared_path = ci_shared.cdn_path(18);
        let filler_path = ci_filler.cdn_path(18);

        for mode in [DiskMode::Hdd, DiskMode::Ssd] {
            let tmp = TempDir::new().unwrap();
            let install_dir = tmp.path().join("install");
            std::fs::create_dir_all(&install_dir).unwrap();

            let plan =
                build_install_plan(&install_dir, &manifest, None, &PlanOptions::default()).unwrap();

            // `c_shared` must be split into 3 steps: (a_big@0), (a_big@18MiB), (b_second@0);
            // `c_filler` stays merged in 1 step (1 MiB contiguous steps <= 16 MiB threshold).
            assert_eq!(plan.summary.chunks_to_download, 2);
            assert_eq!(plan.chunks.len(), 4);
            assert_eq!(plan.chunks[0].info.guid, ci_shared.guid);
            assert!(plan.chunks[0].cache_for_reuse);
            assert_eq!(plan.chunks[1].info.guid, ci_filler.guid);
            assert!(!plan.chunks[1].cache_for_reuse);
            assert_eq!(plan.chunks[2].info.guid, ci_shared.guid);
            assert!(plan.chunks[2].cache_for_reuse);
            assert_eq!(plan.chunks[3].info.guid, ci_shared.guid);
            assert!(plan.chunks[3].cache_for_reuse);

            // Track exact HTTP GET counts per chunk path.
            let shared_hits = Arc::new(AtomicUsize::new(0));
            let shared_hits_srv = Arc::clone(&shared_hits);
            let shared_path_srv = shared_path.clone();
            let mut blobs = HashMap::new();
            blobs.insert(shared_path.clone(), shared_wire.clone());
            blobs.insert(filler_path.clone(), filler_wire.clone());
            let blobs = Arc::new(blobs);

            let app = Router::new().route(
                "/{*rest}",
                get(move |AxumPath(rest): AxumPath<String>| {
                    let blobs = Arc::clone(&blobs);
                    let shared_hits = Arc::clone(&shared_hits_srv);
                    let shared_path = shared_path_srv.clone();
                    async move {
                        if rest == shared_path {
                            shared_hits.fetch_add(1, Ordering::SeqCst);
                        }
                        match blobs.get(&rest) {
                            Some(b) => (StatusCode::OK, b.clone()),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let cdn_url = format!("http://{addr}");

            let (rtx, mut rrx) = mpsc::unbounded_channel();
            let (_ct, cr) = watch::channel(false);
            let stats = Arc::new(DownloadStats::default());
            execute_install_plan(
                plan,
                DownloadConfig {
                    base_urls: vec![cdn_url],
                    max_concurrency: if mode == DiskMode::Hdd { 1 } else { 4 },
                    disk_mode: mode,
                    ..Default::default()
                },
                Arc::clone(&stats),
                Some(rtx),
                cr,
            )
            .await
            .unwrap();

            // In sequential HDD mode with concurrency=1, step 0 populates hot cache before
            // steps 2 & 3 start, so `c_shared` must be fetched over HTTP exactly ONCE!
            if mode == DiskMode::Hdd {
                assert_eq!(shared_hits.load(Ordering::SeqCst), 1);
            }

            // Regardless of mode, resume journal must record each unique GUID exactly ONCE.
            let mut resumed_list = Vec::new();
            while let Ok(g) = rrx.try_recv() {
                resumed_list.push(g);
            }
            assert_eq!(resumed_list.len(), 2);
            let resumed_set: HashSet<String> = resumed_list.into_iter().collect();
            assert!(resumed_set.contains(&ci_shared.guid.to_dashed_lower()));
            assert!(resumed_set.contains(&ci_filler.guid.to_dashed_lower()));
            assert_eq!(stats.snapshot().chunks_completed, 2);

            let report = verify_manifest_files(&install_dir, &manifest, None).unwrap();
            assert!(
                report.is_valid(),
                "verify failed in {:?} mode: {:?}",
                mode,
                report
            );
        }
    }

    #[tokio::test]
    async fn adjacent_local_copies_are_coalesced_and_verified_in_ssd_and_hdd_modes() {
        let block = 32 * 1024usize;
        let b1 = vec![0x11u8; block];
        let b2 = vec![0x22u8; block];
        let b3 = vec![0x33u8; block];
        let b4_old = vec![0x44u8; block];
        let b4_new = vec![0x99u8; block];

        let c1 = Chunk::from_data(b1.clone(), true).unwrap();
        let c2 = Chunk::from_data(b2.clone(), true).unwrap();
        let c3 = Chunk::from_data(b3.clone(), true).unwrap();
        let c4_old = Chunk::from_data(b4_old.clone(), true).unwrap();
        let c4_new = Chunk::from_data(b4_new.clone(), true).unwrap();

        let make_ci = |c: &Chunk| -> (ChunkInfo, Vec<u8>) {
            let wire = c.serialize(true).unwrap();
            (
                ChunkInfo {
                    guid: c.header.guid,
                    rolling_hash: c.header.rolling_hash,
                    sha_hash: c.header.sha_hash.unwrap(),
                    group_num: c.header.guid.computed_group_num(),
                    window_size: c.data.len() as u32,
                    file_size: wire.len() as i64,
                    secret_guid: None,
                    window_size_compressed: 0,
                    encryption_tag: None,
                },
                wire,
            )
        };

        let (ci1, _) = make_ci(&c1);
        let (ci2, _) = make_ci(&c2);
        let (ci3, _) = make_ci(&c3);
        let (ci4_old, _) = make_ci(&c4_old);
        let (ci4_new, wire_new) = make_ci(&c4_new);

        let mut old_bytes = Vec::with_capacity(block * 4);
        old_bytes.extend_from_slice(&b1);
        old_bytes.extend_from_slice(&b2);
        old_bytes.extend_from_slice(&b3);
        old_bytes.extend_from_slice(&b4_old);

        let mut new_bytes = Vec::with_capacity(block * 4);
        new_bytes.extend_from_slice(&b1);
        new_bytes.extend_from_slice(&b2);
        new_bytes.extend_from_slice(&b3);
        new_bytes.extend_from_slice(&b4_new);

        let mut old_manifest = Manifest::default();
        old_manifest.meta.feature_level = 18;
        old_manifest.chunks = vec![ci1.clone(), ci2.clone(), ci3.clone(), ci4_old.clone()];
        old_manifest.files.push(FileManifest {
            filename: "archive.pak".into(),
            sha_hash: Sha1::digest(&old_bytes).into(),
            file_size: old_bytes.len() as u64,
            chunk_parts: vec![
                ChunkPart {
                    guid: ci1.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: 0,
                },
                ChunkPart {
                    guid: ci2.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: block as u64,
                },
                ChunkPart {
                    guid: ci3.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: (2 * block) as u64,
                },
                ChunkPart {
                    guid: ci4_old.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: (3 * block) as u64,
                },
            ],
            ..Default::default()
        });

        let mut new_manifest = Manifest::default();
        new_manifest.meta.feature_level = 18;
        new_manifest.chunks = vec![ci1.clone(), ci2.clone(), ci3.clone(), ci4_new.clone()];
        new_manifest.files.push(FileManifest {
            filename: "archive.pak".into(),
            sha_hash: Sha1::digest(&new_bytes).into(),
            file_size: new_bytes.len() as u64,
            chunk_parts: vec![
                ChunkPart {
                    guid: ci1.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: 0,
                },
                ChunkPart {
                    guid: ci2.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: block as u64,
                },
                ChunkPart {
                    guid: ci3.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: (2 * block) as u64,
                },
                ChunkPart {
                    guid: ci4_new.guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: (3 * block) as u64,
                },
            ],
            ..Default::default()
        });

        let mut blobs = HashMap::new();
        blobs.insert(ci4_new.cdn_path(18), wire_new);
        let cdn = start_cdn(Arc::new(MockCdn {
            blobs,
            flaky_path: None,
            flaky_hits: AtomicUsize::new(0),
        }))
        .await;

        for mode in [DiskMode::Ssd, DiskMode::Hdd] {
            let tmp = TempDir::new().unwrap();
            let install_dir = tmp.path().join("game");
            std::fs::create_dir_all(&install_dir).unwrap();
            std::fs::write(install_dir.join("archive.pak"), &old_bytes).unwrap();

            let plan = build_install_plan(
                &install_dir,
                &new_manifest,
                Some(&old_manifest),
                &PlanOptions::default(),
            )
            .unwrap();

            // 3 adjacent reused chunks MUST be coalesced into 1 contiguous LocalCopySlice!
            assert_eq!(plan.files.len(), 1);
            assert_eq!(plan.files[0].local_copies.len(), 1);
            assert_eq!(plan.files[0].local_copies[0].src_offset, 0);
            assert_eq!(plan.files[0].local_copies[0].dst_offset, 0);
            assert_eq!(plan.files[0].local_copies[0].len, (3 * block) as u32);
            assert_eq!(plan.summary.reuse_size, (3 * block) as u64);
            assert_eq!(plan.summary.chunks_to_download, 1);

            let (_ct, cr) = watch::channel(false);
            execute_install_plan(
                plan,
                DownloadConfig {
                    base_urls: vec![cdn.clone()],
                    disk_mode: mode,
                    ..Default::default()
                },
                Arc::new(DownloadStats::default()),
                None,
                cr,
            )
            .await
            .unwrap();

            let report = verify_manifest_files(&install_dir, &new_manifest, None).unwrap();
            assert!(report.is_valid(), "verify failed in {:?} mode", mode);
        }
    }

    #[tokio::test]
    async fn delta_update_interleaves_front_middle_tail_and_pure_local_reuse() {
        let block = 32 * 1024usize;
        let b1 = vec![0x10u8; block];
        let b2 = vec![0x20u8; block];
        let b3 = vec![0x30u8; block];
        let b4 = vec![0x40u8; block];
        let b_new_front = vec![0xAAu8; block];
        let b_new_mid = vec![0xBBu8; block];

        let c1 = Chunk::from_data(b1.clone(), true).unwrap();
        let c2 = Chunk::from_data(b2.clone(), true).unwrap();
        let c3 = Chunk::from_data(b3.clone(), true).unwrap();
        let c4 = Chunk::from_data(b4.clone(), true).unwrap();
        let c_nf = Chunk::from_data(b_new_front.clone(), true).unwrap();
        let c_nm = Chunk::from_data(b_new_mid.clone(), true).unwrap();

        let make_ci = |c: &Chunk| -> (ChunkInfo, Vec<u8>) {
            let wire = c.serialize(true).unwrap();
            (
                ChunkInfo {
                    guid: c.header.guid,
                    rolling_hash: c.header.rolling_hash,
                    sha_hash: c.header.sha_hash.unwrap(),
                    group_num: c.header.guid.computed_group_num(),
                    window_size: c.data.len() as u32,
                    file_size: wire.len() as i64,
                    secret_guid: None,
                    window_size_compressed: 0,
                    encryption_tag: None,
                },
                wire,
            )
        };

        let (ci1, _) = make_ci(&c1);
        let (ci2, _) = make_ci(&c2);
        let (ci3, _) = make_ci(&c3);
        let (ci4, _) = make_ci(&c4);
        let (ci_nf, wire_nf) = make_ci(&c_nf);
        let (ci_nm, wire_nm) = make_ci(&c_nm);

        let concat = |parts: &[&[u8]]| -> Vec<u8> {
            let mut out = Vec::new();
            for p in parts {
                out.extend_from_slice(p);
            }
            out
        };
        let make_parts = |guids: &[era_manifest::Guid]| -> Vec<ChunkPart> {
            guids
                .iter()
                .enumerate()
                .map(|(i, &guid)| ChunkPart {
                    guid,
                    offset: 0,
                    size: block as u32,
                    file_offset: (i * block) as u64,
                })
                .collect()
        };

        // Old files:
        // 1. a_front_changed.pak: [c1, c2, c3, c4] -> v2 becomes [c_nf, c2, c3, c4] (front new, tail reused!)
        // 2. b_middle_changed.pak: [c1, c2, c3] -> v2 becomes [c1, c_nm, c3] (prefix reused, middle new, tail reused!)
        // 3. c_pure_rearranged.pak: [c1, c2] -> v2 becomes [c2, c1] (0 downloads, pure local copy!)
        let old_a = concat(&[&b1, &b2, &b3, &b4]);
        let new_a = concat(&[&b_new_front, &b2, &b3, &b4]);
        let old_b = concat(&[&b1, &b2, &b3]);
        let new_b = concat(&[&b1, &b_new_mid, &b3]);
        let old_c = concat(&[&b1, &b2]);
        let new_c = concat(&[&b2, &b1]);

        let mut old_m = Manifest::default();
        old_m.meta.feature_level = 18;
        old_m.chunks = vec![ci1.clone(), ci2.clone(), ci3.clone(), ci4.clone()];
        old_m.files = vec![
            FileManifest {
                filename: "a_front_changed.pak".into(),
                sha_hash: Sha1::digest(&old_a).into(),
                file_size: old_a.len() as u64,
                chunk_parts: make_parts(&[ci1.guid, ci2.guid, ci3.guid, ci4.guid]),
                ..Default::default()
            },
            FileManifest {
                filename: "b_middle_changed.pak".into(),
                sha_hash: Sha1::digest(&old_b).into(),
                file_size: old_b.len() as u64,
                chunk_parts: make_parts(&[ci1.guid, ci2.guid, ci3.guid]),
                ..Default::default()
            },
            FileManifest {
                filename: "c_pure_rearranged.pak".into(),
                sha_hash: Sha1::digest(&old_c).into(),
                file_size: old_c.len() as u64,
                chunk_parts: make_parts(&[ci1.guid, ci2.guid]),
                ..Default::default()
            },
        ];

        let mut new_m = Manifest::default();
        new_m.meta.feature_level = 18;
        new_m.chunks = vec![
            ci1.clone(),
            ci2.clone(),
            ci3.clone(),
            ci4.clone(),
            ci_nf.clone(),
            ci_nm.clone(),
        ];
        new_m.files = vec![
            FileManifest {
                filename: "a_front_changed.pak".into(),
                sha_hash: Sha1::digest(&new_a).into(),
                file_size: new_a.len() as u64,
                chunk_parts: make_parts(&[ci_nf.guid, ci2.guid, ci3.guid, ci4.guid]),
                ..Default::default()
            },
            FileManifest {
                filename: "b_middle_changed.pak".into(),
                sha_hash: Sha1::digest(&new_b).into(),
                file_size: new_b.len() as u64,
                chunk_parts: make_parts(&[ci1.guid, ci_nm.guid, ci3.guid]),
                ..Default::default()
            },
            FileManifest {
                filename: "c_pure_rearranged.pak".into(),
                sha_hash: Sha1::digest(&new_c).into(),
                file_size: new_c.len() as u64,
                chunk_parts: make_parts(&[ci2.guid, ci1.guid]),
                ..Default::default()
            },
        ];

        let mut blobs = HashMap::new();
        blobs.insert(ci_nf.cdn_path(18), wire_nf);
        blobs.insert(ci_nm.cdn_path(18), wire_nm);
        let cdn = start_cdn(Arc::new(MockCdn {
            blobs,
            flaky_path: None,
            flaky_hits: AtomicUsize::new(0),
        }))
        .await;

        let expected_reused = (3 + 2 + 2) * block as u64;

        for mode in [DiskMode::Ssd, DiskMode::Hdd] {
            let tmp = TempDir::new().unwrap();
            let install_dir = tmp.path().join("game");
            std::fs::create_dir_all(&install_dir).unwrap();
            std::fs::write(install_dir.join("a_front_changed.pak"), &old_a).unwrap();
            std::fs::write(install_dir.join("b_middle_changed.pak"), &old_b).unwrap();
            std::fs::write(install_dir.join("c_pure_rearranged.pak"), &old_c).unwrap();

            let plan =
                build_install_plan(&install_dir, &new_m, Some(&old_m), &PlanOptions::default())
                    .unwrap();
            assert_eq!(plan.summary.reuse_size, expected_reused);
            assert_eq!(plan.summary.chunks_to_download, 2);

            let stats = Arc::new(DownloadStats::default());
            let (_ct, cr) = watch::channel(false);
            execute_install_plan(
                plan,
                DownloadConfig {
                    base_urls: vec![cdn.clone()],
                    disk_mode: mode,
                    ..Default::default()
                },
                Arc::clone(&stats),
                None,
                cr,
            )
            .await
            .unwrap();

            let snap = stats.snapshot();
            assert_eq!(snap.bytes_reused, expected_reused);
            assert_eq!(snap.files_completed, 3);
            assert!(!install_dir.join("a_front_changed.pak.era.tmp").exists());
            assert!(!install_dir.join("b_middle_changed.pak.era.tmp").exists());
            assert!(!install_dir.join("c_pure_rearranged.pak.era.tmp").exists());

            let report = verify_manifest_files_with_mode(&install_dir, &new_m, None, mode).unwrap();
            assert!(
                report.is_valid(),
                "delta verify failed in {:?} mode: {:?}",
                mode,
                report
            );
        }
    }

    #[test]
    fn verify_manifest_files_with_mode_matches_in_ssd_and_hdd_modes() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("game");
        std::fs::create_dir_all(&dir).unwrap();

        let ok_bytes = vec![0x77u8; 64 * 1024];
        std::fs::write(dir.join("ok.bin"), &ok_bytes).unwrap();
        std::fs::write(dir.join("bad_hash.bin"), b"corrupted").unwrap();
        std::fs::write(dir.join("bad_size.bin"), b"short").unwrap();

        let mut manifest = Manifest::default();
        manifest.files.push(FileManifest {
            filename: "ok.bin".into(),
            sha_hash: Sha1::digest(&ok_bytes).into(),
            file_size: ok_bytes.len() as u64,
            ..Default::default()
        });
        manifest.files.push(FileManifest {
            filename: "missing.bin".into(),
            sha_hash: Sha1::digest(b"nope").into(),
            file_size: 4,
            ..Default::default()
        });
        manifest.files.push(FileManifest {
            filename: "bad_hash.bin".into(),
            sha_hash: Sha1::digest(b"expected!").into(),
            file_size: 9,
            ..Default::default()
        });
        manifest.files.push(FileManifest {
            filename: "bad_size.bin".into(),
            sha_hash: Sha1::digest(b"longer_expected").into(),
            file_size: 15,
            ..Default::default()
        });

        for mode in [DiskMode::Ssd, DiskMode::Hdd] {
            let progress = Arc::new(VerifyProgress::default());
            let rep =
                verify_manifest_files_with_mode(&dir, &manifest, Some(Arc::clone(&progress)), mode)
                    .unwrap();
            assert!(!rep.is_valid());
            assert_eq!(rep.total_files, 4);
            assert_eq!(rep.ok_files, 1);
            assert_eq!(rep.missing_files, vec!["missing.bin"]);
            let mut corrupted = rep.corrupted_files.clone();
            corrupted.sort();
            assert_eq!(corrupted, vec!["bad_hash.bin", "bad_size.bin"]);
            assert_eq!(rep.bytes_verified, ok_bytes.len() as u64);
            assert_eq!(progress.files_done.load(Ordering::Relaxed), 4);
            assert_eq!(
                progress.bytes_hashed.load(Ordering::Relaxed),
                ok_bytes.len() as u64 + 9
            );
        }
    }
}

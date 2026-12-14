pub mod engine;
pub mod error;
pub mod fs_ops;
pub mod planner;
pub mod verify;
pub mod writer;

pub use engine::{DownloadConfig, DownloadStats, StatsSnapshot, execute_install_plan};
pub use error::{DownloaderError, Result};
pub use fs_ops::{check_free_space, clear_readonly, move_directory, uninstall_manifest_files};
pub use planner::{InstallPlan, PlanOptions, PlanSummary, build_install_plan};
pub use verify::{
    FileVerifyEntry, FileVerifyStatus, VerifyProgress, VerifyReport, verify_manifest_files,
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
}

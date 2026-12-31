use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use era_manifest::{Chunk, ChunkInfo, ChunkPart, FILE_FLAG_EXECUTABLE, FileManifest, Manifest};
use sha1::{Digest, Sha1};
use tempfile::TempDir;

fn era_bin() -> &'static str {
    env!("CARGO_BIN_EXE_era")
}

async fn start_blob_server(blobs: HashMap<String, Vec<u8>>) -> String {
    let state = Arc::new(blobs);
    let app = Router::new()
        .route(
            "/{*rest}",
            get(
                |AxumPath(rest): AxumPath<String>,
                 State(st): State<Arc<HashMap<String, Vec<u8>>>>| async move {
                    match st.get(&rest) {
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

fn make_manifest_and_blobs(
    app_name: &str,
    version: &str,
    launch_exe: &str,
    files: &[(&str, Vec<u8>, bool)],
) -> (Vec<u8>, HashMap<String, Vec<u8>>) {
    let mut m = Manifest::default();
    m.meta.app_name = app_name.into();
    m.meta.build_version = version.into();
    m.meta.feature_level = 18;
    m.meta.launch_exe = launch_exe.into();

    let mut blobs = HashMap::new();
    for (name, content, exec) in files {
        let mut fm = FileManifest {
            filename: (*name).to_string(),
            sha_hash: Sha1::digest(content).into(),
            flags: if *exec { FILE_FLAG_EXECUTABLE } else { 0 },
            file_size: content.len() as u64,
            ..Default::default()
        };
        if !content.is_empty() {
            let chunk = Chunk::from_data(content.clone(), false).unwrap();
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
            fm.chunk_parts.push(ChunkPart {
                guid: chunk.header.guid,
                offset: 0,
                size: content.len() as u32,
                file_offset: 0,
            });
            blobs.insert(ci.cdn_path(18), wire);
            m.chunks.push(ci);
        }
        m.files.push(fm);
    }

    (m.to_bytes(true).unwrap(), blobs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_full_lifecycle_install_verify_launch_move_repair_uninstall() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("era_data");
    let games_dir = tmp.path().join("games");
    let moved_dir = tmp.path().join("games_moved");

    let (manifest_bytes, blobs) = make_manifest_and_blobs(
        "DemoApp",
        "1.0.0",
        "bin/demo.sh",
        &[
            ("bin/demo.sh", b"#!/bin/sh\necho hello\n".to_vec(), true),
            ("assets/level1.pak", vec![0xAB; 128 * 1024], false),
        ],
    );
    let manifest_file = tmp.path().join("demo.manifest");
    std::fs::write(&manifest_file, &manifest_bytes).unwrap();

    let cdn_url = start_blob_server(blobs).await;

    // 1. Install using local manifest + mock HTTP chunk CDN
    let out = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "-y",
            "install",
            "DemoApp",
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--base-url",
            &cdn_url,
            "--base-path",
            games_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. list-installed --json
    let out = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "list-installed",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let installed_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(installed_json.as_array().unwrap().len(), 1);
    assert_eq!(installed_json[0]["app_name"], "DemoApp");

    // 3. verify --json
    let out = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "verify",
            "DemoApp",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["ok_files"], 2);

    // 4. launch --offline --dry-run --json (and check --no-wine)
    let out = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "launch",
            "DemoApp",
            "--offline",
            "--no-wine",
            "--dry-run",
            "--",
            "-windowed",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "launch dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let launch_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(launch_json["app_name"], "DemoApp");
    assert_eq!(launch_json["user_args"][0], "-windowed");

    // 5. Security check: --override-exe with path traversal MUST be rejected!
    let bad_launch = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "launch",
            "DemoApp",
            "--offline",
            "--override-exe",
            "../../etc/passwd",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!bad_launch.status.success());

    // 6. Move game to a new base path
    let out = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "move",
            "DemoApp",
            moved_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(moved_dir.join("DemoApp/assets/level1.pak").exists());

    // 7. Corrupt file -> verify fails -> repair fixes it!
    std::fs::write(moved_dir.join("DemoApp/assets/level1.pak"), b"broken").unwrap();
    let bad_verify = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "verify",
            "DemoApp",
        ])
        .output()
        .unwrap();
    assert!(!bad_verify.status.success());

    let repair = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "-y",
            "install",
            "DemoApp",
            "--repair",
            "--disk-mode",
            "hdd",
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--base-url",
            &cdn_url,
        ])
        .output()
        .unwrap();
    assert!(
        repair.status.success(),
        "repair failed: {}",
        String::from_utf8_lossy(&repair.stderr)
    );

    let ok_verify = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "verify",
            "--disk-mode",
            "hdd",
            "DemoApp",
        ])
        .output()
        .unwrap();
    assert!(ok_verify.status.success());

    // 8. Uninstall cleans up all files and DB entry
    let uninst = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "-y",
            "uninstall",
            "DemoApp",
        ])
        .output()
        .unwrap();
    assert!(uninst.status.success());
    assert!(!moved_dir.join("DemoApp/assets/level1.pak").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_rejects_malicious_path_traversal_manifest() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("era_data");
    let games_dir = tmp.path().join("games");

    let (bad_manifest, blobs) = make_manifest_and_blobs(
        "EvilApp",
        "1.0",
        "game.exe",
        &[("../pwned.txt", b"should never be written".to_vec(), false)],
    );
    let manifest_file = tmp.path().join("evil.manifest");
    std::fs::write(&manifest_file, &bad_manifest).unwrap();
    let cdn_url = start_blob_server(blobs).await;

    let out = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "-y",
            "install",
            "EvilApp",
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--base-url",
            &cdn_url,
            "--base-path",
            games_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "path traversal manifest MUST be rejected!"
    );
    assert!(!games_dir.join("pwned.txt").exists());
    assert!(!tmp.path().join("pwned.txt").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_cleanup_preserves_active_and_removes_stale_files() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("era_data");
    let games_dir = tmp.path().join("games");

    let (manifest_bytes, blobs) = make_manifest_and_blobs(
        "CleanDemo",
        "1.0",
        "run.sh",
        &[("run.sh", b"#!/bin/sh\n".to_vec(), true)],
    );
    let manifest_file = tmp.path().join("clean_demo.manifest");
    std::fs::write(&manifest_file, &manifest_bytes).unwrap();
    let cdn_url = start_blob_server(blobs).await;

    // Install game so CleanDemo has an active manifest in data_dir/manifests/
    let inst = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "-y",
            "install",
            "CleanDemo",
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--base-url",
            &cdn_url,
            "--base-path",
            games_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(inst.status.success());

    // Create stale manifest, leftover tmp file, an orphaned resume record (matching CleanDemo's
    // installed build_id), an in-progress update resume record (for CleanDemo's next build),
    // and an active in-progress resume record (for uninstalled PendingGame).
    let installed_build_id = Manifest::parse(&manifest_bytes)
        .unwrap()
        .meta
        .effective_build_id();
    let stale_manifest = data_dir.join("manifests/OldGame_Windows_0.9.manifest");
    std::fs::write(&stale_manifest, b"stale_manifest_bytes").unwrap();
    let tmp_ovt = data_dir.join("tmp/leftover.ovt");
    std::fs::write(&tmp_ovt, b"old_token").unwrap();

    let mut db = era_store::StateDb::open(&data_dir.join("state.db")).unwrap();
    db.record_resumed_chunks("CleanDemo", &installed_build_id, &["chunk-stale".into()])
        .unwrap();
    db.record_resumed_chunks("CleanDemo", "next-build-v2", &["chunk-update".into()])
        .unwrap();
    db.record_resumed_chunks("PendingGame", "b2", &["chunk-active".into()])
        .unwrap();
    drop(db);

    // 1. Dry-run reports items without deleting anything.
    let dry = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "cleanup",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["tmp_files_removed"], 1);
    assert_eq!(dry_json["stale_manifests_removed"], 1);
    assert_eq!(dry_json["resume_entries_removed"], 1);
    assert!(stale_manifest.exists());
    assert!(tmp_ovt.exists());

    // 2. Cleanup with --keep-manifests preserves stale manifest, deletes tmp & orphan resume only.
    let keep = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "cleanup",
            "--keep-manifests",
        ])
        .output()
        .unwrap();
    assert!(keep.status.success());
    let keep_json: serde_json::Value = serde_json::from_slice(&keep.stdout).unwrap();
    assert_eq!(keep_json["tmp_files_removed"], 1);
    assert_eq!(keep_json["stale_manifests_removed"], 0);
    assert_eq!(keep_json["resume_entries_removed"], 1);
    assert!(!tmp_ovt.exists());
    assert!(stale_manifest.exists());

    // Active resume records for PendingGame AND CleanDemo's in-progress update MUST still be intact!
    let db = era_store::StateDb::open(&data_dir.join("state.db")).unwrap();
    assert_eq!(
        db.load_resumed_chunks("PendingGame", "b2").unwrap().len(),
        1
    );
    assert_eq!(
        db.load_resumed_chunks("CleanDemo", "next-build-v2")
            .unwrap()
            .len(),
        1
    );
    assert!(
        db.load_resumed_chunks("CleanDemo", &installed_build_id)
            .unwrap()
            .is_empty()
    );
    drop(db);

    // 3. Full cleanup with --clear-resume deletes stale manifest + remaining resume records,
    //    while preserving CleanDemo's active manifest so `era verify` still succeeds!
    let full = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "cleanup",
            "--clear-resume",
        ])
        .output()
        .unwrap();
    assert!(full.status.success());
    let full_json: serde_json::Value = serde_json::from_slice(&full.stdout).unwrap();
    assert_eq!(full_json["stale_manifests_removed"], 1);
    assert_eq!(full_json["resume_entries_removed"], 2);
    assert!(!stale_manifest.exists());

    let db = era_store::StateDb::open(&data_dir.join("state.db")).unwrap();
    assert!(
        db.load_resumed_chunks("PendingGame", "b2")
            .unwrap()
            .is_empty()
    );
    assert!(
        db.load_resumed_chunks("CleanDemo", "next-build-v2")
            .unwrap()
            .is_empty()
    );
    drop(db);

    // Verify CleanDemo still verifies cleanly after cleanup!
    let ver = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "verify",
            "CleanDemo",
        ])
        .output()
        .unwrap();
    assert!(ver.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_dry_run_is_non_mutating_and_verify_json_sets_exit_and_db() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("era_data");
    let games_dir = tmp.path().join("games");

    let (manifest_bytes, blobs) = make_manifest_and_blobs(
        "AuditApp",
        "1.0.0",
        "game.bin",
        &[("game.bin", b"audit_payload_12345".to_vec(), false)],
    );
    let manifest_file = tmp.path().join("audit.manifest");
    std::fs::write(&manifest_file, &manifest_bytes).unwrap();
    let cdn_url = start_blob_server(blobs).await;

    // 1. --dry-run --json must emit structured JSON and NOT write any manifest to manifests/
    let dry = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "install",
            "AuditApp",
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--base-url",
            &cdn_url,
            "--base-path",
            games_dir.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["app_name"], "AuditApp");
    assert_eq!(dry_json["files_added"], 1);
    let manifest_entries: Vec<_> = std::fs::read_dir(data_dir.join("manifests"))
        .unwrap()
        .collect();
    assert!(
        manifest_entries.is_empty(),
        "dry-run must not leave manifest files behind"
    );

    // 2. Real install
    let inst = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "-y",
            "install",
            "AuditApp",
            "--manifest",
            manifest_file.to_str().unwrap(),
            "--base-url",
            &cdn_url,
            "--base-path",
            games_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(inst.status.success());

    // 3. Corrupt file and run `era --json verify AuditApp`: must return non-zero AND mark needs_verification=true
    std::fs::write(games_dir.join("AuditApp/game.bin"), b"corrupted!!").unwrap();
    let ver_fail = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "verify",
            "AuditApp",
        ])
        .output()
        .unwrap();
    assert!(
        !ver_fail.status.success(),
        "verify --json must exit non-zero on corruption"
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_fail.stdout).unwrap();
    assert_eq!(ver_json["valid"], false);
    assert_eq!(ver_json["corrupted_files"].as_array().unwrap().len(), 1);

    let db = era_store::StateDb::open(&data_dir.join("state.db")).unwrap();
    let ig = db.get_installed_game("AuditApp").unwrap().unwrap();
    assert!(ig.needs_verification);
    drop(db);

    // 4. `era info <manifest_file> --json` and `era info AuditApp --offline --json` report sizes
    let info_file = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "info",
            manifest_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(info_file.status.success());
    let info_file_json: serde_json::Value = serde_json::from_slice(&info_file.stdout).unwrap();
    assert_eq!(info_file_json["install_size"], 19);
    assert!(info_file_json["download_size"].as_u64().unwrap() > 0);

    let info_app = Command::new(era_bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
            "info",
            "AuditApp",
            "--offline",
        ])
        .output()
        .unwrap();
    assert!(info_app.status.success());
    let info_app_json: serde_json::Value = serde_json::from_slice(&info_app.stdout).unwrap();
    assert_eq!(info_app_json["manifest"]["install_size"], 19);
    assert!(info_app_json["manifest"]["download_size"].as_u64().unwrap() > 0);
}

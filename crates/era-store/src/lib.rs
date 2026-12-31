pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod lock;
pub mod paths;

use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

pub use auth::AuthStore;
pub use config::{DiskModeConfig, EraConfig, GameConfig, GeneralConfig, LaunchConfig};
pub use db::{InstalledGame, LibraryGame, SCHEMA_VERSION, StateDb};
pub use error::{Result, StoreError};
pub use lock::OpsLock;
pub use paths::EraPaths;

/// Atomically stores a raw manifest blob under `<manifests_dir>/<key>.manifest`.
pub fn save_manifest_blob(paths: &EraPaths, key: &str, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(&paths.manifests_dir)?;
    let filename = format!("{key}.manifest");
    let target = paths.manifests_dir.join(&filename);
    let mut tmp = NamedTempFile::new_in(&paths.manifests_dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(target)
}

/// Loads a stored manifest blob by relative filename or full path.
pub fn load_manifest_blob(paths: &EraPaths, manifest_file: &str) -> Result<Option<Vec<u8>>> {
    let p = Path::new(manifest_file);
    let target = if p.is_absolute() {
        p.to_path_buf()
    } else {
        paths.manifests_dir.join(manifest_file)
    };
    match std::fs::read(&target) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use era_api::{AuthSession, SecretString};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn auth_store_atomic_and_permissions() {
        let dir = TempDir::new().unwrap();
        let paths = EraPaths::resolve(Some(dir.path())).unwrap();
        paths.ensure_dirs().unwrap();
        let store = AuthStore::new(&paths);

        assert!(store.load().unwrap().is_none());

        let sess = AuthSession {
            access_token: SecretString::new("tok_a"),
            expires_at: Utc::now() + chrono::Duration::hours(2),
            refresh_token: SecretString::new("tok_r"),
            refresh_expires_at: None,
            account_id: "u123".into(),
            display_name: "Alice".into(),
            client_id: "cid".into(),
            token_type: "bearer".into(),
        };
        store.save(&sess).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&paths.auth_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.account_id, "u123");
        assert_eq!(loaded.access_token.expose(), "tok_a");

        store.delete().unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn state_db_crud_resume_and_fuzzy_resolve() {
        let dir = TempDir::new().unwrap();
        let paths = EraPaths::resolve(Some(dir.path())).unwrap();
        paths.ensure_dirs().unwrap();
        let mut db = StateDb::open(&paths.db_file).unwrap();

        let game = LibraryGame {
            app_name: "Anemone".into(),
            title: "World of Goo".into(),
            namespace: "ns".into(),
            catalog_item_id: "cat1".into(),
            is_dlc: false,
            platform: "Windows".into(),
            build_version: "1.0".into(),
            folder_name: "WorldOfGoo".into(),
            can_run_offline: true,
            requires_ot: false,
            cloud_save_folder: None,
            cloud_save_folder_mac: None,
            cloud_include: vec![],
            cloud_exclude: vec![],
            additional_cmd: None,
            third_party_store: None,
            main_game_item_id: None,
            base_urls: vec!["https://cdn.example".into()],
            updated_at: Utc::now(),
        };
        db.upsert_library_games(&[game]).unwrap();

        let mut aliases = std::collections::BTreeMap::new();
        aliases.insert("wog".into(), "Anemone".into());
        assert_eq!(db.resolve_app_name("wog", &aliases).unwrap(), "Anemone");
        assert_eq!(
            db.resolve_app_name("world of goo", &aliases).unwrap(),
            "Anemone"
        );
        assert_eq!(db.resolve_app_name("Goo", &aliases).unwrap(), "Anemone");

        // Chunk resume journal
        db.record_resumed_chunks("Anemone", "b1", &["g1".into(), "g2".into()])
            .unwrap();
        let resumed = db.load_resumed_chunks("Anemone", "b1").unwrap();
        assert!(resumed.contains("g1"));
        assert!(resumed.contains("g2"));
        db.clear_resume("Anemone").unwrap();
        assert!(db.load_resumed_chunks("Anemone", "b1").unwrap().is_empty());
    }

    #[test]
    fn state_db_schema_version_migration_and_future_version_guard() {
        let dir = TempDir::new().unwrap();
        let paths = EraPaths::resolve(Some(dir.path())).unwrap();
        paths.ensure_dirs().unwrap();

        {
            let db = StateDb::open(&paths.db_file).unwrap();
            assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        }

        // Re-opening at the same schema version must be a clean no-op.
        {
            let db = StateDb::open(&paths.db_file).unwrap();
            assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        }

        // Simulate a newer database written by a future version of `era`.
        {
            let raw = rusqlite::Connection::open(&paths.db_file).unwrap();
            raw.execute_batch("PRAGMA user_version = 999;").unwrap();
        }

        let err = match StateDb::open(&paths.db_file) {
            Ok(_) => panic!("expected UnsupportedSchemaVersion error"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            StoreError::UnsupportedSchemaVersion {
                found: 999,
                supported: SCHEMA_VERSION,
            }
        ));
    }

    #[test]
    fn ops_lock_prevents_concurrent_writers_and_releases_on_drop() {
        let dir = TempDir::new().unwrap();
        let paths = EraPaths::resolve(Some(dir.path())).unwrap();
        paths.ensure_dirs().unwrap();

        let lock1 = OpsLock::try_acquire(&paths).unwrap();
        let err = match OpsLock::try_acquire(&paths) {
            Ok(_) => panic!("second concurrent OpsLock must fail"),
            Err(e) => e,
        };
        assert!(matches!(err, StoreError::OperationInProgress(_)));

        drop(lock1);

        // Re-acquiring after drop must succeed cleanly.
        let _lock2 = OpsLock::try_acquire(&paths).unwrap();
    }

    #[test]
    fn config_disk_mode_defaults_to_ssd_and_roundtrips_hdd() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.toml");

        // Legacy config without `disk_mode` must default cleanly to `Ssd`.
        std::fs::write(&cfg_path, "[general]\nmax_concurrency = 8\n").unwrap();
        let loaded = EraConfig::load(&cfg_path).unwrap();
        assert_eq!(loaded.general.max_concurrency, 8);
        assert_eq!(loaded.general.disk_mode, DiskModeConfig::Ssd);

        // Explicit `hdd` mode saves and reloads cleanly.
        let mut updated = loaded;
        updated.general.disk_mode = DiskModeConfig::Hdd;
        updated.save(&cfg_path).unwrap();
        let reloaded = EraConfig::load(&cfg_path).unwrap();
        assert_eq!(reloaded.general.disk_mode, DiskModeConfig::Hdd);
    }

    #[test]
    fn orphan_resume_cleanup_preserves_in_progress_update_and_fresh_install() {
        let dir = TempDir::new().unwrap();
        let paths = EraPaths::resolve(Some(dir.path())).unwrap();
        paths.ensure_dirs().unwrap();
        let mut db = StateDb::open(&paths.db_file).unwrap();

        // AppA already installed at build_v1, with a leftover resume row for build_v1
        // AND an active interrupted update targeting build_v2.
        db.record_resumed_chunks("AppA", "build_v1", &["old_chunk".into()])
            .unwrap();
        db.record_resumed_chunks("AppA", "build_v2", &["update_chunk".into()])
            .unwrap();
        // AppB is an uninstalled fresh download in progress.
        db.record_resumed_chunks("AppB", "build_1", &["fresh_chunk".into()])
            .unwrap();

        let installed_builds = vec![("AppA".to_string(), "build_v1".to_string())];
        assert_eq!(db.count_orphan_resume(&installed_builds).unwrap(), 1);
        assert_eq!(db.clear_orphan_resume(&installed_builds).unwrap(), 1);

        // Old completed build_v1 record removed; build_v2 update and AppB fresh install intact!
        assert!(
            db.load_resumed_chunks("AppA", "build_v1")
                .unwrap()
                .is_empty()
        );
        assert!(
            db.load_resumed_chunks("AppA", "build_v2")
                .unwrap()
                .contains("update_chunk")
        );
        assert!(
            db.load_resumed_chunks("AppB", "build_1")
                .unwrap()
                .contains("fresh_chunk")
        );
    }
}

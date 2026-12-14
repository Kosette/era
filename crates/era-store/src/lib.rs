pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod paths;

use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

pub use auth::AuthStore;
pub use config::{EraConfig, GameConfig, GeneralConfig, LaunchConfig};
pub use db::{InstalledGame, LibraryGame, StateDb};
pub use error::{Result, StoreError};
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
}

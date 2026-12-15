use std::path::{Path, PathBuf};

use crate::error::{Result, StoreError};

/// Resolved filesystem layout for `era`.
#[derive(Debug, Clone)]
pub struct EraPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub manifests_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub config_file: PathBuf,
    pub db_file: PathBuf,
    pub auth_file: PathBuf,
    pub auth_lock_file: PathBuf,
    pub ops_lock_file: PathBuf,
}

impl EraPaths {
    /// Resolves paths using an optional explicit root override (`--data-dir` / `ERA_DATA_DIR`),
    /// falling back to standard XDG / OS directories (`~/.config/era`, `~/.local/share/era`).
    pub fn resolve(override_root: Option<&Path>) -> Result<Self> {
        let (config_dir, data_dir) = if let Some(root) = override_root {
            (root.to_path_buf(), root.to_path_buf())
        } else {
            let cfg = dirs::config_dir().ok_or(StoreError::NoHomeDir)?.join("era");
            let data = dirs::data_local_dir()
                .ok_or(StoreError::NoHomeDir)?
                .join("era");
            (cfg, data)
        };

        let manifests_dir = data_dir.join("manifests");
        let tmp_dir = data_dir.join("tmp");
        let config_file = config_dir.join("config.toml");
        let db_file = data_dir.join("state.db");
        let auth_file = data_dir.join("auth.json");
        let auth_lock_file = data_dir.join("auth.lock");
        let ops_lock_file = data_dir.join("ops.lock");

        Ok(Self {
            config_dir,
            data_dir,
            manifests_dir,
            tmp_dir,
            config_file,
            db_file,
            auth_file,
            auth_lock_file,
            ops_lock_file,
        })
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.manifests_dir,
            &self.tmp_dir,
        ] {
            std::fs::create_dir_all(dir)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.data_dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(&self.tmp_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn default_install_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Games")
            .join("era")
    }
}

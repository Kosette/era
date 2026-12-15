use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::error::Result;
use crate::paths::EraPaths;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EraConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub launch_defaults: LaunchConfig,
    #[serde(default)]
    pub games: BTreeMap<String, GameConfig>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskModeConfig {
    #[default]
    Ssd,
    Hdd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_install_dir")]
    pub install_dir: PathBuf,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    #[serde(default = "default_max_open_files")]
    pub max_open_files: usize,
    #[serde(default = "default_api_timeout")]
    pub api_timeout_secs: u64,
    #[serde(default = "default_dl_timeout")]
    pub dl_timeout_secs: u64,
    #[serde(default)]
    pub disable_https: bool,
    #[serde(default)]
    pub disk_mode: DiskModeConfig,
    #[serde(default)]
    pub preferred_cdn: Option<String>,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default = "default_platform")]
    pub default_platform: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            install_dir: default_install_dir(),
            max_concurrency: default_max_concurrency(),
            max_open_files: default_max_open_files(),
            api_timeout_secs: default_api_timeout(),
            dl_timeout_secs: default_dl_timeout(),
            disable_https: false,
            disk_mode: DiskModeConfig::Ssd,
            preferred_cdn: None,
            locale: default_locale(),
            default_platform: default_platform(),
        }
    }
}

fn default_install_dir() -> PathBuf {
    EraPaths::default_install_dir()
}

fn default_max_concurrency() -> usize {
    16
}

fn default_max_open_files() -> usize {
    64
}

fn default_api_timeout() -> u64 {
    15
}

fn default_dl_timeout() -> u64 {
    30
}

fn default_locale() -> String {
    "en-US".to_string()
}

fn default_platform() -> String {
    if cfg!(target_os = "macos") {
        "Mac".to_string()
    } else {
        "Windows".to_string()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LaunchConfig {
    #[serde(default)]
    pub wrapper: Option<String>,
    #[serde(default)]
    pub wine_bin: Option<String>,
    #[serde(default)]
    pub wine_prefix: Option<PathBuf>,
    #[serde(default)]
    pub no_wine: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GameConfig {
    #[serde(default)]
    pub offline: Option<bool>,
    #[serde(default)]
    pub skip_update_check: Option<bool>,
    #[serde(default)]
    pub start_params: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub wrapper: Option<String>,
    #[serde(default)]
    pub wine_bin: Option<String>,
    #[serde(default)]
    pub wine_prefix: Option<PathBuf>,
    #[serde(default)]
    pub no_wine: Option<bool>,
    #[serde(default)]
    pub override_exe: Option<String>,
    #[serde(default)]
    pub pre_launch_command: Option<String>,
    #[serde(default)]
    pub pre_launch_wait: Option<bool>,
    #[serde(default)]
    pub save_path: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl EraConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&raw)?)
    }

    /// Atomically writes `config.toml` via temp file + sync + rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(self)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(content.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn locale_parts(&self) -> (String, String) {
        let sep = if self.general.locale.contains('-') {
            '-'
        } else {
            '_'
        };
        if let Some((lc, cc)) = self.general.locale.split_once(sep)
            && !lc.is_empty()
            && !cc.is_empty()
        {
            return (lc.to_lowercase(), cc.to_uppercase());
        }
        ("en".to_string(), "US".to_string())
    }
}

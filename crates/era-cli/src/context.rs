use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use era_api::{AuthSession, EpicClient};
use era_store::{AuthStore, EraConfig, EraPaths, LibraryGame, StateDb};
use futures::stream::{self, StreamExt};
use tracing::{debug, info};

pub struct AppContext {
    pub paths: EraPaths,
    pub config: EraConfig,
    pub db: StateDb,
    pub api_timeout: Duration,
    pub auto_yes: bool,
    pub json_output: bool,
}

impl AppContext {
    pub fn open(
        data_dir: Option<&Path>,
        api_timeout_override: Option<u64>,
        auto_yes: bool,
        json_output: bool,
    ) -> Result<Self> {
        let paths = EraPaths::resolve(data_dir)?;
        paths.ensure_dirs()?;
        let config = EraConfig::load(&paths.config_file)?;
        let db = StateDb::open(&paths.db_file)?;
        let api_timeout =
            Duration::from_secs(api_timeout_override.unwrap_or(config.general.api_timeout_secs));
        Ok(Self {
            paths,
            config,
            db,
            api_timeout,
            auto_yes,
            json_output,
        })
    }

    pub fn auth_store(&self) -> AuthStore<'_> {
        AuthStore::new(&self.paths)
    }

    pub fn new_client(&self) -> Result<EpicClient> {
        let (lc, cc) = self.config.locale_parts();
        Ok(EpicClient::new(self.api_timeout, lc, cc)?)
    }

    /// Loads saved session, verifies/refreshes tokens if needed, persists refreshed tokens atomically,
    /// and returns a ready authenticated `EpicClient`.
    pub async fn authenticated_client(&self) -> Result<(EpicClient, AuthSession)> {
        let store = self.auth_store();
        let saved = store
            .load()?
            .context("Not logged in. Run `era auth` first to authenticate with Epic Games.")?;
        let mut client = self.new_client()?;
        client.set_session(saved);
        let (session, updated) = client.ensure_valid_session().await?;
        if updated {
            debug!("Persisting refreshed OAuth2 session");
            store.save(&session)?;
        }
        Ok((client, session))
    }

    pub fn default_platform<'a>(&'a self, override_plat: Option<&'a str>) -> &'a str {
        override_plat.unwrap_or(&self.config.general.default_platform)
    }

    /// Fetches all owned game assets for `platform` and batch-fetches catalog metadata
    /// across namespaces concurrently, updating SQLite atomically.
    pub async fn refresh_library(
        &mut self,
        client: &EpicClient,
        platform: &str,
    ) -> Result<Vec<LibraryGame>> {
        info!(%platform, "Fetching game assets from Epic Games");
        let assets = client.get_game_assets(platform, "Live").await?;

        // Group unique catalog_item_ids by namespace for bulk API requests.
        let mut by_ns: HashMap<String, Vec<String>> = HashMap::new();
        for a in &assets {
            if a.namespace.is_empty() || a.catalog_item_id.is_empty() {
                continue;
            }
            let list = by_ns.entry(a.namespace.clone()).or_default();
            if !list.contains(&a.catalog_item_id) {
                list.push(a.catalog_item_id.clone());
            }
        }

        // Fetch catalog metadata concurrently across namespaces (up to 8 parallel requests).
        let ns_entries: Vec<(String, Vec<String>)> = by_ns.into_iter().collect();
        let catalog_results: Vec<_> = stream::iter(ns_entries.into_iter().map(|(ns, ids)| async move {
            match client.get_catalog_items_bulk(&ns, &ids).await {
                Ok(map) => Some((ns, map)),
                Err(e) => {
                    tracing::warn!(namespace = %ns, error = %e, "Failed to fetch catalog metadata");
                    None
                }
            }
        }))
        .buffer_unordered(8)
        .collect()
        .await;

        let mut catalog_by_id: HashMap<(String, String), era_api::CatalogItem> = HashMap::new();
        for entry in catalog_results.into_iter().flatten() {
            let (ns, map) = entry;
            for (id, item) in map {
                catalog_by_id.insert((ns.clone(), id), item);
            }
        }

        let now = Utc::now();
        let mut games = Vec::with_capacity(assets.len());
        for a in assets {
            if a.app_name.is_empty() {
                continue;
            }
            let item = catalog_by_id.get(&(a.namespace.clone(), a.catalog_item_id.clone()));
            let title = item
                .map(|i| i.title.clone())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| a.app_name.clone());
            let folder_name = item
                .and_then(|i| i.folder_name().map(String::from))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| a.app_name.clone());
            let main_game_item_id = item.and_then(|i| {
                i.main_game_item
                    .as_ref()
                    .and_then(|v| v.get("id"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });

            games.push(LibraryGame {
                app_name: a.app_name,
                title,
                namespace: a.namespace,
                catalog_item_id: a.catalog_item_id,
                is_dlc: item.map(|i| i.is_dlc()).unwrap_or(false),
                platform: platform.to_string(),
                build_version: a.build_version,
                folder_name,
                can_run_offline: item.map(|i| i.can_run_offline()).unwrap_or(true),
                requires_ot: item.map(|i| i.requires_ownership_token()).unwrap_or(false),
                cloud_save_folder: item.and_then(|i| i.attr("CloudSaveFolder").map(String::from)),
                cloud_save_folder_mac: item
                    .and_then(|i| i.attr("CloudSaveFolder_MAC").map(String::from)),
                cloud_include: item.map(|i| i.cloud_include_list()).unwrap_or_default(),
                cloud_exclude: item.map(|i| i.cloud_exclude_list()).unwrap_or_default(),
                additional_cmd: item.and_then(|i| i.additional_command_line().map(String::from)),
                third_party_store: item.and_then(|i| i.third_party_store().map(String::from)),
                main_game_item_id,
                base_urls: Vec::new(),
                updated_at: now,
            });
        }

        self.db.upsert_library_games(&games)?;
        Ok(games)
    }

    pub fn acquire_ops_lock(&self) -> Result<era_store::OpsLock> {
        Ok(era_store::OpsLock::try_acquire(&self.paths)?)
    }

    pub fn resolve_app(&self, query: &str) -> Result<String> {
        self.db
            .resolve_app_name(query, &self.config.aliases)
            .map_err(Into::into)
    }

    /// Resolves `query` to a [`LibraryGame`] for `platform`, refreshing the cached
    /// library from Epic at most once if the title or platform record is missing.
    pub async fn resolve_library_game(
        &mut self,
        client: &EpicClient,
        query: &str,
        platform: &str,
    ) -> Result<LibraryGame> {
        let mut refreshed = false;
        let app_name = match self.resolve_app(query) {
            Ok(name) => name,
            Err(_) => {
                self.refresh_library(client, platform).await?;
                refreshed = true;
                self.resolve_app(query)?
            }
        };

        if let Some(game) = self.db.get_library_game(&app_name, platform)? {
            return Ok(game);
        }

        if !refreshed {
            self.refresh_library(client, platform).await?;
        }

        self.db
            .get_library_game(&app_name, platform)?
            .with_context(|| format!("App '{app_name}' not found for platform '{platform}'"))
    }

    /// Fetches, parses, and decrypts the latest live manifest for `game` on `platform`.
    pub async fn fetch_decrypted_manifest(
        &self,
        client: &EpicClient,
        game: &LibraryGame,
        platform: &str,
        disable_https: bool,
    ) -> Result<(era_manifest::Manifest, era_api::ManifestDownloadInfo)> {
        let info = client
            .get_manifest_download_info(
                &game.namespace,
                &game.catalog_item_id,
                &game.app_name,
                platform,
                "Live",
            )
            .await?;
        let raw = client.download_manifest_bytes(&info, disable_https).await?;
        let mut manifest = era_manifest::Manifest::parse(&raw)?;
        manifest.decrypt(&info.secrets)?;
        Ok((manifest, info))
    }

    pub fn confirm(&self, prompt: &str) -> Result<bool> {
        if self.auto_yes {
            return Ok(true);
        }
        use std::io::Write;
        eprint!("{prompt} [y/N]: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn require_installed(db: &StateDb, app_name: &str) -> Result<era_store::InstalledGame> {
    match db.get_installed_game(app_name)? {
        Some(g) => Ok(g),
        None => bail!("Game '{app_name}' is not installed."),
    }
}

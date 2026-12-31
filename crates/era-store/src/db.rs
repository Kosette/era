//! ACID SQLite (WAL) local database for library metadata, installed games,
//! aliases, and chunk-level download resume journals.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{Result, StoreError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibraryGame {
    pub app_name: String,
    pub title: String,
    pub namespace: String,
    pub catalog_item_id: String,
    pub is_dlc: bool,
    pub platform: String,
    pub build_version: String,
    pub folder_name: String,
    pub can_run_offline: bool,
    pub requires_ot: bool,
    pub cloud_save_folder: Option<String>,
    pub cloud_save_folder_mac: Option<String>,
    pub cloud_include: Vec<String>,
    pub cloud_exclude: Vec<String>,
    pub additional_cmd: Option<String>,
    pub third_party_store: Option<String>,
    pub main_game_item_id: Option<String>,
    pub base_urls: Vec<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledGame {
    pub app_name: String,
    pub title: String,
    pub platform: String,
    pub version: String,
    pub install_path: PathBuf,
    pub executable: String,
    pub launch_params: String,
    pub install_size: u64,
    pub install_tags: Vec<String>,
    pub is_dlc: bool,
    pub can_run_offline: bool,
    pub requires_ot: bool,
    pub save_path: Option<PathBuf>,
    pub manifest_file: String,
    pub base_urls: Vec<String>,
    pub needs_verification: bool,
    pub installed_at: DateTime<Utc>,
}

/// Current SQLite schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 1;

pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            ",
        )?;

        Self::migrate(&mut conn)?;
        Ok(Self { conn })
    }

    /// Returns the database's current `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<i64> {
        let v: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        Ok(v)
    }

    fn migrate(conn: &mut Connection) -> Result<()> {
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current > SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: current,
                supported: SCHEMA_VERSION,
            });
        }
        if current == SCHEMA_VERSION {
            return Ok(());
        }

        let tx = conn.transaction()?;
        if current < 1 {
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS library_games (
                    app_name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    title TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    catalog_item_id TEXT NOT NULL,
                    is_dlc INTEGER NOT NULL DEFAULT 0,
                    build_version TEXT NOT NULL DEFAULT '',
                    folder_name TEXT NOT NULL DEFAULT '',
                    can_run_offline INTEGER NOT NULL DEFAULT 1,
                    requires_ot INTEGER NOT NULL DEFAULT 0,
                    cloud_save_folder TEXT,
                    cloud_save_folder_mac TEXT,
                    cloud_include_json TEXT NOT NULL DEFAULT '[]',
                    cloud_exclude_json TEXT NOT NULL DEFAULT '[]',
                    additional_cmd TEXT,
                    third_party_store TEXT,
                    main_game_item_id TEXT,
                    base_urls_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (app_name, platform)
                );

                CREATE TABLE IF NOT EXISTS installed_games (
                    app_name TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    version TEXT NOT NULL,
                    install_path TEXT NOT NULL,
                    executable TEXT NOT NULL,
                    launch_params TEXT NOT NULL DEFAULT '',
                    install_size INTEGER NOT NULL DEFAULT 0,
                    install_tags_json TEXT NOT NULL DEFAULT '[]',
                    is_dlc INTEGER NOT NULL DEFAULT 0,
                    can_run_offline INTEGER NOT NULL DEFAULT 1,
                    requires_ot INTEGER NOT NULL DEFAULT 0,
                    save_path TEXT,
                    manifest_file TEXT NOT NULL DEFAULT '',
                    base_urls_json TEXT NOT NULL DEFAULT '[]',
                    needs_verification INTEGER NOT NULL DEFAULT 0,
                    installed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS download_resume (
                    app_name TEXT NOT NULL,
                    build_id TEXT NOT NULL,
                    chunk_guid TEXT NOT NULL,
                    PRIMARY KEY (app_name, build_id, chunk_guid)
                );

                PRAGMA user_version = 1;
                ",
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_library_games(&mut self, games: &[LibraryGame]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO library_games (
                    app_name, platform, title, namespace, catalog_item_id, is_dlc,
                    build_version, folder_name, can_run_offline, requires_ot,
                    cloud_save_folder, cloud_save_folder_mac, cloud_include_json,
                    cloud_exclude_json, additional_cmd, third_party_store,
                    main_game_item_id, base_urls_json, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
                ON CONFLICT(app_name, platform) DO UPDATE SET
                    title = excluded.title,
                    namespace = excluded.namespace,
                    catalog_item_id = excluded.catalog_item_id,
                    is_dlc = excluded.is_dlc,
                    build_version = excluded.build_version,
                    folder_name = excluded.folder_name,
                    can_run_offline = excluded.can_run_offline,
                    requires_ot = excluded.requires_ot,
                    cloud_save_folder = excluded.cloud_save_folder,
                    cloud_save_folder_mac = excluded.cloud_save_folder_mac,
                    cloud_include_json = excluded.cloud_include_json,
                    cloud_exclude_json = excluded.cloud_exclude_json,
                    additional_cmd = excluded.additional_cmd,
                    third_party_store = excluded.third_party_store,
                    main_game_item_id = excluded.main_game_item_id,
                    base_urls_json = CASE
                        WHEN excluded.base_urls_json = '[]' THEN library_games.base_urls_json
                        ELSE excluded.base_urls_json
                    END,
                    updated_at = excluded.updated_at",
            )?;
            for g in games {
                stmt.execute(params![
                    g.app_name,
                    g.platform,
                    g.title,
                    g.namespace,
                    g.catalog_item_id,
                    i64::from(g.is_dlc),
                    g.build_version,
                    g.folder_name,
                    i64::from(g.can_run_offline),
                    i64::from(g.requires_ot),
                    g.cloud_save_folder,
                    g.cloud_save_folder_mac,
                    serde_json::to_string(&g.cloud_include)?,
                    serde_json::to_string(&g.cloud_exclude)?,
                    g.additional_cmd,
                    g.third_party_store,
                    g.main_game_item_id,
                    serde_json::to_string(&g.base_urls)?,
                    g.updated_at.to_rfc3339(),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_library_games(&self, platform: Option<&str>) -> Result<Vec<LibraryGame>> {
        let mut out = Vec::new();
        let sql = if platform.is_some() {
            "SELECT app_name, platform, title, namespace, catalog_item_id, is_dlc,
                    build_version, folder_name, can_run_offline, requires_ot,
                    cloud_save_folder, cloud_save_folder_mac, cloud_include_json,
                    cloud_exclude_json, additional_cmd, third_party_store,
                    main_game_item_id, base_urls_json, updated_at
             FROM library_games WHERE platform = ?1 ORDER BY LOWER(title) ASC"
        } else {
            "SELECT app_name, platform, title, namespace, catalog_item_id, is_dlc,
                    build_version, folder_name, can_run_offline, requires_ot,
                    cloud_save_folder, cloud_save_folder_mac, cloud_include_json,
                    cloud_exclude_json, additional_cmd, third_party_store,
                    main_game_item_id, base_urls_json, updated_at
             FROM library_games ORDER BY LOWER(title) ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = if let Some(p) = platform {
            stmt.query_map(params![p], row_to_library_game)?
        } else {
            stmt.query_map([], row_to_library_game)?
        };
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_library_game(&self, app_name: &str, platform: &str) -> Result<Option<LibraryGame>> {
        let mut stmt = self.conn.prepare(
            "SELECT app_name, platform, title, namespace, catalog_item_id, is_dlc,
                    build_version, folder_name, can_run_offline, requires_ot,
                    cloud_save_folder, cloud_save_folder_mac, cloud_include_json,
                    cloud_exclude_json, additional_cmd, third_party_store,
                    main_game_item_id, base_urls_json, updated_at
             FROM library_games WHERE LOWER(app_name) = LOWER(?1) AND platform = ?2",
        )?;
        Ok(stmt
            .query_row(params![app_name, platform], row_to_library_game)
            .optional()?)
    }

    pub fn upsert_installed_game(&self, g: &InstalledGame) -> Result<()> {
        self.conn.execute(
            "INSERT INTO installed_games (
                app_name, title, platform, version, install_path, executable,
                launch_params, install_size, install_tags_json, is_dlc,
                can_run_offline, requires_ot, save_path, manifest_file,
                base_urls_json, needs_verification, installed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
            ON CONFLICT(app_name) DO UPDATE SET
                title = excluded.title,
                platform = excluded.platform,
                version = excluded.version,
                install_path = excluded.install_path,
                executable = excluded.executable,
                launch_params = excluded.launch_params,
                install_size = excluded.install_size,
                install_tags_json = excluded.install_tags_json,
                is_dlc = excluded.is_dlc,
                can_run_offline = excluded.can_run_offline,
                requires_ot = excluded.requires_ot,
                save_path = COALESCE(excluded.save_path, installed_games.save_path),
                manifest_file = excluded.manifest_file,
                base_urls_json = excluded.base_urls_json,
                needs_verification = excluded.needs_verification,
                installed_at = excluded.installed_at",
            params![
                g.app_name,
                g.title,
                g.platform,
                g.version,
                g.install_path.to_string_lossy().as_ref(),
                g.executable,
                g.launch_params,
                g.install_size as i64,
                serde_json::to_string(&g.install_tags)?,
                i64::from(g.is_dlc),
                i64::from(g.can_run_offline),
                i64::from(g.requires_ot),
                g.save_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                g.manifest_file,
                serde_json::to_string(&g.base_urls)?,
                i64::from(g.needs_verification),
                g.installed_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_installed_games(&self, include_dlc: bool) -> Result<Vec<InstalledGame>> {
        let sql = if include_dlc {
            "SELECT app_name, title, platform, version, install_path, executable,
                    launch_params, install_size, install_tags_json, is_dlc,
                    can_run_offline, requires_ot, save_path, manifest_file,
                    base_urls_json, needs_verification, installed_at
             FROM installed_games ORDER BY LOWER(title) ASC"
        } else {
            "SELECT app_name, title, platform, version, install_path, executable,
                    launch_params, install_size, install_tags_json, is_dlc,
                    can_run_offline, requires_ot, save_path, manifest_file,
                    base_urls_json, needs_verification, installed_at
             FROM installed_games WHERE is_dlc = 0 ORDER BY LOWER(title) ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_installed_game)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_installed_game(&self, app_name: &str) -> Result<Option<InstalledGame>> {
        let mut stmt = self.conn.prepare(
            "SELECT app_name, title, platform, version, install_path, executable,
                    launch_params, install_size, install_tags_json, is_dlc,
                    can_run_offline, requires_ot, save_path, manifest_file,
                    base_urls_json, needs_verification, installed_at
             FROM installed_games WHERE LOWER(app_name) = LOWER(?1)",
        )?;
        Ok(stmt
            .query_row(params![app_name], row_to_installed_game)
            .optional()?)
    }

    pub fn remove_installed_game(&self, app_name: &str) -> Result<bool> {
        let rows = self.conn.execute(
            "DELETE FROM installed_games WHERE LOWER(app_name) = LOWER(?1)",
            params![app_name],
        )?;
        Ok(rows > 0)
    }

    pub fn update_install_path(&self, app_name: &str, new_path: &Path) -> Result<bool> {
        let rows = self.conn.execute(
            "UPDATE installed_games SET install_path = ?1 WHERE LOWER(app_name) = LOWER(?2)",
            params![new_path.to_string_lossy().as_ref(), app_name],
        )?;
        Ok(rows > 0)
    }

    pub fn set_save_path(&self, app_name: &str, save_path: &Path) -> Result<bool> {
        let rows = self.conn.execute(
            "UPDATE installed_games SET save_path = ?1 WHERE LOWER(app_name) = LOWER(?2)",
            params![save_path.to_string_lossy().as_ref(), app_name],
        )?;
        Ok(rows > 0)
    }

    pub fn set_needs_verification(&self, app_name: &str, needs: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE installed_games SET needs_verification = ?1 WHERE LOWER(app_name) = LOWER(?2)",
            params![i64::from(needs), app_name],
        )?;
        Ok(())
    }

    // --- Chunk-level download resume journal ---

    pub fn load_resumed_chunks(&self, app_name: &str, build_id: &str) -> Result<HashSet<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT chunk_guid FROM download_resume WHERE app_name = ?1 AND build_id = ?2",
        )?;
        let rows = stmt.query_map(params![app_name, build_id], |r| r.get::<_, String>(0))?;
        let mut set = HashSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    }

    pub fn record_resumed_chunks(
        &mut self,
        app_name: &str,
        build_id: &str,
        chunk_guids: &[String],
    ) -> Result<()> {
        if chunk_guids.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO download_resume (app_name, build_id, chunk_guid)
                 VALUES (?1, ?2, ?3)",
            )?;
            for g in chunk_guids {
                stmt.execute(params![app_name, build_id, g])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn clear_resume(&self, app_name: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM download_resume WHERE app_name = ?1",
            params![app_name],
        )?;
        Ok(())
    }

    /// Counts resume journal rows matching already-installed `(app_name, build_id)` pairs.
    /// In-progress fresh installs and interrupted updates targeting a newer `build_id` are preserved.
    pub fn count_orphan_resume(&self, installed_builds: &[(String, String)]) -> Result<usize> {
        let mut total = 0usize;
        let mut stmt = self.conn.prepare(
            "SELECT COUNT(*) FROM download_resume
             WHERE LOWER(app_name) = LOWER(?1) AND build_id = ?2",
        )?;
        for (app_name, build_id) in installed_builds {
            if build_id.is_empty() {
                continue;
            }
            let c: i64 = stmt.query_row(params![app_name, build_id], |r| r.get(0))?;
            total += c.max(0) as usize;
        }
        Ok(total)
    }

    /// Deletes stale resume journal rows matching already-installed `(app_name, build_id)` pairs,
    /// preserving in-progress fresh installs and interrupted updates targeting a newer `build_id`.
    pub fn clear_orphan_resume(&mut self, installed_builds: &[(String, String)]) -> Result<usize> {
        if installed_builds.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "DELETE FROM download_resume
                 WHERE LOWER(app_name) = LOWER(?1) AND build_id = ?2",
            )?;
            for (app_name, build_id) in installed_builds {
                if build_id.is_empty() {
                    continue;
                }
                total += stmt.execute(params![app_name, build_id])?;
            }
        }
        tx.commit()?;
        Ok(total)
    }

    /// Counts all resume journal rows across all apps.
    pub fn count_all_resume(&self) -> Result<usize> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM download_resume", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
    }

    /// Deletes all chunk-level resume journal rows across all apps.
    pub fn clear_all_resume(&self) -> Result<usize> {
        let rows = self.conn.execute("DELETE FROM download_resume", [])?;
        Ok(rows)
    }

    /// Truncates the WAL and reclaims free SQLite database pages.
    pub fn vacuum(&self) -> Result<()> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }

    /// Resolves a user query (exact app_name, configured alias, title, or unambiguous substring)
    /// to a canonical `app_name`.
    pub fn resolve_app_name(
        &self,
        query: &str,
        aliases: &std::collections::BTreeMap<String, String>,
    ) -> Result<String> {
        let q_trimmed = query.trim();
        let q_lower = q_trimmed.to_lowercase();

        // 1. User alias (case-insensitive)
        for (alias, target) in aliases {
            if alias.to_lowercase() == q_lower {
                return Ok(target.clone());
            }
        }

        // Gather all known (app_name, title) pairs from installed + library
        let mut candidates: Vec<(String, String)> = Vec::new();
        let mut seen = HashSet::new();
        for g in self.list_installed_games(true)? {
            if seen.insert(g.app_name.clone()) {
                candidates.push((g.app_name, g.title));
            }
        }
        for g in self.list_library_games(None)? {
            if seen.insert(g.app_name.clone()) {
                candidates.push((g.app_name, g.title));
            }
        }

        // 2. Exact app_name match
        if let Some((app, _)) = candidates
            .iter()
            .find(|(app, _)| app.eq_ignore_ascii_case(q_trimmed))
        {
            return Ok(app.clone());
        }

        // 3. Exact title match
        if let Some((app, _)) = candidates
            .iter()
            .find(|(_, title)| title.to_lowercase() == q_lower)
        {
            return Ok(app.clone());
        }

        // 4. Unambiguous substring match on title or app_name
        let matches: Vec<&(String, String)> = candidates
            .iter()
            .filter(|(app, title)| {
                title.to_lowercase().contains(&q_lower) || app.to_lowercase().contains(&q_lower)
            })
            .collect();

        match matches.len() {
            0 => Err(StoreError::GameNotFound {
                query: query.to_string(),
            }),
            1 => Ok(matches[0].0.clone()),
            _ => {
                let list = matches
                    .iter()
                    .take(8)
                    .map(|(app, title)| format!("{title} ({app})"))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(StoreError::AmbiguousGame {
                    query: query.to_string(),
                    matches: list,
                })
            }
        }
    }
}

fn row_to_library_game(row: &rusqlite::Row<'_>) -> rusqlite::Result<LibraryGame> {
    let inc_s: String = row.get(12)?;
    let exc_s: String = row.get(13)?;
    let urls_s: String = row.get(17)?;
    let updated_s: String = row.get(18)?;
    Ok(LibraryGame {
        app_name: row.get(0)?,
        platform: row.get(1)?,
        title: row.get(2)?,
        namespace: row.get(3)?,
        catalog_item_id: row.get(4)?,
        is_dlc: row.get::<_, i64>(5)? != 0,
        build_version: row.get(6)?,
        folder_name: row.get(7)?,
        can_run_offline: row.get::<_, i64>(8)? != 0,
        requires_ot: row.get::<_, i64>(9)? != 0,
        cloud_save_folder: row.get(10)?,
        cloud_save_folder_mac: row.get(11)?,
        cloud_include: serde_json::from_str(&inc_s).unwrap_or_default(),
        cloud_exclude: serde_json::from_str(&exc_s).unwrap_or_default(),
        additional_cmd: row.get(14)?,
        third_party_store: row.get(15)?,
        main_game_item_id: row.get(16)?,
        base_urls: serde_json::from_str(&urls_s).unwrap_or_default(),
        updated_at: DateTime::parse_from_rfc3339(&updated_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
    })
}

fn row_to_installed_game(row: &rusqlite::Row<'_>) -> rusqlite::Result<InstalledGame> {
    let tags_s: String = row.get(8)?;
    let save_s: Option<String> = row.get(12)?;
    let urls_s: String = row.get(14)?;
    let inst_s: String = row.get(16)?;
    Ok(InstalledGame {
        app_name: row.get(0)?,
        title: row.get(1)?,
        platform: row.get(2)?,
        version: row.get(3)?,
        install_path: PathBuf::from(row.get::<_, String>(4)?),
        executable: row.get(5)?,
        launch_params: row.get(6)?,
        install_size: row.get::<_, i64>(7)?.max(0) as u64,
        install_tags: serde_json::from_str(&tags_s).unwrap_or_default(),
        is_dlc: row.get::<_, i64>(9)? != 0,
        can_run_offline: row.get::<_, i64>(10)? != 0,
        requires_ot: row.get::<_, i64>(11)? != 0,
        save_path: save_s.map(PathBuf::from),
        manifest_file: row.get(13)?,
        base_urls: serde_json::from_str(&urls_s).unwrap_or_default(),
        needs_verification: row.get::<_, i64>(15)? != 0,
        installed_at: DateTime::parse_from_rfc3339(&inst_s)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
    })
}

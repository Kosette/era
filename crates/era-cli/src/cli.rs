use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

#[derive(Debug, Parser)]
#[command(
    name = "era",
    version,
    about = "Fast, lightweight, memory-safe Epic Games Store CLI client",
    propagate_version = true
)]
pub struct Cli {
    /// Override configuration and data directory (default: XDG config/data dirs)
    #[arg(long, global = true, env = "ERA_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Enable verbose debug logging
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,

    /// Auto-confirm interactive prompts
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,

    /// API HTTP request timeout in seconds
    #[arg(long, global = true)]
    pub api_timeout: Option<u64>,

    /// Output machine-readable JSON where supported
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate with Epic Games (OAuth2 login / logout)
    Auth(AuthArgs),

    /// Show current account, storage, and installed games status
    Status(StatusArgs),

    /// List owned games in your Epic Games library
    List(ListArgs),

    /// List locally installed games
    #[command(name = "list-installed")]
    ListInstalled(ListInstalledArgs),

    /// Show detailed metadata for a game or local manifest file
    Info(InfoArgs),

    /// List files and hashes inside a game's manifest
    #[command(name = "list-files")]
    ListFiles(ListFilesArgs),

    /// Install, download, update, or repair a game
    #[command(visible_aliases = ["download", "update"])]
    Install(InstallArgs),

    /// Verify and repair missing or corrupted game files
    Repair(RepairArgs),

    /// Verify integrity of a locally installed game
    Verify(VerifyArgs),

    /// Import an already-installed game directory into era
    Import(ImportArgs),

    /// Move an installed game to a new base directory
    Move(MoveArgs),

    /// Uninstall a game and remove its manifest files
    Uninstall(UninstallArgs),

    /// Launch an installed game (online or offline)
    Launch(LaunchArgs),

    /// List available Epic Cloud Saves
    #[command(name = "list-saves")]
    ListSaves(ListSavesArgs),

    /// Download cloud saves to a local backup directory
    #[command(name = "download-saves")]
    DownloadSaves(DownloadSavesArgs),

    /// Synchronize local save files with Epic Cloud Saves
    #[command(name = "sync-saves")]
    SyncSaves(SyncSavesArgs),

    /// Clean corrupted cloud save manifests and orphaned cloud chunks
    #[command(name = "clean-saves")]
    CleanSaves(CleanSavesArgs),

    /// Remove stale manifests, temporary files, and reclaim database space
    Cleanup(CleanupArgs),

    /// Manage game aliases in config.toml
    Alias(AliasArgs),

    /// Inspect or initialize era configuration
    Config(ConfigArgs),

    /// Generate shell auto-completion scripts
    Completions {
        /// Target shell (bash, zsh, fish, powershell, elvish)
        shell: Shell,
    },
}

#[derive(Debug, Args)]
pub struct AuthArgs {
    /// Authenticate directly with an OAuth authorization code
    #[arg(long)]
    pub code: Option<String>,

    /// Authenticate directly with an Epic exchange token
    #[arg(long)]
    pub token: Option<String>,

    /// Log out and delete stored credentials
    #[arg(long)]
    pub delete: bool,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Skip online token verification
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Target platform (Windows or Mac)
    #[arg(long)]
    pub platform: Option<String>,

    /// Force refresh of library metadata from Epic servers
    #[arg(long)]
    pub refresh: bool,

    /// Include DLCs in output
    #[arg(long)]
    pub dlcs: bool,

    /// Output CSV format
    #[arg(long)]
    pub csv: bool,
}

#[derive(Debug, Args)]
pub struct ListInstalledArgs {
    /// Check Epic servers for available updates
    #[arg(long)]
    pub check_updates: bool,

    /// Include installed DLCs
    #[arg(long)]
    pub dlcs: bool,

    /// Show installation directory paths
    #[arg(long)]
    pub show_dirs: bool,

    /// Output CSV format
    #[arg(long)]
    pub csv: bool,
}

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// App name, alias, title, or path to a local .manifest file
    pub target: String,

    /// Target platform (Windows or Mac)
    #[arg(long)]
    pub platform: Option<String>,

    /// Only show locally cached metadata
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Args)]
pub struct ListFilesArgs {
    /// App name, alias, or path to a local .manifest file
    pub target: String,

    /// Target platform (Windows or Mac)
    #[arg(long)]
    pub platform: Option<String>,

    /// Filter files by install tag
    #[arg(long)]
    pub install_tag: Option<String>,

    /// Output sha1sum-compatible hashlist (`<sha1> *<path>`)
    #[arg(long)]
    pub hashlist: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub enum CliDiskMode {
    /// Non-blocking concurrent writes optimized for NVMe/SATA SSDs (default)
    Ssd,
    /// Strictly sequential single-file disk writes optimized for mechanical HDDs
    Hdd,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// App name, alias, or title to install/update
    pub app: String,

    /// Base directory for game installations
    #[arg(long)]
    pub base_path: Option<PathBuf>,

    /// Override game subfolder name
    #[arg(long)]
    pub game_folder: Option<String>,

    /// Target platform (Windows or Mac)
    #[arg(long)]
    pub platform: Option<String>,

    /// Maximum concurrent chunk downloads
    #[arg(long)]
    pub max_concurrency: Option<usize>,

    /// Maximum open file handles in scatter-write pool
    #[arg(long)]
    pub max_open_files: Option<usize>,

    /// Disk I/O scheduling profile (ssd = concurrent fast path, hdd = sequential single-writer)
    #[arg(long, value_enum)]
    pub disk_mode: Option<CliDiskMode>,

    /// Override manifest with a local file path or HTTP URL
    #[arg(long)]
    pub manifest: Option<String>,

    /// Override old manifest (for testing delta patching)
    #[arg(long)]
    pub old_manifest: Option<String>,

    /// Override CDN base URL
    #[arg(long)]
    pub base_url: Option<String>,

    /// Preferred CDN hostname substring
    #[arg(long)]
    pub preferred_cdn: Option<String>,

    /// Download chunks over plaintext HTTP (e.g., for LanCache)
    #[arg(long)]
    pub no_https: bool,

    /// Force redownload all files (ignore existing files & resume data)
    #[arg(long)]
    pub force: bool,

    /// Disable local chunk reuse when updating
    #[arg(long)]
    pub disable_patching: bool,

    /// Disable Epic optimized delta manifest download
    #[arg(long)]
    pub disable_delta: bool,

    /// Only install files matching these install tags (repeatable)
    #[arg(long)]
    pub install_tag: Vec<String>,

    /// Only install files starting with these prefixes (repeatable)
    #[arg(long)]
    pub prefix: Vec<String>,

    /// Exclude files starting with these prefixes (repeatable)
    #[arg(long)]
    pub exclude: Vec<String>,

    /// Verify and redownload only missing/corrupted files
    #[arg(long)]
    pub repair: bool,

    /// Update to latest version while repairing
    #[arg(long)]
    pub repair_and_update: bool,

    /// Only proceed if the game is already installed
    #[arg(long)]
    pub update_only: bool,

    /// Skip available disk space check
    #[arg(long)]
    pub ignore_free_space: bool,

    /// Record savegame directory for sync-saves
    #[arg(long)]
    pub save_path: Option<PathBuf>,

    /// Analyze and print download plan without writing any files
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RepairArgs {
    /// App name, alias, or title to repair
    pub app: String,

    /// Also update the game to the latest version while repairing
    #[arg(long)]
    pub update: bool,

    /// Maximum concurrent chunk downloads
    #[arg(long)]
    pub max_concurrency: Option<usize>,

    /// Disk I/O scheduling profile (ssd = concurrent fast path, hdd = sequential single-writer)
    #[arg(long, value_enum)]
    pub disk_mode: Option<CliDiskMode>,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Installed app name, alias, or title
    pub app: String,

    /// Disk I/O scheduling profile (ssd = multi-core parallel verify, hdd = sequential single-threaded)
    #[arg(long, value_enum)]
    pub disk_mode: Option<CliDiskMode>,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// App name, alias, or title
    pub app: String,

    /// Existing local game installation directory
    pub install_dir: PathBuf,

    /// Target platform (Windows or Mac)
    #[arg(long)]
    pub platform: Option<String>,

    /// Skip full SHA-1 verification during import
    #[arg(long)]
    pub skip_verify: bool,

    /// Disk I/O scheduling profile for verification (ssd = parallel, hdd = sequential)
    #[arg(long, value_enum)]
    pub disk_mode: Option<CliDiskMode>,
}

#[derive(Debug, Args)]
pub struct MoveArgs {
    /// Installed app name, alias, or title
    pub app: String,

    /// New base directory to move the game folder into
    pub new_base_path: PathBuf,

    /// Only update the database without moving files on disk
    #[arg(long)]
    pub skip_move: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Installed app name, alias, or title
    pub app: String,

    /// Keep game files on disk and only remove from era database
    #[arg(long)]
    pub keep_files: bool,
}

#[derive(Debug, Args)]
pub struct LaunchArgs {
    /// Installed app name, alias, or title
    pub app: String,

    /// Launch without contacting Epic authentication servers
    #[arg(long)]
    pub offline: bool,

    /// Override Epic display username passed to game
    #[arg(long)]
    pub override_username: Option<String>,

    /// Override two-letter language code (e.g. en, zh, ja)
    #[arg(long)]
    pub language: Option<String>,

    /// Wrapper command (e.g., "gamemoderun" or "mangohud")
    #[arg(long)]
    pub wrapper: Option<String>,

    /// Wine/Proton executable binary (Linux/macOS)
    #[arg(long)]
    pub wine: Option<String>,

    /// WINEPREFIX path (Linux/macOS)
    #[arg(long)]
    pub wine_prefix: Option<PathBuf>,

    /// Do not invoke Wine even for Windows executables
    #[arg(long)]
    pub no_wine: bool,

    /// Override relative executable path inside the game folder
    #[arg(long)]
    pub override_exe: Option<String>,

    /// Print resolved launch command & environment without executing (also implied by --json)
    #[arg(long)]
    pub dry_run: bool,

    /// Extra arguments forwarded directly to the game executable
    #[arg(last = true)]
    pub extra_args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ListSavesArgs {
    /// Optional app name filter
    pub app: Option<String>,
}

#[derive(Debug, Args)]
pub struct DownloadSavesArgs {
    /// Optional app name filter (downloads all apps' saves if omitted)
    pub app: Option<String>,

    /// Output directory (defaults to <install_dir>/.saves)
    #[arg(long)]
    pub output_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SyncSavesArgs {
    /// Optional app name (syncs all installed cloud-save-enabled games if omitted)
    pub app: Option<String>,

    /// Only download newer cloud saves; never upload
    #[arg(long)]
    pub skip_upload: bool,

    /// Only upload newer local saves; never download
    #[arg(long)]
    pub skip_download: bool,

    /// Force upload even if cloud save is newer
    #[arg(long)]
    pub force_upload: bool,

    /// Force download even if local save is newer
    #[arg(long)]
    pub force_download: bool,

    /// Override local save directory (requires specifying a single app)
    #[arg(long)]
    pub save_path: Option<PathBuf>,

    /// Ignore Epic CloudIncludeList / CloudExcludeList filters
    #[arg(long)]
    pub disable_filters: bool,
}

#[derive(Debug, Args)]
pub struct CleanSavesArgs {
    /// Optional app name filter (checks all apps if omitted)
    pub app: Option<String>,

    /// Also delete incomplete saves that are only missing some chunks
    #[arg(long)]
    pub delete_incomplete: bool,

    /// Preview broken manifests and orphaned chunks without deleting anything
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct CleanupArgs {
    /// Keep old/unreferenced manifest files in manifests/
    #[arg(long)]
    pub keep_manifests: bool,

    /// Also clear in-progress chunk resume records for unfinished downloads
    #[arg(long)]
    pub clear_resume: bool,

    /// Preview files and records that would be cleaned without deleting anything
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct AliasArgs {
    #[command(subcommand)]
    pub action: AliasAction,
}

#[derive(Debug, Subcommand)]
pub enum AliasAction {
    /// Add or update an alias mapping
    Add {
        /// Target app name
        app: String,
        /// Short alias name
        alias: String,
    },
    /// Remove an existing alias
    Remove {
        /// Alias name to remove
        alias: String,
    },
    /// List configured aliases
    List,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Print paths used by era
    Path,
    /// Show current parsed config.toml
    Show,
    /// Write or normalize config.toml with current settings and defaults
    Init,
}

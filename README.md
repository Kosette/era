# era

A fast, lightweight, memory-safe CLI client for the Epic Games Store written in Rust.

## Features

- **Low-Memory Chunk Fan-Out Downloader & Storage-Aware I/O**: Indexes chunks with locality-aware scheduling (splitting distant repeated chunks to prevent Windows NTFS ValidDataLength zero-fill stalls, paired with a dedicated 16 MiB hot-chunk cache), preallocates target files via OS allocation APIs, and writes over a bounded open-file LRU pool (`~32–64 MiB` peak RAM). Supports SSD-optimized concurrent writes by default (`--disk-mode ssd`) and a sequential single-writer mode for mechanical HDDs (`--disk-mode hdd` or `disk_mode = "hdd"` in `config.toml`).
- **HTTP/2 Async Concurrency & CDN Failover**: Built on `tokio` + `reqwest` (`rustls`, HTTP/2) with jittered exponential backoff and automatic mirror failover on transport errors, 5xx responses, or hash mismatches.
- **Unified Atomic Staging, Delta Patching & Chunk-Level Resume**: Writes every file into an atomic `.era.tmp` staging file before committing (protecting existing files during overwrites and updates), coalesces and monotonically interleaves locally reused chunks with newly downloaded chunks (avoiding forward VDL zero-fills and double passes during updates), and journals completed chunks in SQLite WAL (`state.db`) for crash-safe resumption.
- **Cryptographic Integrity & Security Hardening**:
  - Supports binary (v12–v24, including v22+ AES-GCM encrypted chunks and v24 encrypted manifests) and legacy JSON manifests (including UTF-8 BOM).
  - Mandatory SHA-1 and rolling-hash verification on every chunk before writing to disk, with strict section-bounded binary parsing and bounded decompression limits.
  - Strict cross-platform path validation (blocking traversal, NTFS Alternate Data Streams, Windows reserved device names, illegal characters, and trailing dots/spaces) and symlink-containment enforcement across installations, verification, moves, uninstall, cleanup, launch, and cloud saves.
  - File-locked, `0600`-permissioned credential storage with `ZeroizeOnDrop` secret handling, plus a process-wide single-writer lock (`ops.lock`) to prevent concurrent mutating operations.
- **Storage-Aware Verification & Surgical Repair**: Multi-core SHA-1 file and symlink-target verification (`era verify`, `era import`, and pre-repair scan) powered by `rayon` in SSD mode or sorted single-threaded sequential reads in HDD mode (`--disk-mode hdd`), with targeted repair (`era repair`) that only re-downloads missing or corrupted files while preserving saved `--install-tag` selections.
- **Game Launching**: Online launch with one-time exchange codes and `.ovt` ownership tokens, offline mode, Wine/Proton prefix configuration (`no_wine` for native/Linux runners), custom wrappers, pre-launch commands, and non-destructive `--dry-run` / `--json` inspection.
- **Epic Cloud Saves**: List, back up, bidirectionally sync (filter-aware and timestamp-aware with `CloudIncludeList`/`CloudExcludeList`, bounded packaging, and two-phase chunk-before-manifest uploads), and clean broken manifests or orphaned cloud chunks.
- **Native Configuration & Maintenance**: Clean `config.toml` + versioned SQLite WAL state (`PRAGMA user_version`) under standard XDG/OS directories (or isolated via `--data-dir` / `ERA_DATA_DIR`), fuzzy game name/alias resolution, shell completions, and `era cleanup` storage maintenance.

## Quick Start

```bash
# Authenticate
era auth                           # Interactive OAuth2 login
era auth --code <AUTH_CODE>        # Non-interactive login
era auth --delete                  # Revoke session & remove local credentials
era status                         # Account, storage, and installation summary

# Library & Inspection
era list                           # List owned installable games
era list --refresh --dlcs          # Force refresh metadata including DLCs
era list-installed --check-updates # List installed games and check for updates
era info <app_or_manifest>         # Inspect metadata, download/install sizes & tags (supports --offline)
era list-files <app> --hashlist    # List manifest files or sha1sum-compatible hashes

# Install, Update, Verify & Manage
era install <app>                  # Fresh install or chunk-reusing delta update (default SSD mode)
era install <app> --disk-mode hdd  # Sequential single-writer mode for mechanical HDDs
era install <app> --dry-run        # Preview download & disk space plan (supports --json)
era install <app> --no-https       # Plaintext HTTP downloads (e.g. LanCache)
era verify <app> [--disk-mode hdd] # SHA-1 & symlink integrity verification (parallel SSD / sequential HDD)
era repair <app> [--disk-mode hdd] # Re-download only missing or corrupted files
era import <app> <dir>             # Register an existing local game installation (supports --disk-mode)
era move <app> <new_base_dir>      # Move an installation (supports cross-device copy)
era uninstall <app>                # Safely remove manifest-tracked files

# Launch
era launch <app>                   # Online launch
era launch <app> --offline         # Offline launch
era launch <app> --dry-run --json  # Inspect resolved command & environment
era launch <app> --wine wine --wine-prefix ~/.wine -- -windowed

# Cloud Saves
era list-saves [app]               # List cloud save snapshots
era download-saves [app]           # Download cloud save backups locally
era sync-saves [app]               # Bidirectional cloud save sync
era clean-saves [app] [--dry-run]  # Clean broken manifests & orphaned cloud chunks

# Maintenance & Utilities
era cleanup [--dry-run]            # Remove stale manifests, tmp files, and vacuum DB
era alias add <app> <alias>        # Manage short game aliases in config.toml
era config init | show | path      # Manage config.toml
era completions bash|zsh|fish      # Generate shell auto-completion scripts
```

## Configuration & Storage

By default, `era` uses standard OS/XDG paths:

- **Config**: `~/.config/era/config.toml` (Linux) / OS config directory
- **Data**: `~/.local/share/era/` (`state.db`, `auth.json`, `ops.lock`, `manifests/`, `tmp/`)

Pass `--data-dir <PATH>` or set `ERA_DATA_DIR` to keep all configuration and state in a self-contained directory.

## Building from Source

Requires Rust (edition 2024):

```bash
cargo build --release
cargo test --workspace
```

The compiled binary is written to `target/release/era` (or `target/release/era.exe` on Windows).

## Workspace Layout

| Crate | Responsibility |
| :--- | :--- |
| `era-manifest` | Binary (v12–v24, AES-GCM v22+ chunks / v24 manifests) & JSON manifest parser/serializer, chunk verifier, Epic rolling hash, delta merger, cross-platform path/symlink validator |
| `era-api` | Async HTTP/2 client for Epic OAuth2, Assets v2, Bulk Catalog, Ownership Tokens, and Cloud Saves |
| `era-store` | Versioned SQLite WAL state DB, chunk resume journal, TOML config, `0600` auth store, single-writer `OpsLock`, fuzzy game resolver |
| `era-downloader` | Chunk-centric install planner, atomic `.era.tmp` scatter-writer, multi-CDN downloader, storage-aware verifier, symlink-safe FS ops |
| `era-cli` | `era` CLI binary (`clap`, `indicatif`, `tracing`, launcher, modular cloud save sync/cleanup, maintenance) |

## Credits

- Inspired by [`legendary-gl/legendary`](https://github.com/legendary-gl/legendary), whose open-source documentation and implementation of the Epic Games Store protocol and manifest/chunk formats served as a valuable reference.

## License

Dual-licensed under `MIT OR Apache-2.0` (see [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE)).

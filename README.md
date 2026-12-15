# era

A fast, lightweight, memory-safe CLI client for the Epic Games Store written in Rust.

## Features

- **Low-Memory Chunk Fan-Out Downloader**: Indexes chunks to destination file slices and scatter-writes each verified chunk directly via positional I/O over a bounded open-file LRU pool, keeping peak memory usage low (`~32–64 MiB`).
- **HTTP/2 Async Concurrency & CDN Failover**: Built on `tokio` + `reqwest` (`rustls`, HTTP/2) with jittered exponential backoff and automatic mirror failover on transport errors, 5xx responses, or hash mismatches.
- **Delta Patching & Chunk-Level Resume**: Reuses unchanged chunks directly from local disk into atomic `.era.tmp` staging files during updates, and records completed chunks in an ACID SQLite WAL journal (`state.db`) for crash-safe resumption.
- **Cryptographic Integrity & Security Hardening**:
  - Supports binary (v12–v24, including v22+ AES-GCM encrypted manifests/chunks) and legacy JSON manifests.
  - Mandatory SHA-1 and rolling-hash verification on every chunk before writing to disk, with bounded decompression limits.
  - Strict path traversal and symlink-escape validation on game manifests, delta manifests, and cloud saves.
  - File-locked, `0600`-permissioned credential storage with `ZeroizeOnDrop` secret handling.
- **Parallel Verification & Surgical Repair**: Multi-core SHA-1 file verification (`era verify`) powered by `rayon`, with targeted repair (`era repair`) that only re-downloads missing or corrupted files.
- **Game Launching**: Online launch with one-time exchange codes and `.ovt` ownership tokens, offline mode, Wine/Proton prefix configuration, custom wrappers, pre-launch commands, and non-destructive `--dry-run` / `--json` inspection.
- **Epic Cloud Saves**: List, back up, bidirectionally sync (timestamp-aware with `CloudIncludeList`/`CloudExcludeList` filtering and two-phase chunk-before-manifest uploads), and clean broken manifests or orphaned cloud chunks.
- **Native Configuration & Maintenance**: Clean `config.toml` + SQLite WAL state under standard XDG/OS directories (or isolated via `--data-dir` / `ERA_DATA_DIR`), fuzzy game name/alias resolution, shell completions, and `era cleanup` storage maintenance.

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
era info <app_or_manifest>         # Inspect game metadata or a local .manifest file
era list-files <app> --hashlist    # List manifest files or sha1sum-compatible hashes

# Install, Update, Verify & Manage
era install <app>                  # Fresh install or chunk-reusing delta update
era install <app> --dry-run        # Preview download & disk space plan (supports --json)
era install <app> --no-https       # Plaintext HTTP downloads (e.g. LanCache)
era verify <app>                   # Parallel SHA-1 integrity verification
era repair <app>                   # Re-download only missing or corrupted files
era import <app> <dir>             # Register an existing local game installation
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
- **Data**: `~/.local/share/era/` (`state.db`, `auth.json`, `manifests/`, `tmp/`)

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
| `era-manifest` | Binary (v12–v24, AES-GCM v22+) & JSON manifest parser/serializer, chunk verifier, Epic rolling hash, delta merger, path validator |
| `era-api` | Async HTTP/2 client for Epic OAuth2, Assets v2, Bulk Catalog, Ownership Tokens, and Cloud Saves |
| `era-store` | SQLite WAL state DB, chunk resume journal, TOML config, file-locked `0600` auth store, fuzzy game resolver |
| `era-downloader` | Chunk-centric install planner, bounded-FD scatter-writer, multi-CDN downloader, parallel verifier, safe FS ops |
| `era-cli` | `era` CLI binary (`clap`, `indicatif`, `tracing`, launcher, cloud save sync, maintenance) |

## Credits

- Inspired by [`legendary-gl/legendary`](https://github.com/legendary-gl/legendary), whose open-source documentation and implementation of the Epic Games Store protocol and manifest/chunk formats served as a valuable reference.

## License

Dual-licensed under `MIT OR Apache-2.0`.

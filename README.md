# era

A fast, lightweight, memory-safe Epic Games Store CLI client written in Rust.

`era` reimagines the core capabilities of [`legendary-gl/legendary`](https://github.com/legendary-gl/legendary) from the ground up in Rust—focused on speed, minimal memory footprint, cryptographic integrity, and crash-safe local state without third-party launcher baggage.

## Key Advantages

- **Chunk-Centric Fan-Out Download Engine (`~32–64 MiB` Peak RAM)**:
  Instead of streaming files sequentially while pinning 1–2 GiB of shared chunks in POSIX shared memory across 18 Python processes, `era` indexes `chunk_guid -> Vec<WriteSlice>` and immediately scatter-writes each verified chunk via `pwrite` (`write_all_at` / `seek_write`) over a bounded open-FD LRU pool, freeing each 1 MiB buffer immediately.
- **HTTP/2 Async Concurrency + Multi-CDN Failover**:
  Built on `tokio` + `reqwest` (`rustls`, HTTP/2) with jittered exponential backoff and automatic mirror failover on 5xx, transport errors, or corrupted chunks.
- **Zero-Trust Verification & Security Hardening**:
  - Mandatory SHA-1 & rolling-hash verification on every downloaded chunk before writing to disk.
  - Bounded decompression limits (anti zip-bomb protection) for manifests and chunks.
  - Strict path traversal (`..`, absolute paths, drive prefixes, escaping symlinks) validation on all game manifests, delta manifests, and cloud save manifests.
  - Atomic `0600`-permissioned credential storage with `ZeroizeOnDrop` & redacted `Debug` secrets.
- **Chunk-Level Delta Patching & Resume**:
  Reuses existing chunks from disk into atomic `.era.tmp` staging files during updates, and persists completed chunks in a crash-safe SQLite WAL journal (`state.db`) so interrupted downloads resume without re-downloading completed chunks—even mid-file.
- **Multi-Core Parallel File Verification (`era verify`)**:
  Uses `rayon` across all CPU cores with fast-path size checks and streaming SHA-1.
- **Clean Native Configuration**:
  Human-editable `config.toml` + ACID SQLite WAL `state.db` under XDG directories (`~/.config/era`, `~/.local/share/era`), or fully isolated via `--data-dir` / `ERA_DATA_DIR`.

## Core Commands

```bash
# Authentication
era auth                           # Interactive OAuth2 login (prints Epic login URL)
era auth --code <AUTH_CODE>        # Non-interactive login
era auth --delete                  # Logout and revoke/delete credentials
era status                         # Account & local installation summary

# Library & Inspection
era list                           # List owned installable games
era list --refresh --dlcs          # Force refresh metadata including DLCs
era list-installed --check-updates # List installed games & check for updates
era info <app_or_manifest>         # Inspect game metadata or a local .manifest file
era list-files <app> --hashlist    # List manifest files (or sha1sum-compatible hashes)

# Installation, Patching & Maintenance
era install <app>                  # Fresh install or chunk-reusing delta update
era install <app> --dry-run        # Preview download & disk space plan
era install <app> --no-https       # Plaintext HTTP downloads (e.g. LanCache)
era verify <app>                   # Parallel SHA-1 integrity verification
era repair <app>                   # Surgical repair of only missing/corrupted files
era import <app> <dir>             # Import an existing local installation
era move <app> <new_base_dir>      # Move installation (supports cross-device fallback)
era uninstall <app>                # Safely remove manifest-tracked files

# Launching Games
era launch <app>                   # Online launch (exchange code + .ovt ownership token)
era launch <app> --offline         # Offline launch
era launch <app> --dry-run --json  # Inspect exact command line & environment
era launch <app> --wine wine --wine-prefix ~/.wine -- -windowed

# Epic Cloud Saves
era list-saves [app]               # List cloud save snapshots
era download-saves [app]           # Backup cloud saves locally
era sync-saves [app]               # Bidirectional timestamp-aware cloud save sync
era clean-saves [app] [--dry-run]  # Remove broken cloud save manifests & orphaned chunks

# Utilities
era cleanup [--dry-run]            # Remove stale manifests, tmp files, and vacuum DB
era alias add <app> <alias>        # Manage short aliases in config.toml
era config init | show | path      # Manage config.toml
era completions bash|zsh|fish      # Generate shell completions
```

## Workspace Architecture

| Crate | Responsibility |
| :--- | :--- |
| `era-manifest` | Zero-copy Binary (v12–v24, AES-GCM v22+) & JSON manifest parser/serializer, Chunk decoder/verifier, Epic CRC-64 rolling hash, Delta merger, strict path validator |
| `era-api` | Async HTTP/2 Epic OAuth2, Assets v2, Bulk Catalog, Ownership Token, and Cloud Saves API client |
| `era-store` | ACID SQLite WAL state DB, chunk resume journal, TOML config, atomic `0600` file-locked auth store, fuzzy game resolver |
| `era-downloader` | Chunk-centric fan-out planner, bounded FD LRU scatter-writer, multi-CDN async downloader, Rayon parallel verifier, safe FS ops |
| `era-cli` | `era` binary (`clap` v4, `indicatif` progress UI, `tracing`, launcher, cloud save sync) |

## Building & Testing

```bash
cargo build --release
cargo test --workspace
```

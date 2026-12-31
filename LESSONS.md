# Engineering Lessons & Pitfalls (`LESSONS.md`)

This document records recurring pitfalls, subtle platform/protocol quirks, and defensive engineering rules encountered while building and hardening `era`. Review this checklist whenever modifying API models, filesystem/downloader logic, state storage, or CI workflows.

---

## 1. Epic REST API & `serde` JSON Deserialization

### 1.1 `#[serde(default)]` does **not** accept explicit JSON `null`
- **What happened**: Calling `POST /api/v1/access/egstore/savesync/{account_id}/{app_name}/` for brand-new cloud save blobs returns explicit `null` for fields that do not exist yet in cloud storage:
  ```json
  { "readLink": null, "writeLink": "https://...", "hash": null, "lastModified": null, "size": 0 }
  ```
  Plain `#[serde(default)]` on `String` / `u64` / `Vec` / `HashMap` only handles **missing keys**; encountering explicit `null` immediately fails with `invalid type: null, expected a string`.
- **Rule**: For any external API or legacy JSON manifest struct (`era-api/src/models.rs`, `era-api/src/client.rs`, `era-manifest/src/json.rs`), every non-`Option` field that may be omitted or null **must** use:
  ```rust
  #[serde(default, deserialize_with = "deserialize_null_default")]
  ```
  where `deserialize_null_default` deserializes `Option<T>` and calls `.unwrap_or_default()`.
- **Testing rule**: Every API response unit test should include explicit `null` values on optional/metadata fields, not only omitted keys.

### 1.2 Cloud save timestamp parsing & key matching
- Epic may return `null` or empty `lastModified` on cloud save entries. Always try RFC 3339 first, then fall back to parsing the manifest filename timestamp (`%Y.%m.%d-%H.%M.%S.manifest`) before falling back to `UNIX_EPOCH`.
- When matching Epic's returned `remote_key` (`savesync/<account>/<app>/<rel>`) to local packaged blob keys (`<rel>`), match on exact equality or a `/` path boundary (`strip_suffix(key)` ends with `'/'`) rather than raw `ends_with`, avoiding partial filename collisions.
- Never attach Epic `Authorization: Bearer` headers to S3/CloudFront pre-signed URLs (`unauth_http` must be used for `download_presigned` / `upload_presigned`).

### 1.3 Bounded network reads & secret hygiene
- Never call unbounded `resp.bytes()` or `resp.text()` on external or CDN responses. Enforce explicit byte caps (`read_bytes_bounded`, `fetch_chunk_bounded`) and truncate HTTP error bodies before logging/displaying.
- Wrap all OAuth tokens and manifest decryption secrets in `SecretString` / `Zeroizing<String>` with redacted `Debug` implementations so credentials never leak into logs or panics.

---

## 2. Filesystem Security & Cross-Platform Symlinks

### 2.1 Path validation alone does **not** block symlink escapes
- **What happened**: Validating relative paths (`validate_relative_path`) blocks `..` and absolute paths, but if an existing directory component or target file inside `install_dir` is already a symlink pointing outside, `fs::create_dir_all` / `OpenOptions::open` / `fs::remove_file` will follow it.
- **Rule**:
  - Walk and verify every ancestor component via `ensure_safe_parent_dirs` / `check_existing_path_contained` (refusing any symlinked directory).
  - Create new staging files with `OpenOptions::create_new(true)` (`O_CREAT|O_EXCL` / `CREATE_NEW`) so the kernel never follows a symlink at the leaf.
  - Use `remove_entry_nofollow` instead of ad-hoc `remove_file` / `remove_dir` chains.
  - Apply the exact same containment checks to installs, repairs, verification, uninstall, launch (`--override-exe`), and cloud save extraction.

### 2.2 Always stage writes through `.era.tmp`
- **What happened**: Skipping staging for files classified as "added" (when no `old_manifest` is present, e.g., fresh install over an existing folder) causes direct in-place overwrites; interruption leaves corrupted files.
- **Rule**: Every regular file write unconditionally stages into `<file>.era.tmp` and commits via atomic rename (`rename_replace`).

### 2.3 Windows symlink creation, verification, and file-lock quirks
- Never swallow Windows `symlink_file` / `symlink_dir` errors as warnings, and never skip symlink target verification on non-Unix platforms. Always propagate errors explicitly (hinting Developer Mode / Administrator privilege) and verify `std::fs::read_link` targets cross-platform after normalizing separators and `\\?\` prefixes.
- On Windows, antivirus/search indexers can momentarily hold handles on `.era.tmp` right after closing. Always evict the handle from `fd_cache` before renaming, and keep bounded retry backoff in `rename_replace`.
- Calling `Permissions::set_readonly(false)` triggers `clippy::permissions_set_readonly_false` on Unix/Windows Clippy. Use `PermissionsExt` on Unix (`mode | 0o200`) and scope `#[allow(clippy::permissions_set_readonly_false)]` strictly to `#[cfg(not(unix))]`.

---

## 3. Windows NTFS & Storage-Aware Disk I/O

### 3.1 NTFS `ValidDataLength` (VDL) synchronous zero-fill trap
- **What happened**: `File::set_len(size)` allocates clusters on Windows NTFS for non-sparse files, **but leaves `ValidDataLength` at `0`**. Writing to a far-ahead offset (e.g., a repeated chunk at `40 GiB` in a `.pak` file, or copying trailing reused slices before downloading front changed chunks during a delta update) forces NTFS to **synchronously zero-fill the entire `[VDL .. offset]` gap on disk**—freezing HDDs for minutes and wasting SSD TBW.
- **Rules**:
  - Split intra-file repeated chunks whose forward offset jump exceeds `MAX_INTRA_FILE_VDL_JUMP` (16 MiB) and never merge cross-file shared chunks into an earlier file's write step. Serve repeated chunks from the dedicated byte-bounded 16 MiB `HotChunkCache` (populated only when `cache_for_reuse == true`).
  - During delta updates, **do not** pre-copy mixed files' trailing reused slices in Phase 1 before downloads start. Interleave `drain_local_copies_before(ws.file_offset)` ahead of each downloaded slice and flush trailing copies when the final download slice completes.
  - Coalesce adjacent `LocalCopySlice` runs (up to 4 MiB) to reduce syscalls and disk seeks.

### 3.2 Preallocation & SSD vs. HDD scheduling differences
- `File::set_len` (`ftruncate`) on Linux/macOS does **not** allocate physical blocks. Call `fs2::FileExt::allocate(size)` first (propagating `ENOSPC` / `ERROR_DISK_FULL` immediately, while falling back to `set_len` on filesystems that lack preallocation such as FAT32/exFAT/FUSE).
- **SSD (`DiskMode::Ssd`, default)** benefits from non-blocking `buffer_unordered` writes and bounded multi-core parallelism (`<= 4` threads for local copies, `<= 8` threads for verification).
- **HDD (`DiskMode::Hdd`)** suffers severe head thrashing under concurrent random I/O. Keep network/CPU parallel, but flush writes strictly sequentially (`buffered` + single writer), copy pure local-reuse files sequentially (`1` thread), and verify files in sorted single-threaded order with a 1 MiB reusable buffer.

---

## 4. Concurrency, Resume Journaling & SQLite State

### 4.1 Multi-occurrence chunk resume accounting
- When a shared chunk GUID is split into multiple scheduled steps, **never** write it to `download_resume` upon completing the first step. Maintain a per-GUID `AtomicUsize` remaining-occurrence counter and record the GUID to SQLite (and evict it from `HotChunkCache`) **only** when the final occurrence decrements the counter from `1 -> 0`.

### 4.2 Process-wide single-writer lock & schema migrations
- Protect all mutating local commands (`install`, `repair`, `import`, `move`, `uninstall`, `cleanup` when not `--dry-run`) with a non-blocking exclusive `OpsLock` (`<data_dir>/ops.lock`) so two concurrent `era` processes cannot race on `.era.tmp` staging files or `state.db`.
- Manage `state.db` schema evolution transactionally via `PRAGMA user_version`, rejecting unknown future schema versions with `StoreError::UnsupportedSchemaVersion`.
- Never silently discard background task errors (`let _ = db.record_resumed_chunks(...)`); log them with `tracing::warn!` so I/O or lock failures remain observable.

---

## 5. Binary Parsing, Platform Quirks & State Consistency

### 5.1 Always slice binary sections before reading
- **What happened**: Length-prefixed binary manifest sections (`meta`, `CDL`, `FML`, `custom_fields`, `encrypted_data`, `chunk_part`) previously checked `end <= buf.len()` and then kept reading against the outer `buf`. A crafted section declaring `size = 4` (or `0`) allowed `*pos` to exceed `end`, causing `end - *pos` to underflow (panic in debug, wrap to `usize::MAX` in release — bypassing `validate_count` OOM guards).
- **Rule**: Validate `size >= 4 && start + size <= buf.len()`, advance `*pos = end`, and read strictly from the subslice `&buf[start + 4..end]` (`read_section`). In addition, apply `validate_count` everywhere a count controls `Vec::with_capacity`, including inside decrypted manifest payloads.
- **JSON auto-detection**: Strip an optional UTF-8 BOM (`0xEF 0xBB 0xBF`) and RFC 8259 whitespace (` `, `\t`, `\r`, `\n` — NOT `is_ascii_whitespace`, because `0x0C` is the first little-endian byte of `MANIFEST_MAGIC = 0x44BEC00C`!).

### 5.2 Windows path hazards & command-line splitting
- **Path segments**: Blocking `..` and `C:` at depth 0 is not enough on Windows. Always reject NTFS Alternate Data Streams (`:`), illegal Windows filename characters (`< > : " | ? *`), reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extensions), and trailing dots/spaces on every segment of both manifest paths and symlink targets.
- **Command splitting**: Never use POSIX `shlex::split` on Windows for `wrapper` or `pre_launch_command`, because it treats `\` as an escape character and mangles paths like `C:\Tools\mod.exe`. Use `split_command_line` (`split_game_args` on Windows, `shlex::split` on Unix).
- **Canonicalized launch paths**: Always launch the verified canonical executable path (`canon_exe`) rather than the raw uncanonicalized path to eliminate symlink TOCTOU, stripping the `\\?\` verbatim prefix on Windows so legacy Win32 games do not break.

### 5.3 Cleanup, resume records, and cloud save filter consistency
- Never delete entries in `tmp/` or `manifests/` using `path.is_dir()` / `path.is_file()` (which follow symlinks); inspect via `fs::symlink_metadata` and unlink symlinks with `remove_entry_nofollow`.
- When pruning orphaned `download_resume` rows in `era cleanup`, match against already-installed `(app_name, effective_build_id)` pairs — never delete all rows for an `app_name` in `installed_games`, or you will wipe an interrupted update to a newer `build_id`.
- Keep local save freshness scanning (`latest_mtime_in_dir`) and save packaging (`package_savegame_blobs`) backed by the exact same `should_include_save_file` filter helper and enforce a hard RAM budget (`MAX_CLOUD_SAVE_PACKAGE_BYTES`) before reading local save files.

---

## 6. Build, Dependencies & Release Hygiene

- **Keep `Cargo.lock` committed and verified** with `cargo check --workspace --locked`, since release builds use `--locked`.
- **Run `cargo test --workspace --locked` on Windows CI** before building release binaries so Windows-specific symlink, path, and command-splitting code paths are continuously verified.
- **Verify crate feature changes on major/minor upgrades** (e.g., `sha1 0.11` dropped the legacy `asm` feature; avoid dead dependencies in crate manifests).
- **Keep clippy strict across all targets**: always run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` before committing or tagging a release.

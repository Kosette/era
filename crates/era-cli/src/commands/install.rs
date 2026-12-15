use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use era_downloader::{
    DownloadConfig, DownloadStats, DownloaderError, PlanOptions, VerifyProgress,
    build_install_plan, check_free_space, execute_install_plan, move_directory,
    uninstall_manifest_files, verify_manifest_files,
};
use era_manifest::{Manifest, sanitize_filename_component};
use era_store::{InstalledGame, load_manifest_blob, save_manifest_blob};
use indicatif::{ProgressBar, ProgressStyle};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::cli::{ImportArgs, InstallArgs, MoveArgs, RepairArgs, UninstallArgs, VerifyArgs};
use crate::context::{AppContext, format_bytes, require_installed};

pub async fn cmd_repair(ctx: &mut AppContext, args: RepairArgs) -> Result<()> {
    let install_args = InstallArgs {
        app: args.app,
        base_path: None,
        game_folder: None,
        platform: None,
        max_concurrency: args.max_concurrency,
        max_open_files: None,
        manifest: None,
        old_manifest: None,
        base_url: None,
        preferred_cdn: None,
        no_https: false,
        force: false,
        disable_patching: false,
        disable_delta: false,
        install_tag: Vec::new(),
        prefix: Vec::new(),
        exclude: Vec::new(),
        repair: !args.update,
        repair_and_update: args.update,
        update_only: false,
        ignore_free_space: false,
        save_path: None,
        dry_run: false,
    };
    cmd_install(ctx, install_args).await
}

pub async fn cmd_install(ctx: &mut AppContext, args: InstallArgs) -> Result<()> {
    let repair = args.repair || args.repair_and_update;
    let disable_https = args.no_https || ctx.config.general.disable_https;

    // Resolve app name (may require online refresh if library cache is empty).
    let existing_installed = ctx
        .resolve_app(&args.app)
        .ok()
        .and_then(|name| ctx.db.get_installed_game(&name).ok().flatten());

    if args.update_only && existing_installed.is_none() {
        bail!(
            "Game '{}' is not installed (--update-only specified).",
            args.app
        );
    }

    let platform = args
        .platform
        .clone()
        .or_else(|| existing_installed.as_ref().map(|g| g.platform.clone()))
        .unwrap_or_else(|| ctx.config.general.default_platform.clone());

    let offline_override = args.manifest.is_some() && args.base_url.is_some();

    let (app_name, lib_game, client_opt) = if offline_override {
        let name = ctx
            .resolve_app(&args.app)
            .unwrap_or_else(|_| args.app.clone());
        let lg = ctx.db.get_library_game(&name, &platform)?;
        (name, lg, None)
    } else {
        let (client, _) = ctx.authenticated_client().await?;
        let name = match ctx.resolve_app(&args.app) {
            Ok(n) => n,
            Err(_) => {
                ctx.refresh_library(&client, &platform).await?;
                ctx.resolve_app(&args.app)?
            }
        };
        let lg = match ctx.db.get_library_game(&name, &platform)? {
            Some(g) => g,
            None => {
                ctx.refresh_library(&client, &platform).await?;
                ctx.db
                    .get_library_game(&name, &platform)?
                    .with_context(|| format!("App '{name}' not found for platform '{platform}'"))?
            }
        };
        if let Some(store) = &lg.third_party_store {
            bail!(
                "Game '{}' ({}) requires third-party launcher '{}' which era intentionally does not integrate with.",
                lg.title,
                lg.app_name,
                store
            );
        }
        (name, Some(lg), Some(client))
    };

    let installed = ctx.db.get_installed_game(&app_name)?;

    // Load old manifest if updating or repairing.
    let old_manifest: Option<Manifest> = if let Some(old_uri) = &args.old_manifest {
        let raw = load_uri_bytes(old_uri, ctx.api_timeout).await?;
        Some(Manifest::parse(&raw)?)
    } else if !args.force
        && !args.disable_patching
        && let Some(ig) = &installed
        && let Some(raw) = load_manifest_blob(&ctx.paths, &ig.manifest_file)?
    {
        Some(Manifest::parse(&raw)?)
    } else {
        None
    };

    // Obtain target manifest bytes, CDN base URLs, and v22+ decryption secrets.
    let (new_manifest_bytes, mut base_urls, secrets): (
        Vec<u8>,
        Vec<String>,
        HashMap<String, Zeroizing<String>>,
    ) = if repair && !args.repair_and_update && old_manifest.is_some() {
        let ig = installed
            .as_ref()
            .context("Cannot repair a game that is not installed")?;
        let raw = load_manifest_blob(&ctx.paths, &ig.manifest_file)?
            .context("Stored manifest missing; use `--repair-and-update` to re-fetch from CDN")?;
        let parsed_probe = Manifest::parse(&raw)?;
        let needs_secrets = parsed_probe.version >= 22
            || parsed_probe.is_encrypted()
            || parsed_probe.chunks.iter().any(|c| c.secret_guid.is_some());
        let mut urls = ig.base_urls.clone();
        let mut repair_secrets = HashMap::new();
        if (urls.is_empty() || needs_secrets)
            && let (Some(client), Some(lg)) = (&client_opt, &lib_game)
        {
            let info = client
                .get_manifest_download_info(
                    &lg.namespace,
                    &lg.catalog_item_id,
                    &lg.app_name,
                    &platform,
                    "Live",
                )
                .await?;
            if urls.is_empty() {
                urls = info.base_urls;
            }
            repair_secrets = info.secrets;
        }
        (raw, urls, repair_secrets)
    } else if let Some(uri) = &args.manifest {
        let raw = load_uri_bytes(uri, ctx.api_timeout).await?;
        let urls = if let Some(bu) = &args.base_url {
            vec![bu.clone()]
        } else if uri.starts_with("http://") || uri.starts_with("https://") {
            let clean_uri = uri.split('?').next().unwrap_or(uri);
            clean_uri
                .rsplit_once('/')
                .map(|(b, _)| vec![b.to_string()])
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        (raw, urls, HashMap::new())
    } else {
        let client = client_opt
            .as_ref()
            .context("Authenticated client required to fetch manifest")?;
        let lg = lib_game
            .as_ref()
            .context("Library metadata required to fetch manifest")?;
        let info = client
            .get_manifest_download_info(
                &lg.namespace,
                &lg.catalog_item_id,
                &lg.app_name,
                &platform,
                "Live",
            )
            .await?;
        let bytes = client.download_manifest_bytes(&info, disable_https).await?;
        (bytes, info.base_urls, info.secrets)
    };

    if let Some(bu) = &args.base_url {
        base_urls = vec![bu.clone()];
    } else if let Some(pref) =
        args.preferred_cdn
            .as_deref()
            .or(ctx.config.general.preferred_cdn.as_deref())
        && let Some(pos) = base_urls.iter().position(|u| u.contains(pref))
    {
        base_urls.swap(0, pos);
    }

    let mut new_manifest = Manifest::parse(&new_manifest_bytes)?;
    new_manifest.decrypt(&secrets)?;
    // Keep canonical decrypted manifest bytes to persist only after dry-run & user confirmation.
    let canonical_manifest_bytes = new_manifest.to_bytes(true)?;
    let manifest_key = sanitize_filename_component(&format!(
        "{}_{}_{}",
        app_name, platform, new_manifest.meta.build_version
    ));

    if repair && secrets.is_empty() && new_manifest.chunks.iter().any(|c| c.secret_guid.is_some()) {
        warn!(
            "Encrypted chunks detected during repair without refreshed secrets; ensure you are authenticated"
        );
    }

    // Optionally apply Epic delta manifest when updating.
    if !repair
        && !args.disable_delta
        && !args.disable_patching
        && let (Some(old_m), Some(client)) = (&old_manifest, &client_opt)
    {
        let old_id = old_m.meta.effective_build_id();
        let new_id = new_manifest.meta.effective_build_id();
        if let Ok(Some(delta_bytes)) = client
            .download_delta_manifest(&base_urls, &old_id, &new_id, disable_https)
            .await
        {
            match Manifest::parse(&delta_bytes) {
                Ok(delta) => {
                    info!(%old_id, %new_id, "Applied Epic optimized delta manifest");
                    new_manifest.apply_delta(delta);
                }
                Err(e) => {
                    warn!(error = %e, "Failed to parse delta manifest; falling back to full manifest")
                }
            }
        }
    }

    // Resolve installation directory.
    let install_dir: PathBuf = if let Some(ig) = &installed {
        ig.install_path.clone()
    } else {
        let base = args
            .base_path
            .clone()
            .unwrap_or_else(|| ctx.config.general.install_dir.clone());
        let folder = args
            .game_folder
            .clone()
            .or_else(|| lib_game.as_ref().map(|g| g.folder_name.clone()))
            .unwrap_or_else(|| app_name.clone());
        let safe_folder = sanitize_filename_component(folder.trim());
        base.join(safe_folder)
    };

    // If repair mode: run parallel verify first to identify only missing/corrupted files!
    let only_files: Option<HashSet<String>> = if repair {
        println!("Verifying local files before repair...");
        let report = run_verify_with_progress(&install_dir, &new_manifest)?;
        if report.is_valid() {
            println!(
                "All {} files verified OK. Nothing to repair.",
                report.total_files
            );
            ctx.db.set_needs_verification(&app_name, false)?;
            return Ok(());
        }
        println!(
            "Found {} missing and {} corrupted file(s) to repair.",
            report.missing_files.len(),
            report.corrupted_files.len()
        );
        Some(report.failed_filenames())
    } else {
        None
    };

    let build_id = new_manifest.meta.effective_build_id();
    let resumed_chunks = if args.force || repair {
        HashSet::new()
    } else {
        ctx.db.load_resumed_chunks(&app_name, &build_id)?
    };

    let plan = build_install_plan(
        &install_dir,
        &new_manifest,
        if repair { None } else { old_manifest.as_ref() },
        &PlanOptions {
            force: args.force,
            disable_patching: args.disable_patching,
            install_tags: args.install_tag.clone(),
            include_prefixes: args.prefix.clone(),
            exclude_prefixes: args.exclude.clone(),
            only_files,
            resumed_chunks,
        },
    )?;

    let title = lib_game
        .as_ref()
        .map(|g| g.title.clone())
        .or_else(|| installed.as_ref().map(|g| g.title.clone()))
        .unwrap_or_else(|| app_name.clone());

    if args.dry_run && ctx.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "app_name": app_name,
                "title": title,
                "platform": platform,
                "version": new_manifest.meta.build_version,
                "install_path": install_dir,
                "total_install_size": plan.summary.total_install_size,
                "download_size_compressed": plan.summary.download_size_compressed,
                "download_size_uncompressed": plan.summary.download_size_uncompressed,
                "reuse_size": plan.summary.reuse_size,
                "disk_space_required": plan.summary.disk_space_required,
                "files_added": plan.summary.files_added,
                "files_changed": plan.summary.files_changed,
                "files_unchanged": plan.summary.files_unchanged,
                "files_removed": plan.summary.files_removed,
                "chunks_to_download": plan.summary.chunks_to_download,
                "chunks_resumed": plan.summary.chunks_resumed,
            }))?
        );
        return Ok(());
    }

    println!("Game:              {title} ({app_name})");
    println!("Version:           {}", new_manifest.meta.build_version);
    println!("Install directory: {}", install_dir.display());
    println!(
        "Files:             +{} added, ~{} changed, ={} unchanged, -{} removed",
        plan.summary.files_added,
        plan.summary.files_changed,
        plan.summary.files_unchanged,
        plan.summary.files_removed
    );
    println!(
        "Download size:     {} compressed ({} uncompressed, {} chunks)",
        format_bytes(plan.summary.download_size_compressed),
        format_bytes(plan.summary.download_size_uncompressed),
        plan.summary.chunks_to_download
    );
    if plan.summary.reuse_size > 0 {
        println!(
            "Local chunk reuse: {}",
            format_bytes(plan.summary.reuse_size)
        );
    }
    if plan.summary.chunks_resumed > 0 {
        println!(
            "Resumed chunks:    {} skipped from prior session",
            plan.summary.chunks_resumed
        );
    }

    if args.dry_run {
        return Ok(());
    }

    if !args.ignore_free_space {
        check_free_space(&install_dir, plan.summary.disk_space_required)?;
    }

    if plan.summary.chunks_to_download > 0
        && !ctx.confirm(&format!(
            "Proceed with downloading {}?",
            format_bytes(plan.summary.download_size_compressed)
        ))?
    {
        println!("Aborted.");
        return Ok(());
    }

    // Persist canonical manifest blob only after dry-run and user confirmation.
    let manifest_path = save_manifest_blob(&ctx.paths, &manifest_key, &canonical_manifest_bytes)?;
    let manifest_file = manifest_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let total_dl_bytes = plan.summary.download_size_compressed;
    let total_chunks = plan.summary.chunks_to_download;

    let dl_cfg = DownloadConfig {
        base_urls: base_urls.clone(),
        max_concurrency: args
            .max_concurrency
            .unwrap_or(ctx.config.general.max_concurrency),
        max_open_files: args
            .max_open_files
            .unwrap_or(ctx.config.general.max_open_files),
        timeout: Duration::from_secs(ctx.config.general.dl_timeout_secs),
        max_retries: 6,
        disable_https,
        secrets,
    };

    let stats = Arc::new(DownloadStats::default());
    let (resume_tx, mut resume_rx) = mpsc::unbounded_channel::<String>();
    let (cancel_tx, cancel_rx) = watch::channel(false);

    // Graceful Ctrl-C cancellation handler
    let ctrlc_tx = cancel_tx.clone();
    let ctrlc_handle = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = ctrlc_tx.send(true);
        }
    });

    // Background SQLite WAL resume-journal batcher
    let db_path = ctx.paths.db_file.clone();
    let app_for_resume = app_name.clone();
    let build_for_resume = build_id.clone();
    let resume_flusher = tokio::task::spawn_blocking(move || {
        let Ok(mut db) = era_store::StateDb::open(&db_path) else {
            return;
        };
        let mut batch = Vec::with_capacity(32);
        while let Some(guid) = resume_rx.blocking_recv() {
            batch.push(guid);
            if batch.len() >= 32 {
                let _ = db.record_resumed_chunks(&app_for_resume, &build_for_resume, &batch);
                batch.clear();
            }
        }
        if !batch.is_empty() {
            let _ = db.record_resumed_chunks(&app_for_resume, &build_for_resume, &batch);
        }
    });

    // Live indicatif progress bar (only when there are bytes to download).
    let (pb_opt, ui_handle) = if total_dl_bytes > 0 {
        let pb = ProgressBar::new(total_dl_bytes);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
            )
            .unwrap()
            .progress_chars("#>-"),
        );
        let pb_clone = pb.clone();
        let stats_clone = Arc::clone(&stats);
        let handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(200));
            loop {
                tick.tick().await;
                let s = stats_clone.snapshot();
                pb_clone.set_position(s.bytes_downloaded.min(total_dl_bytes));
                pb_clone.set_message(format!(
                    "chunks {}/{} | wrote {}",
                    s.chunks_completed,
                    total_chunks,
                    format_bytes(s.bytes_written)
                ));
            }
        });
        (Some(pb), Some(handle))
    } else {
        (None, None)
    };

    let dl_result =
        execute_install_plan(plan, dl_cfg, Arc::clone(&stats), Some(resume_tx), cancel_rx).await;

    if let Some(handle) = ui_handle {
        handle.abort();
    }
    ctrlc_handle.abort();
    let _ = resume_flusher.await;

    match dl_result {
        Ok(()) => {
            if let Some(pb) = pb_opt {
                pb.finish_with_message("done");
            }
        }
        Err(DownloaderError::Cancelled) => {
            if let Some(pb) = pb_opt {
                pb.abandon_with_message("cancelled (progress saved)");
            }
            bail!("Download interrupted. Re-run the same command to resume from completed chunks.");
        }
        Err(e) => {
            if let Some(pb) = pb_opt {
                pb.abandon_with_message("failed");
            }
            return Err(e.into());
        }
    }

    // Commit installed record and clear resume journal.
    let ig = InstalledGame {
        app_name: app_name.clone(),
        title: title.clone(),
        platform,
        version: new_manifest.meta.build_version.clone(),
        install_path: install_dir,
        executable: new_manifest.meta.launch_exe.clone(),
        launch_params: new_manifest.meta.launch_command.clone(),
        install_size: new_manifest.total_install_size(),
        install_tags: args.install_tag,
        is_dlc: lib_game.as_ref().map(|g| g.is_dlc).unwrap_or(false),
        can_run_offline: lib_game.as_ref().map(|g| g.can_run_offline).unwrap_or(true),
        requires_ot: lib_game.as_ref().map(|g| g.requires_ot).unwrap_or(false),
        save_path: args
            .save_path
            .or_else(|| installed.as_ref().and_then(|g| g.save_path.clone())),
        manifest_file,
        base_urls,
        needs_verification: false,
        installed_at: Utc::now(),
    };
    ctx.db.upsert_installed_game(&ig)?;
    ctx.db.clear_resume(&app_name)?;

    println!("Successfully installed '{}' ({}).", ig.title, ig.version);
    Ok(())
}

pub fn cmd_verify(ctx: &mut AppContext, args: VerifyArgs) -> Result<()> {
    let app_name = ctx.resolve_app(&args.app)?;
    let ig = require_installed(&ctx.db, &app_name)?;
    let raw = load_manifest_blob(&ctx.paths, &ig.manifest_file)?
        .context("Manifest file not found locally; run `era repair --update` instead.")?;
    let manifest = Manifest::parse(&raw)?;

    let report = run_verify_with_progress(&ig.install_path, &manifest)?;
    ctx.db
        .set_needs_verification(&app_name, !report.is_valid())?;

    if ctx.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "app_name": app_name,
                "valid": report.is_valid(),
                "total_files": report.total_files,
                "ok_files": report.ok_files,
                "missing_files": report.missing_files,
                "corrupted_files": report.corrupted_files,
                "bytes_verified": report.bytes_verified,
            }))?
        );
        if !report.is_valid() {
            bail!(
                "Verification failed for '{}': {} missing, {} corrupted.",
                app_name,
                report.missing_files.len(),
                report.corrupted_files.len()
            );
        }
    } else if report.is_valid() {
        println!(
            "Verification passed: {}/{} files OK ({}).",
            report.ok_files,
            report.total_files,
            format_bytes(report.bytes_verified)
        );
    } else {
        println!(
            "Verification FAILED: {} ok, {} missing, {} corrupted.",
            report.ok_files,
            report.missing_files.len(),
            report.corrupted_files.len()
        );
        for f in &report.missing_files {
            println!("  [MISSING]   {f}");
        }
        for f in &report.corrupted_files {
            println!("  [CORRUPTED] {f}");
        }
        bail!(
            "Run `era repair {}` to restore missing/corrupted files.",
            app_name
        );
    }
    Ok(())
}

pub async fn cmd_import(ctx: &mut AppContext, args: ImportArgs) -> Result<()> {
    if !args.install_dir.is_dir() {
        bail!("Directory '{}' does not exist.", args.install_dir.display());
    }
    let install_dir = std::fs::canonicalize(&args.install_dir)?;
    let platform = ctx.default_platform(args.platform.as_deref()).to_string();
    let (client, _) = ctx.authenticated_client().await?;
    let app_name = match ctx.resolve_app(&args.app) {
        Ok(n) => n,
        Err(_) => {
            ctx.refresh_library(&client, &platform).await?;
            ctx.resolve_app(&args.app)?
        }
    };
    let lg = match ctx.db.get_library_game(&app_name, &platform)? {
        Some(g) => g,
        None => {
            ctx.refresh_library(&client, &platform).await?;
            ctx.db
                .get_library_game(&app_name, &platform)?
                .with_context(|| format!("App '{app_name}' not found for platform '{platform}'"))?
        }
    };

    let info = client
        .get_manifest_download_info(
            &lg.namespace,
            &lg.catalog_item_id,
            &lg.app_name,
            &platform,
            "Live",
        )
        .await?;
    let raw = client
        .download_manifest_bytes(&info, ctx.config.general.disable_https)
        .await?;
    let mut manifest = Manifest::parse(&raw)?;
    manifest.decrypt(&info.secrets)?;

    let mut needs_verification = args.skip_verify;
    if !args.skip_verify {
        let report = run_verify_with_progress(&install_dir, &manifest)?;
        if !report.is_valid() {
            warn!(
                missing = report.missing_files.len(),
                corrupted = report.corrupted_files.len(),
                "Imported game has mismatched/missing files; run `era repair` to fix"
            );
            needs_verification = true;
        }
    }

    let manifest_key = sanitize_filename_component(&format!(
        "{}_{}_{}",
        app_name, platform, manifest.meta.build_version
    ));
    let manifest_path = save_manifest_blob(&ctx.paths, &manifest_key, &manifest.to_bytes(true)?)?;
    let manifest_file = manifest_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let ig = InstalledGame {
        app_name: app_name.clone(),
        title: lg.title.clone(),
        platform,
        version: manifest.meta.build_version.clone(),
        install_path: install_dir.clone(),
        executable: manifest.meta.launch_exe.clone(),
        launch_params: manifest.meta.launch_command.clone(),
        install_size: manifest.total_install_size(),
        install_tags: Vec::new(),
        is_dlc: lg.is_dlc,
        can_run_offline: lg.can_run_offline,
        requires_ot: lg.requires_ot,
        save_path: None,
        manifest_file,
        base_urls: info.base_urls,
        needs_verification,
        installed_at: Utc::now(),
    };
    ctx.db.upsert_installed_game(&ig)?;
    println!(
        "Imported '{}' ({}) from {}.",
        ig.title,
        ig.version,
        install_dir.display()
    );
    Ok(())
}

pub fn cmd_move(ctx: &mut AppContext, args: MoveArgs) -> Result<()> {
    let app_name = ctx.resolve_app(&args.app)?;
    let ig = require_installed(&ctx.db, &app_name)?;

    let folder_name = ig
        .install_path
        .file_name()
        .context("Invalid existing install path")?;
    let base_dir = if args.new_base_path.exists() {
        std::fs::canonicalize(&args.new_base_path)?
    } else if !args.skip_move {
        std::fs::create_dir_all(&args.new_base_path)?;
        std::fs::canonicalize(&args.new_base_path)?
    } else {
        args.new_base_path.clone()
    };
    let dst = base_dir.join(folder_name);

    if !args.skip_move {
        if !ig.install_path.exists() {
            bail!(
                "Source path '{}' does not exist.",
                ig.install_path.display()
            );
        }
        let canon_src = std::fs::canonicalize(&ig.install_path)?;
        if dst == canon_src {
            bail!("Game is already located at '{}'.", dst.display());
        }
        if dst.starts_with(&canon_src) {
            bail!("Cannot move '{}' into a subdirectory of itself.", ig.title);
        }
        if dst.exists() {
            bail!("Destination '{}' already exists.", dst.display());
        }
        println!(
            "Moving '{}' from {} to {}...",
            ig.title,
            ig.install_path.display(),
            dst.display()
        );
        move_directory(&canon_src, &dst)?;
    }

    ctx.db.update_install_path(&app_name, &dst)?;
    println!("Updated install path to {}.", dst.display());
    Ok(())
}

pub fn cmd_uninstall(ctx: &mut AppContext, args: UninstallArgs) -> Result<()> {
    let app_name = ctx.resolve_app(&args.app)?;
    let ig = require_installed(&ctx.db, &app_name)?;

    if !ctx.confirm(&format!(
        "Uninstall '{}' ({})? {}",
        ig.title,
        ig.app_name,
        if args.keep_files {
            "(keeping files on disk)"
        } else {
            "(manifest files will be deleted)"
        }
    ))? {
        println!("Aborted.");
        return Ok(());
    }

    if !args.keep_files {
        if let Some(raw) = load_manifest_blob(&ctx.paths, &ig.manifest_file)? {
            let manifest = Manifest::parse(&raw)?;
            let count = uninstall_manifest_files(&ig.install_path, &manifest)?;
            println!(
                "Removed {count} file(s) from {}.",
                ig.install_path.display()
            );
        } else {
            warn!(
                "Manifest missing; removing install metadata only (use manual rm to delete files)."
            );
        }
    }

    ctx.db.remove_installed_game(&app_name)?;
    ctx.db.clear_resume(&app_name)?;
    println!("Uninstalled '{}'.", ig.title);
    Ok(())
}

fn run_verify_with_progress(
    install_dir: &Path,
    manifest: &Manifest,
) -> Result<era_downloader::VerifyReport> {
    let total_bytes = manifest.total_install_size().max(1);
    let progress = Arc::new(VerifyProgress::default());
    let pb = ProgressBar::new(total_bytes);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} Verifying [{bar:40.green/white}] {bytes}/{total_bytes} ({bytes_per_sec}) {msg}",
        )
        .unwrap()
        .progress_chars("#>-"),
    );

    let total_files = manifest.files.len();
    let p_bg = Arc::clone(&progress);
    let pb_bg = pb.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let ui_thread = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            pb_bg.set_position(p_bg.bytes_hashed.load(Ordering::Relaxed).min(total_bytes));
            pb_bg.set_message(format!(
                "{}/{} files",
                p_bg.files_done.load(Ordering::Relaxed),
                total_files
            ));
            std::thread::sleep(Duration::from_millis(100));
        }
    });

    let report = verify_manifest_files(install_dir, manifest, Some(progress))?;
    stop.store(true, Ordering::Relaxed);
    let _ = ui_thread.join();
    pb.finish_and_clear();
    Ok(report)
}

const MAX_MANIFEST_URI_BYTES: usize = 256 * 1024 * 1024;

async fn load_uri_bytes(uri: &str, timeout: Duration) -> Result<Vec<u8>> {
    if uri.starts_with("http://") || uri.starts_with("https://") {
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        let mut resp = client.get(uri).send().await?.error_for_status()?;
        if let Some(len) = resp.content_length()
            && len > MAX_MANIFEST_URI_BYTES as u64
        {
            bail!(
                "Manifest at '{uri}' exceeds safety size limit ({} bytes)",
                MAX_MANIFEST_URI_BYTES
            );
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_URI_BYTES {
                bail!(
                    "Manifest at '{uri}' exceeds safety size limit ({} bytes)",
                    MAX_MANIFEST_URI_BYTES
                );
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    } else {
        let meta = std::fs::metadata(uri)?;
        if meta.len() > MAX_MANIFEST_URI_BYTES as u64 {
            bail!(
                "Manifest file '{uri}' exceeds safety size limit ({} bytes)",
                MAX_MANIFEST_URI_BYTES
            );
        }
        Ok(std::fs::read(uri)?)
    }
}

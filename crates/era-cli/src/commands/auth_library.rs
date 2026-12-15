use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use era_manifest::Manifest;
use era_store::load_manifest_blob;
use zeroize::Zeroizing;

use crate::cli::{
    AliasAction, AliasArgs, AuthArgs, ConfigAction, ConfigArgs, InfoArgs, ListArgs, ListFilesArgs,
    ListInstalledArgs, StatusArgs,
};
use crate::context::{AppContext, format_bytes};

pub async fn cmd_auth(ctx: &mut AppContext, args: AuthArgs) -> Result<()> {
    let store = ctx.auth_store();
    if args.delete {
        if let Ok(Some(sess)) = store.load()
            && let Ok(mut client) = ctx.new_client()
        {
            client.set_session(sess);
            let _ = client.invalidate_session().await;
        }
        store.delete()?;
        if ctx.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "logged_out",
                }))?
            );
        } else {
            println!("Logged out and removed stored credentials.");
        }
        return Ok(());
    }

    let mut client = ctx.new_client()?;
    let session = if let Some(code) = args.code {
        client.login_with_auth_code(&code).await?
    } else if let Some(token) = args.token {
        client.login_with_exchange_token(&token).await?
    } else {
        let url = client.auth_url();
        println!("Open the following URL in your browser and sign in to Epic Games:\n");
        println!("  {url}\n");
        println!("Copy the \"authorizationCode\" value from the resulting JSON page.");
        print!("Authorization code: ");
        io::stdout().flush()?;
        let mut input = Zeroizing::new(String::new());
        io::stdin().read_line(&mut input)?;
        let code = input.trim();
        if code.is_empty() {
            bail!("No authorization code provided.");
        }
        client.login_with_auth_code(code).await?
    };

    store.save(&session)?;
    if ctx.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "authenticated",
                "display_name": session.display_name,
                "account_id": session.account_id,
                "expires_at": session.expires_at,
            }))?
        );
    } else {
        println!(
            "Successfully logged in as {} ({}).",
            session.display_name, session.account_id
        );
    }
    Ok(())
}

pub async fn cmd_status(ctx: &mut AppContext, args: StatusArgs) -> Result<()> {
    let installed = ctx.db.list_installed_games(false)?;
    let library = ctx.db.list_library_games(None)?;

    let (logged_in, account, account_id) = if args.offline {
        match ctx.auth_store().load()? {
            Some(s) => (true, Some(s.display_name), Some(s.account_id)),
            None => (false, None, None),
        }
    } else {
        match ctx.authenticated_client().await {
            Ok((_, s)) => (true, Some(s.display_name), Some(s.account_id)),
            Err(_) => (false, None, None),
        }
    };

    if ctx.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "logged_in": logged_in,
                "account": account,
                "account_id": account_id,
                "games_cached": library.len(),
                "games_installed": installed.len(),
                "config_file": ctx.paths.config_file,
                "data_dir": ctx.paths.data_dir,
            }))?
        );
    } else {
        println!("era v{}", env!("CARGO_PKG_VERSION"));
        println!(
            "Account:         {}",
            account
                .map(|n| format!("{n} ({})", account_id.unwrap_or_default()))
                .unwrap_or_else(|| "<not logged in>".into())
        );
        println!("Cached titles:   {}", library.len());
        println!("Installed games: {}", installed.len());
        println!("Config file:     {}", ctx.paths.config_file.display());
        println!("Data directory:  {}", ctx.paths.data_dir.display());
    }
    Ok(())
}

pub async fn cmd_list(ctx: &mut AppContext, args: ListArgs) -> Result<()> {
    let platform = ctx.default_platform(args.platform.as_deref()).to_string();
    let mut games = ctx.db.list_library_games(Some(&platform))?;

    if args.refresh || games.is_empty() {
        let (client, _) = ctx.authenticated_client().await?;
        games = ctx.refresh_library(&client, &platform).await?;
    }

    // Filter out non-installable 3rd-party launcher games and optional DLCs
    let filtered: Vec<_> = games
        .into_iter()
        .filter(|g| g.third_party_store.is_none())
        .filter(|g| args.dlcs || !g.is_dlc)
        .collect();

    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&filtered)?);
    } else if args.csv {
        println!("app_name,title,version,platform,is_dlc");
        for g in &filtered {
            println!(
                "{},\"{}\",{},{},{}",
                g.app_name,
                g.title.replace('"', "\"\""),
                g.build_version,
                g.platform,
                g.is_dlc
            );
        }
    } else {
        println!("Available games ({}, {} total):", platform, filtered.len());
        for g in &filtered {
            let tag = if g.is_dlc { " [DLC]" } else { "" };
            println!(
                " * {}{} (App: {} | Version: {})",
                g.title, tag, g.app_name, g.build_version
            );
        }
    }
    Ok(())
}

pub async fn cmd_list_installed(ctx: &mut AppContext, args: ListInstalledArgs) -> Result<()> {
    let installed = ctx.db.list_installed_games(args.dlcs)?;

    let mut latest_versions = std::collections::HashMap::new();
    if args.check_updates && !installed.is_empty() {
        let (client, _) = ctx.authenticated_client().await?;
        let mut platforms: Vec<String> = installed.iter().map(|g| g.platform.clone()).collect();
        platforms.sort();
        platforms.dedup();
        for plat in platforms {
            let refreshed = ctx.refresh_library(&client, &plat).await?;
            for lg in refreshed {
                latest_versions.insert((lg.app_name, lg.platform), lg.build_version);
            }
        }
    }

    if ctx.json_output {
        let out: Vec<_> = installed
            .iter()
            .map(|g| {
                let latest = latest_versions.get(&(g.app_name.clone(), g.platform.clone()));
                let update_available = latest.map(|v| v != &g.version).unwrap_or(false);
                serde_json::json!({
                    "app_name": g.app_name,
                    "title": g.title,
                    "version": g.version,
                    "latest_version": latest,
                    "update_available": update_available,
                    "platform": g.platform,
                    "install_path": g.install_path,
                    "install_size": g.install_size,
                    "needs_verification": g.needs_verification,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if args.csv {
        println!("app_name,title,version,platform,install_size,install_path");
        for g in &installed {
            println!(
                "{},\"{}\",{},{},{},\"{}\"",
                g.app_name,
                g.title.replace('"', "\"\""),
                g.version,
                g.platform,
                g.install_size,
                g.install_path.display()
            );
        }
    } else {
        println!("Installed games ({}):", installed.len());
        for g in &installed {
            let update_str = match latest_versions.get(&(g.app_name.clone(), g.platform.clone())) {
                Some(v) if v != &g.version => format!(" [UPDATE AVAILABLE: {v}]"),
                _ => String::new(),
            };
            let verify_str = if g.needs_verification {
                " [NEEDS VERIFICATION]"
            } else {
                ""
            };
            println!(
                " * {} (App: {} | Version: {} | Size: {}){}{}",
                g.title,
                g.app_name,
                g.version,
                format_bytes(g.install_size),
                update_str,
                verify_str
            );
            if args.show_dirs {
                println!("   Path: {}", g.install_path.display());
            }
        }
    }
    Ok(())
}

pub async fn cmd_info(ctx: &mut AppContext, args: InfoArgs) -> Result<()> {
    let maybe_path = Path::new(&args.target);
    if maybe_path.is_file() {
        let raw = std::fs::read(maybe_path)?;
        let m = Manifest::parse(&raw)?;
        let summary = manifest_summary_json(&m);
        if ctx.json_output {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            println!("Manifest:      {}", maybe_path.display());
            println!("App Name:      {}", m.meta.app_name);
            println!("Version:       {}", m.meta.build_version);
            print_manifest_summary(&m);
        }
        return Ok(());
    }

    let app_name = ctx.resolve_app(&args.target)?;
    let platform = ctx.default_platform(args.platform.as_deref()).to_string();
    let mut lib_game = ctx.db.get_library_game(&app_name, &platform)?;
    let mut client_opt = None;
    if lib_game.is_none() && !args.offline {
        let (client, _) = ctx.authenticated_client().await?;
        ctx.refresh_library(&client, &platform).await?;
        lib_game = ctx.db.get_library_game(&app_name, &platform)?;
        client_opt = Some(client);
    }
    let installed = ctx.db.get_installed_game(&app_name)?;

    // Resolve manifest for download/install size and metadata summary:
    // - Online: fetch latest manifest for the target platform (falling back to local cache on error).
    // - Offline: load local cached manifest if the game is installed (zero network calls).
    let manifest = if !args.offline
        && let Some(g) = &lib_game
        && g.third_party_store.is_none()
    {
        let client = match client_opt {
            Some(c) => Some(c),
            None => match ctx.authenticated_client().await {
                Ok((c, _)) => Some(c),
                Err(e) => {
                    tracing::warn!(error = %e, "Skipping online manifest lookup (not authenticated)");
                    None
                }
            },
        };
        if let Some(client) = client {
            match fetch_decrypted_manifest(
                &client,
                &g.namespace,
                &g.catalog_item_id,
                &g.app_name,
                &platform,
                ctx.config.general.disable_https,
            )
            .await
            {
                Ok(m) => Some(m),
                Err(e) => {
                    tracing::warn!(
                        app = %g.app_name,
                        %platform,
                        error = %e,
                        "Failed to fetch remote manifest; falling back to local cache if available"
                    );
                    load_cached_installed_manifest(ctx, installed.as_ref())?
                }
            }
        } else {
            load_cached_installed_manifest(ctx, installed.as_ref())?
        }
    } else {
        load_cached_installed_manifest(ctx, installed.as_ref())?
    };

    if ctx.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "library": lib_game,
                "manifest": manifest.as_ref().map(manifest_summary_json),
                "installed": installed,
            }))?
        );
    } else {
        if let Some(g) = &lib_game {
            println!("Title:        {}", g.title);
            println!("App Name:     {}", g.app_name);
            println!("Platform:     {}", g.platform);
            println!("Version:      {}", g.build_version);
            println!("Namespace:    {}", g.namespace);
            println!("Catalog ID:   {}", g.catalog_item_id);
            println!("Offline OK:   {}", g.can_run_offline);
            println!("Cloud Saves:  {}", g.cloud_save_folder.is_some());
        }
        if let Some(m) = &manifest {
            println!("--- Manifest ---");
            print_manifest_summary(m);
        }
        if let Some(ig) = &installed {
            println!("--- Installed ---");
            println!("Install Path: {}", ig.install_path.display());
            println!("Installed Ver:{}", ig.version);
            println!("Executable:   {}", ig.executable);
            println!("Install Size: {}", format_bytes(ig.install_size));
        }
    }
    Ok(())
}

fn manifest_summary_json(m: &Manifest) -> serde_json::Value {
    serde_json::json!({
        "app_name": m.meta.app_name,
        "build_version": m.meta.build_version,
        "build_id": m.meta.effective_build_id(),
        "feature_level": m.meta.feature_level,
        "launch_exe": m.meta.launch_exe,
        "launch_command": m.meta.launch_command,
        "files": m.files.len(),
        "chunks": m.chunks.len(),
        "download_size": m.total_download_size(),
        "install_size": m.total_install_size(),
        "total_install_size": m.total_install_size(),
        "install_tags": m.install_tags(),
        "custom_fields": m.custom_fields,
    })
}

fn print_manifest_summary(m: &Manifest) {
    println!("Build ID:      {}", m.meta.effective_build_id());
    println!("Feature Level: {}", m.meta.feature_level);
    println!("Launch Exe:    {}", m.meta.launch_exe);
    println!("Files:         {}", m.files.len());
    println!("Chunks:        {}", m.chunks.len());
    println!("Download Size: {}", format_bytes(m.total_download_size()));
    println!("Install Size:  {}", format_bytes(m.total_install_size()));
    let tags = m.install_tags();
    if !tags.is_empty() {
        println!("Install Tags:  {}", tags.join(", "));
    }
}

async fn fetch_decrypted_manifest(
    client: &era_api::EpicClient,
    namespace: &str,
    catalog_item_id: &str,
    app_name: &str,
    platform: &str,
    disable_https: bool,
) -> Result<Manifest> {
    let info = client
        .get_manifest_download_info(namespace, catalog_item_id, app_name, platform, "Live")
        .await?;
    let raw = client.download_manifest_bytes(&info, disable_https).await?;
    let mut m = Manifest::parse(&raw)?;
    m.decrypt(&info.secrets)?;
    Ok(m)
}

fn load_cached_installed_manifest(
    ctx: &AppContext,
    installed: Option<&era_store::InstalledGame>,
) -> Result<Option<Manifest>> {
    let Some(ig) = installed else {
        return Ok(None);
    };
    if ig.manifest_file.is_empty() {
        return Ok(None);
    }
    let Some(raw) = load_manifest_blob(&ctx.paths, &ig.manifest_file)? else {
        return Ok(None);
    };
    Ok(Some(Manifest::parse(&raw)?))
}

pub async fn cmd_list_files(ctx: &mut AppContext, args: ListFilesArgs) -> Result<()> {
    let manifest = if Path::new(&args.target).is_file() {
        let raw = std::fs::read(&args.target)?;
        Manifest::parse(&raw)?
    } else {
        let app_name = ctx.resolve_app(&args.target)?;
        if let Some(ig) = ctx.db.get_installed_game(&app_name)?
            && let Some(raw) = load_manifest_blob(&ctx.paths, &ig.manifest_file)?
        {
            Manifest::parse(&raw)?
        } else {
            let platform = ctx.default_platform(args.platform.as_deref()).to_string();
            let (client, _) = ctx.authenticated_client().await?;
            let game = match ctx.db.get_library_game(&app_name, &platform)? {
                Some(g) => g,
                None => {
                    ctx.refresh_library(&client, &platform).await?;
                    ctx.db
                        .get_library_game(&app_name, &platform)?
                        .with_context(|| format!("App '{app_name}' not found for {platform}"))?
                }
            };
            let info = client
                .get_manifest_download_info(
                    &game.namespace,
                    &game.catalog_item_id,
                    &game.app_name,
                    &platform,
                    "Live",
                )
                .await?;
            let raw = client
                .download_manifest_bytes(&info, ctx.config.general.disable_https)
                .await?;
            let mut m = Manifest::parse(&raw)?;
            m.decrypt(&info.secrets)?;
            m
        }
    };

    let files: Vec<_> = manifest
        .files
        .iter()
        .filter(|f| match &args.install_tag {
            Some(tag) => f.install_tags.iter().any(|t| t == tag),
            None => true,
        })
        .collect();

    if ctx.json_output {
        let out: Vec<_> = files
            .iter()
            .map(|f| {
                serde_json::json!({
                    "filename": f.filename,
                    "size": f.file_size,
                    "sha1": hex::encode(f.sha_hash),
                    "executable": f.is_executable(),
                    "install_tags": f.install_tags,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if args.hashlist {
        for f in files {
            println!("{} *{}", hex::encode(f.sha_hash), f.filename);
        }
    } else {
        for f in files {
            println!("{:>10}  {}", format_bytes(f.file_size), f.filename);
        }
    }
    Ok(())
}

pub fn cmd_alias(ctx: &mut AppContext, args: AliasArgs) -> Result<()> {
    match args.action {
        AliasAction::Add { app, alias } => {
            let resolved = ctx.resolve_app(&app).unwrap_or(app);
            ctx.config.aliases.insert(alias.clone(), resolved.clone());
            ctx.config.save(&ctx.paths.config_file)?;
            println!("Added alias '{alias}' -> '{resolved}'.");
        }
        AliasAction::Remove { alias } => {
            if ctx.config.aliases.remove(&alias).is_some() {
                ctx.config.save(&ctx.paths.config_file)?;
                println!("Removed alias '{alias}'.");
            } else {
                println!("Alias '{alias}' not found.");
            }
        }
        AliasAction::List => {
            if ctx.json_output {
                println!("{}", serde_json::to_string_pretty(&ctx.config.aliases)?);
            } else if ctx.config.aliases.is_empty() {
                println!("No aliases configured.");
            } else {
                for (k, v) in &ctx.config.aliases {
                    println!("  {k} -> {v}");
                }
            }
        }
    }
    Ok(())
}

pub fn cmd_config(ctx: &mut AppContext, args: ConfigArgs) -> Result<()> {
    match args.action {
        ConfigAction::Path => {
            println!("Config file: {}", ctx.paths.config_file.display());
            println!("Database:    {}", ctx.paths.db_file.display());
            println!("Auth store:  {}", ctx.paths.auth_file.display());
            println!("Manifests:   {}", ctx.paths.manifests_dir.display());
        }
        ConfigAction::Show => {
            println!("{}", toml::to_string_pretty(&ctx.config)?);
        }
        ConfigAction::Init => {
            ctx.config.save(&ctx.paths.config_file)?;
            println!("Wrote configuration to {}", ctx.paths.config_file.display());
        }
    }
    Ok(())
}

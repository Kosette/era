use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use era_manifest::{sanitize_filename_component, validate_relative_path};
use serde::Serialize;
use tempfile::Builder;
use tracing::{info, warn};

use crate::cli::LaunchArgs;
use crate::context::{AppContext, require_installed};

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedLaunchPlan {
    pub app_name: String,
    pub game_directory: PathBuf,
    pub working_directory: PathBuf,
    pub executable: PathBuf,
    pub command_prefix: Vec<String>,
    pub game_args: Vec<String>,
    pub epic_args: Vec<String>,
    pub user_args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub pre_launch_command: Option<String>,
    pub pre_launch_wait: bool,
}

impl ResolvedLaunchPlan {
    pub fn full_argv(&self) -> Vec<String> {
        let mut argv = self.command_prefix.clone();
        argv.push(self.executable.to_string_lossy().into_owned());
        argv.extend(self.game_args.iter().cloned());
        argv.extend(self.epic_args.iter().cloned());
        argv.extend(self.user_args.iter().cloned());
        argv
    }
}

pub async fn cmd_launch(ctx: &mut AppContext, args: LaunchArgs) -> Result<()> {
    let app_name = ctx.resolve_app(&args.app)?;
    let ig = require_installed(&ctx.db, &app_name)?;
    let lib_game = ctx.db.get_library_game(&app_name, &ig.platform)?;
    let game_cfg = ctx.config.games.get(&app_name).cloned().unwrap_or_default();
    let defaults = &ctx.config.launch_defaults;

    let offline = args.offline || game_cfg.offline.unwrap_or(defaults.offline);
    let preview_only = args.dry_run || ctx.json_output;

    // Resolve and strictly validate relative executable path against install directory.
    let raw_exe = args
        .override_exe
        .as_deref()
        .or(game_cfg.override_exe.as_deref())
        .unwrap_or(&ig.executable);
    let rel_exe = validate_relative_path(raw_exe)
        .with_context(|| format!("Invalid executable path '{raw_exe}'"))?;
    let exe_path = ig.install_path.join(&rel_exe);
    if !exe_path.exists() {
        bail!(
            "Game executable not found at '{}'. Try running `era verify {}`.",
            exe_path.display(),
            app_name
        );
    }
    let canon_install = std::fs::canonicalize(&ig.install_path)
        .with_context(|| format!("Invalid install path '{}'", ig.install_path.display()))?;
    let canon_exe = std::fs::canonicalize(&exe_path)
        .with_context(|| format!("Failed to resolve executable '{}'", exe_path.display()))?;
    if !canon_exe.starts_with(&canon_install) {
        bail!(
            "Refusing to launch executable '{}' that resolves outside installation directory '{}'.",
            exe_path.display(),
            ig.install_path.display()
        );
    }
    let launch_install = strip_windows_verbatim_prefix(canon_install);
    let launch_exe = strip_windows_verbatim_prefix(canon_exe);
    let working_dir = launch_exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| launch_install.clone());

    // Build wrapper + Wine prefix command cleanly.
    let mut command_prefix = Vec::new();
    if let Some(wrapper) = args
        .wrapper
        .as_deref()
        .or(game_cfg.wrapper.as_deref())
        .or(defaults.wrapper.as_deref())
    {
        command_prefix.extend(split_command_line(wrapper));
    }

    let is_windows_binary = ig.platform.eq_ignore_ascii_case("Windows");
    let disable_wine = args.no_wine
        || !is_windows_binary
        || cfg!(target_os = "windows")
        || game_cfg.no_wine.unwrap_or(defaults.no_wine);

    let mut env: BTreeMap<String, String> = defaults.env.clone();
    env.extend(game_cfg.env.clone());

    if !disable_wine {
        let wine_bin = args
            .wine
            .as_deref()
            .or(game_cfg.wine_bin.as_deref())
            .or(defaults.wine_bin.as_deref())
            .unwrap_or("wine");
        command_prefix.push(wine_bin.to_string());

        if let Some(pfx) = args
            .wine_prefix
            .as_ref()
            .or(game_cfg.wine_prefix.as_ref())
            .or(defaults.wine_prefix.as_ref())
        {
            env.insert("WINEPREFIX".into(), pfx.to_string_lossy().into_owned());
        }
    }

    // Build game arguments using Windows-safe splitting so backslashes in manifest paths are preserved.
    let mut game_args = Vec::new();
    if !ig.launch_params.trim().is_empty() {
        game_args.extend(split_game_args(&ig.launch_params));
    }
    if let Some(extra) = lib_game.as_ref().and_then(|g| g.additional_cmd.as_deref())
        && !extra.trim().is_empty()
    {
        game_args.extend(split_game_args(extra));
    }

    let (exchange_code, account_id, display_name, ovt_path) = if offline {
        if !ig.can_run_offline {
            warn!("Game is marked as requiring online authentication; offline launch may fail.");
        }
        let saved = ctx.auth_store().load()?;
        let acc = saved
            .as_ref()
            .map(|s| s.account_id.clone())
            .unwrap_or_else(|| "00000000000000000000000000000000".into());
        let name = args
            .override_username
            .clone()
            .or_else(|| saved.map(|s| s.display_name))
            .unwrap_or_else(|| "Player".into());
        (String::new(), acc, name, None)
    } else if preview_only {
        // Avoid requesting live one-time credentials or writing .ovt files during dry-run/JSON preview.
        let saved = ctx.auth_store().load()?;
        let acc = saved
            .as_ref()
            .map(|s| s.account_id.clone())
            .unwrap_or_else(|| "<ACCOUNT_ID>".into());
        let name = args
            .override_username
            .clone()
            .or_else(|| saved.map(|s| s.display_name))
            .unwrap_or_else(|| "<DISPLAY_NAME>".into());
        let ovt = if ig.requires_ot {
            Some(PathBuf::from("<OWNERSHIP_TOKEN_FILE>"))
        } else {
            None
        };
        ("<EXCHANGE_CODE>".to_string(), acc, name, ovt)
    } else {
        let (client, session) = ctx.authenticated_client().await?;
        info!("Requesting one-time Epic exchange code...");
        let ex = client.get_game_exchange_code().await?;
        let ovt = if ig.requires_ot {
            if let Some(lg) = &lib_game {
                info!("Requesting Epic ownership token (.ovt)...");
                let bytes = client
                    .get_ownership_token(&lg.namespace, &lg.catalog_item_id)
                    .await?;
                let ovt_file = write_ovt_file(
                    &ctx.paths.tmp_dir,
                    &lg.namespace,
                    &lg.catalog_item_id,
                    &bytes,
                )?;
                Some(ovt_file)
            } else {
                None
            }
        } else {
            None
        };
        let name = args
            .override_username
            .clone()
            .unwrap_or(session.display_name);
        (ex.code.expose().to_string(), session.account_id, name, ovt)
    };

    let (default_lang, _) = ctx.config.locale_parts();
    let language = args.language.or(game_cfg.language).unwrap_or(default_lang);

    let mut epic_args = vec![
        "-AUTH_LOGIN=unused".to_string(),
        format!("-AUTH_PASSWORD={exchange_code}"),
        "-AUTH_TYPE=exchangecode".to_string(),
        format!("-epicapp={app_name}"),
        "-epicenv=Prod".to_string(),
    ];
    if let Some(ovt) = ovt_path {
        epic_args.push(format!("-epicovt={}", ovt.display()));
    }
    epic_args.push("-EpicPortal".to_string());
    epic_args.push(format!("-epicusername={display_name}"));
    epic_args.push(format!("-epicuserid={account_id}"));
    epic_args.push(format!("-epiclocale={language}"));
    if let Some(lg) = &lib_game
        && !lg.namespace.is_empty()
    {
        epic_args.push(format!("-epicsandboxid={}", lg.namespace));
    }

    let mut user_args = Vec::new();
    if let Some(cfg_args) = &game_cfg.start_params {
        user_args.extend(split_game_args(cfg_args));
    }
    user_args.extend(args.extra_args);

    let plan = ResolvedLaunchPlan {
        app_name: app_name.clone(),
        game_directory: launch_install,
        working_directory: working_dir,
        executable: launch_exe,
        command_prefix,
        game_args,
        epic_args,
        user_args,
        env,
        pre_launch_command: game_cfg.pre_launch_command,
        pre_launch_wait: game_cfg.pre_launch_wait.unwrap_or(true),
    };

    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }

    let argv = plan.full_argv();
    if args.dry_run {
        println!("Working directory: {}", plan.working_directory.display());
        if !plan.env.is_empty() {
            println!("Environment:");
            for (k, v) in &plan.env {
                println!("  {k}={v}");
            }
        }
        let cmdline = argv
            .iter()
            .map(|a| {
                shlex::try_quote(a)
                    .map(|q| q.into_owned())
                    .unwrap_or_else(|_| format!("{a:?}"))
            })
            .collect::<Vec<_>>()
            .join(" ");
        println!("Command:\n  {cmdline}");
        return Ok(());
    }

    // Run optional pre-launch command cleanly without shell injection.
    if let Some(pre_cmd) = &plan.pre_launch_command {
        let parts = split_command_line(pre_cmd);
        if let Some((prog, rest)) = parts.split_first() {
            info!(command = %pre_cmd, "Running pre-launch command");
            let mut child = Command::new(prog)
                .args(rest)
                .current_dir(&plan.working_directory)
                .envs(&plan.env)
                .spawn()
                .with_context(|| format!("Failed to spawn pre-launch command '{pre_cmd}'"))?;
            if plan.pre_launch_wait {
                let status = child.wait()?;
                if !status.success() {
                    warn!(%status, "Pre-launch command exited with non-zero status");
                }
            }
        }
    }

    let (program, rest) = argv.split_first().context("Empty launch command")?;
    info!(%program, cwd = %plan.working_directory.display(), "Launching game");
    let status = Command::new(program)
        .args(rest)
        .current_dir(&plan.working_directory)
        .envs(&plan.env)
        .status()
        .with_context(|| format!("Failed to launch '{program}'"))?;

    if !status.success() {
        bail!("Game process exited with {status}");
    }
    Ok(())
}

/// Splits a configured command string (`wrapper` or `pre_launch_command`) into argv tokens.
/// Uses POSIX shell splitting on Unix and backslash-preserving splitting on Windows.
pub(crate) fn split_command_line(input: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        split_game_args(input)
    }
    #[cfg(not(windows))]
    {
        shlex::split(input).unwrap_or_else(|| split_game_args(input))
    }
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

#[cfg(not(windows))]
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    path
}

/// Splits game command-line arguments on whitespace while respecting double/single quotes
/// WITHOUT treating Windows backslashes (`\`) as escape characters (matching non-POSIX splitting).
pub(crate) fn split_game_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut has_token = false;

    for ch in input.chars() {
        match in_quote {
            Some(q) if ch == q => {
                in_quote = None;
            }
            Some(_) => {
                cur.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                in_quote = Some(ch);
                has_token = true;
            }
            None if ch.is_whitespace() => {
                if has_token || !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            None => {
                cur.push(ch);
                has_token = true;
            }
        }
    }

    if has_token || !cur.is_empty() {
        args.push(cur);
    }
    args
}

fn write_ovt_file(
    tmp_dir: &std::path::Path,
    ns: &str,
    cat_id: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    std::fs::create_dir_all(tmp_dir)?;
    let safe_name = sanitize_filename_component(&format!("{ns}{cat_id}"));
    let target = tmp_dir.join(format!("{safe_name}.ovt"));
    let mut tmp = Builder::new()
        .prefix(".ovt.")
        .suffix(".tmp")
        .tempfile_in(tmp_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_game_args_preserves_windows_backslashes_and_quotes() {
        let parsed = split_game_args(r#"-config=Data\game.ini -path="C:\My Games\Test" -windowed"#);
        assert_eq!(
            parsed,
            vec![
                r"-config=Data\game.ini",
                r"-path=C:\My Games\Test",
                "-windowed",
            ]
        );
    }

    #[test]
    fn split_command_line_handles_wrapper_args_and_quotes() {
        let parts = split_command_line(r#"gamemoderun mangohud --config "my dir/cfg.conf""#);
        assert_eq!(
            parts,
            vec!["gamemoderun", "mangohud", "--config", "my dir/cfg.conf"]
        );
    }
}

mod cli;
mod commands;
mod context;

use anyhow::Result;
use clap::{CommandFactory, Parser};
use clap_complete::generate;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Command};
use crate::context::AppContext;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    let default_level = if cli.verbose { "debug" } else { "warn" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    if let Command::Completions { shell } = cli.command {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "era", &mut std::io::stdout());
        return Ok(());
    }

    let mut ctx = AppContext::open(cli.data_dir.as_deref(), cli.api_timeout, cli.yes, cli.json)?;

    match cli.command {
        Command::Auth(args) => commands::auth_library::cmd_auth(&mut ctx, args).await,
        Command::Status(args) => commands::auth_library::cmd_status(&mut ctx, args).await,
        Command::List(args) => commands::auth_library::cmd_list(&mut ctx, args).await,
        Command::ListInstalled(args) => {
            commands::auth_library::cmd_list_installed(&mut ctx, args).await
        }
        Command::Info(args) => commands::auth_library::cmd_info(&mut ctx, args).await,
        Command::ListFiles(args) => commands::auth_library::cmd_list_files(&mut ctx, args).await,
        Command::Install(args) => commands::install::cmd_install(&mut ctx, args).await,
        Command::Repair(args) => commands::install::cmd_repair(&mut ctx, args).await,
        Command::Verify(args) => commands::install::cmd_verify(&mut ctx, args),
        Command::Import(args) => commands::install::cmd_import(&mut ctx, args).await,
        Command::Move(args) => commands::install::cmd_move(&mut ctx, args),
        Command::Uninstall(args) => commands::install::cmd_uninstall(&mut ctx, args),
        Command::Launch(args) => commands::launch::cmd_launch(&mut ctx, args).await,
        Command::ListSaves(args) => commands::saves::cmd_list_saves(&mut ctx, args).await,
        Command::DownloadSaves(args) => commands::saves::cmd_download_saves(&mut ctx, args).await,
        Command::SyncSaves(args) => commands::saves::cmd_sync_saves(&mut ctx, args).await,
        Command::CleanSaves(args) => commands::saves::cmd_clean_saves(&mut ctx, args).await,
        Command::Cleanup(args) => commands::cleanup::cmd_cleanup(&mut ctx, args),
        Command::Alias(args) => commands::auth_library::cmd_alias(&mut ctx, args),
        Command::Config(args) => commands::auth_library::cmd_config(&mut ctx, args),
        Command::Completions { .. } => unreachable!(),
    }
}

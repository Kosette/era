//! Epic Cloud Saves synchronization (list, download, sync, package/upload, and cleanup).
//!
//! Security & edge-case guarantees:
//! - Every remote file inside a cloud save manifest is validated with `validate_relative_path`
//!   so poisoned cloud manifests can never write outside the local save directory.
//! - Every downloaded cloud save chunk is verified via SHA-1 / rolling hash before extraction.
//! - File writes are performed atomically via temp file + rename with symlink containment.
//! - Uploads strictly respect `CloudIncludeList` / `CloudExcludeList` glob filters unless disabled.

mod clean;
mod package;
mod sync;

use std::fs;

use anyhow::Result;
use era_manifest::sanitize_filename_component;

use crate::cli::{DownloadSavesArgs, ListSavesArgs};
use crate::context::AppContext;

pub use clean::cmd_clean_saves;
pub use sync::cmd_sync_saves;

pub async fn cmd_list_saves(ctx: &mut AppContext, args: ListSavesArgs) -> Result<()> {
    let (client, _) = ctx.authenticated_client().await?;
    let app_filter = args
        .app
        .as_ref()
        .map(|q| ctx.resolve_app(q).unwrap_or_else(|_| q.clone()));

    let saves = client
        .list_cloud_save_manifests(app_filter.as_deref())
        .await?;
    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&saves)?);
    } else if saves.is_empty() {
        println!("No cloud saves found.");
    } else {
        println!("Cloud saves ({}):", saves.len());
        for s in &saves {
            println!(
                " * {} | {} (modified {})",
                s.app_name,
                s.manifest_name,
                s.last_modified.format("%Y-%m-%d %H:%M:%S UTC")
            );
        }
    }
    Ok(())
}

pub async fn cmd_download_saves(ctx: &mut AppContext, args: DownloadSavesArgs) -> Result<()> {
    let (client, _) = ctx.authenticated_client().await?;
    let app_filter = args
        .app
        .as_ref()
        .map(|q| ctx.resolve_app(q).unwrap_or_else(|_| q.clone()));

    let base_out = args
        .output_dir
        .unwrap_or_else(|| ctx.config.general.install_dir.join(".saves"));
    fs::create_dir_all(&base_out)?;

    let resp = client.get_cloud_saves(app_filter.as_deref(), false).await?;
    let mut downloaded = 0usize;

    for (remote_path, entry) in &resp.files {
        if !remote_path.ends_with(".manifest") {
            continue;
        }
        let parts: Vec<&str> = remote_path.split('/').collect();
        if parts.len() < 5 {
            continue;
        }
        let app = sanitize_filename_component(parts[2]);
        let manifest_name = parts[4];
        let stamp_dir = sanitize_filename_component(manifest_name.trim_end_matches(".manifest"));
        let dest = base_out.join(&app).join(&stamp_dir);
        let Some(read_link) = &entry.read_link else {
            continue;
        };

        println!(
            "Downloading cloud save {app}/{manifest_name} -> {}",
            dest.display()
        );
        sync::download_single_save(&client, remote_path, read_link, &resp.files, &dest).await?;
        downloaded += 1;
    }

    println!("Downloaded {downloaded} cloud save snapshot(s).");
    Ok(())
}

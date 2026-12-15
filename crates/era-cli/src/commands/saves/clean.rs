//! Epic Cloud Saves cleanup: detect and remove broken manifests and orphaned chunks
//! while protecting apps that experience transient network/server errors.

use std::collections::HashSet;

use anyhow::Result;
use era_api::ApiError;
use era_manifest::Manifest;
use futures::stream::{self, StreamExt};
use serde::Serialize;
use tracing::{debug, warn};

use crate::cli::CleanSavesArgs;
use crate::context::AppContext;

#[derive(Debug, Clone)]
enum ManifestInspectOutcome {
    /// Successfully downloaded & parsed manifest with all its referenced chunk remote paths.
    Parsed { chunk_paths: Vec<String> },
    /// Manifest is definitively missing (404), has no readLink, is empty, or failed binary parse.
    Broken { reason: String },
    /// Transient fetch failure (5xx / network error): app must be protected from orphan deletion.
    TransientError { reason: String },
}

#[derive(Debug, Default, Serialize)]
pub struct CloudSaveCleanupPlan {
    pub broken_manifests: Vec<String>,
    pub incomplete_manifests_kept: Vec<String>,
    pub orphan_chunks: Vec<String>,
    pub protected_apps: Vec<String>,
}

impl CloudSaveCleanupPlan {
    pub fn deletion_targets(&self) -> Vec<String> {
        let mut targets =
            Vec::with_capacity(self.broken_manifests.len() + self.orphan_chunks.len());
        targets.extend(self.broken_manifests.iter().cloned());
        targets.extend(self.orphan_chunks.iter().cloned());
        targets
    }
}

#[derive(Debug, Default, Serialize)]
pub struct CloudSaveCleanupReport {
    pub dry_run: bool,
    pub broken_manifests: Vec<String>,
    pub incomplete_manifests_kept: Vec<String>,
    pub orphan_chunks: Vec<String>,
    pub protected_apps: Vec<String>,
    pub deleted_count: usize,
    pub failed_deletions: Vec<String>,
}

fn cloud_save_app_name(remote_path: &str) -> Option<&str> {
    remote_path.split('/').nth(2)
}

fn cloud_save_prefix(remote_path: &str) -> Option<String> {
    let parts: Vec<&str> = remote_path.split('/').take(3).collect();
    if parts.len() == 3 {
        Some(parts.join("/"))
    } else {
        None
    }
}

fn plan_cloud_save_cleanup(
    all_remote_paths: &HashSet<String>,
    inspected_manifests: Vec<(String, ManifestInspectOutcome)>,
    delete_incomplete: bool,
) -> CloudSaveCleanupPlan {
    let mut broken_manifests = Vec::new();
    let mut incomplete_manifests_kept = Vec::new();
    let mut used_chunks: HashSet<String> = HashSet::new();
    let mut protected_apps: HashSet<String> = HashSet::new();

    for (manifest_path, outcome) in inspected_manifests {
        let app = cloud_save_app_name(&manifest_path)
            .unwrap_or_default()
            .to_string();

        match outcome {
            ManifestInspectOutcome::Broken { reason } => {
                warn!(manifest = %manifest_path, %reason, "Marking broken cloud save manifest for deletion");
                broken_manifests.push(manifest_path);
            }
            ManifestInspectOutcome::TransientError { reason } => {
                warn!(
                    manifest = %manifest_path,
                    app = %app,
                    %reason,
                    "Transient error reading manifest; protecting app chunks from deletion"
                );
                if !app.is_empty() {
                    protected_apps.insert(app);
                }
            }
            ManifestInspectOutcome::Parsed { chunk_paths } => {
                let total_chunks = chunk_paths.len();
                let missing_chunks = chunk_paths
                    .iter()
                    .filter(|p| !all_remote_paths.contains(*p))
                    .count();

                // Guard: `total_chunks == 0` is a valid empty save snapshot, never treat as missing all chunks.
                if total_chunks > 0 && missing_chunks == total_chunks {
                    warn!(
                        manifest = %manifest_path,
                        total_chunks,
                        "All chunks missing for cloud save manifest; marking for deletion"
                    );
                    broken_manifests.push(manifest_path);
                } else if missing_chunks > 0 && missing_chunks < total_chunks {
                    if delete_incomplete {
                        warn!(
                            manifest = %manifest_path,
                            missing_chunks,
                            total_chunks,
                            "Incomplete cloud save manifest marked for deletion (--delete-incomplete)"
                        );
                        broken_manifests.push(manifest_path);
                    } else {
                        warn!(
                            manifest = %manifest_path,
                            missing_chunks,
                            total_chunks,
                            "Incomplete cloud save kept (run `era download-saves` then re-run with `--delete-incomplete`)"
                        );
                        incomplete_manifests_kept.push(manifest_path);
                        for cp in chunk_paths {
                            used_chunks.insert(cp);
                        }
                    }
                } else {
                    for cp in chunk_paths {
                        used_chunks.insert(cp);
                    }
                }
            }
        }
    }

    let mut orphan_chunks = Vec::new();
    for remote_path in all_remote_paths {
        if remote_path.ends_with(".manifest") || used_chunks.contains(remote_path) {
            continue;
        }
        if let Some(app) = cloud_save_app_name(remote_path)
            && protected_apps.contains(app)
        {
            debug!(
                path = %remote_path,
                app,
                "Skipping chunk for protected app due to transient manifest error"
            );
            continue;
        }
        orphan_chunks.push(remote_path.clone());
    }

    broken_manifests.sort();
    incomplete_manifests_kept.sort();
    orphan_chunks.sort();
    let mut protected_sorted: Vec<String> = protected_apps.into_iter().collect();
    protected_sorted.sort();

    CloudSaveCleanupPlan {
        broken_manifests,
        incomplete_manifests_kept,
        orphan_chunks,
        protected_apps: protected_sorted,
    }
}

pub async fn cmd_clean_saves(ctx: &mut AppContext, args: CleanSavesArgs) -> Result<()> {
    let (client, _) = ctx.authenticated_client().await?;
    let app_filter = args
        .app
        .as_ref()
        .map(|q| ctx.resolve_app(q).unwrap_or_else(|_| q.clone()));

    let resp = client.get_cloud_saves(app_filter.as_deref(), false).await?;
    let all_remote_paths: HashSet<String> = resp.files.keys().cloned().collect();

    let manifest_entries: Vec<(String, Option<String>)> = resp
        .files
        .iter()
        .filter(|(p, _)| p.ends_with(".manifest"))
        .map(|(p, e)| (p.clone(), e.read_link.clone()))
        .collect();

    // Concurrently fetch & inspect all cloud save manifests (bounded to 8 concurrent requests).
    let inspected: Vec<(String, ManifestInspectOutcome)> =
        stream::iter(manifest_entries.into_iter().map(|(mpath, read_link)| {
            let client = client.clone();
            async move {
                let outcome = match read_link {
                    None => ManifestInspectOutcome::Broken {
                        reason: "missing readLink".into(),
                    },
                    Some(link) => match client.download_presigned(&link).await {
                        Ok(bytes) if bytes.is_empty() => ManifestInspectOutcome::Broken {
                            reason: "manifest is empty".into(),
                        },
                        Ok(bytes) => match Manifest::parse(&bytes) {
                            Ok(manifest) => {
                                let prefix = cloud_save_prefix(&mpath).unwrap_or_default();
                                let chunk_paths = manifest
                                    .chunks
                                    .iter()
                                    .map(|ci| {
                                        format!(
                                            "{prefix}/{}",
                                            ci.cdn_path(manifest.meta.feature_level)
                                        )
                                    })
                                    .collect();
                                ManifestInspectOutcome::Parsed { chunk_paths }
                            }
                            Err(e) => ManifestInspectOutcome::Broken {
                                reason: format!("corrupted manifest: {e}"),
                            },
                        },
                        Err(ApiError::HttpStatus { status: 404, .. }) => {
                            ManifestInspectOutcome::Broken {
                                reason: "HTTP 404 Not Found".into(),
                            }
                        }
                        Err(e) => ManifestInspectOutcome::TransientError {
                            reason: e.to_string(),
                        },
                    },
                };
                (mpath, outcome)
            }
        }))
        .buffer_unordered(8)
        .collect()
        .await;

    let plan = plan_cloud_save_cleanup(&all_remote_paths, inspected, args.delete_incomplete);
    let targets = plan.deletion_targets();

    let mut report = CloudSaveCleanupReport {
        dry_run: args.dry_run,
        broken_manifests: plan.broken_manifests,
        incomplete_manifests_kept: plan.incomplete_manifests_kept,
        orphan_chunks: plan.orphan_chunks,
        protected_apps: plan.protected_apps,
        deleted_count: 0,
        failed_deletions: Vec::new(),
    };

    if !args.dry_run && !targets.is_empty() {
        if !ctx.confirm(&format!(
            "Delete {} broken manifest(s) and {} orphaned chunk(s) ({} cloud file(s) total)?",
            report.broken_manifests.len(),
            report.orphan_chunks.len(),
            targets.len()
        ))? {
            println!("Aborted.");
            return Ok(());
        }

        let results: Vec<(String, Result<(), ApiError>)> =
            stream::iter(targets.into_iter().map(|remote_path| {
                let client = client.clone();
                async move {
                    let res = client.delete_cloud_save_file(&remote_path).await;
                    (remote_path, res)
                }
            }))
            .buffer_unordered(8)
            .collect()
            .await;

        for (path, res) in results {
            match res {
                Ok(()) => report.deleted_count += 1,
                Err(e) => {
                    warn!(path = %path, error = %e, "Failed to delete cloud save file");
                    report.failed_deletions.push(path);
                }
            }
        }
    }

    if ctx.json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if !report.incomplete_manifests_kept.is_empty() {
            println!(
                "Incomplete cloud saves kept ({}) — run `era download-saves` to back up, then re-run with `--delete-incomplete` to remove:",
                report.incomplete_manifests_kept.len()
            );
            for m in &report.incomplete_manifests_kept {
                println!("  [INCOMPLETE] {m}");
            }
        }
        if !report.protected_apps.is_empty() {
            println!(
                "Skipped orphan cleanup for app(s) with transient manifest errors: {}",
                report.protected_apps.join(", ")
            );
        }
        if report.broken_manifests.is_empty() && report.orphan_chunks.is_empty() {
            println!("Cloud saves are clean; nothing to delete.");
        } else if args.dry_run {
            println!(
                "Dry run: would delete {} broken manifest(s) and {} orphaned chunk(s).",
                report.broken_manifests.len(),
                report.orphan_chunks.len()
            );
        } else {
            println!(
                "Deleted {} cloud file(s) ({} broken manifest(s), {} orphaned chunk(s)).",
                report.deleted_count,
                report.broken_manifests.len(),
                report.orphan_chunks.len()
            );
            if !report.failed_deletions.is_empty() {
                println!(
                    "Failed to delete {} file(s): {}",
                    report.failed_deletions.len(),
                    report.failed_deletions.join(", ")
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_saves_planner_handles_orphans_incomplete_transient_and_empty() {
        let all_files: HashSet<String> = [
            // AppA: healthy save + 1 orphan chunk
            "savesync/u1/AppA/manifests/2026.01.01-00.00.00.manifest",
            "savesync/u1/AppA/ChunksV4/01/good.chunk",
            "savesync/u1/AppA/ChunksV4/01/orphan.chunk",
            // AppB: partial save (1 of 2 chunks missing)
            "savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest",
            "savesync/u1/AppB/ChunksV4/02/present.chunk",
            // AppC: transient 500 error -> its unreferenced chunk MUST be protected!
            "savesync/u1/AppC/manifests/2026.01.03-00.00.00.manifest",
            "savesync/u1/AppC/ChunksV4/03/must_not_delete.chunk",
            // AppD: 404/empty broken manifest + totally missing chunks manifest + valid empty (0-chunk) manifest
            "savesync/u1/AppD/manifests/broken.manifest",
            "savesync/u1/AppD/manifests/all_missing.manifest",
            "savesync/u1/AppD/manifests/valid_empty.manifest",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let make_inspected = || {
            vec![
                (
                    "savesync/u1/AppA/manifests/2026.01.01-00.00.00.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec!["savesync/u1/AppA/ChunksV4/01/good.chunk".into()],
                    },
                ),
                (
                    "savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec![
                            "savesync/u1/AppB/ChunksV4/02/present.chunk".into(),
                            "savesync/u1/AppB/ChunksV4/02/missing.chunk".into(),
                        ],
                    },
                ),
                (
                    "savesync/u1/AppC/manifests/2026.01.03-00.00.00.manifest".into(),
                    ManifestInspectOutcome::TransientError {
                        reason: "HTTP 503".into(),
                    },
                ),
                (
                    "savesync/u1/AppD/manifests/broken.manifest".into(),
                    ManifestInspectOutcome::Broken {
                        reason: "HTTP 404".into(),
                    },
                ),
                (
                    "savesync/u1/AppD/manifests/all_missing.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec!["savesync/u1/AppD/ChunksV4/04/gone.chunk".into()],
                    },
                ),
                (
                    "savesync/u1/AppD/manifests/valid_empty.manifest".into(),
                    ManifestInspectOutcome::Parsed {
                        chunk_paths: vec![],
                    },
                ),
            ]
        };

        // Case 1: delete_incomplete = false
        let plan_safe = plan_cloud_save_cleanup(&all_files, make_inspected(), false);
        assert_eq!(plan_safe.protected_apps, vec!["AppC"]);
        assert_eq!(
            plan_safe.broken_manifests,
            vec![
                "savesync/u1/AppD/manifests/all_missing.manifest",
                "savesync/u1/AppD/manifests/broken.manifest",
            ]
        );
        assert_eq!(
            plan_safe.incomplete_manifests_kept,
            vec!["savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest"]
        );
        // Only AppA's orphan chunk deleted; AppB's surviving chunk & AppC's protected chunk are kept!
        assert_eq!(
            plan_safe.orphan_chunks,
            vec!["savesync/u1/AppA/ChunksV4/01/orphan.chunk"]
        );

        // Case 2: delete_incomplete = true
        let plan_del = plan_cloud_save_cleanup(&all_files, make_inspected(), true);
        assert!(plan_del.incomplete_manifests_kept.is_empty());
        assert!(
            plan_del
                .broken_manifests
                .contains(&"savesync/u1/AppB/manifests/2026.01.02-00.00.00.manifest".to_string())
        );
        // AppB's remaining chunk now becomes an orphan and gets cleaned up too!
        assert_eq!(
            plan_del.orphan_chunks,
            vec![
                "savesync/u1/AppA/ChunksV4/01/orphan.chunk",
                "savesync/u1/AppB/ChunksV4/02/present.chunk",
            ]
        );
        // Valid 0-chunk manifest & AppC's protected chunk are STILL safe!
        assert!(
            !plan_del
                .broken_manifests
                .contains(&"savesync/u1/AppD/manifests/valid_empty.manifest".to_string())
        );
        assert!(
            !plan_del
                .orphan_chunks
                .contains(&"savesync/u1/AppC/ChunksV4/03/must_not_delete.chunk".to_string())
        );
    }
}

//! High-throughput async chunk download + Rayon CPU decompress/verify + scatter-write engine.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use era_manifest::Chunk;
use futures::stream::{self, StreamExt};
use rand::RngExt;
use reqwest::Client;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::error::{DownloaderError, Result};
use crate::planner::{InstallPlan, PlannedChunk};
use crate::writer::{ScatterWriter, apply_metadata_file_ops};

const DOWNLOAD_USER_AGENT: &str =
    "EpicGamesLauncher/11.0.1-14907503+++Portal+Release-Live Windows/10.0.19041.1.256.64bit";

#[derive(Debug, Clone)]
pub struct DownloadConfig {
    pub base_urls: Vec<String>,
    pub max_concurrency: usize,
    pub max_open_files: usize,
    pub timeout: Duration,
    pub max_retries: usize,
    pub disable_https: bool,
    pub secrets: HashMap<String, Zeroizing<String>>,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            base_urls: Vec::new(),
            max_concurrency: 16,
            max_open_files: 64,
            timeout: Duration::from_secs(30),
            max_retries: 6,
            disable_https: false,
            secrets: HashMap::new(),
        }
    }
}

#[derive(Default)]
pub struct DownloadStats {
    pub bytes_downloaded: AtomicU64,
    pub bytes_decompressed: AtomicU64,
    pub bytes_written: AtomicU64,
    pub bytes_reused: AtomicU64,
    pub chunks_completed: AtomicUsize,
    pub chunks_total: AtomicUsize,
    pub files_completed: AtomicUsize,
    pub files_total: AtomicUsize,
}

impl DownloadStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            bytes_decompressed: self.bytes_decompressed.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            bytes_reused: self.bytes_reused.load(Ordering::Relaxed),
            chunks_completed: self.chunks_completed.load(Ordering::Relaxed),
            chunks_total: self.chunks_total.load(Ordering::Relaxed),
            files_completed: self.files_completed.load(Ordering::Relaxed),
            files_total: self.files_total.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StatsSnapshot {
    pub bytes_downloaded: u64,
    pub bytes_decompressed: u64,
    pub bytes_written: u64,
    pub bytes_reused: u64,
    pub chunks_completed: usize,
    pub chunks_total: usize,
    pub files_completed: usize,
    pub files_total: usize,
}

/// Executes an `InstallPlan` using async HTTP/2 chunk downloads, parallel decompression &
/// cryptographic verification, and direct positional scatter-writes.
///
/// - `resume_tx`: optional channel receiving completed chunk GUID strings for batched SQLite persistence.
/// - `cancel_rx`: watch channel; sending `true` gracefully cancels scheduling new chunks.
pub async fn execute_install_plan(
    plan: InstallPlan,
    config: DownloadConfig,
    stats: Arc<DownloadStats>,
    resume_tx: Option<mpsc::UnboundedSender<String>>,
    cancel_rx: watch::Receiver<bool>,
) -> Result<()> {
    if !plan.chunks.is_empty() && config.base_urls.is_empty() {
        return Err(DownloaderError::NoBaseUrls);
    }

    let base_urls: Arc<Vec<String>> = Arc::new(
        config
            .base_urls
            .iter()
            .map(|u| {
                let trimmed = u.trim_end_matches('/');
                if config.disable_https {
                    trimmed.replacen("https://", "http://", 1)
                } else {
                    trimmed.to_string()
                }
            })
            .collect(),
    );

    stats
        .chunks_total
        .store(plan.chunks.len(), Ordering::Relaxed);
    stats.files_total.store(plan.files.len(), Ordering::Relaxed);

    let files_with_local_copies: Vec<usize> = plan
        .files
        .iter()
        .filter(|f| !f.local_copies.is_empty())
        .map(|f| f.id)
        .collect();

    let writer = Arc::new(ScatterWriter::new(
        plan.install_dir.clone(),
        plan.files,
        config.max_open_files,
    ));
    writer.finalize_already_complete()?;
    stats
        .files_completed
        .store(writer.files_completed(), Ordering::Relaxed);

    // 1. Copy locally reusable chunks in parallel across blocking threads first so
    //    staging files are populated cleanly before atomic rename.
    if !files_with_local_copies.is_empty() {
        let w = Arc::clone(&writer);
        let st = Arc::clone(&stats);
        tokio::task::spawn_blocking(move || -> Result<()> {
            use rayon::prelude::*;
            files_with_local_copies.par_iter().try_for_each(|&fid| {
                let copied = w.execute_local_copies(fid)?;
                st.bytes_reused.fetch_add(copied, Ordering::Relaxed);
                st.bytes_written.fetch_add(copied, Ordering::Relaxed);
                st.files_completed
                    .store(w.files_completed(), Ordering::Relaxed);
                Ok(())
            })
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))??;
    }

    // 2. Download, decrypt, decompress, verify, and scatter-write all required chunks concurrently.
    if !plan.chunks.is_empty() {
        let http = Client::builder()
            .user_agent(DOWNLOAD_USER_AGENT)
            .connect_timeout(config.timeout.min(Duration::from_secs(15)))
            .read_timeout(config.timeout)
            .pool_max_idle_per_host(config.max_concurrency.max(4))
            .build()?;

        let secrets = Arc::new(config.secrets);
        let preferred_cdn = Arc::new(AtomicUsize::new(0));
        let concurrency = config.max_concurrency.clamp(1, 64);
        let max_retries = config.max_retries.max(1);
        let (stop_tx, stop_rx) = watch::channel(false);

        let mut results = stream::iter(plan.chunks.into_iter().map(|chunk| {
            let http = http.clone();
            let base_urls = Arc::clone(&base_urls);
            let preferred_cdn = Arc::clone(&preferred_cdn);
            let secrets = Arc::clone(&secrets);
            let writer = Arc::clone(&writer);
            let stats = Arc::clone(&stats);
            let resume_tx = resume_tx.clone();
            let cancel_rx = cancel_rx.clone();
            let stop_rx = stop_rx.clone();

            async move {
                process_single_chunk(
                    chunk,
                    http,
                    base_urls,
                    preferred_cdn,
                    secrets,
                    writer,
                    stats,
                    resume_tx,
                    cancel_rx,
                    stop_rx,
                    max_retries,
                )
                .await
            }
        }))
        .buffer_unordered(concurrency);

        let mut first_err: Option<DownloaderError> = None;
        while let Some(res) = results.next().await {
            if let Err(err) = res
                && first_err.is_none()
            {
                first_err = Some(err);
                let _ = stop_tx.send(true);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }

    if *cancel_rx.borrow() {
        return Err(DownloaderError::Cancelled);
    }

    // 3. Apply empty files, symlinks, and deletions after chunk writes finish cleanly.
    apply_metadata_file_ops(
        &plan.install_dir,
        &plan.empty_files,
        &plan.symlinks,
        &plan.files_to_delete,
    )?;
    stats
        .files_completed
        .store(writer.files_completed(), Ordering::Relaxed);

    Ok(())
}

/// Maximum compressed wire size accepted for a single chunk download (32 MiB).
const MAX_CHUNK_WIRE_BYTES: usize = 32 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
async fn process_single_chunk(
    planned: PlannedChunk,
    http: Client,
    base_urls: Arc<Vec<String>>,
    preferred_cdn: Arc<AtomicUsize>,
    secrets: Arc<HashMap<String, Zeroizing<String>>>,
    writer: Arc<ScatterWriter>,
    stats: Arc<DownloadStats>,
    resume_tx: Option<mpsc::UnboundedSender<String>>,
    mut cancel_rx: watch::Receiver<bool>,
    mut stop_rx: watch::Receiver<bool>,
    max_retries: usize,
) -> Result<()> {
    let guid_str = planned.info.guid.to_dashed_lower();
    let expected_sha = planned.info.sha_hash;
    let expected_rolling = planned.info.rolling_hash;
    let mut last_err = String::new();

    for attempt in 0..max_retries {
        if *cancel_rx.borrow() || *stop_rx.borrow() {
            return Err(DownloaderError::Cancelled);
        }

        if attempt > 0 {
            let base_ms = 250u64.saturating_mul(1u64 << (attempt.min(5) - 1));
            let jitter = rand::rng().random_range(0..150);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(base_ms + jitter)) => {}
                _ = wait_cancelled(&mut cancel_rx, &mut stop_rx) => {
                    return Err(DownloaderError::Cancelled);
                }
            }
        }

        let cdn_idx = (preferred_cdn.load(Ordering::Relaxed) + attempt) % base_urls.len();
        let url = format!("{}/{}", base_urls[cdn_idx], planned.cdn_path);
        debug!(%url, attempt, "Fetching chunk");

        let fetch_res = tokio::select! {
            res = fetch_chunk_bounded(&http, &url, MAX_CHUNK_WIRE_BYTES) => Some(res),
            _ = wait_cancelled(&mut cancel_rx, &mut stop_rx) => None,
        };

        let raw_bytes = match fetch_res {
            None => return Err(DownloaderError::Cancelled),
            Some(Ok(b)) => b,
            Some(Err(ChunkFetchErr::HttpStatus(status))) => {
                last_err = format!("HTTP {status} from {}", base_urls[cdn_idx]);
                warn!(%guid_str, attempt, %status, "Chunk HTTP error; failing over");
                if base_urls.len() > 1 {
                    preferred_cdn.store((cdn_idx + 1) % base_urls.len(), Ordering::Relaxed);
                }
                continue;
            }
            Some(Err(ChunkFetchErr::TooLarge(limit))) => {
                last_err = format!("chunk exceeded {limit} bytes from {}", base_urls[cdn_idx]);
                warn!(%guid_str, attempt, limit, "Oversized chunk response; failing over");
                if base_urls.len() > 1 {
                    preferred_cdn.store((cdn_idx + 1) % base_urls.len(), Ordering::Relaxed);
                }
                continue;
            }
            Some(Err(ChunkFetchErr::Transport(e))) => {
                last_err = format!("transport error from {}: {e}", base_urls[cdn_idx]);
                warn!(%guid_str, attempt, error = %e, "Chunk transport error; retrying");
                if base_urls.len() > 1 {
                    preferred_cdn.store((cdn_idx + 1) % base_urls.len(), Ordering::Relaxed);
                }
                continue;
            }
        };

        let compressed_len = raw_bytes.len() as u64;
        let secrets_cloned = Arc::clone(&secrets);
        let writer_cloned = Arc::clone(&writer);
        let targets = planned.targets.clone();
        let guid_for_blocking = guid_str.clone();

        // Offload CPU decompression, AES-GCM decryption, SHA-1/RollingHash verification,
        // and positional scatter-writes to blocking thread pool.
        let blocking_res = tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
            let chunk = Chunk::parse_and_verify(
                &raw_bytes,
                &secrets_cloned,
                Some(expected_sha),
                Some(expected_rolling),
            )?;
            let decomp_len = chunk.data.len() as u64;
            let written =
                writer_cloned.write_chunk_slices(&guid_for_blocking, &chunk.data, &targets)?;
            Ok((decomp_len, written))
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        match blocking_res {
            Ok((decomp_len, written)) => {
                stats
                    .bytes_downloaded
                    .fetch_add(compressed_len, Ordering::Relaxed);
                stats
                    .bytes_decompressed
                    .fetch_add(decomp_len, Ordering::Relaxed);
                stats.bytes_written.fetch_add(written, Ordering::Relaxed);
                stats.chunks_completed.fetch_add(1, Ordering::Relaxed);
                stats
                    .files_completed
                    .store(writer.files_completed(), Ordering::Relaxed);
                if let Some(tx) = &resume_tx {
                    let _ = tx.send(guid_str);
                }
                return Ok(());
            }
            Err(DownloaderError::Manifest(me)) => {
                // Corrupted download or bad mirror -> retry / failover!
                last_err = format!("chunk verification failed: {me}");
                warn!(%guid_str, attempt, error = %me, "Corrupted chunk received; retrying");
                continue;
            }
            Err(fatal) => return Err(fatal),
        }
    }

    Err(DownloaderError::ChunkFailed {
        guid: guid_str,
        reason: last_err,
    })
}

enum ChunkFetchErr {
    HttpStatus(reqwest::StatusCode),
    TooLarge(usize),
    Transport(reqwest::Error),
}

async fn fetch_chunk_bounded(
    http: &Client,
    url: &str,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, ChunkFetchErr> {
    let mut resp = http
        .get(url)
        .send()
        .await
        .map_err(ChunkFetchErr::Transport)?;
    if !resp.status().is_success() {
        return Err(ChunkFetchErr::HttpStatus(resp.status()));
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ChunkFetchErr::TooLarge(max_bytes));
    }
    let init_cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(2 * 1024 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(init_cap);
    while let Some(part) = resp.chunk().await.map_err(ChunkFetchErr::Transport)? {
        if buf.len().saturating_add(part.len()) > max_bytes {
            return Err(ChunkFetchErr::TooLarge(max_bytes));
        }
        buf.extend_from_slice(&part);
    }
    Ok(buf)
}

async fn wait_cancelled(
    cancel_rx: &mut watch::Receiver<bool>,
    stop_rx: &mut watch::Receiver<bool>,
) {
    loop {
        if *cancel_rx.borrow() || *stop_rx.borrow() {
            return;
        }
        tokio::select! {
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    return;
                }
            }
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    return;
                }
            }
        }
    }
}

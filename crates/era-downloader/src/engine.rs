//! High-throughput async chunk download + CPU decompress/verify + scatter-write engine.
//!
//! Supports two disk I/O profiles via [`DiskMode`]:
//! - [`DiskMode::Ssd`] (default): non-blocking concurrent scatter-writes (`buffer_unordered`)
//!   with bounded local-copy concurrency for maximum NVMe/SSD throughput.
//! - [`DiskMode::Hdd`]: parallel network/CPU fetch paired with a strictly ordered single-writer
//!   disk pipeline (`buffered`) and sequential local copies to eliminate Windows NTFS VDL
//!   zero-fill stalls, HDD head thrashing, and extent fragmentation.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use era_manifest::{Chunk, Guid};
use futures::stream::{self, StreamExt};
use lru::LruCache;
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

/// Maximum compressed wire size accepted for a single chunk download (32 MiB).
const MAX_CHUNK_WIRE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum memory budget for the dedicated repeated-chunk LRU cache (16 MiB).
const HOT_CHUNK_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum parallel file copy threads for delta local-chunk reuse in SSD mode.
const SSD_LOCAL_COPY_MAX_THREADS: usize = 4;

/// Disk I/O scheduling profile for downloads and delta patching.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum DiskMode {
    /// Optimized for NVMe/SATA SSDs: avoids head-of-line blocking with concurrent writes
    /// and bounded parallel local chunk reuse.
    #[default]
    Ssd,
    /// Optimized for mechanical HDDs (especially Windows NTFS): parallel download/verify
    /// with strictly sequential single-file disk writes and sequential local chunk reuse.
    Hdd,
}

#[derive(Debug, Clone)]
pub struct DownloadConfig {
    pub base_urls: Vec<String>,
    pub max_concurrency: usize,
    pub max_open_files: usize,
    pub timeout: Duration,
    pub max_retries: usize,
    pub disable_https: bool,
    pub disk_mode: DiskMode,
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
            disk_mode: DiskMode::Ssd,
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

struct HotChunkCacheInner {
    lru: LruCache<Guid, Arc<Vec<u8>>>,
    bytes: usize,
    max_bytes: usize,
}

/// Byte-bounded LRU cache dedicated exclusively to chunks referenced by multiple
/// scheduled steps (e.g., repeated padding blocks across a large `.pak` file).
struct HotChunkCache {
    inner: Mutex<HotChunkCacheInner>,
}

impl HotChunkCache {
    fn new(max_bytes: usize) -> Self {
        // Capacity upper bound is enforced by byte budget; 1024 entries covers even tiny chunks.
        let cap = NonZeroUsize::new(1024).unwrap();
        Self {
            inner: Mutex::new(HotChunkCacheInner {
                lru: LruCache::new(cap),
                bytes: 0,
                max_bytes,
            }),
        }
    }

    fn get(&self, guid: &Guid) -> Option<Arc<Vec<u8>>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.lru.get(guid).map(Arc::clone)
    }

    fn insert(&self, guid: Guid, data: Arc<Vec<u8>>) {
        let len = data.len();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if len == 0 || len > inner.max_bytes {
            return;
        }
        if let Some(prev) = inner.lru.pop(&guid) {
            inner.bytes = inner.bytes.saturating_sub(prev.len());
        }
        while inner.bytes.saturating_add(len) > inner.max_bytes {
            let Some((_, evicted)) = inner.lru.pop_lru() else {
                break;
            };
            inner.bytes = inner.bytes.saturating_sub(evicted.len());
        }
        inner.bytes = inner.bytes.saturating_add(len);
        inner.lru.put(guid, data);
    }

    fn remove(&self, guid: &Guid) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = inner.lru.pop(guid) {
            inner.bytes = inner.bytes.saturating_sub(prev.len());
        }
    }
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
        .store(plan.summary.chunks_to_download, Ordering::Relaxed);
    stats.files_total.store(plan.files.len(), Ordering::Relaxed);

    // Pure local-copy files (0 download slices needed, e.g. locally rearranged files) can be
    // completed and finalized immediately. Mixed files (local copies + downloaded slices)
    // interleave their local copies monotonically inside `ScatterWriter::write_chunk_slices`
    // to prevent forward NTFS VDL zero-fill gaps and double disk passes.
    let pure_local_copy_files: Vec<usize> = plan
        .files
        .iter()
        .filter(|f| !f.local_copies.is_empty() && f.total_slices == f.local_copies.len())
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

    // 1. Copy pure local-reuse files first so they finalize immediately.
    //    HDD mode executes strictly sequentially (1 file at a time); SSD mode uses a bounded
    //    low-concurrency pool (max 4 threads) to saturate NVMe without filesystem lock contention.
    if !pure_local_copy_files.is_empty() {
        let w = Arc::clone(&writer);
        let st = Arc::clone(&stats);
        let disk_mode = config.disk_mode;
        tokio::task::spawn_blocking(move || -> Result<()> {
            let copy_one = |fid: usize| -> Result<()> {
                let copied = w.execute_local_copies(fid)?;
                st.bytes_reused.fetch_add(copied, Ordering::Relaxed);
                st.bytes_written.fetch_add(copied, Ordering::Relaxed);
                st.files_completed
                    .store(w.files_completed(), Ordering::Relaxed);
                Ok(())
            };

            match disk_mode {
                DiskMode::Hdd => {
                    for fid in pure_local_copy_files {
                        copy_one(fid)?;
                    }
                    Ok(())
                }
                DiskMode::Ssd => {
                    let threads = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(2)
                        .min(SSD_LOCAL_COPY_MAX_THREADS)
                        .min(pure_local_copy_files.len())
                        .max(1);
                    if threads <= 1 {
                        for fid in pure_local_copy_files {
                            copy_one(fid)?;
                        }
                        Ok(())
                    } else {
                        use rayon::prelude::*;
                        let pool = rayon::ThreadPoolBuilder::new()
                            .num_threads(threads)
                            .build()
                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                        pool.install(|| {
                            pure_local_copy_files
                                .par_iter()
                                .try_for_each(|&fid| copy_one(fid))
                        })
                    }
                }
            }
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))??;
    }

    // 2. Download, decrypt, decompress, verify, and write all required chunks.
    if !plan.chunks.is_empty() {
        let http = Client::builder()
            .user_agent(DOWNLOAD_USER_AGENT)
            .connect_timeout(config.timeout.min(Duration::from_secs(15)))
            .read_timeout(config.timeout)
            .pool_max_idle_per_host(config.max_concurrency.max(4))
            .build()?;

        // Track remaining scheduled occurrences per unique GUID so a chunk is only recorded
        // to the SQLite resume journal (and evicted from the hot cache) once EVERY slice
        // referencing it has been written to disk.
        let mut occ_counts: HashMap<Guid, usize> = HashMap::new();
        for ch in &plan.chunks {
            *occ_counts.entry(ch.info.guid).or_insert(0) += 1;
        }
        let guid_remaining: Arc<HashMap<Guid, AtomicUsize>> = Arc::new(
            occ_counts
                .into_iter()
                .map(|(g, n)| (g, AtomicUsize::new(n)))
                .collect(),
        );

        let concurrency = config.max_concurrency.clamp(1, 64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let worker_ctx = Arc::new(ChunkWorkerCtx {
            http,
            base_urls,
            preferred_cdn: AtomicUsize::new(0),
            secrets: Arc::new(config.secrets),
            writer: Arc::clone(&writer),
            stats: Arc::clone(&stats),
            resume_tx,
            max_retries: config.max_retries.max(1),
            hot_cache: HotChunkCache::new(HOT_CHUNK_CACHE_MAX_BYTES),
            guid_remaining,
        });

        let mut first_err: Option<DownloaderError> = None;

        match config.disk_mode {
            DiskMode::Ssd => {
                // Non-blocking concurrent scatter-writes for maximum SSD throughput.
                let mut results = stream::iter(plan.chunks.into_iter().map(|chunk| {
                    let ctx = Arc::clone(&worker_ctx);
                    let cancel_rx = cancel_rx.clone();
                    let stop_rx = stop_rx.clone();
                    async move {
                        let prepared =
                            fetch_and_verify_chunk(chunk, Arc::clone(&ctx), cancel_rx, stop_rx)
                                .await?;
                        write_prepared_chunk_async(prepared, ctx).await
                    }
                }))
                .buffer_unordered(concurrency);

                while let Some(res) = results.next().await {
                    if let Err(err) = res
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                        let _ = stop_tx.send(true);
                    }
                }
            }
            DiskMode::Hdd => {
                // Parallel network fetch + CPU verify, strictly ordered single-writer disk flush.
                let mut fetched = stream::iter(plan.chunks.into_iter().map(|chunk| {
                    let ctx = Arc::clone(&worker_ctx);
                    let cancel_rx = cancel_rx.clone();
                    let stop_rx = stop_rx.clone();
                    async move { fetch_and_verify_chunk(chunk, ctx, cancel_rx, stop_rx).await }
                }))
                .buffered(concurrency);

                while let Some(res) = fetched.next().await {
                    match res {
                        Ok(prepared) => {
                            if first_err.is_some() {
                                continue;
                            }
                            if let Err(err) =
                                write_prepared_chunk_async(prepared, Arc::clone(&worker_ctx)).await
                            {
                                first_err = Some(err);
                                let _ = stop_tx.send(true);
                            }
                        }
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                                let _ = stop_tx.send(true);
                            }
                        }
                    }
                }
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

struct ChunkWorkerCtx {
    http: Client,
    base_urls: Arc<Vec<String>>,
    preferred_cdn: AtomicUsize,
    secrets: Arc<HashMap<String, Zeroizing<String>>>,
    writer: Arc<ScatterWriter>,
    stats: Arc<DownloadStats>,
    resume_tx: Option<mpsc::UnboundedSender<String>>,
    max_retries: usize,
    hot_cache: HotChunkCache,
    guid_remaining: Arc<HashMap<Guid, AtomicUsize>>,
}

struct PreparedChunkWrite {
    planned: PlannedChunk,
    guid_str: String,
    data: Arc<Vec<u8>>,
    compressed_len: u64,
    decomp_len: u64,
}

async fn fetch_and_verify_chunk(
    planned: PlannedChunk,
    ctx: Arc<ChunkWorkerCtx>,
    mut cancel_rx: watch::Receiver<bool>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<PreparedChunkWrite> {
    if *cancel_rx.borrow() || *stop_rx.borrow() {
        return Err(DownloaderError::Cancelled);
    }

    let guid = planned.info.guid;
    let guid_str = guid.to_dashed_lower();

    // Fast path: reuse verified payload from dedicated hot-chunk cache with zero network I/O.
    if let Some(cached) = ctx.hot_cache.get(&guid) {
        return Ok(PreparedChunkWrite {
            planned,
            guid_str,
            data: cached,
            compressed_len: 0,
            decomp_len: 0,
        });
    }

    let expected_sha = planned.info.sha_hash;
    let expected_rolling = planned.info.rolling_hash;
    let mut last_err = String::new();

    for attempt in 0..ctx.max_retries {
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

        let cdn_idx = (ctx.preferred_cdn.load(Ordering::Relaxed) + attempt) % ctx.base_urls.len();
        let url = format!("{}/{}", ctx.base_urls[cdn_idx], planned.cdn_path);
        debug!(%url, attempt, "Fetching chunk");

        let fetch_res = tokio::select! {
            res = fetch_chunk_bounded(&ctx.http, &url, MAX_CHUNK_WIRE_BYTES) => Some(res),
            _ = wait_cancelled(&mut cancel_rx, &mut stop_rx) => None,
        };

        let raw_bytes = match fetch_res {
            None => return Err(DownloaderError::Cancelled),
            Some(Ok(b)) => b,
            Some(Err(ChunkFetchErr::HttpStatus(status))) => {
                last_err = format!("HTTP {status} from {}", ctx.base_urls[cdn_idx]);
                warn!(%guid_str, attempt, %status, "Chunk HTTP error; failing over");
                if ctx.base_urls.len() > 1 {
                    ctx.preferred_cdn
                        .store((cdn_idx + 1) % ctx.base_urls.len(), Ordering::Relaxed);
                }
                continue;
            }
            Some(Err(ChunkFetchErr::TooLarge(limit))) => {
                last_err = format!(
                    "chunk exceeded {limit} bytes from {}",
                    ctx.base_urls[cdn_idx]
                );
                warn!(%guid_str, attempt, limit, "Oversized chunk response; failing over");
                if ctx.base_urls.len() > 1 {
                    ctx.preferred_cdn
                        .store((cdn_idx + 1) % ctx.base_urls.len(), Ordering::Relaxed);
                }
                continue;
            }
            Some(Err(ChunkFetchErr::Transport(e))) => {
                last_err = format!("transport error from {}: {e}", ctx.base_urls[cdn_idx]);
                warn!(%guid_str, attempt, error = %e, "Chunk transport error; retrying");
                if ctx.base_urls.len() > 1 {
                    ctx.preferred_cdn
                        .store((cdn_idx + 1) % ctx.base_urls.len(), Ordering::Relaxed);
                }
                continue;
            }
        };

        let compressed_len = raw_bytes.len() as u64;
        let secrets_cloned = Arc::clone(&ctx.secrets);

        // Offload CPU decompression, AES-GCM decryption, and SHA-1/RollingHash verification.
        let verify_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let chunk = Chunk::parse_and_verify(
                &raw_bytes,
                &secrets_cloned,
                Some(expected_sha),
                Some(expected_rolling),
            )?;
            Ok(chunk.data)
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        match verify_res {
            Ok(data_vec) => {
                let decomp_len = data_vec.len() as u64;
                let data = Arc::new(data_vec);
                if planned.cache_for_reuse {
                    ctx.hot_cache.insert(guid, Arc::clone(&data));
                }
                return Ok(PreparedChunkWrite {
                    planned,
                    guid_str,
                    data,
                    compressed_len,
                    decomp_len,
                });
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

async fn write_prepared_chunk_async(
    prepared: PreparedChunkWrite,
    ctx: Arc<ChunkWorkerCtx>,
) -> Result<()> {
    let writer = Arc::clone(&ctx.writer);
    let guid = prepared.planned.info.guid;
    let guid_str = prepared.guid_str;
    let data = prepared.data;
    let targets = prepared.planned.targets;
    let compressed_len = prepared.compressed_len;
    let decomp_len = prepared.decomp_len;

    let guid_for_write = guid_str.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        writer.write_chunk_slices(&guid_for_write, &data, &targets)
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))??;

    if compressed_len > 0 {
        ctx.stats
            .bytes_downloaded
            .fetch_add(compressed_len, Ordering::Relaxed);
    }
    if decomp_len > 0 {
        ctx.stats
            .bytes_decompressed
            .fetch_add(decomp_len, Ordering::Relaxed);
    }
    if outcome.reused_bytes > 0 {
        ctx.stats
            .bytes_reused
            .fetch_add(outcome.reused_bytes, Ordering::Relaxed);
    }
    ctx.stats.bytes_written.fetch_add(
        outcome.chunk_bytes + outcome.reused_bytes,
        Ordering::Relaxed,
    );
    ctx.stats
        .files_completed
        .store(ctx.writer.files_completed(), Ordering::Relaxed);

    let is_final_occurrence = ctx
        .guid_remaining
        .get(&guid)
        .map(|cnt| cnt.fetch_sub(1, Ordering::AcqRel) == 1)
        .unwrap_or(true);

    if is_final_occurrence {
        ctx.hot_cache.remove(&guid);
        ctx.stats.chunks_completed.fetch_add(1, Ordering::Relaxed);
        if let Some(tx) = &ctx.resume_tx {
            let _ = tx.send(guid_str);
        }
    }

    Ok(())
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

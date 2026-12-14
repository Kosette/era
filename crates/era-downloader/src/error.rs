use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DownloaderError {
    #[error("manifest error: {0}")]
    Manifest(#[from] era_manifest::ManifestError),

    #[error("store error: {0}")]
    Store(#[from] era_store::StoreError),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("no CDN base URLs available for download")]
    NoBaseUrls,

    #[error(
        "insufficient disk space at '{path}': need {required} bytes, only {available} bytes available"
    )]
    InsufficientDiskSpace {
        path: PathBuf,
        required: u64,
        available: u64,
    },

    #[error("chunk {guid} failed after retries: {reason}")]
    ChunkFailed { guid: String, reason: String },

    #[error("download cancelled by user (progress saved for resume)")]
    Cancelled,

    #[error("missing chunk {guid} referenced by file '{file}' in manifest")]
    MissingChunkInManifest { guid: String, file: String },

    #[error("chunk part out of bounds for chunk {guid} (offset {offset} + size {size} > {window})")]
    ChunkPartOutOfBounds {
        guid: String,
        offset: u32,
        size: u32,
        window: usize,
    },
}

pub type Result<T> = std::result::Result<T, DownloaderError>;

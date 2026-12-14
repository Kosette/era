use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("invalid magic: expected 0x{expected:08X}, got 0x{actual:08X}")]
    InvalidMagic { expected: u32, actual: u32 },

    #[error("unexpected end of buffer while reading {context}")]
    TruncatedData { context: &'static str },

    #[error("header size mismatch: declared {declared} bytes, read {read} bytes")]
    HeaderSizeMismatch { declared: usize, read: usize },

    #[error("decompressed data exceeded safety limit of {limit} bytes")]
    DecompressionLimitExceeded { limit: usize },

    #[error("decompression failed: {0}")]
    Decompression(#[from] std::io::Error),

    #[error("SHA-1 hash mismatch: expected {expected}, got {actual}")]
    Sha1Mismatch { expected: String, actual: String },

    #[error("rolling hash mismatch: expected 0x{expected:016X}, got 0x{actual:016X}")]
    RollingHashMismatch { expected: u64, actual: u64 },

    #[error("missing decryption secret for key GUID {guid}")]
    MissingSecret { guid: String },

    #[error("invalid decryption secret format for key GUID {guid}")]
    InvalidSecretFormat { guid: String },

    #[error("AES-GCM decryption or authentication failed")]
    DecryptionFailed,

    #[error("invalid UTF-16 string in manifest")]
    InvalidUtf16,

    #[error("invalid ASCII/UTF-8 string in manifest")]
    InvalidString,

    #[error("unsafe or invalid relative path '{path}': {reason}")]
    UnsafePath { path: String, reason: &'static str },

    #[error("invalid JSON manifest: {0}")]
    InvalidJson(String),

    #[error("invalid GUID string '{0}'")]
    InvalidGuid(String),

    #[error("chunk data exceeds maximum 1 MiB chunk window ({size} bytes)")]
    ChunkTooLarge { size: usize },

    #[error("integer overflow or out-of-bounds offset in {context}")]
    BoundsError { context: &'static str },
}

pub type Result<T> = std::result::Result<T, ManifestError>;

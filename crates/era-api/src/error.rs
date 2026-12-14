use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Epic authentication error ({code}): {message}")]
    AuthError { code: String, message: String },

    #[error("Epic requires corrective action ({action}): {message}\nOpen URL: {url}")]
    CorrectiveAction {
        action: String,
        url: String,
        message: String,
    },

    #[error("unexpected HTTP status {status}: {body}")]
    HttpStatus { status: u16, body: String },

    #[error("invalid JSON response: {0}")]
    Json(#[from] serde_json::Error),

    #[error("not authenticated; please run `era auth` first")]
    NotAuthenticated,

    #[error("no manifest download URLs returned by Epic API")]
    NoManifestUrls,

    #[error("failed to download manifest from all CDN mirrors: {last_error}")]
    AllMirrorsFailed { last_error: String },

    #[error("downloaded manifest SHA-1 mismatch: expected {expected}, got {actual}")]
    ManifestHashMismatch { expected: String, actual: String },
}

pub type Result<T> = std::result::Result<T, ApiError>;

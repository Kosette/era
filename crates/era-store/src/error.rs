use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML config parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML config serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("game '{query}' not found")]
    GameNotFound { query: String },

    #[error("ambiguous game name '{query}', matches: {matches}")]
    AmbiguousGame { query: String, matches: String },

    #[error("could not determine user home/config directory")]
    NoHomeDir,
}

pub type Result<T> = std::result::Result<T, StoreError>;

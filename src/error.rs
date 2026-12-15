//! Error type of the crate.

/// All errors that the audit log, the crypto layer and the sealers return.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The database returned an error.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),

    /// A schema migration failed.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    /// A key file could not be read or written.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An HTTP request to an external service failed.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// A payload could not be encoded or decoded as JSON.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// A cryptographic operation failed. The text names the operation.
    ///
    /// The text never contains key material.
    #[error("crypto error: {0}")]
    Crypto(&'static str),

    /// A key file has the wrong length or format.
    #[error("invalid key file {0}")]
    Key(String),

    /// Stored or received data has an invalid format.
    #[error("malformed data: {0}")]
    Format(String),

    /// The data key of a record was crypto-erased, so the record cannot be decrypted.
    #[error("data key {0} was crypto-erased")]
    KeyErased(u64),

    /// No record exists at this index.
    #[error("record {0} does not exist")]
    NotFound(u64),

    /// An external sealer returned an error.
    #[error("sealer {backend}: {message}")]
    Sealer {
        /// Name of the sealer backend.
        backend: &'static str,
        /// Description of the failure.
        message: String,
    },
}

/// Result type of the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Crypto("aws-lc operation failed")
    }
}

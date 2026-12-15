//! # merkle-seal
//!
//! A tamper-evident, append-only audit log on SQLite. Records go into a
//! growing RFC 6962-style Merkle tree. Each seal signs the tree head with
//! ML-DSA-65 and anchors the root with free external timestamps
//! (OpenTimestamps on Bitcoin, RFC 3161 TSA).
//!
//! Post-quantum choices:
//!
//! | Spot                  | Primitive                                  |
//! |-----------------------|--------------------------------------------|
//! | Merkle tree           | SHA-384                                    |
//! | Tree head signature   | ML-DSA-65 (FIPS 204)                       |
//! | Payload encryption    | AES-256-GCM, one data key (DEK) per epoch  |
//! | DEK wrapping (KEK)    | ML-KEM-768 + X25519, HKDF-SHA384, AES-256-GCM |
//! | Outbound TLS          | rustls `X25519MLKEM768` first              |
//!
//! # Examples
//!
//! ```no_run
//! # async fn demo() -> merkle_seal::Result<()> {
//! use std::sync::Arc;
//! use merkle_seal::{AuditLog, DekPolicy, crypto::Keys, http, seal::{Sealer, ots::OpenTimestamps, tsa::Rfc3161}, store};
//!
//! let pool = store::connect("sqlite://audit.db").await?;
//! let keys = Keys::load_or_generate(std::path::Path::new("keys"))?;
//! let client = http::client()?;
//! let sealers: Vec<Arc<dyn Sealer>> = vec![
//!     Arc::new(Rfc3161::new(client.clone())),
//!     Arc::new(OpenTimestamps::new(client)),
//! ];
//!
//! let log = AuditLog::open(pool, keys, sealers, DekPolicy::default()).await?;
//! log.append("login", &serde_json::json!({ "user": 42 })).await?;
//! log.seal_now().await?;
//! assert!(log.verify_record(0).await?.is_valid());
//! # Ok(()) }
//! ```

pub mod crypto;
mod error;
mod framing;
pub mod http;
pub mod keyring;
pub mod log;
pub mod seal;
pub mod store;
pub mod tree;

pub use error::{Error, Result};
pub use log::{AuditLog, DekPolicy};

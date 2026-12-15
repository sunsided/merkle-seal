//! External timestamp services that seal Merkle roots.
//!
//! A seal binds a root to a point in time through a third party. Each
//! [`Sealer`] submits a root, stores the returned proof, and later checks
//! that the stored proof still commits to the root.
//!
//! ```mermaid
//! stateDiagram-v2
//!     [*] --> Pending: seal() (OpenTimestamps)
//!     [*] --> Complete: seal() (RFC 3161)
//!     [*] --> Failed: service error
//!     Pending --> Complete: upgrade() finds a Bitcoin attestation
//! ```

pub mod ots;
pub mod tsa;

use std::future::Future;
use std::pin::Pin;

use serde::Serialize;

use crate::Result;
use crate::tree::Hash;

/// A boxed future that sealers return, so `dyn Sealer` is possible.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Progress of one external proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The service accepted the root. The final proof is not available yet.
    Pending,
    /// The proof is final.
    Complete,
    /// The service did not accept the root.
    Failed,
}

impl Status {
    /// Returns the name that the database stores.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Complete => "complete",
            Self::Failed => "failed",
        }
    }

    /// Parses the database name. Unknown names become [`Status::Failed`].
    #[must_use]
    pub fn parse(name: &str) -> Self {
        match name {
            "pending" => Self::Pending,
            "complete" => Self::Complete,
            _ => Self::Failed,
        }
    }
}

/// Revocation status of the certificate that signed a proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Revocation {
    /// The proof has no certificate, for example an OpenTimestamps proof.
    NotApplicable,
    /// A current CRL does not revoke the certificate for this token. The text
    /// names the CRL and, when the certificate is revoked later with a
    /// harmless reason, the revocation.
    Good(String),
    /// The status is not known: no CRL is loaded, the CRL is out of date, or
    /// it does not verify. The text says which.
    Unknown(String),
}

/// Proof that a sealer returned for one root.
#[derive(Debug, Clone)]
pub struct Attestation {
    /// Progress of the proof.
    pub status: Status,
    /// Proof bytes in the native format of the service (`.ots` or `.tsr`).
    pub proof: Vec<u8>,
    /// Time that the service attests, as RFC 3339 UTC. `None` until known.
    pub attested_time: Option<String>,
    /// Short human-readable detail, for example the Bitcoin block height.
    pub detail: Option<String>,
}

/// An external timestamp service.
///
/// Every sealer timestamps the 48-byte file `root.bin`, which holds the raw
/// SHA-384 Merkle root. Standard tools can then verify the proof against
/// that file.
pub trait Sealer: Send + Sync {
    /// Returns the stable backend name, for example `"ots"`.
    fn name(&self) -> &'static str;

    /// Returns the download file name of the proof, for example `"root.bin.ots"`.
    fn file_name(&self) -> &'static str;

    /// Submits `root` to the service.
    ///
    /// # Errors
    ///
    /// Returns an error when the service is unreachable or rejects the request.
    fn seal<'a>(&'a self, root: &'a Hash) -> BoxFuture<'a, Result<Attestation>>;

    /// Tries to complete a pending proof.
    ///
    /// Returns `Ok(None)` when nothing changed.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored proof is malformed or the service fails.
    fn upgrade<'a>(&'a self, _proof: &'a [u8]) -> BoxFuture<'a, Result<Option<Attestation>>> {
        Box::pin(async { Ok(None) })
    }

    /// Loads data that [`Sealer::check_binding`] needs from the service, such as a CRL.
    ///
    /// The log calls it when it opens and on each upgrade pass. The default does nothing.
    ///
    /// # Errors
    ///
    /// Returns an error when the service is unreachable. The sealer keeps the data it had.
    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Checks that `proof` commits to `root`, and returns the revocation
    /// status of the certificate that signed it.
    ///
    /// This check is local. It does not contact the service and does not
    /// check the blockchain. It uses the data of the last [`Sealer::refresh`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Format`] when the proof is malformed, commits
    /// to a different root, or comes from a revoked certificate that the
    /// proof cannot outlive.
    fn check_binding(&self, root: &Hash, proof: &[u8]) -> Result<Revocation>;
}

/// Returns `SHA-256(root.bin)`, the file digest that OpenTimestamps stamps.
///
/// # Panics
///
/// Does not panic: SHA-256 output is always 32 bytes.
#[must_use]
pub fn root_sha256(root: &Hash) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, root);

    digest
        .as_ref()
        .try_into()
        .expect("SHA-256 output is 32 bytes")
}

/// Returns `SHA-384(root.bin)`, the message imprint that the TSA stamps.
///
/// # Panics
///
/// Does not panic: SHA-384 output is always 48 bytes.
#[must_use]
pub fn root_sha384(root: &Hash) -> [u8; 48] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, root);

    digest
        .as_ref()
        .try_into()
        .expect("SHA-384 output is 48 bytes")
}

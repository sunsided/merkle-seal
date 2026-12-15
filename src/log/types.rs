//! Public value types of the audit log: records, seals, events and reports.

use serde::Serialize;

use crate::seal::{Revocation, Status};
use crate::store::{ProofRow, SealRow};

/// Metadata of one appended record. The payload stays encrypted.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    /// Position in the log, starting at 0.
    pub idx: u64,
    /// Creation time, RFC 3339 UTC with milliseconds.
    pub created_at: String,
    /// Record type, for example `"weather"`.
    pub kind: String,
    /// Leaf hash as lowercase hex.
    pub leaf_hash: String,
    /// Size of the encrypted envelope in bytes.
    pub envelope_len: usize,
}

/// A signed tree head with the state of its external proofs.
#[derive(Debug, Clone, Serialize)]
pub struct SealInfo {
    /// Database id of the seal.
    pub id: i64,
    /// Number of leaves that the root covers.
    pub tree_size: u64,
    /// Merkle root as lowercase hex.
    pub root: String,
    /// Seal time, RFC 3339 UTC with milliseconds.
    pub created_at: String,
    /// State of each external proof.
    pub proofs: Vec<ProofInfo>,
}

impl SealInfo {
    /// Builds the seal view from stored rows. Proofs of other seals are ignored.
    pub(crate) fn from_rows(seal: &SealRow, proofs: &[ProofRow]) -> Self {
        Self {
            id: seal.id,
            tree_size: seal.tree_size,
            root: hex::encode(&seal.root),
            created_at: seal.created_at.clone(),
            proofs: proofs
                .iter()
                .filter(|p| p.seal_id == seal.id)
                .map(ProofInfo::from)
                .collect(),
        }
    }
}

/// State of one external proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofInfo {
    /// Backend name, for example `"ots"`.
    pub backend: String,
    /// Progress of the proof.
    pub status: Status,
    /// Time that the service attests, when known.
    pub attested_time: Option<String>,
    /// Human-readable detail.
    pub detail: Option<String>,
}

impl From<&ProofRow> for ProofInfo {
    fn from(row: &ProofRow) -> Self {
        Self {
            backend: row.backend.clone(),
            status: row.status,
            attested_time: row.attested_time.clone(),
            detail: row.detail.clone(),
        }
    }
}

/// A change in the audit log. Subscribers get these through a broadcast channel.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A record was appended.
    Appended(Record),
    /// A tree head was signed and submitted to the sealers.
    Sealed(SealInfo),
    /// An external proof changed, for example from pending to complete.
    SealUpdated(SealInfo),
    /// A check found data that does not match its seal or leaf hash.
    TamperDetected {
        /// Index of the checked record, or `None` for a full audit.
        idx: Option<u64>,
        /// Description of each problem.
        problems: Vec<String>,
    },
}

/// Result of the checks of one seal.
#[derive(Debug, Clone, Serialize)]
pub struct SealCheck {
    /// The seal that was checked.
    pub seal: SealInfo,
    /// The ML-DSA-65 signature over `(tree_size, root, created_at)` is valid.
    pub signature_valid: bool,
    /// The root recomputed from the current database rows equals the signed root.
    pub root_matches: bool,
    /// Each external proof commits to the signed root.
    pub bindings: Vec<BindingCheck>,
}

impl SealCheck {
    /// Returns true when every check passed. Failed external proofs do not count.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.signature_valid
            && self.root_matches
            && self.bindings.iter().all(|b| b.bound)
            && self.is_anchored()
    }

    /// Returns true when at least one external proof exists and commits to the root.
    ///
    /// A seal without any anchor has only the operator signature, so it does
    /// not prove when the root existed.
    #[must_use]
    pub fn is_anchored(&self) -> bool {
        self.bindings
            .iter()
            .any(|b| b.bound && b.status != Status::Failed)
    }
}

/// Result of the binding check of one external proof.
#[derive(Debug, Clone, Serialize)]
pub struct BindingCheck {
    /// Backend name.
    pub backend: String,
    /// Progress of the proof.
    pub status: Status,
    /// The proof commits to the signed root. Always true for a failed proof,
    /// because a failed proof has no content to check.
    pub bound: bool,
    /// Revocation status of the certificate that signed the proof. A revoked
    /// certificate that the proof cannot outlive makes `bound` false instead.
    pub revocation: Revocation,
    /// Error text when the check failed.
    pub error: Option<String>,
}

/// Result of [`crate::AuditLog::verify_record`].
#[derive(Debug, Clone, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent check result, sent as a JSON field to the UI"
)]
pub struct Verification {
    /// Index of the record.
    pub idx: u64,
    /// The re-hashed database row equals the leaf hash that the log holds in memory.
    pub leaf_matches: bool,
    /// The envelope decrypts with its data key, unwrapped by the operator KEK.
    pub decrypts: bool,
    /// Id of the data key that the envelope header names, when the header parses.
    pub dek_id: Option<u64>,
    /// The data key was crypto-erased on purpose. The record cannot be
    /// decrypted, but it is not tampered.
    pub dek_erased: bool,
    /// Checks of the first seal that covers the record, when one exists.
    pub seal: Option<SealCheck>,
    /// Inclusion proof against the sealed root, leaf level first, as hex.
    pub inclusion_path: Vec<String>,
    /// The inclusion proof verifies against the signed root.
    pub inclusion_valid: bool,
}

impl Verification {
    /// Returns true when the record is intact. An unsealed record is intact
    /// when it matches its leaf and decrypts, or its data key was crypto-erased.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let sealed_ok = self
            .seal
            .as_ref()
            .is_none_or(|s| s.is_valid() && self.inclusion_valid);

        self.leaf_matches && (self.decrypts || self.dek_erased) && sealed_ok
    }
}

/// Result of [`crate::AuditLog::audit`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditReport {
    /// Number of records in the database.
    pub records: u64,
    /// Number of seals that were checked.
    pub seals: usize,
    /// Description of each problem. Empty when the log is intact.
    pub problems: Vec<String>,
}

/// Snapshot of the full log for display.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    /// All leaf hashes as hex, in log order.
    pub leaves: Vec<String>,
    /// All seals, ordered by tree size.
    pub seals: Vec<SealInfo>,
    /// Current Merkle root as hex.
    pub root: String,
}

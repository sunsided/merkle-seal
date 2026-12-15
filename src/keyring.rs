//! KEK rotation: re-wrap all data keys under a new key encryption key.
//!
//! A rotation changes only the `deks` table. Record envelopes, leaf hashes
//! and seals stay as they are, so every seal stays valid.
//!
//! ```mermaid
//! flowchart LR
//!     A[old KEK + new KEK] --> B[unwrap each DEK with old]
//!     B --> C[wrap it for new]
//!     C --> D[one transaction: replace all wraps]
//!     D --> E[open the log with new keys]
//!     E --> F[destroy old KEK]
//! ```

use sqlx::SqlitePool;

use crate::crypto::dek::Dek;
use crate::crypto::{Keys, sth};
use crate::store::{self, DekRow};
use crate::{Error, Result};

/// Result of a KEK rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotation {
    /// Number of data keys that were re-wrapped.
    pub rewrapped: usize,
    /// Number of data keys that the new KEK wrapped already. A repeated
    /// rotation skips them.
    pub already_new: usize,
    /// Number of crypto-erased data keys. They have nothing to re-wrap.
    pub erased: usize,
}

/// Re-wraps every data key from the `old` KEK to the `new` KEK.
///
/// Stop all writers on the database first. A log that keeps running with
/// the old keys wraps its next data key with the old KEK. The audit then
/// reports that key, and a second rotation with the old KEK fixes it.
///
/// All re-wraps go into one transaction, so the table never holds a mix
/// from one rotation. Running the rotation again after success changes
/// nothing.
///
/// # Errors
///
/// Returns [`Error::Key`] when `new` has another signing key than `old`
/// (old seals would stop verifying), or when a data key is wrapped by a
/// KEK that is neither `old` nor `new`. Returns [`Error::Crypto`] when a
/// wrap does not authenticate, and [`Error::Db`] when the database fails.
/// On error, the database does not change.
pub async fn rotate_kek(pool: &SqlitePool, old: &Keys, new: &Keys) -> Result<Rotation> {
    if old.public().ml_dsa_65 != new.public().ml_dsa_65 {
        return Err(Error::Key(
            "the new keys have another signing key; use Keys::with_new_kek".into(),
        ));
    }

    let old_id = old.public().kek_id();
    let new_id = new.public().kek_id();
    let mut rotation = Rotation {
        rewrapped: 0,
        already_new: 0,
        erased: 0,
    };
    let mut wraps = Vec::new();

    for key in store::deks(pool).await? {
        if key.erased_at.is_some() {
            if !is_signed_erasure(old, &key) {
                return Err(Error::Key(format!(
                    "data key {} is marked erased without a valid operator signature",
                    key.id
                )));
            }

            rotation.erased += 1;
        } else if key.kek_id == new_id {
            rotation.already_new += 1;
        } else if key.kek_id == old_id {
            wraps.push((
                key.id,
                Dek::rewrap(key.id, old, new.public(), &key.wrapped)?,
            ));
        } else {
            return Err(Error::Key(format!(
                "data key {} is wrapped by an unknown KEK",
                key.id
            )));
        }
    }

    rotation.rewrapped = wraps.len();
    store::replace_wraps(pool, &wraps, &new_id).await?;

    Ok(rotation)
}

/// Returns true when `key` carries a valid, operator-signed crypto-erasure.
///
/// The wrapped key must be empty, and the ML-DSA-65 signature over
/// [`sth::Erasure`] (id, the key's `created_at`, `kek_id`, `erased_at`) must verify. Anything else that claims an erasure is
/// a change by someone without the signing key.
pub(crate) fn is_signed_erasure(keys: &Keys, key: &DekRow) -> bool {
    match (&key.erased_at, &key.erase_sig) {
        (Some(at), Some(sig)) => {
            let erasure = sth::Erasure {
                dek_id: key.id,
                dek_created_at: &key.created_at,
                kek_id: &key.kek_id,
                erased_at: at,
            };

            key.wrapped.is_empty() && sth::verify_erasure(keys, &erasure, sig)
        }
        _ => false,
    }
}

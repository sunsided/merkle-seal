//! Integrity checks: per-record verification and the full audit.

use super::types::{AuditReport, BindingCheck, SealCheck, SealInfo, Verification};
use super::{AuditLog, Event, leaf_of};
use crate::crypto::dek;
use crate::crypto::sth;
use crate::seal::{Revocation, Status};
use crate::store::{self, ProofRow, SealRow};
use crate::tree::{self, Hash, Sha384};
use crate::{Error, Result};

impl AuditLog {
    /// Verifies record `idx` from the database up to its external anchors.
    ///
    /// The check re-hashes the row, decrypts it, and takes the first seal
    /// that covers it. For that seal it checks the ML-DSA signature, the
    /// external proof bindings, the root recomputed from all current rows,
    /// and the inclusion proof. An invalid result also emits
    /// [`Event::TamperDetected`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown index and [`Error::Db`]
    /// when the database fails.
    pub async fn verify_record(&self, idx: u64) -> Result<Verification> {
        let row = store::record(&self.inner.pool, idx)
            .await?
            .ok_or(Error::NotFound(idx))?;
        let leaf = leaf_of(&row);

        let leaf_matches = {
            let chain = self.synced_chain().await;
            usize::try_from(idx).ok().and_then(|i| chain.leaves.get(i)) == Some(&leaf)
        };
        let decrypted = self.decrypt_row(&row).await;
        let decrypts = decrypted.is_ok();
        let dek_erased = matches!(decrypted, Err(Error::KeyErased(_)));

        let mut verification = Verification {
            idx,
            leaf_matches,
            decrypts,
            dek_id: dek::key_id(&row.envelope).ok(),
            dek_erased,
            seal: None,
            inclusion_path: Vec::new(),
            inclusion_valid: false,
        };

        let seals = store::seals(&self.inner.pool).await?;

        if let Some(seal) = seals.iter().find(|s| s.tree_size > idx) {
            self.add_seal_checks(&mut verification, &leaf, seal).await?;
        }

        if !verification.is_valid() {
            self.emit(Event::TamperDetected {
                idx: Some(idx),
                problems: vec![format!("record {idx} failed verification")],
            });
        }

        Ok(verification)
    }

    /// Adds the seal checks and the inclusion proof to `verification`.
    async fn add_seal_checks(
        &self,
        verification: &mut Verification,
        leaf: &Hash,
        seal: &SealRow,
    ) -> Result<()> {
        let fresh = self.fresh_leaves(Some(seal.tree_size)).await?;
        let proofs = store::proofs(&self.inner.pool, false).await?;
        let check = self.check_seal(seal, &fresh, &proofs);

        let idx = verification.idx;
        let path = usize::try_from(idx)
            .ok()
            .zip(usize::try_from(seal.tree_size).ok())
            .and_then(|(i, n)| tree::inclusion_proof::<Sha384>(&fresh, i, n))
            .unwrap_or_default();

        verification.inclusion_valid = Hash::try_from(seal.root.as_slice()).is_ok_and(|root| {
            tree::verify_inclusion::<Sha384>(leaf, idx, seal.tree_size, &path, &root)
        });
        verification.inclusion_path = path.iter().map(hex::encode).collect();
        verification.seal = Some(check);

        Ok(())
    }

    /// Re-checks every record and every seal against the current database.
    ///
    /// Emits [`Event::TamperDetected`] when the report has problems.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database fails.
    ///
    /// # Panics
    ///
    /// Panics only when the log holds more than `u64::MAX` records, which cannot happen.
    pub async fn audit(&self) -> Result<AuditReport> {
        // Order matters with several writers: seals first, then catch up, then re-hash
        // exactly that many records. Every seal then covers records that the check sees.
        let seals = store::seals(&self.inner.pool).await?;
        let proofs = store::proofs(&self.inner.pool, false).await?;
        let (chain, failure) = self.try_synced_chain().await;
        let size = chain.len();
        drop(chain);
        let fresh = self.fresh_leaves(Some(size)).await?;

        let mut problems = self.compare_with_memory(&fresh, size).await;
        problems
            .extend(failure.map(|e| format!("records after the first {size} are not added: {e}")));
        problems.extend(
            store::created_at_regressions(&self.inner.pool, size)
                .await?
                .into_iter()
                .map(|idx| {
                    format!(
                        "record {idx}: created_at is earlier than in record {}",
                        idx - 1
                    )
                }),
        );
        problems.extend(self.keyring_problems().await?);
        problems.extend(self.dek_reference_problems().await?);

        for seal in &seals {
            problems.extend(describe_problems(&self.check_seal(seal, &fresh, &proofs)));
        }

        let report = AuditReport {
            records: u64::try_from(fresh.len()).expect("usize fits in u64"),
            seals: seals.len(),
            problems,
        };

        if !report.problems.is_empty() {
            tracing::warn!(problems = ?report.problems, "audit found problems");
            self.emit(Event::TamperDetected {
                idx: None,
                problems: report.problems.clone(),
            });
        }

        Ok(report)
    }

    /// Lists problems in the `deks` table.
    ///
    /// A key that another KEK wrapped cannot be unwrapped. This happens when
    /// a KEK rotation ran while this log was writing. An erasure mark without
    /// a valid operator signature is a change by someone without the signing
    /// key.
    async fn keyring_problems(&self) -> Result<Vec<String>> {
        let current = self.inner.keys.public().kek_id();

        Ok(store::deks(&self.inner.pool)
            .await?
            .iter()
            .filter_map(|k| {
                if k.erased_at.is_some() {
                    (!crate::keyring::is_signed_erasure(&self.inner.keys, k)).then(|| {
                        format!("data key {} is marked erased without a valid operator signature", k.id)
                    })
                } else {
                    (k.kek_id != current).then(|| {
                        format!(
                            "data key {} is wrapped by another KEK ({}…); run the KEK rotation again with that KEK",
                            k.id,
                            hex::encode(k.kek_id.get(..8).unwrap_or_default())
                        )
                    })
                }
            })
            .collect())
    }

    /// Lists records whose DEK reference is wrong.
    ///
    /// The id in the envelope header is the trusted one. The check reports a
    /// `records.dek_id` that differs from it, and a header id without a
    /// `deks` row (a deleted key, not an erasure).
    async fn dek_reference_problems(&self) -> Result<Vec<String>> {
        let known: std::collections::HashSet<u64> = store::deks(&self.inner.pool)
            .await?
            .iter()
            .map(|k| k.id)
            .collect();
        let mut problems = Vec::new();
        let mut missing = std::collections::BTreeMap::<u64, u64>::new();

        for row in store::records(&self.inner.pool, None).await? {
            let Ok(header) = dek::key_id(&row.envelope) else {
                continue;
            };

            // An empty column for a missing key follows from the missing key; report that once below.
            let column_unexplained = row.dek_id.is_some() || known.contains(&header);

            if row.dek_id != Some(header) && column_unexplained {
                problems.push(format!(
                    "record {}: dek_id column {:?} differs from the envelope header ({header})",
                    row.idx, row.dek_id
                ));
            }

            if !known.contains(&header) {
                *missing.entry(header).or_default() += 1;
            }
        }

        problems.extend(
            missing
                .iter()
                .map(|(id, count)| format!("data key {id} is missing, but {count} records use it")),
        );

        Ok(problems)
    }

    /// Lists records whose current hash differs from the in-memory leaf.
    ///
    /// `size` is the number of records that the log held when `fresh` was
    /// read; fewer fresh leaves mean deleted rows.
    async fn compare_with_memory(&self, fresh: &[Hash], size: u64) -> Vec<String> {
        let chain = self.inner.chain.lock().await;
        let mut problems: Vec<String> = fresh
            .iter()
            .zip(chain.leaves.iter())
            .enumerate()
            .filter(|(_, (now, then))| now != then)
            .map(|(i, _)| format!("record {i} changed after it was loaded"))
            .collect();

        if u64::try_from(fresh.len()).ok() != Some(size) {
            problems.push(format!(
                "database has {} records, the log holds {size}",
                fresh.len()
            ));
        }

        problems
    }

    /// Re-hashes the stored records with `idx < limit` (all when `None`).
    ///
    /// A record at the wrong position, for example after a deletion, gets a
    /// leaf that does not match, because the index is part of the leaf data.
    async fn fresh_leaves(&self, limit: Option<u64>) -> Result<Vec<Hash>> {
        Ok(store::records(&self.inner.pool, limit)
            .await?
            .iter()
            .enumerate()
            .map(|(position, row)| {
                let mut leaf = leaf_of(row);

                if usize::try_from(row.idx).ok() != Some(position) {
                    leaf[0] ^= 0xff;
                }

                leaf
            })
            .collect())
    }

    /// Checks one seal against freshly hashed leaves.
    fn check_seal(&self, seal: &SealRow, fresh: &[Hash], proofs: &[ProofRow]) -> SealCheck {
        let root = Hash::try_from(seal.root.as_slice()).ok();
        let size = usize::try_from(seal.tree_size).ok();

        let signature_valid = root.is_some_and(|root| {
            sth::verify(
                &self.inner.keys,
                seal.tree_size,
                &root,
                &seal.created_at,
                &seal.sth_sig,
            )
        });
        let root_matches = root.is_some_and(|root| {
            size.and_then(|n| fresh.get(..n))
                .is_some_and(|leaves| tree::root::<Sha384>(leaves) == root)
        });
        let bindings = proofs
            .iter()
            .filter(|p| p.seal_id == seal.id)
            .map(|p| self.check_binding(root.as_ref(), p))
            .collect();

        SealCheck {
            seal: SealInfo::from_rows(seal, proofs),
            signature_valid,
            root_matches,
            bindings,
        }
    }

    /// Checks that one external proof commits to the signed root.
    fn check_binding(&self, root: Option<&Hash>, proof: &ProofRow) -> BindingCheck {
        let result = match (proof.status, root, self.sealer(&proof.backend)) {
            // A real failure stores no proof. Proof bytes on a failed row mean the status was changed.
            (Status::Failed, _, _) if proof.proof.is_empty() => Ok(Revocation::NotApplicable),
            (Status::Failed, _, _) => Err("failed proof still has proof bytes".to_owned()),
            (_, None, _) => Err("stored root has the wrong length".to_owned()),
            (_, _, None) => Err(format!("no sealer for backend {}", proof.backend)),
            (_, Some(root), Some(sealer)) => sealer
                .check_binding(root, &proof.proof)
                .map_err(|e| e.to_string()),
        };

        let (revocation, error) = match result {
            Ok(revocation) => (revocation, None),
            Err(e) => (Revocation::NotApplicable, Some(e)),
        };

        BindingCheck {
            backend: proof.backend.clone(),
            status: proof.status,
            bound: error.is_none(),
            revocation,
            error,
        }
    }
}

/// Turns a failed seal check into problem descriptions.
fn describe_problems(check: &SealCheck) -> Vec<String> {
    let id = check.seal.id;
    let mut problems = Vec::new();

    if !check.signature_valid {
        problems.push(format!("seal {id}: ML-DSA signature is invalid"));
    }

    if !check.root_matches {
        problems.push(format!(
            "seal {id}: records no longer produce the sealed root"
        ));
    }

    for binding in check.bindings.iter().filter(|b| !b.bound) {
        problems.push(format!(
            "seal {id}: {} proof does not match: {}",
            binding.backend,
            binding.error.as_deref().unwrap_or("unknown error")
        ));
    }

    if !check.is_anchored() {
        problems.push(format!(
            "seal {id}: no external timestamp commits to the root"
        ));
    }

    problems
}

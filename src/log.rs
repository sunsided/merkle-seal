//! The audit log: encrypted append-only records, a growing Merkle tree and
//! externally timestamped, ML-DSA-signed tree heads.
//!
//! ```mermaid
//! sequenceDiagram
//!     participant App
//!     participant Log as AuditLog
//!     participant DB as SQLite
//!     participant Ext as OTS / TSA
//!     App->>Log: append(kind, json)
//!     opt epoch full or old
//!         Log->>Log: new DEK, wrap with KEK (ML-KEM-768 + X25519)
//!         Log->>DB: INSERT dek
//!     end
//!     Log->>Log: encrypt (AES-256-GCM, DEK)
//!     Log->>DB: INSERT record
//!     Log->>Log: push SHA-384 leaf
//!     App->>Log: seal_now()
//!     Log->>Log: root, ML-DSA-65 signature
//!     Log->>DB: INSERT seal
//!     Log->>Ext: submit root.bin
//!     Ext-->>Log: proof
//!     Log->>DB: INSERT proof
//! ```
//!
//! Trust does not come from the database. The ML-DSA signature and the
//! external proofs anchor each sealed root. All checks re-hash the rows.

mod check;
pub mod types;

use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::SqlitePool;
use time::OffsetDateTime;
use time::macros::format_description;
use tokio::sync::{Mutex, broadcast};
use tokio::task::JoinHandle;

use crate::crypto::dek::{self, Dek};
use crate::crypto::{Keys, sth};
use crate::seal::{Attestation, Sealer, Status};
use crate::store::{self, RecordRow};
use crate::tree::{self, Hash, Sha384, TreeHasher as _};
use crate::{Error, Result};
pub use types::{
    AuditReport, BindingCheck, Event, ProofInfo, Record, SealCheck, SealInfo, Snapshot,
    Verification,
};

/// Capacity of the event channel. Slow subscribers miss older events.
const EVENT_CAPACITY: usize = 1024;

/// Largest serialized payload of one record, in bytes.
pub const MAX_PAYLOAD_LEN: usize = 1024 * 1024;

/// Largest `kind` string of one record, in bytes.
pub const MAX_KIND_LEN: usize = 256;

/// When the log starts a new data encryption key (DEK).
///
/// The log rotates the DEK before an append when the current key has
/// encrypted `max_records` records, or is older than `max_age`. A restart
/// also starts a new key.
#[derive(Debug, Clone, Copy)]
pub struct DekPolicy {
    /// Most records that one DEK encrypts. Must be at least 1.
    pub max_records: u64,
    /// Longest time that one DEK stays in use.
    pub max_age: Duration,
}

impl Default for DekPolicy {
    /// 1024 records or one hour, whichever comes first.
    fn default() -> Self {
        Self {
            max_records: 1024,
            max_age: Duration::from_secs(3600),
        }
    }
}

/// The DEK that new records use, and the id of the next one.
struct DekSlot {
    /// Rotation policy.
    policy: DekPolicy,
    /// Id for the next DEK. One more than the highest stored id.
    next_id: u64,
    /// The key in use, or `None` until the first append after open.
    active: Option<ActiveDek>,
}

/// A DEK in use for appends.
struct ActiveDek {
    /// The unwrapped key.
    dek: Dek,
    /// When the key was created.
    created: Instant,
    /// Number of records that the key encrypted.
    used: u64,
}

impl ActiveDek {
    /// Returns true when `policy` requires a new key before the next record.
    fn is_spent(&self, policy: &DekPolicy) -> bool {
        self.used >= policy.max_records || self.created.elapsed() >= policy.max_age
    }
}

/// Handle to the audit log. Clones share the same log.
#[derive(Clone)]
pub struct AuditLog {
    /// Shared state.
    inner: Arc<Inner>,
}

/// Shared state of an [`AuditLog`].
struct Inner {
    /// Database pool.
    pool: SqlitePool,
    /// Operator keys.
    keys: Keys,
    /// External timestamp services.
    sealers: Vec<Arc<dyn Sealer>>,
    /// Leaf hashes in log order. The lock also serializes appends.
    leaves: Mutex<Vec<Hash>>,
    /// The DEK for appends. Lock it only while you hold `leaves`.
    dek: Mutex<DekSlot>,
    /// Tree size of the latest seal. The lock serializes seals.
    sealed_size: Mutex<u64>,
    /// Event channel.
    events: broadcast::Sender<Event>,
    /// Result of the audit that ran in [`AuditLog::open`].
    open_audit: AuditReport,
}

impl AuditLog {
    /// Opens the log on `pool`, re-hashes all stored records and audits all seals.
    ///
    /// The log opens also when the audit finds problems. Read them with
    /// [`AuditLog::open_audit`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database cannot be read, and
    /// [`Error::Format`] when the database holds version 1 envelopes and no
    /// data keys. Such a database comes from a version before DEK support;
    /// reset it.
    ///
    /// # Panics
    ///
    /// Does not panic: no clone of the log exists before `open` returns.
    pub async fn open(
        pool: SqlitePool,
        keys: Keys,
        sealers: Vec<Arc<dyn Sealer>>,
        policy: DekPolicy,
    ) -> Result<Self> {
        let rows = store::records(&pool, None).await?;
        let max_dek_id = store::max_dek_id(&pool).await?;

        // Only real v1 envelopes mean an old database. Deleted key rows under v2
        // envelopes are evidence: the log opens and the audit reports them.
        if max_dek_id.is_none()
            && rows
                .iter()
                .any(|r| r.envelope.first() != Some(&dek::VERSION))
        {
            return Err(Error::Format(
                "the database has records without data keys (envelope v1); reset the database"
                    .into(),
            ));
        }

        store::fill_missing_kek_ids(&pool, &keys.public().kek_id()).await?;
        fill_record_dek_ids(&pool, &rows).await?;

        let leaves: Vec<Hash> = rows.iter().map(leaf_of).collect();
        let sealed_size = store::seals(&pool).await?.last().map_or(0, |s| s.tree_size);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);

        let mut log = Self {
            inner: Arc::new(Inner {
                pool,
                keys,
                sealers,
                leaves: Mutex::new(leaves),
                dek: Mutex::new(DekSlot {
                    policy,
                    next_id: next_dek_id(max_dek_id, &rows),
                    active: None,
                }),
                sealed_size: Mutex::new(sealed_size),
                events,
                open_audit: AuditReport::default(),
            }),
        };

        log.refresh_sealers().await;
        let report = log.audit().await?;
        Arc::get_mut(&mut log.inner)
            .expect("no clone of the log exists during open")
            .open_audit = report;

        Ok(log)
    }

    /// Returns the result of the audit that ran when the log opened.
    #[must_use]
    pub fn open_audit(&self) -> &AuditReport {
        &self.inner.open_audit
    }

    /// Returns the database pool.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.inner.pool
    }

    /// Returns the operator keys.
    #[must_use]
    pub fn keys(&self) -> &Keys {
        &self.inner.keys
    }

    /// Returns the sealer with backend name `name`.
    #[must_use]
    pub fn sealer(&self, name: &str) -> Option<&Arc<dyn Sealer>> {
        self.inner.sealers.iter().find(|s| s.name() == name)
    }

    /// Subscribes to log events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    /// Sends an event. Having no subscribers is not an error.
    fn emit(&self, event: Event) {
        if self.inner.events.send(event).is_err() {
            tracing::trace!("no event subscribers");
        }
    }

    /// Encrypts `payload` and appends it as a new record.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the payload is longer than
    /// [`MAX_PAYLOAD_LEN`] or `kind` is longer than [`MAX_KIND_LEN`],
    /// [`Error::Json`] when the payload cannot be serialized,
    /// [`Error::Crypto`] when encryption fails, and [`Error::Db`] when the
    /// insert fails. A failed append does not change the tree.
    ///
    /// # Panics
    ///
    /// Panics only when the log holds more than `u64::MAX` records, which cannot happen.
    pub async fn append(&self, kind: &str, payload: &serde_json::Value) -> Result<Record> {
        let plaintext = serde_json::to_vec(payload)?;

        if plaintext.len() > MAX_PAYLOAD_LEN || kind.len() > MAX_KIND_LEN {
            return Err(Error::Format("record payload or kind too long".into()));
        }

        let mut leaves = self.inner.leaves.lock().await;

        let idx = u64::try_from(leaves.len()).expect("usize fits in u64");
        let created_at = now_rfc3339();
        let envelope = self
            .encrypt_next(&record_aad(idx, &created_at, kind), &plaintext)
            .await?;

        let mut row = RecordRow {
            idx,
            created_at,
            kind: kind.to_owned(),
            dek_id: Some(dek::key_id(&envelope)?),
            envelope,
            leaf_hash: Vec::new(),
        };
        let leaf = leaf_of(&row);
        row.leaf_hash = leaf.to_vec();

        store::insert_record(&self.inner.pool, &row).await?;
        leaves.push(leaf);
        drop(leaves);

        let record = Record {
            idx,
            created_at: row.created_at,
            kind: row.kind,
            leaf_hash: hex::encode(leaf),
            envelope_len: row.envelope.len(),
        };
        self.emit(Event::Appended(record.clone()));

        Ok(record)
    }

    /// Encrypts one record payload with the active DEK, and rotates the DEK first when needed.
    ///
    /// The caller holds the `leaves` lock. A new DEK is stored before any
    /// record uses it, so no record ever names a missing key.
    async fn encrypt_next(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut slot = self.inner.dek.lock().await;
        let policy = slot.policy;

        if slot.active.as_ref().is_none_or(|a| a.is_spent(&policy)) {
            let id = slot.next_id;
            let (dek, wrapped) = Dek::generate(id, self.inner.keys.public())?;
            let kek_id = self.inner.keys.public().kek_id();
            store::insert_dek(&self.inner.pool, id, &now_rfc3339(), &wrapped, &kek_id).await?;
            slot.next_id = id
                .checked_add(1)
                .ok_or_else(|| Error::Format("DEK ids exhausted".into()))?;
            slot.active = Some(ActiveDek {
                dek,
                created: Instant::now(),
                used: 0,
            });
            tracing::info!(dek_id = id, "started a new data key");
        }

        let active = slot.active.as_mut().expect("active DEK set above");
        let envelope = active.dek.encrypt(aad, plaintext)?;
        active.used = active.used.saturating_add(1);

        Ok(envelope)
    }

    /// Decrypts the envelope of a row: loads its DEK, unwraps it with the KEK, then opens the record.
    ///
    /// Returns [`Error::KeyErased`] when the DEK was crypto-erased.
    async fn decrypt_row(&self, row: &RecordRow) -> Result<Vec<u8>> {
        let id = dek::key_id(&row.envelope)?;
        let stored = store::dek(&self.inner.pool, id)
            .await?
            .ok_or_else(|| Error::Format(format!("data key {id} is missing")))?;

        if stored.erased_at.is_some() {
            return if crate::keyring::is_signed_erasure(&self.inner.keys, &stored) {
                Err(Error::KeyErased(id))
            } else {
                Err(Error::Format(format!(
                    "data key {id} is marked erased without a valid operator signature"
                )))
            };
        }

        Dek::unwrap(id, &self.inner.keys, &stored.wrapped)?.decrypt(
            &record_aad(row.idx, &row.created_at, &row.kind),
            &row.envelope,
        )
    }

    /// Crypto-erases data key `id`: all records of its epoch become unreadable for good.
    ///
    /// The records, their leaf hashes and all seals stay as they are, so the
    /// log still verifies. Verification reports these records as erased, not
    /// as tampered. When `id` is the key in use, the next append starts a new
    /// key. The database runs with `secure_delete` and flushes its WAL, so
    /// this file keeps no copy of the wrapped key. Backups still do.
    ///
    /// The operator signs the erasure with the ML-DSA-65 key, so nobody
    /// without that key can mark a key as erased: such a mark shows as
    /// tampered. The log also appends a `dek-erased` record, so the next seal
    /// timestamps the erasure.
    ///
    /// Returns false when no such key exists or it was erased already.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the update fails, and [`Error::Format`]
    /// when a reader blocked the WAL flush. Then the key is erased, but old
    /// bytes can remain in the WAL: call `erase_dek` again.
    pub async fn erase_dek(&self, id: u64) -> Result<bool> {
        // Hold the append lock, so no append uses the key while it goes away.
        let leaves = self.inner.leaves.lock().await;
        let mut slot = self.inner.dek.lock().await;

        if slot.active.as_ref().is_some_and(|a| a.dek.id() == id) {
            slot.active = None;
        }

        let erased = self.erase_locked(id).await?;
        drop(slot);
        drop(leaves);

        // Append before the flush, so a blocked flush cannot drop the audit record,
        // and flush even when the append fails, so no key bytes stay in the WAL.
        let appended = match &erased {
            Some(erased_at) => {
                tracing::warn!(dek_id = id, "crypto-erased a data key");
                self.append(
                    "dek-erased",
                    &serde_json::json!({ "dek_id": id, "erased_at": erased_at }),
                )
                .await
                .map(|_| ())
            }
            None => Ok(()),
        };
        let flushed = store::flush_wal(&self.inner.pool).await;

        appended?;
        flushed?;

        Ok(erased.is_some())
    }

    /// Signs and stores the erasure of key `id`. The caller holds the append lock.
    ///
    /// Returns the erasure time, or `None` when the key does not exist or
    /// was erased already.
    async fn erase_locked(&self, id: u64) -> Result<Option<String>> {
        let Some(key) = store::dek(&self.inner.pool, id).await? else {
            return Ok(None);
        };

        if key.erased_at.is_some() {
            return Ok(None);
        }

        let erased_at = now_rfc3339();
        let erasure = sth::Erasure {
            dek_id: id,
            dek_created_at: &key.created_at,
            kek_id: &key.kek_id,
            erased_at: &erased_at,
        };
        let signature = sth::sign_erasure(&self.inner.keys, &erasure);
        let changed = store::erase_dek(&self.inner.pool, id, &erased_at, &signature).await?;

        Ok(changed.then_some(erased_at))
    }

    /// Decrypts the payload of record `idx`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown index, [`Error::KeyErased`]
    /// when its data key was crypto-erased, [`Error::Crypto`] when
    /// the envelope does not decrypt, and [`Error::Json`] for invalid JSON.
    pub async fn decrypt(&self, idx: u64) -> Result<serde_json::Value> {
        let row = store::record(&self.inner.pool, idx)
            .await?
            .ok_or(Error::NotFound(idx))?;

        Ok(serde_json::from_slice(&self.decrypt_row(&row).await?)?)
    }

    /// Signs the current tree head and submits it to all sealers.
    ///
    /// Returns `None` when the tree did not grow since the last seal. Sealer
    /// failures are stored as failed proofs; they do not fail the call.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the seal or a proof cannot be stored.
    pub async fn seal_now(&self) -> Result<Option<SealInfo>> {
        let mut sealed_size = self.inner.sealed_size.lock().await;
        let (size, root) = self.current_head().await;

        if size == 0 || size <= *sealed_size {
            return Ok(None);
        }

        let created_at = now_rfc3339();
        let signature = sth::sign(&self.inner.keys, size, &root, &created_at);
        let seal_id =
            store::insert_seal(&self.inner.pool, size, &root, &created_at, &signature).await?;
        *sealed_size = size;
        drop(sealed_size);

        // The HTTP calls run without the append lock, so slow services never block appends.
        for sealer in &self.inner.sealers {
            let attestation = run_sealer(sealer.as_ref(), &root).await;
            store::upsert_proof(&self.inner.pool, seal_id, sealer.name(), &attestation).await?;
        }

        let info = self.seal_info(seal_id).await?;
        self.emit(Event::Sealed(info.clone()));

        Ok(Some(info))
    }

    /// Lets every sealer load what its offline checks need, such as the TSA CRL.
    ///
    /// A failure only logs a warning: the checks then report the status as unknown.
    async fn refresh_sealers(&self) {
        for sealer in &self.inner.sealers {
            if let Err(e) = sealer.refresh().await {
                tracing::warn!(backend = sealer.name(), error = %e, "sealer refresh failed");
            }
        }
    }

    /// Tries to upgrade all pending proofs, for example OpenTimestamps
    /// proofs that got a Bitcoin confirmation.
    ///
    /// First it lets every sealer refresh its offline data (see [`Sealer::refresh`]).
    ///
    /// Returns the number of upgraded proofs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database fails. Service errors are logged.
    pub async fn upgrade_pending(&self) -> Result<usize> {
        self.refresh_sealers().await;
        let mut upgraded = 0;

        for row in store::proofs(&self.inner.pool, true).await? {
            let Some(sealer) = self.sealer(&row.backend) else {
                continue;
            };

            match sealer.upgrade(&row.proof).await {
                Ok(Some(attestation)) => {
                    store::upsert_proof(&self.inner.pool, row.seal_id, &row.backend, &attestation)
                        .await?;
                    self.emit(Event::SealUpdated(self.seal_info(row.seal_id).await?));
                    upgraded += 1;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(seal = row.seal_id, backend = row.backend, error = %e, "upgrade failed");
                }
            }
        }

        Ok(upgraded)
    }

    /// Returns the inclusion proof of leaf `idx` in the tree of size `size`.
    ///
    /// Returns `None` unless `idx < size <= current size`.
    pub async fn inclusion(&self, idx: u64, size: u64) -> Option<Vec<Hash>> {
        let leaves = self.inner.leaves.lock().await;

        tree::inclusion_proof::<Sha384>(&leaves, to_usize(idx)?, to_usize(size)?)
    }

    /// Returns the consistency proof between tree sizes `old` and `new`.
    ///
    /// Returns `None` unless `0 < old <= new <= current size`.
    pub async fn consistency(&self, old: u64, new: u64) -> Option<Vec<Hash>> {
        let leaves = self.inner.leaves.lock().await;

        tree::consistency_proof::<Sha384>(&leaves, to_usize(old)?, to_usize(new)?)
    }

    /// Returns all leaves, all seals and the current root.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the seals cannot be read.
    pub async fn snapshot(&self) -> Result<Snapshot> {
        let (leaves, root) = {
            let leaves = self.inner.leaves.lock().await;
            (
                leaves.iter().map(hex::encode).collect(),
                hex::encode(tree::root::<Sha384>(&leaves)),
            )
        };

        Ok(Snapshot {
            leaves,
            seals: self.seal_infos().await?,
            root,
        })
    }

    /// Returns a file of seal `seal_id` for independent verification.
    ///
    /// `file` is `"root.bin"` (the 48-byte root that the services stamp),
    /// `"sth.sig"` (the ML-DSA-65 signature), or the
    /// [`Sealer::file_name`] of a backend. Returns `None` for an unknown
    /// seal or file, or a failed proof.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database fails.
    pub async fn seal_artifact(&self, seal_id: i64, file: &str) -> Result<Option<Vec<u8>>> {
        let seals = store::seals(&self.inner.pool).await?;
        let Some(seal) = seals.into_iter().find(|s| s.id == seal_id) else {
            return Ok(None);
        };

        match file {
            "root.bin" => return Ok(Some(seal.root)),
            "sth.sig" => return Ok(Some(seal.sth_sig)),
            _ => {}
        }

        let Some(backend) = self.inner.sealers.iter().find(|s| s.file_name() == file) else {
            return Ok(None);
        };

        Ok(store::proofs(&self.inner.pool, false)
            .await?
            .into_iter()
            .find(|p| {
                p.seal_id == seal_id && p.backend == backend.name() && p.status != Status::Failed
            })
            .map(|p| p.proof))
    }

    /// Returns the current tree size and root.
    async fn current_head(&self) -> (u64, Hash) {
        let leaves = self.inner.leaves.lock().await;
        let size = u64::try_from(leaves.len()).expect("usize fits in u64");

        (size, tree::root::<Sha384>(&leaves))
    }

    /// Loads the view of one seal.
    async fn seal_info(&self, seal_id: i64) -> Result<SealInfo> {
        self.seal_infos()
            .await?
            .into_iter()
            .find(|s| s.id == seal_id)
            .ok_or_else(|| Error::Format(format!("seal {seal_id} disappeared")))
    }

    /// Loads the views of all seals.
    async fn seal_infos(&self) -> Result<Vec<SealInfo>> {
        let proofs = store::proofs(&self.inner.pool, false).await?;

        Ok(store::seals(&self.inner.pool)
            .await?
            .iter()
            .map(|seal| SealInfo::from_rows(seal, &proofs))
            .collect())
    }

    /// Spawns a task that seals every `every_n` new records or every
    /// `every_t`, whichever comes first, when the tree grew.
    #[must_use]
    pub fn spawn_sealer(&self, every_n: u64, every_t: Duration) -> JoinHandle<()> {
        let log = self.clone();

        tokio::spawn(async move {
            let mut last_seal = Instant::now();
            let mut tick = tokio::time::interval(Duration::from_secs(1));

            loop {
                tick.tick().await;

                if !log.seal_due(every_n, every_t, last_seal).await {
                    continue;
                }

                last_seal = Instant::now();

                if let Err(e) = log.seal_now().await {
                    tracing::warn!(error = %e, "seal failed");
                }
            }
        })
    }

    /// Returns true when a seal is due under the `every_n` / `every_t` policy.
    async fn seal_due(&self, every_n: u64, every_t: Duration, last_seal: Instant) -> bool {
        let size = u64::try_from(self.inner.leaves.lock().await.len()).expect("usize fits in u64");
        let sealed = *self.inner.sealed_size.lock().await;
        let new_records = size.saturating_sub(sealed);

        new_records >= every_n || (new_records > 0 && last_seal.elapsed() >= every_t)
    }

    /// Spawns a task that calls [`AuditLog::upgrade_pending`] every `period`.
    #[must_use]
    pub fn spawn_upgrader(&self, period: Duration) -> JoinHandle<()> {
        let log = self.clone();

        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);

            loop {
                tick.tick().await;

                match log.upgrade_pending().await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(upgraded = n, "proofs upgraded"),
                    Err(e) => tracing::warn!(error = %e, "upgrade pass failed"),
                }
            }
        })
    }
}

/// Runs one sealer and turns an error into a failed attestation.
async fn run_sealer(sealer: &dyn Sealer, root: &Hash) -> Attestation {
    match sealer.seal(root).await {
        Ok(attestation) => attestation,
        Err(e) => {
            tracing::warn!(backend = sealer.name(), error = %e, "sealer failed");
            Attestation {
                status: Status::Failed,
                proof: Vec::new(),
                attested_time: None,
                detail: Some(e.to_string()),
            }
        }
    }
}

/// Returns the id for the next DEK: one more than any id in `deks` or in a record header.
///
/// The record headers count too. When someone deletes the highest `deks`
/// row, a new key must not take over its id: the old records would then
/// name the new key, and the audit would no longer see the missing key.
fn next_dek_id(max_stored: Option<u64>, rows: &[RecordRow]) -> u64 {
    rows.iter()
        .filter_map(|r| dek::key_id(&r.envelope).ok())
        .chain(max_stored)
        .max()
        .map_or(1, |id| id.saturating_add(1))
}

/// Copies the DEK id from the envelope header into `records.dek_id` where the column is empty.
///
/// Rows whose header does not parse, or names a key without a `deks` row,
/// stay empty; the audit reports them.
async fn fill_record_dek_ids(pool: &SqlitePool, rows: &[RecordRow]) -> Result<()> {
    let known: std::collections::HashSet<u64> =
        store::deks(pool).await?.iter().map(|k| k.id).collect();
    let missing: Vec<(u64, u64)> = rows
        .iter()
        .filter(|r| r.dek_id.is_none())
        .filter_map(|r| dek::key_id(&r.envelope).ok().map(|id| (r.idx, id)))
        .filter(|(_, id)| known.contains(id))
        .collect();

    if missing.is_empty() {
        return Ok(());
    }

    store::fill_missing_record_dek_ids(pool, &missing).await
}

/// Returns the leaf hash of a row, computed from the stored bytes.
///
/// ```text
/// leaf data = u64be(idx) || lp(created_at) || lp(kind) || lp(envelope)
/// ```
fn leaf_of(row: &RecordRow) -> Hash {
    let mut data = record_aad(row.idx, &row.created_at, &row.kind);
    crate::framing::put_bytes(&mut data, &row.envelope);

    Sha384::leaf(&data)
}

/// Returns the associated data that binds an envelope to its record position.
fn record_aad(idx: u64, created_at: &str, kind: &str) -> Vec<u8> {
    let mut aad = idx.to_be_bytes().to_vec();
    crate::framing::put_bytes(&mut aad, created_at.as_bytes());
    crate::framing::put_bytes(&mut aad, kind.as_bytes());

    aad
}

/// Returns the current time as RFC 3339 UTC with milliseconds.
fn now_rfc3339() -> String {
    let format =
        format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

    OffsetDateTime::now_utc()
        .format(&format)
        .expect("UTC time always formats")
}

/// Converts a log position to `usize`.
fn to_usize(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

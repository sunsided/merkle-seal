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
//!     Log->>DB: BEGIN IMMEDIATE (write lock of all instances)
//!     DB-->>Log: records of other instances, if any
//!     opt epoch full, old or erased
//!         Log->>Log: new DEK, wrap with KEK (ML-KEM-768 + X25519)
//!         Log->>DB: INSERT dek
//!     end
//!     Log->>Log: encrypt (AES-256-GCM, DEK)
//!     Log->>DB: INSERT record, COMMIT
//!     Log->>Log: push SHA-384 leaf
//!     App->>Log: seal_now()
//!     Log->>DB: BEGIN IMMEDIATE, catch up
//!     Log->>Log: root, ML-DSA-65 signature
//!     Log->>DB: INSERT seal, COMMIT
//!     Log->>Ext: submit root.bin
//!     Ext-->>Log: proof
//!     Log->>DB: INSERT proof
//! ```
//!
//! Trust does not come from the database. The ML-DSA signature and the
//! external proofs anchor each sealed root. All checks re-hash the rows.
//!
//! Several instances can write to one database. The database write lock
//! orders their appends and seals; each instance catches up on the records
//! of the others under that lock. See [`AuditLog::append`].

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

/// Age after which a seal without proofs is sent to the timestamp services again.
///
/// It is longer than the HTTP timeout of all service calls of one seal, so
/// a resubmission does not race the instance that still submits.
const RESUBMIT_AFTER: Duration = Duration::from_secs(600);

/// Most seal submissions that one call of [`AuditLog::resubmit_unproven`] makes.
pub const RESUBMIT_LIMIT: usize = 8;

/// How far the last record may be ahead of the clock of this instance.
///
/// Within this lag, a new record takes the time of the last record. Above
/// it, writes fail: the clocks of the instances differ too much, or a row
/// with a time in the future was written past the library.
const MAX_CLOCK_LAG: Duration = Duration::from_secs(60);

/// Largest serialized payload of one record, in bytes.
pub const MAX_PAYLOAD_LEN: usize = 1024 * 1024;

/// Largest `kind` string of one record, in bytes.
pub const MAX_KIND_LEN: usize = 256;

/// When the log starts a new data encryption key (DEK).
///
/// The log rotates the DEK before an append when the current key has
/// encrypted `max_records` records, is older than `max_age`, or was
/// crypto-erased. The check reads the database under the write lock, so all
/// instances that write to one database share each key, and a restart
/// continues the current key. Every instance must use the same KEK.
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

/// The log as far as this instance has read it from the database.
///
/// Several instances can write to one database. Each one catches up with
/// [`AuditLog::sync`] under the database write lock before it appends or seals, and
/// before it reads.
struct Chain {
    /// Leaf hashes in log order.
    leaves: Vec<Hash>,
    /// Highest DEK id that any record header names, so a new key never reuses an id.
    max_header_dek: u64,
    /// DEK id in the header of the last record, or 0 without records.
    last_dek: u64,
    /// `created_at` of the last record, or empty without records.
    last_created_at: String,
}

impl Chain {
    /// Returns the number of records.
    fn len(&self) -> u64 {
        u64::try_from(self.leaves.len()).expect("usize fits in u64")
    }

    /// Returns the state that [`Chain::reset`] restores.
    fn mark(&self) -> ChainMark {
        ChainMark {
            len: self.leaves.len(),
            max_header_dek: self.max_header_dek,
            last_dek: self.last_dek,
            last_created_at: self.last_created_at.clone(),
        }
    }

    /// Drops all rows added since `mark`.
    fn reset(&mut self, mark: ChainMark) {
        self.leaves.truncate(mark.len);
        self.max_header_dek = mark.max_header_dek;
        self.last_dek = mark.last_dek;
        self.last_created_at = mark.last_created_at;
    }

    /// Adds one stored row.
    fn push(&mut self, row: &RecordRow, leaf: Hash) {
        self.leaves.push(leaf);

        if let Ok(id) = dek::key_id(&row.envelope) {
            self.max_header_dek = self.max_header_dek.max(id);
            self.last_dek = id;
        }

        self.last_created_at.clone_from(&row.created_at);
    }
}

/// The state of a [`Chain`] before a catch-up, so a failed catch-up adds nothing.
struct ChainMark {
    /// Number of leaves.
    len: usize,
    /// See [`Chain::max_header_dek`].
    max_header_dek: u64,
    /// See [`Chain::last_dek`].
    last_dek: u64,
    /// See [`Chain::last_created_at`].
    last_created_at: String,
}

/// The seals and proofs that this instance last reported as events.
#[derive(Default)]
struct SealsSeen {
    /// [`store::seal_fingerprint`] at the last report, or `None` before the first.
    fingerprint: Option<[i64; 5]>,
    /// Proofs of each reported seal, by seal id.
    proofs: std::collections::HashMap<i64, Vec<ProofInfo>>,
}

/// An unwrapped DEK that this instance used last, so appends do not unwrap it every time.
struct CachedDek {
    /// The key. Its id is [`Dek::id`].
    dek: Dek,
    /// The wrapped key as stored. A cache hit needs the same id and the same bytes.
    wrapped: Vec<u8>,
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
    /// The log as read so far. Lock it before the database write lock.
    chain: Mutex<Chain>,
    /// DEK rotation policy.
    policy: DekPolicy,
    /// The DEK that appends used last. Lock it only while you hold `chain`.
    dek: std::sync::Mutex<Option<CachedDek>>,
    /// Event channel.
    events: broadcast::Sender<Event>,
    /// The seals as last reported on the event channel, see [`AuditLog::report_seal_changes`].
    seals_seen: Mutex<SealsSeen>,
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

        let chain = chain_of(&rows, max_dek_id);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);

        let mut log = Self {
            inner: Arc::new(Inner {
                pool,
                keys,
                sealers,
                chain: Mutex::new(chain),
                policy,
                dek: std::sync::Mutex::new(None),
                events,
                seals_seen: Mutex::new(SealsSeen::default()),
                open_audit: AuditReport::default(),
            }),
        };

        // Nobody listens yet: this only records the seals that exist.
        log.report_seal_changes().await?;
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
    /// The append holds the database write lock: it first adds the records
    /// that other instances wrote, then takes the next index. `created_at` is
    /// the current time, or the time of the previous record when this host's
    /// clock is behind it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the payload is longer than
    /// [`MAX_PAYLOAD_LEN`] or `kind` is longer than [`MAX_KIND_LEN`],
    /// [`Error::Json`] when the payload cannot be serialized,
    /// [`Error::Crypto`] when encryption fails, and [`Error::Db`] when the
    /// insert fails or the write lock is not free within the busy timeout.
    /// A failed append does not change the tree.
    ///
    /// # Panics
    ///
    /// Panics only when the log holds more than `u64::MAX` records, which cannot happen.
    pub async fn append(&self, kind: &str, payload: &serde_json::Value) -> Result<Record> {
        let plaintext = serde_json::to_vec(payload)?;

        if plaintext.len() > MAX_PAYLOAD_LEN || kind.len() > MAX_KIND_LEN {
            return Err(Error::Format("record payload or kind too long".into()));
        }

        let mut chain = self.inner.chain.lock().await;
        let mut tx = store::begin_write(&self.inner.pool).await?;
        let caught_up = self.sync(&mut *tx, &mut chain).await?;
        let (row, key) = self.write_record(&mut tx, &chain, kind, &plaintext).await?;
        tx.commit().await?;
        let record = self.add_committed(&mut chain, &row, key);
        drop(chain);

        for caught in caught_up {
            self.emit(Event::Appended(caught));
        }

        self.emit(Event::Appended(record.clone()));

        Ok(record)
    }

    /// Encrypts one record and inserts it in the transaction `tx`.
    ///
    /// The caller holds the chain lock and the write lock, and has caught
    /// up. It commits, then calls [`AuditLog::add_committed`].
    async fn write_record(
        &self,
        tx: &mut sqlx::SqliteConnection,
        chain: &Chain,
        kind: &str,
        plaintext: &[u8],
    ) -> Result<(RecordRow, CachedDek)> {
        let idx = chain.len();
        let created_at = not_before(now_rfc3339(), &chain.last_created_at)?;
        let key = self.dek_for_append(tx, chain, &created_at).await?;
        let envelope = key
            .dek
            .encrypt(&record_aad(idx, &created_at, kind), plaintext)?;

        let mut row = RecordRow {
            idx,
            created_at,
            kind: kind.to_owned(),
            dek_id: Some(key.dek.id()),
            envelope,
            leaf_hash: Vec::new(),
        };
        row.leaf_hash = leaf_of(&row).to_vec();
        store::insert_record(&mut *tx, &row).await?;

        Ok((row, key))
    }

    /// Adds a committed record to the chain and keeps its DEK in the cache.
    ///
    /// A new DEK enters the cache only here, after the commit: after a
    /// rollback, another instance can store a different key with the same id.
    fn add_committed(&self, chain: &mut Chain, row: &RecordRow, key: CachedDek) -> Record {
        let leaf = leaf_of(row);
        chain.push(row, leaf);
        *self.dek_cache() = Some(key);

        record_of(row, leaf)
    }

    /// Returns the DEK for the next record, and starts a new DEK when the policy says so.
    ///
    /// The caller holds the database write lock, so all instances share one
    /// key per epoch and epochs stay contiguous. A new DEK is stored in the
    /// same transaction as the first record that uses it, with the operator
    /// signature over its creation. A stored key is used only when that
    /// signature verifies: the KEK public key alone can wrap a key, so a
    /// key without it can come from anyone with write access.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the newest live key is wrapped by
    /// another KEK: this instance then has other keys than the log.
    async fn dek_for_append(
        &self,
        tx: &mut sqlx::SqliteConnection,
        chain: &Chain,
        now: &str,
    ) -> Result<CachedDek> {
        let own_kek = self.inner.keys.public().kek_id();

        if store::latest_live_kek_id(&mut *tx)
            .await?
            .is_some_and(|kek| kek != own_kek)
        {
            return Err(Error::Format(
                "the newest data key is wrapped by another KEK: this instance has other keys than the log"
                    .into(),
            ));
        }

        let max_id = store::max_dek_id(&mut *tx).await?;
        let latest = match max_id {
            Some(id) => store::dek(&mut *tx, id).await?,
            None => None,
        };

        if let Some(row) = latest
            && self.dek_is_usable(tx, &row, now).await?
        {
            if let Some(key) = self.verified_key(&row) {
                return Ok(key);
            }

            tracing::warn!(
                dek_id = row.id,
                "newest data key has no valid creation signature; starting a new one"
            );
        }

        // Record headers count too: a deleted `deks` row must not hand its id to a new key.
        let id = max_id
            .unwrap_or(0)
            .max(chain.max_header_dek)
            .checked_add(1)
            .ok_or_else(|| Error::Format("DEK ids exhausted".into()))?;
        let (dek, wrapped) = Dek::generate(id, self.inner.keys.public())?;
        let creation = sth::DekCreation {
            dek_id: id,
            created_at: now,
            commitment: dek.commitment(),
        };
        let signature = sth::sign_dek_creation(&self.inner.keys, &creation);
        store::insert_dek(&mut *tx, id, now, &wrapped, &own_kek, &signature).await?;
        tracing::info!(dek_id = id, "started a new data key");

        Ok(CachedDek { dek, wrapped })
    }

    /// Returns true when `key` may encrypt one more record under the policy.
    async fn dek_is_usable(
        &self,
        tx: &mut sqlx::SqliteConnection,
        key: &store::DekRow,
        now: &str,
    ) -> Result<bool> {
        let policy = self.inner.policy;
        let fresh = key.erased_at.is_none()
            && age(&key.created_at, now).is_some_and(|age| age < policy.max_age);

        Ok(fresh && store::records_of_dek(&mut *tx, key.id).await? < policy.max_records)
    }

    /// Returns the stored key unwrapped, when its creation signature verifies.
    ///
    /// The key comes from the cache when the cache holds the same id and
    /// wrapped bytes; the cache holds only verified keys. It leaves the
    /// cache until [`AuditLog::add_committed`] puts it back.
    fn verified_key(&self, row: &store::DekRow) -> Option<CachedDek> {
        if let Some(cached) = self.dek_cache().take()
            && cached.dek.id() == row.id
            && cached.wrapped == row.wrapped
        {
            return Some(cached);
        }

        let dek = Dek::unwrap(row.id, &self.inner.keys, &row.wrapped).ok()?;

        self.dek_is_signed(&dek, row).then(|| CachedDek {
            dek,
            wrapped: row.wrapped.clone(),
        })
    }

    /// Returns true when the operator signature over the creation of `dek` verifies.
    fn dek_is_signed(&self, dek: &Dek, row: &store::DekRow) -> bool {
        let creation = sth::DekCreation {
            dek_id: row.id,
            created_at: &row.created_at,
            commitment: dek.commitment(),
        };

        row.create_sig
            .as_deref()
            .is_some_and(|sig| sth::verify_dek_creation(&self.inner.keys, &creation, sig))
    }

    /// Locks the DEK cache.
    fn dek_cache(&self) -> std::sync::MutexGuard<'_, Option<CachedDek>> {
        self.inner
            .dek
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Reads the records that `chain` does not hold yet, checks them and adds them.
    ///
    /// Returns the new records, so the caller can send their events. Run it
    /// under the database write lock before an append or a seal, so the index
    /// and the root include the records of all instances. A row that fails a
    /// check stops the catch-up, and the chain stays as it was before.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the read fails, and [`Error::Format`] when the
    /// stored indexes have a gap or a row fails [`AuditLog::check_written_by_log`].
    async fn sync(
        &self,
        db: impl sqlx::SqliteExecutor<'_>,
        chain: &mut Chain,
    ) -> Result<Vec<Record>> {
        let rows = store::records_from(db, chain.len()).await?;
        let saved = chain.mark();
        let added = self.add_checked(rows, chain).await;

        if added.is_err() {
            chain.reset(saved);
        }

        added
    }

    /// Checks `rows` in order and adds them to `chain`. On an error the caller resets the chain.
    ///
    /// A row of an erased key cannot decrypt, so it counts only when a later
    /// row of this batch decrypts under a newer key (see
    /// [`AuditLog::check_written_by_log`]).
    async fn add_checked(&self, rows: Vec<RecordRow>, chain: &mut Chain) -> Result<Vec<Record>> {
        let mut records = Vec::with_capacity(rows.len());
        let mut unconfirmed: Option<(u64, u64)> = None;

        for row in rows {
            if row.idx != chain.len() {
                return Err(Error::Format(format!(
                    "record {} follows record {}: the indexes have a gap",
                    row.idx,
                    chain.len().saturating_sub(1)
                )));
            }

            // Keep the first unconfirmed row for the message, and the newest erased key.
            unconfirmed = self
                .check_written_by_log(&row, chain)
                .await?
                .map(|erased| unconfirmed.map_or((row.idx, erased), |(first, _)| (first, erased)));

            let leaf = leaf_of(&row);
            chain.push(&row, leaf);
            records.push(record_of(&row, leaf));
        }

        if let Some((idx, key)) = unconfirmed {
            return Err(Error::Format(format!(
                "record {idx}: data key {key} is erased and no later record decrypts under a newer key"
            )));
        }

        Ok(records)
    }

    /// Checks that an instance with the keys of this log wrote `row`, before a seal can cover it.
    ///
    /// The record must decrypt under its DEK with the record AAD (index,
    /// time, kind), and the operator must have signed the creation of that
    /// DEK: only an instance with the signing key and the KEK can make such
    /// a record. A record of an erased key cannot decrypt; the erasure must
    /// carry the operator signature, and a later record must use a newer
    /// key. Key ids never go back along the log: an append always uses the
    /// newest key, and the erasure stores its `dek-erased` record on a new
    /// key in the same transaction. So a copied row of an erased key cannot
    /// follow the last record. When the record could not be written, rows of
    /// the erased key at the tail fail on instances that did not hold them yet,
    /// until a later record uses a newer key. Only an instance that holds those
    /// rows can append it, or any instance after a restart (`open` does not check rows).
    ///
    /// Returns the key id when the key is erased: the caller must then
    /// confirm the row with a later row that decrypts. A later row that
    /// decrypts always has a newer key, as the erased key cannot decrypt.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when one of these checks fails.
    async fn check_written_by_log(&self, row: &RecordRow, chain: &Chain) -> Result<Option<u64>> {
        let key = dek::key_id(&row.envelope)?;
        let unauthored = |why: String| {
            Error::Format(format!(
                "record {}: no instance of this log wrote it ({why})",
                row.idx
            ))
        };

        if key < chain.last_dek {
            return Err(unauthored(format!(
                "data key {key} is older than key {} of the record before",
                chain.last_dek
            )));
        }

        let stored = store::dek(&self.inner.pool, key)
            .await?
            .ok_or_else(|| unauthored(format!("data key {key} is missing")))?;

        if stored.erased_at.is_some() {
            if !crate::keyring::is_signed_erasure(&self.inner.keys, &stored) {
                return Err(unauthored(format!(
                    "erasure of data key {key} is not signed"
                )));
            }

            // An erasure writes its record on a newer key. Without such a later record (the
            // erasure went in alone), a row of the erased key can be a copy at the tail.
            // The caller confirms it with a later row that decrypts under a newer key.
            return Ok(Some(key));
        }

        let dek = Dek::unwrap(key, &self.inner.keys, &stored.wrapped)
            .map_err(|e| unauthored(e.to_string()))?;

        if !self.dek_is_signed(&dek, &stored) {
            return Err(unauthored(format!(
                "data key {key} has no valid creation signature"
            )));
        }

        dek.decrypt(
            &record_aad(row.idx, &row.created_at, &row.kind),
            &row.envelope,
        )
        .map(|_| None)
        .map_err(|e| unauthored(e.to_string()))
    }

    /// Locks the chain and catches it up with the database.
    ///
    /// A failed catch-up keeps the chain as it was and logs a
    /// warning: readers then work on what this instance saw so far.
    async fn synced_chain(&self) -> tokio::sync::MutexGuard<'_, Chain> {
        let (chain, failure) = self.try_synced_chain().await;

        if let Some(e) = failure {
            tracing::warn!(error = %e, "could not add new records");
        }

        chain
    }

    /// Locks the chain and catches it up with the database, and returns the error of a failed catch-up.
    async fn try_synced_chain(&self) -> (tokio::sync::MutexGuard<'_, Chain>, Option<Error>) {
        let mut chain = self.inner.chain.lock().await;

        match self.sync(&self.inner.pool, &mut chain).await {
            Ok(caught_up) => {
                for record in caught_up {
                    self.emit(Event::Appended(record));
                }

                (chain, None)
            }
            Err(e) => (chain, Some(e)),
        }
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
        // Hold the write lock, so no append of any instance uses the key while it goes away.
        // The `dek-erased` record goes into the same transaction, on a newer key, which
        // `check_written_by_log` relies on.
        let mut chain = self.inner.chain.lock().await;
        let mut tx = store::begin_write(&self.inner.pool).await?;
        let (caught_up, written) = match self.erase_with_record(&mut tx, &mut chain, id).await {
            Ok(done) => done,
            Err(e) => {
                tx.rollback().await?;
                let erased = self.erase_alone(id).await?;
                drop(chain);
                store::flush_wal(&self.inner.pool).await?;

                return Err(if erased {
                    tracing::warn!(dek_id = id, error = %e, "crypto-erased a data key without its record");
                    Error::Format(format!(
                        "data key {id} is erased, but its dek-erased record is not stored: {e}"
                    ))
                } else {
                    e
                });
            }
        };

        let Some((row, key)) = written else {
            // End the transaction first: an open one blocks the WAL checkpoint.
            tx.rollback().await?;
            drop(chain);
            self.emit_all(caught_up);
            // A second call after a blocked flush lands here and retries the flush.
            store::flush_wal(&self.inner.pool).await?;

            return Ok(false);
        };

        tx.commit().await?;
        let record = self.add_committed(&mut chain, &row, key);
        drop(chain);

        tracing::warn!(dek_id = id, "crypto-erased a data key");
        self.emit_all(caught_up);
        self.emit(Event::Appended(record));

        // Flush, so this file keeps no copy of the wrapped key in the WAL.
        store::flush_wal(&self.inner.pool).await?;

        Ok(true)
    }

    /// Catches up, erases key `id` and writes its `dek-erased` record, all in `tx`.
    ///
    /// Returns the caught-up records, and the record with its DEK, or
    /// `None` when the key does not exist or was erased already.
    async fn erase_with_record(
        &self,
        tx: &mut sqlx::SqliteConnection,
        chain: &mut Chain,
        id: u64,
    ) -> Result<(Vec<Record>, Option<(RecordRow, CachedDek)>)> {
        let caught_up = self.sync(&mut *tx, chain).await?;
        let Some(erased_at) = self.erase_locked(tx, id).await? else {
            return Ok((caught_up, None));
        };
        let payload =
            serde_json::to_vec(&serde_json::json!({ "dek_id": id, "erased_at": erased_at }))?;
        let written = self.write_record(tx, chain, "dek-erased", &payload).await?;

        Ok((caught_up, Some(written)))
    }

    /// Erases key `id` in its own transaction, without the `dek-erased` record.
    ///
    /// A failed catch-up or append, for example after tampering, must not
    /// block a crypto-erasure. The caller holds the chain lock.
    async fn erase_alone(&self, id: u64) -> Result<bool> {
        let mut tx = store::begin_write(&self.inner.pool).await?;
        let erased = self.erase_locked(&mut tx, id).await?.is_some();
        tx.commit().await?;

        if self.dek_cache().as_ref().is_some_and(|c| c.dek.id() == id) {
            *self.dek_cache() = None;
        }

        Ok(erased)
    }

    /// Sends an `appended` event for each record.
    fn emit_all(&self, records: Vec<Record>) {
        for record in records {
            self.emit(Event::Appended(record));
        }
    }

    /// Signs and stores the erasure of key `id`. The caller holds the write lock.
    ///
    /// Returns the erasure time, or `None` when the key does not exist or
    /// was erased already.
    async fn erase_locked(
        &self,
        tx: &mut sqlx::SqliteConnection,
        id: u64,
    ) -> Result<Option<String>> {
        let Some(key) = store::dek(&mut *tx, id).await? else {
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
        let changed = store::erase_dek(&mut *tx, id, &erased_at, &signature).await?;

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
        let mut chain = self.inner.chain.lock().await;
        let mut tx = store::begin_write(&self.inner.pool).await?;
        // Read the last seal before the catch-up, so a valid seal never covers more than the chain.
        let last = store::last_seal(&mut *tx).await?;
        let caught_up = self.sync(&mut *tx, &mut chain).await?;
        let size = chain.len();
        let sealed = self.check_last_seal(last, size)?.map_or(0, |(s, _)| s);

        for record in caught_up {
            self.emit(Event::Appended(record));
        }

        // Another instance may have sealed this size already.
        if size == 0 || size <= sealed {
            return Ok(None);
        }

        let root = tree::root::<Sha384>(&chain.leaves);
        let created_at = not_before(now_rfc3339(), &chain.last_created_at)?;
        let signature = sth::sign(&self.inner.keys, size, &root, &created_at);
        let seal_id = store::insert_seal(&mut *tx, size, &root, &created_at, &signature).await?;
        tx.commit().await?;
        drop(chain);

        // The HTTP calls run without the append lock, so slow services never block appends.
        for sealer in &self.inner.sealers {
            let attestation = run_sealer(sealer.as_ref(), &root).await;
            store::upsert_proof(&self.inner.pool, seal_id, sealer.name(), &attestation).await?;
        }

        self.report_seal_changes().await?;

        Ok(Some(self.seal_info(seal_id).await?))
    }

    /// Checks the largest stored seal and returns its tree size and time.
    ///
    /// That seal decides whether a new seal is due. A forged row must not
    /// stop the sealing in silence, so it gives an error, which the sealer
    /// loop logs. The seal of an instance with another signing key fails too.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the signature does not verify with the
    /// key of this instance, or when the seal covers more than `size` records.
    fn check_last_seal(
        &self,
        seal: Option<store::SealRow>,
        size: u64,
    ) -> Result<Option<(u64, String)>> {
        let Some(seal) = seal else {
            return Ok(None);
        };

        if self.signed_root(&seal).is_none() {
            return Err(Error::Format(format!(
                "seal {}: the signature does not verify with the key of this instance",
                seal.id
            )));
        }

        if seal.tree_size > size {
            return Err(Error::Format(format!(
                "seal {} covers {} records, but the log holds {size}",
                seal.id, seal.tree_size
            )));
        }

        Ok(Some((seal.tree_size, seal.created_at)))
    }

    /// Returns the root of `seal` when its signature verifies with the key of this instance.
    fn signed_root(&self, seal: &store::SealRow) -> Option<Hash> {
        let root = Hash::try_from(seal.root.as_slice()).ok()?;

        sth::verify(
            &self.inner.keys,
            seal.tree_size,
            &root,
            &seal.created_at,
            &seal.sth_sig,
        )
        .then_some(root)
    }

    /// Sends seals again to the timestamp services that have no proof or only a failed one.
    ///
    /// A seal row can stay without proofs when its instance stops between
    /// the commit and the service calls. Only signed seals older than `min_age` are
    /// sent, so a call does not race the instance that still submits. At most
    /// [`RESUBMIT_LIMIT`] submissions run per call. The new proof never
    /// replaces a proof that another instance stored in the meantime.
    ///
    /// Returns the number of submissions.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database fails. Service errors are stored as failed proofs.
    pub async fn resubmit_unproven(&self, min_age: Duration) -> Result<usize> {
        let proofs = store::proofs(&self.inner.pool, false).await?;
        let now = now_rfc3339();
        let mut sent = 0;

        for seal in store::seals(&self.inner.pool).await? {
            if age(&seal.created_at, &now).is_none_or(|a| a < min_age) {
                continue;
            }

            // Never send a forged root to the services; the audit reports the seal.
            let Some(root) = self.signed_root(&seal) else {
                tracing::warn!(seal = seal.id, "seal signature does not verify; not sent");
                continue;
            };

            for sealer in &self.inner.sealers {
                if sent >= RESUBMIT_LIMIT || has_proof(&proofs, seal.id, sealer.name()) {
                    continue;
                }

                let attestation = run_sealer(sealer.as_ref(), &root).await;
                store::fill_proof(&self.inner.pool, seal.id, sealer.name(), &attestation).await?;
                self.report_seal_changes().await?;
                sent += 1;
            }
        }

        Ok(sent)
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
    /// First it lets every sealer refresh its offline data (see [`Sealer::refresh`]),
    /// and sends seals without proofs again (see [`AuditLog::resubmit_unproven`]).
    ///
    /// Returns the number of upgraded proofs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database fails. Service errors are logged.
    pub async fn upgrade_pending(&self) -> Result<usize> {
        self.refresh_sealers().await;
        self.resubmit_unproven(RESUBMIT_AFTER).await?;
        let mut upgraded = 0;

        for row in store::proofs(&self.inner.pool, true).await? {
            let Some(sealer) = self.sealer(&row.backend) else {
                continue;
            };

            match sealer.upgrade(&row.proof).await {
                Ok(Some(attestation)) => {
                    store::upsert_proof(&self.inner.pool, row.seal_id, &row.backend, &attestation)
                        .await?;
                    self.report_seal_changes().await?;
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
        let chain = self.synced_chain().await;

        tree::inclusion_proof::<Sha384>(&chain.leaves, to_usize(idx)?, to_usize(size)?)
    }

    /// Returns the consistency proof between tree sizes `old` and `new`.
    ///
    /// Returns `None` unless `0 < old <= new <= current size`.
    pub async fn consistency(&self, old: u64, new: u64) -> Option<Vec<Hash>> {
        let chain = self.synced_chain().await;

        tree::consistency_proof::<Sha384>(&chain.leaves, to_usize(old)?, to_usize(new)?)
    }

    /// Returns all leaves, all seals and the current root.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the seals cannot be read.
    pub async fn snapshot(&self) -> Result<Snapshot> {
        let (leaves, root) = {
            let chain = self.synced_chain().await;
            (
                chain.leaves.iter().map(hex::encode).collect(),
                hex::encode(tree::root::<Sha384>(&chain.leaves)),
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

    /// Sends `sealed` and `seal_updated` events for every seal or proof that changed since the last call.
    ///
    /// The events come from the database, so they also cover seals and
    /// proofs that other instances wrote. Every seal event goes through
    /// here, so no event comes twice. [`AuditLog::spawn_sealer`] calls it
    /// every second; a cheap query first checks whether anything changed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Db`] when the database fails.
    pub async fn report_seal_changes(&self) -> Result<()> {
        let mut seen = self.inner.seals_seen.lock().await;
        // Read the fingerprint first: a change during the load then shows up on the next call.
        let fingerprint = store::seal_fingerprint(&self.inner.pool).await?;

        if seen.fingerprint == Some(fingerprint) {
            return Ok(());
        }

        for info in self.seal_infos().await? {
            match seen.proofs.get(&info.id) {
                Some(proofs) if *proofs == info.proofs => {}
                Some(_) => self.emit(Event::SealUpdated(info.clone())),
                None => self.emit(Event::Sealed(info.clone())),
            }

            seen.proofs.insert(info.id, info.proofs);
        }

        seen.fingerprint = Some(fingerprint);

        Ok(())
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
            let started = Instant::now();
            let mut tick = tokio::time::interval(Duration::from_secs(1));

            loop {
                tick.tick().await;

                // Seals and proofs of other instances reach the event channel here.
                if let Err(e) = log.report_seal_changes().await {
                    tracing::warn!(error = %e, "could not read seal changes");
                }

                match log.seal_due(every_n, every_t, started).await {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        tracing::warn!(error = %e, "could not check whether a seal is due");
                        continue;
                    }
                }

                if let Err(e) = log.seal_now().await {
                    tracing::warn!(error = %e, "seal failed");
                }
            }
        })
    }

    /// Returns true when a seal is due under the `every_n` / `every_t` policy.
    ///
    /// The last seal comes from the database, so with several instances the
    /// log seals at the policy's rate, not once per instance. Before the
    /// first seal, `every_t` counts from `started`.
    async fn seal_due(&self, every_n: u64, every_t: Duration, started: Instant) -> Result<bool> {
        let last = store::last_seal(&self.inner.pool).await?;
        let size = self.synced_chain().await.len();
        let last = self.check_last_seal(last, size)?;
        let new_records = size.saturating_sub(last.as_ref().map_or(0, |(s, _)| *s));
        let waited = match &last {
            Some((_, created_at)) => age(created_at, &now_rfc3339()).unwrap_or(Duration::MAX),
            None => started.elapsed(),
        };

        Ok(new_records >= every_n || (new_records > 0 && waited >= every_t))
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

/// Returns the public view of a stored row.
fn record_of(row: &RecordRow, leaf: Hash) -> Record {
    Record {
        idx: row.idx,
        created_at: row.created_at.clone(),
        kind: row.kind.clone(),
        leaf_hash: hex::encode(leaf),
        envelope_len: row.envelope.len(),
    }
}

/// Returns `now`, or `previous` when the clock of this instance is a little behind it.
///
/// `created_at` then never goes back along the log, even when the clocks of
/// several instances differ. Both use the same fixed-width format, so the
/// text order is the time order.
///
/// # Errors
///
/// Returns [`Error::Format`] when `previous` is more than [`MAX_CLOCK_LAG`]
/// after `now`, or does not parse. One row with a time in the future must
/// not fix the time of all later records.
fn not_before(now: String, previous: &str) -> Result<String> {
    if now.as_str() >= previous {
        return Ok(now);
    }

    let lag = age(&now, previous).unwrap_or(Duration::MAX);

    if lag > MAX_CLOCK_LAG {
        return Err(Error::Format(format!(
            "the last record has the time {previous}, which is after the clock of this instance \
             ({now}) by more than {} s; check the clocks",
            MAX_CLOCK_LAG.as_secs()
        )));
    }

    tracing::warn!(
        now,
        previous,
        "clock is behind the last record; using its time"
    );

    Ok(previous.to_owned())
}

/// Returns true when `proofs` holds a proof of `backend` for seal `seal_id` that did not fail.
fn has_proof(proofs: &[store::ProofRow], seal_id: i64, backend: &str) -> bool {
    proofs
        .iter()
        .any(|p| p.seal_id == seal_id && p.backend == backend && p.status != Status::Failed)
}

/// Builds the chain from the rows that `open` loaded, up to the first gap in the indexes.
///
/// After a gap, [`AuditLog::sync`] fails, so appends and seals fail closed until an
/// operator repairs the log. The highest DEK id counts all rows, so a new
/// key never reuses an id.
fn chain_of(rows: &[RecordRow], max_stored_dek: Option<u64>) -> Chain {
    let mut chain = Chain {
        leaves: Vec::with_capacity(rows.len()),
        max_header_dek: 0,
        last_dek: 0,
        last_created_at: String::new(),
    };

    for (row, expected) in rows.iter().zip(0_u64..) {
        if row.idx != expected {
            tracing::warn!(
                idx = row.idx,
                expected,
                "record indexes have a gap; writes fail"
            );
            break;
        }

        chain.push(row, leaf_of(row));
    }

    chain.max_header_dek = rows
        .iter()
        .filter_map(|r| dek::key_id(&r.envelope).ok())
        .chain(max_stored_dek)
        .max()
        .unwrap_or(0);

    chain
}

/// Returns how long before `now` the time `then` was, or `None` when either does not parse.
///
/// A `then` after `now` gives zero.
fn age(then: &str, now: &str) -> Option<Duration> {
    let parse =
        |t: &str| OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok();
    let elapsed = parse(now)? - parse(then)?;

    Some(elapsed.try_into().unwrap_or(Duration::ZERO))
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

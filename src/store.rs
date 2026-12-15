//! SQLite persistence for records, seals and external proofs.
//!
//! The store holds data only. It does not trust or check anything: the
//! audit log re-hashes every row it reads.

use std::str::FromStr as _;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row as _, Sqlite, SqliteExecutor, SqlitePool, Transaction};

use crate::seal::{Attestation, Status};
use crate::{Error, Result};

/// One stored record, exactly as in the database.
#[derive(Debug, Clone)]
pub struct RecordRow {
    /// Position in the log, starting at 0.
    pub idx: u64,
    /// Creation time, RFC 3339 UTC with milliseconds.
    pub created_at: String,
    /// Record type, for example `"weather"`.
    pub kind: String,
    /// Encrypted payload, see [`crate::crypto::dek`].
    pub envelope: Vec<u8>,
    /// Leaf hash at insert time. For display only; never trusted.
    pub leaf_hash: Vec<u8>,
    /// Id of the DEK, a foreign key to `deks`. A copy of the id in the
    /// envelope header, for queries; never trusted. `None` only for rows
    /// from before the column existed, until the log fills it in.
    pub dek_id: Option<u64>,
}

/// One stored signed tree head.
#[derive(Debug, Clone)]
pub struct SealRow {
    /// Database id of the seal.
    pub id: i64,
    /// Number of leaves that the root covers.
    pub tree_size: u64,
    /// Merkle root, as stored. Trusted only after the signature check.
    pub root: Vec<u8>,
    /// Seal time, RFC 3339 UTC with milliseconds.
    pub created_at: String,
    /// ML-DSA-65 signature over the tree head.
    pub sth_sig: Vec<u8>,
}

/// One stored external proof.
#[derive(Debug, Clone)]
pub struct ProofRow {
    /// Database id of the seal that the proof belongs to.
    pub seal_id: i64,
    /// Backend name, for example `"ots"`.
    pub backend: String,
    /// Progress of the proof.
    pub status: Status,
    /// Proof bytes. Empty for a failed proof.
    pub proof: Vec<u8>,
    /// Time that the service attests, when known.
    pub attested_time: Option<String>,
    /// Human-readable detail.
    pub detail: Option<String>,
}

/// Opens or creates the SQLite database at `url` and runs the migrations.
///
/// `url` has the form `sqlite://path/to/file.db`.
///
/// # Errors
///
/// Returns [`Error::Db`] when the database cannot be opened, and
/// [`Error::Migrate`] when a migration fails.
pub async fn connect(url: &str) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        // Crypto-erasure must not leave the old wrapped key in free pages.
        .pragma("secure_delete", "ON")
        .foreign_keys(true)
        // Writers of all instances queue on the database write lock (see `begin_write`).
        .busy_timeout(BUSY_TIMEOUT);

    // Two instances that start on a new database at the same time race: the switch to
    // WAL needs a lock that SQLite does not wait for, and SQLite migrations take no lock.
    // Each migration is one transaction, so another attempt is safe.
    let mut attempt = 1;
    loop {
        match open_and_migrate(&options).await {
            Ok(pool) => return Ok(pool),
            Err(e) if attempt < CONNECT_ATTEMPTS => {
                tracing::warn!(attempt, error = %e, "database not ready; trying again");
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Attempts that [`connect`] makes before it gives up.
const CONNECT_ATTEMPTS: u32 = 10;

/// Opens the pool and applies the migrations.
async fn open_and_migrate(options: &SqliteConnectOptions) -> Result<SqlitePool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options.clone())
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    Ok(pool)
}

/// Time that a writer waits for the database write lock before it fails.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Starts a transaction that holds the database write lock from its start.
///
/// All instances that share the database serialize their appends, seals
/// and erasures on this lock, so the database, not a process, decides the
/// order of records. A deferred transaction would read first and could fail
/// with `SQLITE_BUSY` when it then writes; `BEGIN IMMEDIATE` waits instead.
///
/// On PostgreSQL the same role falls to `SELECT pg_advisory_xact_lock(...)`
/// as the first statement of the transaction.
///
/// # Errors
///
/// Returns [`Error::Db`] when the lock is not free within the busy timeout.
pub(crate) async fn begin_write(pool: &SqlitePool) -> Result<Transaction<'static, Sqlite>> {
    Ok(pool.begin_with("BEGIN IMMEDIATE").await?)
}

/// Inserts one record.
pub(crate) async fn insert_record(db: impl SqliteExecutor<'_>, row: &RecordRow) -> Result<()> {
    sqlx::query(
        "INSERT INTO records (idx, created_at, kind, envelope, leaf_hash, dek_id) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(to_i64(row.idx)?)
    .bind(&row.created_at)
    .bind(&row.kind)
    .bind(&row.envelope)
    .bind(&row.leaf_hash)
    .bind(row.dek_id.map(to_i64).transpose()?)
    .execute(db)
    .await?;

    Ok(())
}

/// Loads the records with `idx < limit`, or all records when `limit` is `None`, in log order.
pub(crate) async fn records(pool: &SqlitePool, limit: Option<u64>) -> Result<Vec<RecordRow>> {
    let limit = limit.map_or(Ok(i64::MAX), to_i64)?;

    sqlx::query(
        "SELECT idx, created_at, kind, envelope, leaf_hash, dek_id FROM records WHERE idx < ? ORDER BY idx",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(record_from_row)
    .collect()
}

/// Loads the records with `idx >= from`, in log order.
pub(crate) async fn records_from(db: impl SqliteExecutor<'_>, from: u64) -> Result<Vec<RecordRow>> {
    sqlx::query(
        "SELECT idx, created_at, kind, envelope, leaf_hash, dek_id FROM records WHERE idx >= ? ORDER BY idx",
    )
    .bind(to_i64(from)?)
    .fetch_all(db)
    .await?
    .iter()
    .map(record_from_row)
    .collect()
}

/// Returns the number of records that name data key `id` in `records.dek_id`.
pub(crate) async fn records_of_dek(db: impl SqliteExecutor<'_>, id: u64) -> Result<u64> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE dek_id = ?")
        .bind(to_i64(id)?)
        .fetch_one(db)
        .await?;

    to_u64(count)
}

/// Returns the indexes `idx < limit` whose `created_at` is earlier than that of the record before.
pub(crate) async fn created_at_regressions(pool: &SqlitePool, limit: u64) -> Result<Vec<u64>> {
    let rows: Vec<i64> = sqlx::query_scalar(
        "SELECT cur.idx FROM records cur JOIN records prev ON prev.idx = cur.idx - 1 \
         WHERE cur.created_at < prev.created_at AND cur.idx < ? ORDER BY cur.idx",
    )
    .bind(to_i64(limit)?)
    .fetch_all(pool)
    .await?;

    rows.into_iter().map(to_u64).collect()
}

/// Returns numbers that change whenever a seal or a proof is added or changes.
///
/// A seal watcher compares them before it loads all seals.
/// shortcut: scans `seal_proofs` on each call, fine to ~10^5 proofs; add a change counter beyond.
pub(crate) async fn seal_fingerprint(pool: &SqlitePool) -> Result<[i64; 5]> {
    let row = sqlx::query(
        "SELECT (SELECT COUNT(*) FROM seals) AS seals, COUNT(*) AS proofs,
                COALESCE(SUM(status = 'complete'), 0) AS complete,
                COALESCE(SUM(status = 'failed'), 0) AS failed,
                COALESCE(SUM(length(proof) + length(COALESCE(detail, ''))), 0) AS bytes
         FROM seal_proofs",
    )
    .fetch_one(pool)
    .await?;

    Ok([
        row.try_get("seals")?,
        row.try_get("proofs")?,
        row.try_get("complete")?,
        row.try_get("failed")?,
        row.try_get("bytes")?,
    ])
}

/// Loads one record.
pub(crate) async fn record(pool: &SqlitePool, idx: u64) -> Result<Option<RecordRow>> {
    sqlx::query(
        "SELECT idx, created_at, kind, envelope, leaf_hash, dek_id FROM records WHERE idx = ?",
    )
    .bind(to_i64(idx)?)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(record_from_row)
    .transpose()
}

/// Converts a database row into a [`RecordRow`].
fn record_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<RecordRow> {
    Ok(RecordRow {
        idx: to_u64(row.try_get("idx")?)?,
        created_at: row.try_get("created_at")?,
        kind: row.try_get("kind")?,
        envelope: row.try_get("envelope")?,
        leaf_hash: row.try_get("leaf_hash")?,
        dek_id: row
            .try_get::<Option<i64>, _>("dek_id")?
            .map(to_u64)
            .transpose()?,
    })
}

/// Inserts a signed tree head and returns its id.
pub(crate) async fn insert_seal(
    db: impl SqliteExecutor<'_>,
    tree_size: u64,
    root: &[u8],
    created_at: &str,
    sth_sig: &[u8],
) -> Result<i64> {
    let id = sqlx::query(
        "INSERT INTO seals (tree_size, root, created_at, sth_sig) VALUES (?, ?, ?, ?) RETURNING id",
    )
    .bind(to_i64(tree_size)?)
    .bind(root)
    .bind(created_at)
    .bind(sth_sig)
    .fetch_one(db)
    .await?
    .try_get("id")?;

    Ok(id)
}

/// Loads the seal with the largest tree size, or `None` without seals.
pub(crate) async fn last_seal(db: impl SqliteExecutor<'_>) -> Result<Option<SealRow>> {
    sqlx::query(
        "SELECT id, tree_size, root, created_at, sth_sig FROM seals ORDER BY tree_size DESC, id LIMIT 1",
    )
    .fetch_optional(db)
    .await?
    .as_ref()
    .map(seal_from_row)
    .transpose()
}

/// Loads all signed tree heads, ordered by tree size.
pub(crate) async fn seals(pool: &SqlitePool) -> Result<Vec<SealRow>> {
    sqlx::query("SELECT id, tree_size, root, created_at, sth_sig FROM seals ORDER BY tree_size")
        .fetch_all(pool)
        .await?
        .iter()
        .map(seal_from_row)
        .collect()
}

/// Converts one `seals` row.
fn seal_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<SealRow> {
    Ok(SealRow {
        id: row.try_get("id")?,
        tree_size: to_u64(row.try_get("tree_size")?)?,
        root: row.try_get("root")?,
        created_at: row.try_get("created_at")?,
        sth_sig: row.try_get("sth_sig")?,
    })
}

/// Stores the proof of `backend` for seal `seal_id` when it has none, or only a failed one.
///
/// A resubmission uses it, so it never replaces a proof that another
/// instance stored in the meantime.
pub(crate) async fn fill_proof(
    pool: &SqlitePool,
    seal_id: i64,
    backend: &str,
    attestation: &Attestation,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO seal_proofs (seal_id, backend, status, proof, attested_time, detail)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (seal_id, backend) DO UPDATE SET
           status = excluded.status, proof = excluded.proof,
           attested_time = excluded.attested_time, detail = excluded.detail
         WHERE seal_proofs.status = 'failed'",
    )
    .bind(seal_id)
    .bind(backend)
    .bind(attestation.status.as_str())
    .bind(&attestation.proof)
    .bind(&attestation.attested_time)
    .bind(&attestation.detail)
    .execute(pool)
    .await?;

    Ok(())
}

/// Returns the KEK id of the newest data key that is not erased, or `None` without such a key.
pub(crate) async fn latest_live_kek_id(db: impl SqliteExecutor<'_>) -> Result<Option<Vec<u8>>> {
    Ok(sqlx::query_scalar(
        "SELECT kek_id FROM deks WHERE erased_at IS NULL ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await?)
}

/// Inserts or replaces the proof of `backend` for seal `seal_id`.
pub(crate) async fn upsert_proof(
    pool: &SqlitePool,
    seal_id: i64,
    backend: &str,
    attestation: &Attestation,
) -> Result<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO seal_proofs (seal_id, backend, status, proof, attested_time, detail)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(seal_id)
    .bind(backend)
    .bind(attestation.status.as_str())
    .bind(&attestation.proof)
    .bind(&attestation.attested_time)
    .bind(&attestation.detail)
    .execute(pool)
    .await?;

    Ok(())
}

/// Loads all proofs, or only the pending ones.
pub(crate) async fn proofs(pool: &SqlitePool, only_pending: bool) -> Result<Vec<ProofRow>> {
    let sql = if only_pending {
        "SELECT * FROM seal_proofs WHERE status = 'pending' ORDER BY seal_id, backend"
    } else {
        "SELECT * FROM seal_proofs ORDER BY seal_id, backend"
    };

    sqlx::query(sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| {
            Ok(ProofRow {
                seal_id: row.try_get("seal_id")?,
                backend: row.try_get("backend")?,
                status: Status::parse(row.try_get("status")?),
                proof: row.try_get("proof")?,
                attested_time: row.try_get("attested_time")?,
                detail: row.try_get("detail")?,
            })
        })
        .collect()
}

/// One stored data key, exactly as in the database.
#[derive(Debug, Clone)]
pub struct DekRow {
    /// Id of the key. Record envelopes name it in their header.
    pub id: u64,
    /// Creation time, RFC 3339 UTC with milliseconds.
    pub created_at: String,
    /// The key wrapped by the KEK. Empty after a crypto-erasure.
    pub wrapped: Vec<u8>,
    /// Id of the KEK that wrapped the key, see [`crate::crypto::PublicKeys::kek_id`].
    pub kek_id: Vec<u8>,
    /// Time of the crypto-erasure, or `None` while the key exists.
    pub erased_at: Option<String>,
    /// Operator ML-DSA-65 signature over the erasure, see [`crate::crypto::sth::sign_erasure`].
    pub erase_sig: Option<Vec<u8>>,
    /// Operator ML-DSA-65 signature over the creation, see
    /// [`crate::crypto::sth::sign_dek_creation`]. `None` for keys from before migration 0004.
    pub create_sig: Option<Vec<u8>>,
}

/// Inserts a KEK-wrapped data key.
pub(crate) async fn insert_dek(
    db: impl SqliteExecutor<'_>,
    id: u64,
    created_at: &str,
    wrapped: &[u8],
    kek_id: &[u8],
    create_sig: &[u8],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO deks (id, created_at, wrapped, kek_id, create_sig) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(to_i64(id)?)
    .bind(created_at)
    .bind(wrapped)
    .bind(kek_id)
    .bind(create_sig)
    .execute(db)
    .await?;

    Ok(())
}

/// Loads the data key `id`.
pub(crate) async fn dek(db: impl SqliteExecutor<'_>, id: u64) -> Result<Option<DekRow>> {
    sqlx::query(
        "SELECT id, created_at, wrapped, kek_id, erased_at, erase_sig, create_sig FROM deks WHERE id = ?",
    )
    .bind(to_i64(id)?)
    .fetch_optional(db)
    .await?
    .as_ref()
    .map(dek_from_row)
    .transpose()
}

/// Loads all data keys, ordered by id.
///
/// # Errors
///
/// Returns [`Error::Db`] when the query fails.
pub async fn deks(pool: &SqlitePool) -> Result<Vec<DekRow>> {
    sqlx::query(
        "SELECT id, created_at, wrapped, kek_id, erased_at, erase_sig, create_sig FROM deks ORDER BY id",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(dek_from_row)
    .collect()
}

/// Converts a database row into a [`DekRow`].
fn dek_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<DekRow> {
    Ok(DekRow {
        id: to_u64(row.try_get("id")?)?,
        created_at: row.try_get("created_at")?,
        wrapped: row.try_get("wrapped")?,
        kek_id: row.try_get("kek_id")?,
        erased_at: row.try_get("erased_at")?,
        erase_sig: row.try_get("erase_sig")?,
        create_sig: row.try_get("create_sig")?,
    })
}

/// Returns the highest data key id, or `None` when no key exists.
pub(crate) async fn max_dek_id(db: impl SqliteExecutor<'_>) -> Result<Option<u64>> {
    let id: Option<i64> = sqlx::query_scalar("SELECT MAX(id) FROM deks")
        .fetch_one(db)
        .await?;

    id.map(to_u64).transpose()
}

/// Sets `records.dek_id` on rows from before the column existed, in one transaction.
pub(crate) async fn fill_missing_record_dek_ids(
    pool: &SqlitePool,
    ids: &[(u64, u64)],
) -> Result<()> {
    let mut tx = pool.begin().await?;

    for (idx, dek_id) in ids {
        sqlx::query("UPDATE records SET dek_id = ? WHERE idx = ? AND dek_id IS NULL")
            .bind(to_i64(*dek_id)?)
            .bind(to_i64(*idx)?)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    Ok(())
}

/// Index range and count of the records that each DEK encrypts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DekUsage {
    /// Id of the DEK.
    pub dek_id: u64,
    /// Lowest record index.
    pub first_idx: u64,
    /// Highest record index.
    pub last_idx: u64,
    /// Number of records.
    pub records: u64,
}

/// Returns the record range of every DEK that records use, from `records.dek_id`.
///
/// The column is not trusted; use the result for display and planning only.
///
/// # Errors
///
/// Returns [`Error::Db`] when the query fails.
pub async fn dek_usage(pool: &SqlitePool) -> Result<Vec<DekUsage>> {
    sqlx::query(
        "SELECT dek_id, MIN(idx) AS first_idx, MAX(idx) AS last_idx, COUNT(*) AS n \
         FROM records WHERE dek_id IS NOT NULL GROUP BY dek_id ORDER BY dek_id",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|row| {
        Ok(DekUsage {
            dek_id: to_u64(row.try_get("dek_id")?)?,
            first_idx: to_u64(row.try_get("first_idx")?)?,
            last_idx: to_u64(row.try_get("last_idx")?)?,
            records: to_u64(row.try_get("n")?)?,
        })
    })
    .collect()
}

/// Sets `kek_id` on rows from before the KEK id column existed.
pub(crate) async fn fill_missing_kek_ids(pool: &SqlitePool, kek_id: &[u8]) -> Result<()> {
    sqlx::query("UPDATE deks SET kek_id = ? WHERE kek_id = X''")
        .bind(kek_id)
        .execute(pool)
        .await?;

    Ok(())
}

/// Replaces the wrapped form of several data keys in one transaction.
///
/// Either all rows change, or none.
pub(crate) async fn replace_wraps(
    pool: &SqlitePool,
    wraps: &[(u64, Vec<u8>)],
    kek_id: &[u8],
) -> Result<()> {
    let mut tx = pool.begin().await?;

    for (id, wrapped) in wraps {
        sqlx::query("UPDATE deks SET wrapped = ?, kek_id = ? WHERE id = ? AND erased_at IS NULL")
            .bind(wrapped)
            .bind(kek_id)
            .bind(to_i64(*id)?)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    flush_wal(pool).await
}

/// Crypto-erases data key `id`: clears its wrapped form and stores the signed erasure.
///
/// Returns false when no such key exists or it was erased already. The
/// caller flushes the WAL with [`flush_wal`] afterwards.
pub(crate) async fn erase_dek(
    db: impl SqliteExecutor<'_>,
    id: u64,
    erased_at: &str,
    erase_sig: &[u8],
) -> Result<bool> {
    let changed = sqlx::query(
        "UPDATE deks SET wrapped = X'', erased_at = ?, erase_sig = ? \
         WHERE id = ? AND erased_at IS NULL",
    )
    .bind(erased_at)
    .bind(erase_sig)
    .bind(to_i64(id)?)
    .execute(db)
    .await?
    .rows_affected();

    Ok(changed == 1)
}

/// Number of checkpoint attempts before [`flush_wal`] gives up.
const CHECKPOINT_ATTEMPTS: u32 = 20;

/// Copies the WAL into the main file and truncates it.
///
/// With `secure_delete`, this leaves no copy of replaced key bytes in the
/// WAL or in free pages of this database file. An open read transaction
/// on another connection can block the checkpoint. SQLite reports that in
/// the result row, not as an error, so the row is checked and the
/// checkpoint is tried again.
pub(crate) async fn flush_wal(pool: &SqlitePool) -> Result<()> {
    for attempt in 1..=CHECKPOINT_ATTEMPTS {
        let row = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(pool)
            .await?;
        let busy: i64 = row.try_get(0)?;
        let log: i64 = row.try_get(1)?;
        let checkpointed: i64 = row.try_get(2)?;

        if busy == 0 && log == checkpointed {
            return Ok(());
        }

        tracing::debug!(attempt, busy, log, checkpointed, "WAL checkpoint blocked");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    Err(Error::Format(
        "the change is stored, but a reader blocked the WAL checkpoint: \
         old key bytes can remain in the WAL; repeat the operation"
            .into(),
    ))
}

/// Converts a log position to the SQLite integer type.
fn to_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Format(format!("value {value} exceeds i64")))
}

/// Converts a SQLite integer to a log position.
fn to_u64(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::Format(format!("negative value {value} in database")))
}

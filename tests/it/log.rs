//! End-to-end behavior of [`AuditLog`] on a temporary SQLite file.

use std::path::Path;
use std::sync::Arc;

use merkle_seal::crypto::Keys;
use merkle_seal::seal::Sealer;
use merkle_seal::{AuditLog, DekPolicy, keyring, store};
use serde_json::json;

use crate::fake::FakeSealer;

/// Rotation policy for the tests: a new data key every 3 records.
const POLICY: DekPolicy = DekPolicy {
    max_records: 3,
    max_age: std::time::Duration::from_secs(3600),
};

/// Opens a log on `dir/audit.db` with keys in `dir/keys`.
async fn open(dir: &Path) -> AuditLog {
    let keys = Keys::load_or_generate(&dir.join("keys")).expect("keys");

    open_with(dir, keys).await
}

/// Opens the database `dir/audit.db`.
async fn pool(dir: &Path) -> sqlx::SqlitePool {
    store::connect(&format!("sqlite://{}", dir.join("audit.db").display()))
        .await
        .expect("database")
}

/// Opens a log on `dir/audit.db` with `keys`.
async fn open_with(dir: &Path, keys: Keys) -> AuditLog {
    let pool = pool(dir).await;
    let sealers: Vec<Arc<dyn Sealer>> = vec![Arc::new(FakeSealer)];

    AuditLog::open(pool, keys, sealers, POLICY)
        .await
        .expect("open")
}

/// Appends `n` records.
async fn append(log: &AuditLog, n: u64) {
    for i in 0..n {
        log.append("test", &json!({ "i": i }))
            .await
            .expect("append");
    }
}

#[tokio::test]
async fn append_seal_reopen_verify() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 5).await;

    let seal = log.seal_now().await.expect("seal").expect("tree grew");
    assert_eq!(seal.tree_size, 5);
    assert!(
        log.seal_now().await.expect("seal").is_none(),
        "no growth, no seal"
    );

    append(&log, 3).await;
    let root_before = log.snapshot().await.expect("snapshot").root;
    drop(log);

    let reopened = open(dir.path()).await;
    assert!(
        reopened.open_audit().problems.is_empty(),
        "{:?}",
        reopened.open_audit()
    );
    assert_eq!(
        reopened.snapshot().await.expect("snapshot").root,
        root_before
    );

    for idx in 0..8 {
        let v = reopened.verify_record(idx).await.expect("verify");
        assert!(v.is_valid(), "record {idx}: {v:?}");
        assert_eq!(v.seal.is_some(), idx < 5);
    }

    assert_eq!(
        reopened.decrypt(2).await.expect("decrypt"),
        json!({ "i": 2 })
    );
    assert!(reopened.consistency(5, 8).await.is_some());
}

#[tokio::test]
async fn tampered_envelope_is_detected_live_and_after_restart() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;
    log.seal_now().await.expect("seal");

    sqlx::query("UPDATE records SET envelope = envelope || x'00' WHERE idx = 1")
        .execute(log.pool())
        .await
        .expect("tamper");

    let v = log.verify_record(1).await.expect("verify");
    assert!(!v.leaf_matches && !v.decrypts && !v.inclusion_valid);
    assert!(!v.seal.as_ref().expect("sealed").root_matches);
    assert!(!v.is_valid());
    assert_ne!(
        log.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
    drop(log);

    let reopened = open(dir.path()).await;
    assert!(
        reopened
            .open_audit()
            .problems
            .iter()
            .any(|p| p.contains("no longer produce the sealed root")),
        "{:?}",
        reopened.open_audit()
    );
}

#[tokio::test]
async fn tampered_seal_root_fails_signature_and_binding() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 3).await;
    log.seal_now().await.expect("seal");

    sqlx::query("UPDATE seals SET root = zeroblob(48)")
        .execute(log.pool())
        .await
        .expect("tamper");

    let report = log.audit().await.expect("audit");
    let joined = report.problems.join("\n");
    assert!(joined.contains("signature is invalid"), "{joined}");
    assert!(joined.contains("fake proof does not match"), "{joined}");
}

#[tokio::test]
async fn proof_status_flipped_to_failed_is_detected() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 3).await;
    log.seal_now().await.expect("seal");

    sqlx::query("UPDATE seal_proofs SET status = 'failed'")
        .execute(log.pool())
        .await
        .expect("tamper");

    let joined = log.audit().await.expect("audit").problems.join("\n");
    assert!(
        joined.contains("failed proof still has proof bytes"),
        "{joined}"
    );
    assert!(joined.contains("no external timestamp"), "{joined}");
    assert!(!log.verify_record(0).await.expect("verify").is_valid());
}

/// Counts the rows in the `deks` table.
async fn dek_count(log: &AuditLog) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM deks")
        .fetch_one(log.pool())
        .await
        .expect("count")
}

#[tokio::test]
async fn data_keys_rotate_per_epoch_and_continue_after_restart() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 7).await;
    assert_eq!(dek_count(&log).await, 3);
    drop(log);

    // The epoch is shared by all instances, so a restart continues key 3.
    let log = open(dir.path()).await;
    append(&log, 3).await;
    assert_eq!(dek_count(&log).await, 4);
    log.seal_now().await.expect("seal");

    for (idx, dek_id) in (0..).zip([1, 1, 1, 2, 2, 2, 3, 3, 3, 4]) {
        let v = log.verify_record(idx).await.expect("verify");
        assert!(v.is_valid(), "record {idx}");
        assert_eq!(v.dek_id, Some(dek_id), "record {idx}");
        assert_eq!(
            log.decrypt(idx).await.expect("decrypt")["i"],
            json!(if idx < 7 { idx } else { idx - 7 })
        );
    }
}

#[tokio::test]
async fn swapped_wrapped_data_keys_do_not_decrypt() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;

    sqlx::query(
        "UPDATE deks SET wrapped = (SELECT wrapped FROM deks d WHERE d.id = 3 - deks.id) \
         WHERE id IN (1, 2)",
    )
    .execute(log.pool())
    .await
    .expect("swap");

    assert!(log.decrypt(0).await.is_err());
    assert!(!log.verify_record(0).await.expect("verify").decrypts);
}

#[tokio::test]
async fn database_without_data_keys_does_not_open() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 1).await;
    // Simulate a database from before DEK support: v1 envelopes, no keys, no references.
    for sql in [
        "UPDATE records SET dek_id = NULL, envelope = X'01' || substr(envelope, 2)",
        "DELETE FROM deks",
    ] {
        sqlx::query(sql)
            .execute(log.pool())
            .await
            .expect("simulate v1");
    }
    let pool = log.pool().clone();
    drop(log);

    let keys = Keys::load_or_generate(&dir.path().join("keys")).expect("keys");
    let error = AuditLog::open(pool, keys, Vec::new(), POLICY)
        .await
        .err()
        .expect("open must fail");
    assert!(error.to_string().contains("reset the database"), "{error}");
}

#[tokio::test]
async fn kek_rotation_keeps_records_readable_and_seals_valid() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 7).await;
    log.seal_now().await.expect("seal");
    drop(log);

    let old = Keys::load(&dir.path().join("keys")).expect("keys");
    let new = old.with_new_kek().expect("new kek");
    let pool = pool(dir.path()).await;

    let first = keyring::rotate_kek(&pool, &old, &new)
        .await
        .expect("rotate");
    assert_eq!((first.rewrapped, first.already_new), (3, 0));
    let again = keyring::rotate_kek(&pool, &old, &new)
        .await
        .expect("rotate again");
    assert_eq!((again.rewrapped, again.already_new), (0, 3));

    let log = open_with(dir.path(), new).await;
    assert_eq!(log.open_audit().problems, Vec::<String>::new());
    for idx in 0..7 {
        assert!(
            log.verify_record(idx).await.expect("verify").is_valid(),
            "record {idx}"
        );
        assert_eq!(log.decrypt(idx).await.expect("decrypt")["i"], json!(idx));
    }
    drop(log);

    // The old KEK no longer opens any data key, and the audit says why.
    let stale = open_with(dir.path(), old).await;
    assert_eq!(stale.open_audit().problems.len(), 3);
    assert!(stale.decrypt(0).await.is_err());
}

#[tokio::test]
async fn kek_rotation_refuses_another_signing_key() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 1).await;
    drop(log);

    let old = Keys::load(&dir.path().join("keys")).expect("keys");
    let other = Keys::generate().expect("keys");

    assert!(
        keyring::rotate_kek(&pool(dir.path()).await, &old, &other)
            .await
            .is_err()
    );
    assert!(open(dir.path()).await.decrypt(0).await.is_ok());
}

#[tokio::test]
async fn crypto_erased_epoch_is_unreadable_but_not_tampered() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 7).await;
    log.seal_now().await.expect("seal");

    assert!(log.erase_dek(1).await.expect("erase"));
    assert!(!log.erase_dek(1).await.expect("erase again"));
    // Data key 3 is the active key; the next append must start key 4.
    assert!(log.erase_dek(3).await.expect("erase active"));
    append(&log, 1).await;

    let wrapped: Vec<u8> = sqlx::query_scalar("SELECT wrapped FROM deks WHERE id = 1")
        .fetch_one(log.pool())
        .await
        .expect("wrapped");
    assert_eq!(wrapped, Vec::<u8>::new());

    drop(log);
    let log = open(dir.path()).await;
    assert_eq!(log.open_audit().problems, Vec::<String>::new());

    // Each erasure appends a signed `dek-erased` record (idx 7 under key 3, idx 8 under key 4).
    for (idx, erased) in (0..).zip([
        true, true, true, false, false, false, true, true, false, false,
    ]) {
        let v = log.verify_record(idx).await.expect("verify");
        assert!(v.is_valid(), "record {idx}");
        assert_eq!(v.dek_erased, erased, "record {idx}");
        assert_eq!(log.decrypt(idx).await.is_ok(), !erased, "record {idx}");
    }

    assert!(matches!(
        log.decrypt(0).await,
        Err(merkle_seal::Error::KeyErased(1))
    ));
}

#[tokio::test]
async fn signed_erasure_survives_a_kek_rotation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;
    log.seal_now().await.expect("seal");
    assert!(log.erase_dek(1).await.expect("erase"));
    drop(log);

    let old = Keys::load(&dir.path().join("keys")).expect("keys");
    let new = old.with_new_kek().expect("new kek");
    let rotation = keyring::rotate_kek(&pool(dir.path()).await, &old, &new)
        .await
        .expect("rotate");
    assert_eq!((rotation.rewrapped, rotation.erased), (1, 1));

    let log = open_with(dir.path(), new).await;
    assert_eq!(log.open_audit().problems, Vec::<String>::new());
    let v = log.verify_record(0).await.expect("verify");
    assert!(v.dek_erased && v.is_valid());
    assert!(log.decrypt(3).await.is_ok());
}

#[tokio::test]
async fn records_reference_their_data_key() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;

    let usage = store::dek_usage(log.pool()).await.expect("usage");
    assert_eq!(
        usage
            .iter()
            .map(|u| (u.dek_id, u.first_idx, u.last_idx, u.records))
            .collect::<Vec<_>>(),
        [(1, 0, 2, 3), (2, 3, 3, 1)]
    );

    // The foreign key refuses to delete a key that records use.
    assert!(
        sqlx::query("DELETE FROM deks WHERE id = 1")
            .execute(log.pool())
            .await
            .is_err()
    );

    // A changed column is reported; the header stays authoritative.
    sqlx::query("UPDATE records SET dek_id = 2 WHERE idx = 0")
        .execute(log.pool())
        .await
        .expect("change");
    let joined = log.audit().await.expect("audit").problems.join("\n");
    assert!(
        joined.contains("record 0: dek_id column Some(2) differs"),
        "{joined}"
    );
    assert!(log.decrypt(0).await.is_ok());
}

#[tokio::test]
async fn deleted_data_key_is_reported_and_its_id_not_reused() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;

    // The foreign key blocks the delete, so switch it off on one connection, as an attacker could.
    let mut conn = log.pool().acquire().await.expect("connection");
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *conn)
        .await
        .expect("pragma");
    sqlx::query("DELETE FROM deks WHERE id = 2")
        .execute(&mut *conn)
        .await
        .expect("delete");
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut *conn)
        .await
        .expect("pragma");
    drop(conn);
    drop(log);

    let log = open(dir.path()).await;
    let missing = "data key 2 is missing, but 1 records use it".to_owned();
    assert_eq!(log.open_audit().problems, vec![missing.clone()]);

    // The next key gets id 3, not the deleted id 2, so the problem stays visible.
    append(&log, 1).await;
    assert_eq!(log.verify_record(4).await.expect("verify").dek_id, Some(3));
    assert_eq!(log.audit().await.expect("audit").problems, vec![missing]);
    assert!(!log.verify_record(3).await.expect("verify").is_valid());
}

#[tokio::test]
async fn database_with_all_data_keys_deleted_opens_and_reports_them() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;
    for sql in ["UPDATE records SET dek_id = NULL", "DELETE FROM deks"] {
        sqlx::query(sql)
            .execute(log.pool())
            .await
            .expect("delete keys");
    }
    drop(log);

    let log = open(dir.path()).await;
    assert_eq!(
        log.open_audit().problems,
        [
            "data key 1 is missing, but 3 records use it",
            "data key 2 is missing, but 1 records use it",
        ]
    );
}

#[tokio::test]
async fn missing_dek_id_column_is_filled_at_open() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;
    sqlx::query("UPDATE records SET dek_id = NULL")
        .execute(log.pool())
        .await
        .expect("clear");
    drop(log);

    let log = open(dir.path()).await;
    assert_eq!(log.open_audit().problems, Vec::<String>::new());
    let filled: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM records WHERE dek_id IS NOT NULL")
        .fetch_one(log.pool())
        .await
        .expect("count");
    assert_eq!(filled, 4);
}

#[tokio::test]
async fn unsigned_erasure_mark_counts_as_tampering() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 1).await;

    sqlx::query("UPDATE deks SET wrapped = X'', erased_at = '2026-01-01T00:00:00.000Z'")
        .execute(log.pool())
        .await
        .expect("forge");

    let v = log.verify_record(0).await.expect("verify");
    assert!(!v.dek_erased);
    assert!(!v.is_valid());
    let joined = log.audit().await.expect("audit").problems.join("\n");
    assert!(
        joined.contains("without a valid operator signature"),
        "{joined}"
    );
}

#[tokio::test]
async fn deleted_record_is_detected() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = open(dir.path()).await;
    append(&log, 4).await;
    log.seal_now().await.expect("seal");

    sqlx::query("DELETE FROM records WHERE idx = 2")
        .execute(log.pool())
        .await
        .expect("tamper");

    assert_ne!(
        log.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
}

//! End-to-end behavior of [`AuditLog`] on a temporary SQLite file.

use std::path::Path;
use std::sync::Arc;

use merkle_seal::crypto::Keys;
use merkle_seal::seal::Sealer;
use merkle_seal::{AuditLog, store};
use serde_json::json;

use crate::fake::FakeSealer;

/// Opens a log on `dir/audit.db` with keys in `dir/keys`.
async fn open(dir: &Path) -> AuditLog {
    let pool = store::connect(&format!("sqlite://{}", dir.join("audit.db").display()))
        .await
        .expect("database");
    let keys = Keys::load_or_generate(&dir.join("keys")).expect("keys");
    let sealers: Vec<Arc<dyn Sealer>> = vec![Arc::new(FakeSealer)];

    AuditLog::open(pool, keys, sealers).await.expect("open")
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

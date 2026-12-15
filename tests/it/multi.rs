//! Several [`AuditLog`] instances that write to one database, as several servers would.
//!
//! Each instance has its own pool and memory, so they share only the database.

use std::path::Path;
use std::sync::Arc;

use merkle_seal::crypto::Keys;
use merkle_seal::seal::Sealer;
use merkle_seal::{AuditLog, DekPolicy, store};
use serde_json::json;

use crate::fake::FakeSealer;

/// A new data key every 3 records, as in the single-instance tests.
const POLICY: DekPolicy = DekPolicy {
    max_records: 3,
    max_age: std::time::Duration::from_secs(3600),
};

/// Records that each instance appends.
const PER_INSTANCE: u64 = 20;

/// Opens an instance on `dir/audit.db` with its own pool and the shared keys in `dir/keys`.
async fn instance(dir: &Path) -> AuditLog {
    let keys = Keys::load_or_generate(&dir.join("keys")).expect("keys");
    let pool = store::connect(&format!("sqlite://{}", dir.join("audit.db").display()))
        .await
        .expect("database");
    let sealers: Vec<Arc<dyn Sealer>> = vec![Arc::new(FakeSealer)];

    AuditLog::open(pool, keys, sealers, POLICY)
        .await
        .expect("open")
}

/// Appends `n` records tagged with `name`, one after the other.
async fn append(log: &AuditLog, name: &str, n: u64) {
    for i in 0..n {
        log.append("test", &json!({ "by": name, "i": i }))
            .await
            .expect("append");
    }
}

#[tokio::test]
async fn two_instances_share_one_log() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;

    tokio::join!(append(&a, "a", PER_INSTANCE), append(&b, "b", PER_INSTANCE));
    let total = 2 * PER_INSTANCE;

    let (sa, sb) = tokio::join!(a.seal_now(), b.seal_now());
    let sealed: Vec<_> = [sa, sb]
        .into_iter()
        .filter_map(|s| s.expect("seal"))
        .collect();
    assert_eq!(sealed.len(), 1, "one seal per tree size");
    assert_eq!(sealed[0].tree_size, total);

    for log in [&a, &b] {
        assert_eq!(log.snapshot().await.expect("snapshot").leaves.len(), 40);
        assert_eq!(
            log.audit().await.expect("audit").problems,
            Vec::<String>::new()
        );

        for idx in 0..total {
            let v = log.verify_record(idx).await.expect("verify");
            assert!(v.is_valid(), "record {idx}: {v:?}");
            assert!(log.decrypt(idx).await.is_ok(), "record {idx}");
        }
    }

    // Epochs stay contiguous: every key covers one range of at most 3 records.
    let usage = store::dek_usage(a.pool()).await.expect("usage");
    assert_eq!(usage.iter().map(|u| u.records).sum::<u64>(), total);
    for pair in usage.windows(2) {
        assert!(pair[0].last_idx < pair[1].first_idx, "{usage:?}");
    }
    assert!(
        usage
            .iter()
            .all(|u| u.records <= 3 && u.last_idx - u.first_idx + 1 == u.records)
    );

    let times: Vec<String> = sqlx::query_scalar("SELECT created_at FROM records ORDER BY idx")
        .fetch_all(a.pool())
        .await
        .expect("times");
    assert!(
        times.windows(2).all(|t| t[0] <= t[1]),
        "created_at goes backwards"
    );
}

#[tokio::test]
async fn seals_from_both_instances_grow_and_verify() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;

    append(&a, "a", 4).await;
    let first = b
        .seal_now()
        .await
        .expect("seal")
        .expect("b sees a's records");
    append(&b, "b", 4).await;
    let second = a
        .seal_now()
        .await
        .expect("seal")
        .expect("a sees b's records");
    assert_eq!((first.tree_size, second.tree_size), (4, 8));
    assert!(b.seal_now().await.expect("seal").is_none());

    for log in [&a, &b] {
        assert_eq!(
            log.audit().await.expect("audit").problems,
            Vec::<String>::new()
        );
        assert!(log.consistency(4, 8).await.is_some());
    }
}

#[tokio::test]
async fn erasure_on_one_instance_stops_the_key_on_the_other() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;

    // b starts key 1 and keeps it unwrapped in its cache.
    append(&b, "b", 1).await;
    assert!(a.erase_dek(1).await.expect("erase"));
    append(&b, "b", 1).await;

    // Record 0 used key 1, record 1 is a's dek-erased record, record 2 is b's next record.
    let v = b.verify_record(2).await.expect("verify");
    assert_ne!(v.dek_id, Some(1), "b must not encrypt with the erased key");
    assert!(v.is_valid() && b.decrypt(2).await.is_ok());
    assert!(b.verify_record(0).await.expect("verify").dek_erased);
    assert_eq!(
        b.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn backdated_created_at_is_reported() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 3).await;

    // A row written past the library with an earlier time: the leaf hash breaks too,
    // but the order check names the cause.
    sqlx::query("UPDATE records SET created_at = '2000-01-01T00:00:00.000Z' WHERE idx = 2")
        .execute(a.pool())
        .await
        .expect("backdate");

    let problems = a.audit().await.expect("audit").problems.join("\n");
    assert!(
        problems.contains("record 2: created_at is earlier than in record 1"),
        "{problems}"
    );
}

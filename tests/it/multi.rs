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
    instance_with_keys(dir, &dir.join("keys")).await
}

/// Opens an instance on `dir/audit.db` with the keys in `keys`.
async fn instance_with_keys(dir: &Path, keys: &Path) -> AuditLog {
    let keys = Keys::load_or_generate(keys).expect("keys");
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

#[tokio::test]
async fn rolled_back_key_is_never_used() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;
    append(&a, "a", 3).await;

    // a's 4th append creates key 2, then its insert fails and the transaction rolls back.
    let trigger = "CREATE TRIGGER fail_once BEFORE INSERT ON records WHEN NEW.idx = 3 \
                   BEGIN SELECT RAISE(ABORT, 'test'); END";
    sqlx::query(trigger)
        .execute(a.pool())
        .await
        .expect("trigger");
    assert!(a.append("test", &json!({ "by": "a" })).await.is_err());
    sqlx::query("DROP TRIGGER fail_once")
        .execute(a.pool())
        .await
        .expect("drop");

    // b stores its own key 2; a must use that one, not the key it made and lost.
    append(&b, "b", 1).await;
    append(&a, "a", 1).await;

    for idx in 3..5 {
        assert!(a.decrypt(idx).await.is_ok(), "record {idx}");
    }
    assert_eq!(
        a.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn instance_with_other_keys_cannot_write() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 2).await;
    a.seal_now().await.expect("seal");

    let stranger = instance_with_keys(dir.path(), &dir.path().join("other-keys")).await;
    assert!(
        stranger
            .append("test", &json!({ "by": "stranger" }))
            .await
            .is_err()
    );
    append(&a, "a", 1).await;
    assert!(stranger.seal_now().await.is_err());

    assert_eq!(
        a.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn forged_seal_row_does_not_stop_sealing_in_silence() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 2).await;

    sqlx::query(
        "INSERT INTO seals (tree_size, root, created_at, sth_sig) \
         VALUES (1000, zeroblob(48), '2026-01-01T00:00:00.000Z', X'00')",
    )
    .execute(a.pool())
    .await
    .expect("forge");

    assert!(a.seal_now().await.is_err());
}

#[tokio::test]
async fn record_from_the_future_blocks_writes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 2).await;

    sqlx::query("UPDATE records SET created_at = '2999-01-01T00:00:00.000Z' WHERE idx = 1")
        .execute(a.pool())
        .await
        .expect("tamper");

    let b = instance(dir.path()).await;
    let err = b.append("test", &json!({})).await.expect_err("future time");
    assert!(err.to_string().contains("check the clocks"), "{err}");
}

#[tokio::test]
async fn deleted_record_makes_writes_fail_after_reopen() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 4).await;

    sqlx::query("DELETE FROM records WHERE idx = 1")
        .execute(a.pool())
        .await
        .expect("tamper");

    let b = instance(dir.path()).await;
    assert!(b.append("test", &json!({})).await.is_err());
    assert!(b.seal_now().await.is_err());
}

#[tokio::test]
async fn seal_without_proofs_is_sent_again() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 2).await;
    a.seal_now().await.expect("seal").expect("new seal");

    // As if the instance stopped between the commit and the service calls.
    sqlx::query("DELETE FROM seal_proofs")
        .execute(a.pool())
        .await
        .expect("delete");
    assert_ne!(
        a.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );

    let sent = a
        .resubmit_unproven(std::time::Duration::ZERO)
        .await
        .expect("resubmit");
    assert_eq!(sent, 1);
    assert_eq!(
        a.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
    assert_eq!(
        a.resubmit_unproven(std::time::Duration::ZERO)
            .await
            .expect("again"),
        0
    );
}

#[tokio::test]
async fn row_written_past_the_library_is_not_sealed() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;
    append(&a, "a", 2).await;

    // A real envelope at the wrong index: its AAD does not match, so no instance wrote it.
    sqlx::query(
        "INSERT INTO records SELECT 2, created_at, kind, envelope, leaf_hash, dek_id \
         FROM records WHERE idx = 1",
    )
    .execute(a.pool())
    .await
    .expect("inject");

    assert!(b.seal_now().await.is_err(), "seal must not sign the row");
    assert!(
        b.append("test", &json!({})).await.is_err(),
        "append must fail closed"
    );
    assert_ne!(
        b.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn row_of_an_erased_key_cannot_be_added() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;
    append(&a, "a", 2).await;
    assert!(a.erase_dek(1).await.expect("erase"));

    // Record 2 is the dek-erased record on key 2. A copy of record 1 names erased key 1.
    sqlx::query(
        "INSERT INTO records SELECT 3, created_at, kind, envelope, leaf_hash, dek_id \
         FROM records WHERE idx = 1",
    )
    .execute(a.pool())
    .await
    .expect("inject");

    let err = b.seal_now().await.expect_err("seal must not sign the row");
    assert!(err.to_string().contains("older than key 2"), "{err}");
    assert!(b.append("test", &json!({})).await.is_err());
}

#[tokio::test]
async fn forged_seal_is_not_sent_again() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 2).await;

    sqlx::query(
        "INSERT INTO seals (tree_size, root, created_at, sth_sig) \
         VALUES (1, zeroblob(48), '2026-01-01T00:00:00.000Z', X'00')",
    )
    .execute(a.pool())
    .await
    .expect("forge");

    let sent = a
        .resubmit_unproven(std::time::Duration::ZERO)
        .await
        .expect("resubmit");
    assert_eq!(sent, 0);
}

#[tokio::test]
async fn data_key_planted_in_the_database_is_not_used() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    append(&a, "a", 1).await;

    // The KEK public key is enough to wrap a key, so anyone with database access can plant one.
    let public = Keys::load(&dir.path().join("keys"))
        .expect("keys")
        .public()
        .clone();
    let (_known_to_attacker, wrapped) =
        merkle_seal::crypto::dek::Dek::generate(2, &public).expect("generate");
    sqlx::query("INSERT INTO deks (id, created_at, wrapped, kek_id) VALUES (2, ?, ?, ?)")
        .bind(
            time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .expect("time"),
        )
        .bind(wrapped)
        .bind(public.kek_id())
        .execute(a.pool())
        .await
        .expect("plant");

    let b = instance(dir.path()).await;
    append(&b, "b", 1).await;
    assert_ne!(b.verify_record(1).await.expect("verify").dek_id, Some(2));
}

#[tokio::test]
async fn lagging_instance_accepts_records_of_a_key_erased_later() {
    let dir = tempfile::tempdir().expect("temp dir");
    let b = instance(dir.path()).await;
    let a = instance(dir.path()).await;
    append(&a, "a", 2).await;
    assert!(a.erase_dek(1).await.expect("erase"));

    // b never saw records 0 and 1 while their key was live.
    append(&b, "b", 1).await;
    assert_eq!(
        b.audit().await.expect("audit").problems,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn erasure_is_not_blocked_by_a_tampered_tail() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;
    append(&a, "a", 2).await;

    sqlx::query(
        "INSERT INTO records SELECT 2, created_at, kind, envelope, leaf_hash, dek_id \
         FROM records WHERE idx = 1",
    )
    .execute(a.pool())
    .await
    .expect("inject");

    let err = b.erase_dek(1).await.expect_err("record cannot be written");
    assert!(err.to_string().contains("is erased"), "{err}");
    assert!(b.verify_record(0).await.expect("verify").dek_erased);
}

#[tokio::test]
async fn copied_row_of_an_erased_key_needs_a_real_newer_record() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;
    append(&b, "b", 3).await;
    assert!(a.erase_dek(1).await.expect("erase"));

    // As after the fallback erasure: drop the dek-erased record, so no newer key follows.
    // Then a copy of record 0 (erased key 1), and one more copy whose dek_id column claims the newer key 2.
    let copy = "INSERT INTO records SELECT ?, created_at, kind, envelope, leaf_hash, ? \
                FROM records WHERE idx = 0";
    sqlx::query("DELETE FROM records WHERE idx = 3")
        .execute(a.pool())
        .await
        .expect("delete");
    for (idx, dek_id) in [(3, 1), (4, 2)] {
        sqlx::query(copy)
            .bind(idx)
            .bind(dek_id)
            .execute(a.pool())
            .await
            .expect("copy");
    }

    assert!(b.seal_now().await.is_err());
    assert_eq!(
        b.snapshot().await.expect("snapshot").leaves.len(),
        3,
        "nothing added"
    );
}

#[tokio::test]
async fn seals_of_another_instance_reach_the_event_stream_once() {
    let dir = tempfile::tempdir().expect("temp dir");
    let a = instance(dir.path()).await;
    let b = instance(dir.path()).await;
    let mut a_events = a.subscribe();
    let mut b_events = b.subscribe();
    append(&a, "a", 2).await;
    a.seal_now().await.expect("seal").expect("new seal");

    b.report_seal_changes().await.expect("report");
    a.report_seal_changes().await.expect("report");

    let sealed = |rx: &mut tokio::sync::broadcast::Receiver<merkle_seal::log::Event>| {
        let mut ids = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let merkle_seal::log::Event::Sealed(info) = event {
                ids.push((info.tree_size, info.proofs.len()));
            }
        }
        ids
    };
    assert_eq!(
        sealed(&mut b_events),
        vec![(2, 1)],
        "b sees a's seal with its proof"
    );
    assert_eq!(
        sealed(&mut a_events),
        vec![(2, 1)],
        "a reports its own seal once"
    );
}

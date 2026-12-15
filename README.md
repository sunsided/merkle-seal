# merkle-seal

A tamper-evident, append-only audit log on SQLite (sqlx). Every record becomes a leaf in a
continuously growing Merkle tree (RFC 6962 structure). Each seal signs the tree head with a
post-quantum signature and anchors the root with **free external timestamps**:
OpenTimestamps (Bitcoin) and an RFC 3161 TSA (freetsa.org).

## Post-quantum map

| Spot                              | Primitive                                              | PQ status                                         |
|-----------------------------------|--------------------------------------------------------|---------------------------------------------------|
| Merkle tree                       | SHA-384 (`0x00` leaf / `0x01` node prefix)             | PQ-safe (192-bit preimage vs. Grover)             |
| Signed tree head per seal         | ML-DSA-65 (FIPS 204)                                   | PQ                                                |
| Payload encryption at rest        | ML-KEM-768 + X25519 → HKDF-SHA384 → AES-256-GCM        | PQ hybrid                                         |
| Outbound HTTPS                    | rustls + aws-lc-rs, `X25519MLKEM768` offered first     | PQ hybrid when the server supports it             |
| OpenTimestamps anchor             | SHA-256 commitments + Bitcoin PoW                      | hash-based, outside our control                   |
| RFC 3161 token                    | TSA's RSA signature                                    | **classical**, outside our control; ML-DSA STH covers it |

Leaves hash the **ciphertext**, so anyone with the database and the public key can audit
integrity; only the key holder can read payloads. `idx`, `created_at` and `kind` stay in
plaintext (they order the log and are bound into the AEAD associated data).

## How trust works

Seal rows live in the same editable SQLite file, so the database is never trusted:

1. Every check re-hashes the stored rows.
2. The ML-DSA-65 signature binds `(tree_size, root, created_at)`.
3. The external proofs bind the root: TSA `messageImprint = SHA-384(root.bin)`,
   OTS file digest `= SHA-256(root.bin)`.
4. `AuditLog::open` audits all seals; `verify_record(idx)` checks one record up to its
   anchors and returns an inclusion proof.

Edits, deletions and swapped envelopes of sealed records are caught live (in-memory leaf
mismatch) and after a restart (rows no longer produce the signed root), **as long as the
seal rows survive**. Someone with write access to the database can also delete seal rows,
or truncate the log back to an older seal and append different records. The database alone
cannot reveal that. Keep the latest signed tree head (`root.bin` + `sth.sig`, or just the
signed size) outside the database — e.g. publish it, or let auditors pull it — and compare.
Records appended after the last seal are only protected once sealed.

After a deleted record and a restart, `append` fails (index collision on the primary key):
the log fails closed until an operator repairs it.

## Library

```rust
let pool = store::connect("sqlite://audit.db").await?;
let keys = Keys::load_or_generate(Path::new("keys"))?;   // private files are 0600
let client = http::client()?;                             // PQ-hybrid TLS
let sealers: Vec<Arc<dyn Sealer>> = vec![
    Arc::new(Rfc3161::new(client.clone())),
    Arc::new(OpenTimestamps::new(client)),
];
let log = AuditLog::open(pool, keys, sealers).await?;

log.append("login", &json!({ "user": 42 })).await?;
let _sealer = log.spawn_sealer(16, Duration::from_secs(60)); // every 16 records or 60 s
let _upgrader = log.spawn_upgrader(Duration::from_secs(600)); // OTS pending → Bitcoin
assert!(log.verify_record(0).await?.is_valid());
```

Also: `decrypt`, `seal_now`, `inclusion`, `consistency`, `audit`, `snapshot`,
`seal_artifact`, `subscribe` (events: `appended`, `sealed`, `seal_updated`, `tamper_detected`).

## Live demo

```sh
cargo run --example weather
# open http://127.0.0.1:3000
```

Polls [Open-Meteo](https://open-meteo.com) (no key) for five cities every 30 s (~2.9k
calls/day, under the free 10k/day cap), one encrypted record per city. The page shows the
tree growing, seal markers with ML-DSA / TSA / OTS badges, and per-leaf verification with
the inclusion path highlighted on the tree as it was sealed. **Tamper** flips one byte in
the database to show detection.

Env: `PORT`, `POLL_SECS`, `DB` (default `weather.db`), `KEYS` (default `demo-keys/`).
The demo binds to `127.0.0.1` only and has no authentication (the tamper endpoint writes to
the database).

## Verify seals independently

Download `root.bin`, `root.tsr`, `root.bin.ots`, `sth.sig` from the seal list.

```sh
# RFC 3161 (freetsa CA: https://freetsa.org/files/cacert.pem, tsa.crt)
openssl ts -reply -in seal-1-root.tsr -text
openssl ts -verify -data seal-1-root.bin -in seal-1-root.tsr -CAfile cacert.pem -untrusted tsa.crt

# OpenTimestamps (after Bitcoin confirmation, a few hours; rename to root.bin / root.bin.ots)
ots upgrade root.bin.ots && ots verify root.bin.ots
```

The ML-DSA-65 public key is at `/api/pubkeys` and in `demo-keys/ml-dsa-65.pub`;
`merkle_seal::crypto::sth::verify_with_public` checks a signature.

## Limits

- TSA signature / certificate chain is not verified in the library (use `openssl ts -verify`).
- Bitcoin attestations are not checked against block headers (use `ots verify`).
- OTS codec supports SHA-256, append, prepend, reverse, hexlify (no SHA-1 / RIPEMD-160 / Keccak).
- Root recomputation is O(n) per seal/verify; fine to ~10⁶ records.
- One `AuditLog` per database (single writer). No key rotation.
- Fresh KEM per record (~1.2 KB overhead each).

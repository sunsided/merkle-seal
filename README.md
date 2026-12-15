# merkle-seal

A tamper-evident, append-only audit log on a SQL database (sqlx). Every record becomes a leaf in a
continuously growing Merkle tree (RFC 6962 structure). Each seal signs the tree head with a
post-quantum signature and anchors the root with **free external timestamps**:
OpenTimestamps (Bitcoin) and an RFC 3161 TSA (freetsa.org).

![Live demo: the Merkle tree as sealed by S3, with the inclusion path of record 57 in blue, the inspector showing the decrypted reading and all checks, and the seal list with signature, TSA and Bitcoin status lamps](docs/screenshot.png)

*The weather demo: record 57 selected, encrypted under data key 2. The tree is shown as it was sealed by S3. The blue
path leads to the signed root, and light-blue nodes are the inclusion proof.*

> **SQLite is a stand-in.** This project uses SQLite to keep the demo self-contained (one
> file, no server). The design does not depend on SQLite: it needs four plain tables with
> integer, text and binary columns, and no database feature is part of the trust model.
> The schema ports to PostgreSQL, MySQL or SQL Server with small type changes (`BLOB` becomes `bytea`,
> `VARBINARY`; `AUTOINCREMENT` becomes an identity column). To port it, change `src/store.rs`, the migrations and the pool
> type in `AuditLog` (now `sqlx::SqlitePool`). The tree, crypto, seal and check code stays
> unchanged.

## Post-quantum map

| Spot                              | Primitive                                              | PQ status                                         |
|-----------------------------------|--------------------------------------------------------|---------------------------------------------------|
| Merkle tree                       | SHA-384 (`0x00` leaf / `0x01` node prefix)             | PQ-safe (192-bit preimage vs. Grover)             |
| Signed tree head per seal         | ML-DSA-65 (FIPS 204)                                   | PQ                                                |
| Payload encryption at rest (DEK)  | AES-256-GCM, one data key per epoch                    | PQ-safe (256-bit key vs. Grover)                  |
| Data key wrapping (KEK)           | ML-KEM-768 + X25519 → HKDF-SHA384 → AES-256-GCM        | PQ hybrid                                         |
| Outbound HTTPS                    | rustls + aws-lc-rs, `X25519MLKEM768` offered first     | PQ hybrid when the server supports it             |
| OpenTimestamps anchor             | SHA-256 commitments + Bitcoin PoW                      | hash-based, outside our control                   |
| RFC 3161 token                    | TSA's RSA signature                                    | **classical**, outside our control; ML-DSA STH covers it |

Leaves hash the **ciphertext**, so anyone with the database and the public key can audit
integrity; only the key holder can read payloads. `idx`, `created_at` and `kind` stay in
plaintext (they order the log and are bound into the AEAD associated data).

## How trust works

Seal rows live in the same editable database as the records, so the database is never trusted:

1. Every check re-hashes the stored rows.
2. The ML-DSA-65 signature binds `(tree_size, root, created_at)`.
3. The external proofs bind the root: TSA `messageImprint = SHA-384(root.bin)`,
   OTS file digest `= SHA-256(root.bin)`.
4. A seal needs at least one external proof that commits to its root. A seal whose
   timestamp services all failed is reported as unanchored.
5. `AuditLog::open` audits all seals; `verify_record(idx)` checks one record up to its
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

## Data model

```mermaid
erDiagram
    records {
        INTEGER idx PK "position in the log, 0-based"
        TEXT created_at "RFC 3339 UTC, ms"
        TEXT kind "record type, e.g. weather"
        BLOB envelope "DEK id + AES-256-GCM payload"
        BLOB leaf_hash "SHA-384 leaf, display only"
    }
    seals {
        INTEGER id PK
        INTEGER tree_size UK "records 0..tree_size-1"
        BLOB root "SHA-384 Merkle root"
        TEXT created_at "RFC 3339 UTC, ms"
        BLOB sth_sig "ML-DSA-65 over size, root, time"
    }
    seal_proofs {
        INTEGER seal_id PK, FK
        TEXT backend PK "tsa or ots"
        TEXT status "pending, complete or failed"
        BLOB proof ".tsr or .ots bytes"
        TEXT attested_time "TSA genTime"
        TEXT detail "serial, Bitcoin block"
    }
    deks {
        INTEGER id PK "named in the envelope header"
        TEXT created_at "RFC 3339 UTC, ms"
        BLOB wrapped "DEK wrapped by the KEK (ML-KEM-768 + X25519)"
    }
    deks ||..o{ records : "encrypts (id in envelope)"
    seals ||--o{ seal_proofs : "anchored by"
    seals }o..o{ records : "covers idx < tree_size"
```

A seal does not reference records by key. It covers every record with
`idx < tree_size`, and its root commits to all of them.

Records use envelope encryption with two key levels:

- A **data key (DEK)**, a random AES-256 key, encrypts the records of one epoch. The log
  starts a new DEK after `DekPolicy::max_records` records, after `max_age`, and at each
  restart (demo: 40 records or 10 minutes; default: 1024 records or one hour).
- The **key encryption key (KEK)**, the operator's ML-KEM-768 + X25519 key pair, wraps each
  DEK. Only the wrapped DEK is stored, in `deks`.

A record names its DEK in the envelope header, not in a foreign key column. So the DEK id is
inside the leaf hash. The `deks` table is outside the Merkle tree on purpose: if you re-wrap
the DEKs under a new KEK, no leaf changes and every seal stays valid.

### What the rows look like

Real rows from the demo database (`sqlite3 weather.db`), truncated:

```text
idx  created_at                kind     envelope_len  envelope_hex                                 leaf_hash
---  ------------------------  -------  ------------  -------------------------------------------  -------------------------
38   2026-12-15T10:30:23.964Z  weather  221           020000000000000001518E75D36876C1F60065D8A3…  340102CC6BD0C6A36CB029D1…
39   2026-12-15T10:30:23.964Z  weather  216           020000000000000001F8EDDFFAD643FF63D533E31C…  81A755FE62E8179537C37D4B…
40   2026-12-15T10:30:29.968Z  weather  218           020000000000000002F987F56BAE241E64F04264BF…  388BBA17563FE483E46E8837…
41   2026-12-15T10:30:29.969Z  weather  216           020000000000000002A6B5F2FEF75BB849BA8A573D…  65F4AFA1E7468D628CF371DA…
42   2026-12-15T10:30:29.969Z  weather  218           020000000000000002CA4912A8C5D549EF0F2B130B…  BFC59E96C4B59F4F0495990F…

id  created_at                wrapped_len  wrapped_hex
--  ------------------------  -----------  -------------------------
1   2026-12-15T10:29:42.140Z  1181         01C1B00FDFA50721C986DDD3…
2   2026-12-15T10:30:29.968Z  1181         01F8FA717A409736DF1EE251…
3   2026-12-15T10:31:17.964Z  1181         01304CFF2EEF1901FEE723F0…

id  tree_size  root                       created_at                sth_sig_len
--  ---------  -------------------------  ------------------------  -----------
1   20         5B1877CD18666227EA961479…  2026-12-15T10:30:00.929Z  3309
2   40         92C7111F30EAF8C7CEB2FFA6…  2026-12-15T10:30:24.929Z  3309
3   60         E5D49D2EDE2B61CEF6BD15E5…  2026-12-15T10:30:48.930Z  3309

seal_id  backend  status    proof_len  attested_time             detail
-------  -------  --------  ---------  ------------------------  --------------------------------
1        ots      pending   654                                  waiting for Bitcoin confirmation
1        tsa      complete  4678       2026-12-15T10:30:01.641Z  serial 0acdd183
2        ots      pending   759                                  waiting for Bitcoin confirmation
2        tsa      complete  4678       2026-12-15T10:30:25.109Z  serial 0acdd296
```

Record 40 is the first record under DEK 2: the envelope header changes from `…01` to `…02`.
Record 41 decrypts, with the operator KEK only, to:

```json
{"city":"Munich","lat":48.14,"lon":11.58,
 "current":{"time":"2026-12-15T10:30","interval":900,"temperature_2m":7.9,
            "relative_humidity_2m":72,"wind_speed_10m":7.6,"weather_code":2}}
```

The byte layouts:

```text
envelope = version(1) = 02 ‖ dek_id(u64be) ‖ nonce(12) ‖ AES-256-GCM ciphertext ‖ tag(16)      ~30 B overhead
wrapped  = version(1) = 01 ‖ ML-KEM-768 ciphertext(1088) ‖ ephemeral X25519 key(32) ‖ nonce(12) ‖ DEK ciphertext(32) ‖ tag(16)
```

The record AEAD associated data is `version ‖ dek_id ‖ idx ‖ created_at ‖ kind`, so an
envelope copied to another row does not decrypt. The DEK wrap is bound to its id, so a
wrapped key copied to another `deks` row does not unwrap. The leaf hash covers the stored
bytes:

```text
leaf = SHA-384(0x00 ‖ u64be(idx) ‖ lp(created_at) ‖ lp(kind) ‖ lp(envelope))   lp = u32be length ‖ bytes
```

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
- One `AuditLog` per database (single writer).
- No API yet to re-wrap DEKs under a new KEK, or to shred a DEK (crypto-erase one epoch).
- Databases from before DEK support (envelope v1) do not open; reset them (`task demo:reset`).

# merkle-seal

A tamper-evident, append-only audit log on SQLite (sqlx). Every record becomes a leaf in a
continuously growing Merkle tree (RFC 6962 structure). Each seal signs the tree head with a
post-quantum signature and anchors the root with **free external timestamps**:
OpenTimestamps (Bitcoin) and an RFC 3161 TSA (freetsa.org).

![Live demo: the Merkle tree as sealed by S3, with the inclusion path of record 57 in blue, the inspector showing the decrypted reading and all checks, and the seal list with signature, TSA and Bitcoin status lamps](docs/screenshot.png)

*The weather demo: record 57 selected. The tree is shown as it was sealed by S3. The blue
path leads to the signed root, and light-blue nodes are the inclusion proof.*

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
        BLOB envelope "encrypted payload (hybrid PQ)"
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
    seals ||--o{ seal_proofs : "anchored by"
    seals }o..o{ records : "covers idx < tree_size"
```

A seal does not reference records by key. It covers every record with
`idx < tree_size`, and its root commits to all of them.

### What the rows look like

Real rows from the demo database (`sqlite3 weather.db`), truncated:

```text
idx  created_at                kind     envelope_len  envelope_hex                       leaf_hash
---  ------------------------  -------  ------------  ---------------------------------  -------------------------
55   2026-12-15T10:10:28.404Z  weather  1330          01A3D41511FCE7F3182995BD9FF35A59…  4FE54B61C211E70B98E04C0D…
56   2026-12-15T10:10:28.404Z  weather  1328          01DD60A9B49E033C80C10E27B75191DB…  17D32045923CFB402B50BA09…
57   2026-12-15T10:10:28.405Z  weather  1330          0151F4F679774B58E7FAFA7D9F3BB63D…  B63E4B193879F7951E5558B9…
58   2026-12-15T10:10:28.406Z  weather  1333          016E7F774F59453512F7C5B2A414279F…  DCB57845FF7CB2C532541649…
59   2026-12-15T10:10:28.406Z  weather  1328          012E53556FFDF859FA208959F6669182…  65030B3C19E70630E8B43E5A…

id  tree_size  root                       created_at                sth_sig_len
--  ---------  -------------------------  ------------------------  -----------
1   20         B0747F04E42B0CCE725D25B6…  2026-12-15T10:09:41.369Z  3309
2   40         CF0F2224D21C303C13C4495E…  2026-12-15T10:10:05.368Z  3309
3   60         F0FBD782EB6B16102D6B4B49…  2026-12-15T10:10:29.368Z  3309

seal_id  backend  status    proof_len  attested_time             detail
-------  -------  --------  ---------  ------------------------  --------------------------------
1        ots      pending   654                                  waiting for Bitcoin confirmation
1        tsa      complete  4678       2026-12-15T10:09:42.089Z  serial 0acda599
2        ots      pending   794                                  waiting for Bitcoin confirmation
2        tsa      complete  4678       2026-12-15T10:10:05.529Z  serial 0acda67f
```

Record 57 decrypts, with the operator key only, to:

```json
{"city":"London","lat":51.51,"lon":-0.13,
 "current":{"time":"2026-12-15T10:00","interval":900,"temperature_2m":13.2,
            "relative_humidity_2m":83,"wind_speed_10m":15.8,"weather_code":3}}
```

Each `envelope` is laid out as follows (the leading `01` is the version byte):

```text
version(1) ‖ ML-KEM-768 ciphertext(1088) ‖ ephemeral X25519 key(32) ‖ nonce(12) ‖ AES-256-GCM ciphertext ‖ tag(16)
```

The AEAD associated data is `idx ‖ created_at ‖ kind`, so an envelope copied to another row
does not decrypt. The leaf hash covers the stored bytes:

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
- One `AuditLog` per database (single writer). No key rotation.
- Fresh KEM per record (~1.2 KB overhead each).

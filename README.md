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
| RFC 3161 token                    | TSA's ECDSA P-384 signature, RSA-4096 root (freetsa)   | **classical**, outside our control; ML-DSA STH covers it |

Leaves hash the **ciphertext**, so anyone with the database and the public key can audit
integrity; only the key holder can read payloads. `idx`, `created_at` and `kind` stay in
plaintext (they order the log and are bound into the AEAD associated data).

## How trust works

Seal rows live in the same editable database as the records, so the database is never trusted:

1. Every check re-hashes the stored rows.
2. The ML-DSA-65 signature binds `(tree_size, root, created_at)`.
3. The external proofs bind the root: TSA `messageImprint = SHA-384(root.bin)`,
   OTS file digest `= SHA-256(root.bin)`. The TSA token is verified in full, see
   [TSA token verification](#tsa-token-verification).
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
Records appended after the last seal are only protected once sealed. A running instance
checks every record of another instance before a seal can cover it: the envelope must
decrypt under its DEK with the record AAD (index, time, kind), the operator must have signed
the creation of that DEK, and the DEK ids must never go back along the log. The KEK public key
alone can wrap a key, so the signature is what shows that the log made it; the log also never
encrypts with a stored key whose signature does not verify. Only a holder of the signing key
and the KEK can make such a record, so rows written straight into the database stop appends
and seals, and the audit reports them. Two gaps remain: an attacker who holds both keys, and
rows written while no instance runs (`open` loads rows without these checks).

After a deleted record and a restart, `append` and `seal_now` fail (the record indexes have a
gap): the log fails closed until an operator repairs it.

## Data model

```mermaid
erDiagram
    records {
        INTEGER idx PK "position in the log, 0-based"
        TEXT created_at "RFC 3339 UTC, ms"
        TEXT kind "record type, e.g. weather"
        BLOB envelope "DEK id + AES-256-GCM payload"
        INTEGER dek_id FK "copy of the header id, checked"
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
        BLOB wrapped "DEK wrapped by the KEK; empty once erased"
        BLOB kek_id "SHA-384 id of the wrapping KEK"
        TEXT erased_at "set by crypto-erasure"
        BLOB erase_sig "ML-DSA-65 over the erasure"
        BLOB create_sig "ML-DSA-65 over the creation"
    }
    deks ||--o{ records : "encrypts (id in envelope + FK)"
    seals ||--o{ seal_proofs : "anchored by"
    seals }o..o{ records : "covers idx < tree_size"
```

A seal does not reference records by key. It covers every record with
`idx < tree_size`, and its root commits to all of them.

Records use envelope encryption with two key levels:

- A **data key (DEK)**, a random AES-256 key, encrypts the records of one epoch. The log
  starts a new DEK after `DekPolicy::max_records` records or after `max_age`, whichever comes
  first (demo: 40 records or 10 minutes; default: 1024 records or one hour). A restart
  continues the current DEK; all instances share it. The operator signs each new DEK
  (`create_sig`: ML-DSA-65 over its id, `created_at` and a SHA-384 commitment to the key
  bytes, which survives a KEK re-wrap). Keys from before this signature are still read, but
  the next append starts a new key.
- The **key encryption key (KEK)**, the operator's ML-KEM-768 + X25519 key pair, wraps each
  DEK. Only the wrapped DEK is stored, in `deks`.

A record names its DEK twice:

- **In the envelope header.** The leaf hash covers it, so it is sealed and timestamped. All
  checks and decryption use this id.
- **In `records.dek_id`**, a foreign key to `deks` (`ON DELETE RESTRICT`, with
  `PRAGMA foreign_keys = ON`). The column is outside the leaf hash, so it is never trusted. It
  makes joins possible (`keyctl list` shows the record range of each key, so you see what an
  erasure makes unreadable), and the database refuses to delete a DEK that records use. The
  audit reports a column that differs from the header, and a header id without a `deks` row
  (a deleted key: the log still opens, and the audit names each missing key and how many
  records it leaves unreadable). New keys never reuse an id that a record header names, so a
  deleted key stays visible.
  Rows from before the column existed get it from the header when the log opens.

The `deks` table is outside the Merkle tree on purpose: if you re-wrap the DEKs under a new
KEK, no leaf changes and every seal stays valid.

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

## Key lifecycle

Old records stay readable across every DEK rotation: no DEK is ever deleted by rotation. To
decrypt record N, the log reads the DEK id from the envelope header, loads that row from
`deks`, unwraps it with the KEK, and decrypts the record. So a record stays readable as long
as its `deks` row and the KEK exist. The two operations below change exactly one of these.

### KEK rotation (re-wrap)

Replaces the KEK and keeps every record readable. Stop all instances first. Use it on a schedule, when staff with key
access leave, or when you move the KEK into an HSM.

```sh
# stop the service first
task keys:rotate          # or: cargo run --example keyctl -- rotate-kek
task keys:list            # every live DEK must show "wrapped by current KEK"
# start the service, check the startup audit, then destroy demo-keys.retired-<time>/
```

What happens (`merkle_seal::keyring::rotate_kek`):

1. A new KEK is created with the **same ML-DSA signing key** (`Keys::with_new_kek`). Old seals
   stay verifiable. The rotation refuses keys with another signing key.
2. Each DEK is unwrapped with the old KEK and wrapped for the new KEK. All rows change in
   **one transaction**, so the table never holds a half-finished rotation. `deks.kek_id`
   records which KEK wrapped each row.
3. Records, leaf hashes, roots and seals do not change. The work is one ML-KEM operation per
   DEK (one per epoch), not one per record.
4. `keyctl` stages the new keys in `<KEYS>.new` first, and moves the old ones to
   `<KEYS>.retired-<unix time>` only after the commit. Run it again after a crash: it reuses
   the staged keys, skips rows that the new KEK wrapped already, and finishes an interrupted
   directory swap. The rotation refuses erasure marks without a valid signature.

If a log keeps running with the old KEK during a rotation, it wraps its next DEK with the old
KEK. The startup audit then reports "data key N is wrapped by another KEK". Run the rotation
again with the retired keys to fix it, before you destroy them.

A rotation does not help against a KEK that has already leaked: an attacker who unwrapped a
DEK keeps it. Re-encrypting the records themselves would change their bytes, their leaves and
every seal. In a sealed append-only log the ciphertext is final, so protect the KEK.

### Crypto-erasure

Destroys one DEK, so every record of its epoch becomes unreadable for good, for example to
meet a deletion request or a retention period. The audit trail stays intact: the rows, leaf
hashes and seals do not change, and verification reports these records as **Erased**, not as
**Tampered**.

```sh
task dek:erase ID=3       # stop the service first; or: cargo run --example keyctl -- erase-dek 3
```

In the live demo, the inspector has a **Crypto-erase data key N** button
(`AuditLog::erase_dek`, safe while the log runs).

![Inspector after a crypto-erasure: record 12 is marked Erased, its data key 1 is crypto-erased, the leaf hash, tree head signature, TSA token and inclusion proof still verify, and the event log shows "data key 1 crypto-erased"](docs/screenshot-erased.png)

*Record 12 after erasing data key 1 (records 0 to 39). The reading is gone, but the row
still matches its leaf and seal S1 still verifies. The erasure itself was appended as
record 50.*

What happens:

1. Under the write lock, the log stops using the key. If it is the active DEK, the next
   append starts a new one.
2. `deks.wrapped` is cleared, and `erased_at` is set together with `erase_sig`, the operator's
   **ML-DSA-65 signature** over the DEK id, the DEK's `created_at`, its `kek_id` and the
   erasure time. A signature from another log or for another key does not fit. The database runs with
   `PRAGMA secure_delete = ON` and then truncates its WAL. The log checks the checkpoint
   result: if a reader blocks it, `erase_dek` returns an error and you run it again.
3. In the same transaction, the log appends a `dek-erased` record on a new key, so the next
   seal timestamps the erasure, and the erased key is never the key of the last record. When
   that record cannot be written (for example a tampered log stops the catch-up), the key is
   erased anyway and `erase_dek` returns an error that says the record is missing. Instances
   that did not hold the last rows of that key then refuse them until an instance that holds
   them appends a record on a newer key (or until a restart).
4. `decrypt` returns `Error::KeyErased(id)`. `Verification::dek_erased` is true, and
   `is_valid()` accepts the record when its leaf and seal check out.

Only a signed erasure counts. An erasure mark that someone without the signing key wrote
(for example, `wrapped` emptied by hand) is reported as **Tampered** and by the audit.

The erasure unit is one epoch: with the default policy, up to 1024 records or one hour. To
erase smaller units, use a smaller `DekPolicy`. Erasure covers this database file only.
**Backups, replicas and file system snapshots still hold the wrapped key**; they become
irrelevant only once you also rotate the KEK and destroy the retired keys.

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

## Several instances

Several processes can write to one log at the same time, for example several replicas of a
service. The database decides the order of records, not a process:

- **One write lock.** Every append, seal and crypto-erasure runs in a transaction that takes the
  database write lock first (`BEGIN IMMEDIATE` on SQLite; `pg_advisory_xact_lock` would take
  this role on PostgreSQL). Writers of all instances queue on it (busy timeout 30 s).
- **Catch up first.** Under the lock, an instance reads the records it has not seen yet, checks
  that their indexes have no gap and that an instance with the log's keys wrote them (see
  [How trust works](#how-trust-works)), and adds their leaves. Only then does it take the next index,
  or sign a tree head. So no two instances use the same index, and every seal covers the
  records of all instances. Reads (`verify_record`, proofs, `snapshot`, `audit`) catch up too,
  and the instance sends `appended` events for the records of the others.
- **One key per epoch.** The DEK rotation check reads the latest key and its record count from
  the database under the lock, so all instances share each key and epochs stay contiguous (as
  `keyctl list` shows). A key that another instance erased is never used again.
- **One seal per size.** A seal is stored only when the tree grew past the largest stored seal.
  The sealer loop takes its timing from the last stored seal, so N instances do not seal N times
  as often. The external timestamp calls run after the commit, outside the lock.
- **Time never goes back.** `created_at` is `max(now, previous record)`, so small clock
  differences between hosts cannot make the log run backwards. When the previous record is
  more than 60 s ahead of the local clock, the write fails instead: one host with a fast
  clock, or one forged row, must not fix the time of all later records. Keep the clocks in
  sync (NTP). The audit reports any record whose `created_at` is earlier than its
  predecessor's. Event times inside the payload are data: the log keeps them intact but
  cannot make them true.
- **Seals are checked before they count.** The largest seal decides whether a new seal is
  due, so its signature must verify with the local key and it must not cover more records
  than exist. Otherwise sealing fails with an error, not in silence.
- **Lost submissions come back.** When an instance stops after it stored a seal but before
  the timestamp services answered, the seal has no proofs. `upgrade_pending` (on any
  instance) sends seals without proofs, or with failed ones, again once they are 10 minutes
  old; `resubmit_unproven` does it on demand. A new proof never replaces a stored one.

What every instance needs:

- **The same keys directory**: the ML-DSA signing key (all seals verify with one public key) and
  the KEK (every instance unwraps the shared DEKs). Create it once before the instances start;
  two instances that start without keys would each generate their own. An instance with other
  keys cannot write: its appends fail on the KEK of the newest data key, its seals on the
  signature of the last seal.
- **All instances stopped for `keyctl rotate-kek`**, which swaps the key files.

With SQLite, "several instances" means several processes on one host. For several servers, put
the store on a server database; the logic above does not depend on the backend, but this crate
ships the SQLite store only. Not covered: per-instance signing keys and leader election.

## Live demo

```sh
cargo run --example weather
# open http://127.0.0.1:3000
```

Polls [Open-Meteo](https://open-meteo.com) (no key) for five cities every 30 s (~2.9k
calls/day, under the free 10k/day cap), one encrypted record per city. The page shows the
tree growing, seal markers with ML-DSA / TSA / OTS badges, and per-leaf verification with
the inclusion path highlighted on the tree as it was sealed. **Tamper** flips one byte in
the database to show detection. **Crypto-erase data key N** destroys the key of the selected
record's epoch.

Env: `PORT`, `POLL_SECS`, `DB` (default `weather.db`), `KEYS` (default `demo-keys/`).
The demo binds to `127.0.0.1` only and has no authentication (the tamper and erase endpoints
write to the database).

## TSA token verification

Every RFC 3161 token is checked when it arrives and again at each audit and `verify_record`
(`Rfc3161::check_binding`). A token that fails any step does not anchor its seal.

1. **Imprint**: `messageImprint` is SHA-384 of `root.bin`, and the nonce matches the request.
2. **CMS structure**: the token is a `SignedData` over `id-ct-TSTInfo` with exactly one signer.
3. **Signed attributes**: `contentType` is `id-ct-TSTInfo`, `messageDigest` equals the hash
   of the `TSTInfo`, and `signingCertificateV2` names the signer certificate by its hash.
   The signer is found by that hash, never by the unsigned signer id.
4. **Signature**: the TSA signature over the signed attributes verifies with the signer
   certificate's key (ECDSA P-384 with SHA-512 at freetsa.org).
5. **Chain**: the signer certificate chains to a **pinned root**, is valid at the token's
   `genTime` (not today, so old tokens stay valid), and has the `timeStamping` extended key
   usage. Chain building uses `rustls-webpki`, which the TLS stack already uses.
6. **Revocation**: the signer certificate is checked against the CA's CRL and its OCSP
   responder (see below).

The default root is the freetsa.org root CA, compiled in from
`src/seal/tsa/freetsa-root.der`, with the SHA-256 fingerprint
`a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc`. The root that a token
carries is never trusted, because anyone can put a self-signed root into a token. For another
TSA, set its root with `Rfc3161::with_url(..).with_trust_anchor(root_der)`.

> The pinned root was taken from a captured freetsa token. Before you rely on it, compare
> its fingerprint with the one that freetsa.org publishes
> (`openssl x509 -inform DER -in src/seal/tsa/freetsa-root.der -noout -fingerprint -sha256`).

### Revocation (CRL and OCSP)

The sealer loads the CA's CRL (`FREETSA_CRL_URL`, plain HTTP: the CRL signature is what counts)
when the log opens, before each seal, and on each upgrade pass, at most once an hour. The
offline checks use the cached copy, so an audit never waits for the network. The CRL must
verify with the key of the CA that issued the TSA certificate, and must be current: its
`nextUpdate` is in the future.

A revoked TSA certificate does not always break old tokens. RFC 3161 section 4 applies:

| CRL entry or OCSP `revoked` reason | Token made before the revocation | Token made after |
|---|---|---|
| reason unspecified, affiliationChanged, superseded, cessationOfOperation | valid | not trusted |
| keyCompromise, cACompromise, any other reason, or no reason code | not trusted | not trusted |

A compromised key can backdate `genTime`, so for those reasons the time in the token proves
nothing. A token that is not trusted no longer anchors its seal; the record shows **Seal
broken**, not **Tampered**, because the database did not change.

When no current CRL is available (the CA is down, the process is offline, the CRL is out of
date or does not verify), the status is **unknown**. That is a warning, not a failure: the
inspector shows an amber "TSA certificate not revoked: unknown" row. For an offline audit,
supply a CRL with `Rfc3161::with_crl(bytes)`; `with_crl_url` sets another source.

A CRL is cached only when the pinned root signed it and it is not older (`thisUpdate`) than
the cached one. So nobody on the HTTP path can swap a good CRL for garbage, or for an older one
that hides a revocation, while the process runs. (Only CRLs that the root itself signs are
accepted; a TSA under an intermediate CA gets status unknown, for OCSP as well.)

**OCSP.** The sealer also asks the CA's responder (`FREETSA_OCSP_URL`, set or turn off with
`with_ocsp_url`; the URL never comes from a certificate). It asks right after each seal, and
on each refresh about every TSA certificate that an audit saw, at most once an hour per
certificate. An answer counts only when:

1. the response is successful and of type `id-pkix-ocsp-basic`;
2. the pinned root signed it, or a responder certificate that the root issued directly, that
   has the `OCSPSigning` extended key usage, is valid now, and is not on a current cached CRL
   from the root (freetsa uses such a delegated responder). Without a current CRL a delegated
   responder is not trusted, because a revoked responder key could otherwise vouch for anything;
3. it repeats the random 16-byte nonce of the request, so an old answer cannot be replayed;
4. it has an entry for exactly the certificate asked about (issuer name hash, issuer key hash,
   serial);
5. its `thisUpdate` is not in the future.

freetsa's answers have no `nextUpdate`, so an answer counts for 2 hours. A failed download or
query is retried after an hour, not at every seal, so a blocked port 2560 costs one timeout per
hour. A revocation counts
for good, and a later "good" answer does not clear it.

**Both together.** A revocation from either source that the token cannot outlive makes it
untrusted; a "good" from the other source does not help. Otherwise the status is good when one
current source says good, and unknown only when both are unknown. The nonce closes the replay
gap of the CRL: a freshly started process that gets a replayed older CRL still gets a fresh,
signed OCSP answer. Right after the log opens, the first audit knows the CRL only; the OCSP
answers arrive with the next upgrade pass.

Not checked: replay of an older but current CRL when the responder cannot be reached, and OCSP
stapling (tokens carry no OCSP answer). Neither the CRL nor the OCSP answer is stored as
evidence with the seal. Also not checked: validity after the TSA certificate expires in
2040. That needs an evidence record (RFC 4998), which renews the time-stamp before the
certificate or its algorithm becomes weak. The TSA signature is classical either way; the
ML-DSA-65 tree head signature is the post-quantum layer.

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

- TSA tokens: CRL and OCSP checks are online, not stored as evidence; no renewal before the TSA
  certificate expires (see above).
- Bitcoin attestations are not checked against block headers (use `ots verify`).
- OTS codec supports SHA-256, append, prepend, reverse, hexlify (no SHA-1 / RIPEMD-160 / Keccak).
- Root recomputation is O(n) per seal/verify; fine to ~10⁶ records.
- Several instances need one database they can all lock: with SQLite that means processes on one
  host (not a network file system). Separate servers need a server database (see
  [Several instances](#several-instances)).
- Crypto-erasure works per DEK epoch, and does not reach backups (see [Key lifecycle](#key-lifecycle)).
- Unwrapped keys are not zeroized in memory.
- Databases from before DEK support (envelope v1) do not open; reset them (`task demo:reset`).

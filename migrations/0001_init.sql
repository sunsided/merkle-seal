-- Append-only audit records. The leaf hash covers idx, created_at, kind and envelope.
CREATE TABLE records (
    idx        INTEGER PRIMARY KEY,
    created_at TEXT    NOT NULL,
    kind       TEXT    NOT NULL,
    envelope   BLOB    NOT NULL,
    leaf_hash  BLOB    NOT NULL
);

-- Signed tree heads. One row per sealed tree size.
CREATE TABLE seals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    tree_size  INTEGER NOT NULL UNIQUE,
    root       BLOB    NOT NULL,
    created_at TEXT    NOT NULL,
    sth_sig    BLOB    NOT NULL
);

-- External proofs per seal and backend.
CREATE TABLE seal_proofs (
    seal_id       INTEGER NOT NULL REFERENCES seals (id),
    backend       TEXT    NOT NULL,
    status        TEXT    NOT NULL,
    proof         BLOB    NOT NULL,
    attested_time TEXT,
    detail        TEXT,
    PRIMARY KEY (seal_id, backend)
);

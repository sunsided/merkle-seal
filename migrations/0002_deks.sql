-- Data encryption keys. Each record envelope names its DEK id in its header.
-- The table is outside the Merkle tree on purpose: a re-wrap under a new KEK
-- changes no leaf and breaks no seal.
CREATE TABLE deks (
    id         INTEGER PRIMARY KEY,
    created_at TEXT    NOT NULL,
    wrapped    BLOB    NOT NULL
);

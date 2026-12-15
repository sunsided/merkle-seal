-- KEK rotation and crypto-erasure of data keys.
-- kek_id: SHA-384 id of the KEK that wrapped the key. Empty for rows from
-- before this migration; the log fills it in at open (one KEK existed then).
-- erased_at, erase_sig: set by a crypto-erasure. wrapped is then empty, and
-- erase_sig is the operator's ML-DSA-65 signature over
-- (id, created_at, kek_id, erased_at), see sth::Erasure.
ALTER TABLE deks ADD COLUMN kek_id BLOB NOT NULL DEFAULT X'';
ALTER TABLE deks ADD COLUMN erased_at TEXT;
ALTER TABLE deks ADD COLUMN erase_sig BLOB;

-- KEK rotation and crypto-erasure of data keys.
-- kek_id: SHA-384 id of the KEK that wrapped the key. Empty for rows from
-- before this migration; the log fills it in at open (one KEK existed then).
-- erased_at: set when the key was crypto-erased; wrapped is then empty.
ALTER TABLE deks ADD COLUMN kek_id BLOB NOT NULL DEFAULT X'';
ALTER TABLE deks ADD COLUMN erased_at TEXT;

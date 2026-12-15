-- Operator ML-DSA-65 signature over the creation of a data key: its id, creation time
-- and a SHA-384 commitment to the key bytes (see crypto::sth::DekCreation).
-- The KEK public key is enough to wrap a key, so without it anyone with write access
-- could plant a key that the log then encrypts with. NULL for keys from before.
ALTER TABLE deks ADD COLUMN create_sig BLOB;

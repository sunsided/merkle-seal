//! Data encryption keys (DEK): AES-256-GCM keys that encrypt record payloads.
//!
//! One DEK encrypts the records of one epoch. The KEK in [`super::kek`]
//! wraps each DEK, and the `deks` table stores only the wrapped form.
//!
//! ```text
//! envelope = version(1) || dek_id(u64be) || nonce(12) || ciphertext || tag(16)
//! ```
//!
//! The AEAD associated data is `version || dek_id || record_aad`. A changed
//! header or a moved envelope does not decrypt.
//!
//! Nonces are random. One key encrypts at most a rotation epoch of records,
//! far below the 2^32 message limit for random 96-bit nonces.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

use super::Keys;
use super::PublicKeys;
use super::kek;
use crate::{Error, Result};

/// Format version of a record envelope.
pub const VERSION: u8 = 2;

/// Length of a DEK in bytes.
const KEY_LEN: usize = 32;

/// Length of the envelope header: version and DEK id.
const HEADER_LEN: usize = 1 + 8;

/// Length of the AES-GCM tag in bytes.
const TAG_LEN: usize = 16;

/// Domain separation label for the commitment to a DEK.
const COMMITMENT_LABEL: &[u8] = b"merkle-seal dek commitment v1";

/// Domain separation label for the KEK wrap of a DEK.
const WRAP_LABEL: &[u8] = b"merkle-seal dek v1";

/// An unwrapped data key with its id.
pub struct Dek {
    /// Id of the key. It is also the primary key in the `deks` table.
    id: u64,
    /// The AES-256-GCM key.
    key: LessSafeKey,
    /// SHA-384 commitment to the key bytes, see [`Dek::commitment`].
    commitment: [u8; 48],
}

impl Dek {
    /// Generates a fresh DEK with id `id` and returns it with its KEK-wrapped form.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] when the random source or the wrap fails,
    /// and [`Error::Key`] when the KEK public key is invalid.
    pub fn generate(id: u64, kek: &PublicKeys) -> Result<(Self, Vec<u8>)> {
        let mut raw = [0u8; KEY_LEN];
        aws_lc_rs::rand::fill(&mut raw)?;

        let wrapped = kek::wrap(kek, &wrap_aad(id), &raw)?;
        let dek = Self::from_raw(id, &raw)?;

        Ok((dek, wrapped))
    }

    /// Unwraps the stored DEK `id` with the KEK.
    ///
    /// The wrap is bound to `id`, so a wrapped key copied to another id
    /// does not unwrap.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] when the wrap does not authenticate, and
    /// [`Error::Format`] when it is malformed.
    pub fn unwrap(id: u64, keys: &Keys, wrapped: &[u8]) -> Result<Self> {
        let raw = kek::unwrap(keys, &wrap_aad(id), wrapped)?;

        Self::from_raw(id, &raw)
    }

    /// Re-wraps the stored DEK `id`: unwraps it with the `old` KEK and wraps it for `new`.
    ///
    /// The data key itself does not change, so no record changes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] when the old wrap does not authenticate,
    /// and [`Error::Key`] when the new KEK public key is invalid.
    pub fn rewrap(id: u64, old: &Keys, new: &PublicKeys, wrapped: &[u8]) -> Result<Vec<u8>> {
        let raw = kek::unwrap(old, &wrap_aad(id), wrapped)?;

        kek::wrap(new, &wrap_aad(id), &raw)
    }

    /// Returns the id of the key.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Returns the SHA-384 commitment to the id and the key bytes.
    ///
    /// The operator signs it when the key is created. It does not change
    /// when the KEK re-wraps the key, and it does not reveal the key.
    #[must_use]
    pub fn commitment(&self) -> &[u8; 48] {
        &self.commitment
    }

    /// Encrypts `plaintext` for the record that `aad` describes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] when the random source or the AEAD fails.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce)?;

        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plaintext.len() + TAG_LEN);
        out.push(VERSION);
        out.extend_from_slice(&self.id.to_be_bytes());

        let mut body = plaintext.to_vec();
        self.key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from([out.as_slice(), aad].concat()),
            &mut body,
        )?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);

        Ok(out)
    }

    /// Decrypts a record envelope.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the envelope is malformed or names
    /// another key, and [`Error::Crypto`] when authentication fails.
    pub fn decrypt(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
        if key_id(envelope)? != self.id {
            return Err(Error::Format("envelope names another DEK".into()));
        }

        let (header, rest) = envelope.split_at(HEADER_LEN);
        let (nonce, body) = rest.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce)?;

        let mut body = body.to_vec();
        let plaintext_len = self
            .key
            .open_in_place(nonce, Aad::from([header, aad].concat()), &mut body)
            .map_err(|_| Error::Crypto("envelope authentication failed"))?
            .len();
        body.truncate(plaintext_len);

        Ok(body)
    }

    /// Builds a key from raw bytes.
    fn from_raw(id: u64, raw: &[u8]) -> Result<Self> {
        let key = UnboundKey::new(&AES_256_GCM, raw).map_err(|_| Error::Crypto("DEK length"))?;
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA384);
        ctx.update(COMMITMENT_LABEL);
        ctx.update(&id.to_be_bytes());
        ctx.update(raw);
        let commitment = ctx
            .finish()
            .as_ref()
            .try_into()
            .expect("SHA-384 digest is 48 bytes");

        Ok(Self {
            id,
            key: LessSafeKey::new(key),
            commitment,
        })
    }
}

/// Returns the DEK id that a record envelope names.
///
/// # Errors
///
/// Returns [`Error::Format`] when the envelope is too short or has an
/// unknown version.
pub fn key_id(envelope: &[u8]) -> Result<u64> {
    if envelope.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::Format("envelope too short".into()));
    }

    let (version, id) = envelope.split_at(1);

    if version != [VERSION] {
        return Err(Error::Format(format!(
            "unsupported envelope version {}",
            version.first().copied().unwrap_or_default()
        )));
    }

    let id: [u8; 8] = id
        .get(..8)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Format("envelope too short".into()))?;

    Ok(u64::from_be_bytes(id))
}

/// Returns the associated data that binds a wrapped DEK to its id.
fn wrap_aad(id: u64) -> Vec<u8> {
    [WRAP_LABEL, &id.to_be_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::{Dek, HEADER_LEN, key_id};
    use crate::crypto::Keys;

    #[test]
    fn round_trip_and_header() {
        let keys = Keys::generate().expect("keys");
        let (dek, wrapped) = Dek::generate(7, keys.public()).expect("generate");
        let envelope = dek.encrypt(b"aad", b"hello").expect("encrypt");

        assert_eq!(key_id(&envelope).expect("id"), 7);
        assert_eq!(envelope.len(), HEADER_LEN + 12 + 5 + 16);

        let again = Dek::unwrap(7, &keys, &wrapped).expect("unwrap");
        assert_eq!(again.decrypt(b"aad", &envelope).expect("decrypt"), b"hello");
    }

    #[test]
    fn rewrapped_key_opens_only_with_the_new_kek() {
        let old = Keys::generate().expect("keys");
        let new = old.with_new_kek().expect("rotate");
        let (dek, wrapped) = Dek::generate(1, old.public()).expect("generate");
        let envelope = dek.encrypt(b"aad", b"hello").expect("encrypt");

        let rewrapped = Dek::rewrap(1, &old, new.public(), &wrapped).expect("rewrap");

        assert!(Dek::unwrap(1, &old, &rewrapped).is_err());
        let again = Dek::unwrap(1, &new, &rewrapped).expect("unwrap");
        assert_eq!(again.decrypt(b"aad", &envelope).expect("decrypt"), b"hello");
    }

    #[test]
    fn wrapped_key_under_other_id_fails() {
        let keys = Keys::generate().expect("keys");
        let (_, wrapped) = Dek::generate(1, keys.public()).expect("generate");

        assert!(Dek::unwrap(2, &keys, &wrapped).is_err());
    }

    #[test]
    fn changed_aad_or_header_fails() {
        let keys = Keys::generate().expect("keys");
        let (dek, _) = Dek::generate(1, keys.public()).expect("generate");
        let envelope = dek.encrypt(b"record 1", b"hello").expect("encrypt");

        assert!(dek.decrypt(b"record 2", &envelope).is_err());

        for position in [0, 8, HEADER_LEN, envelope.len() - 1] {
            let mut tampered = envelope.clone();
            tampered[position] ^= 0x01;
            assert!(
                dek.decrypt(b"record 1", &tampered).is_err(),
                "byte {position}"
            );
        }
    }
}

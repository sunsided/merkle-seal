//! Hybrid post-quantum envelope encryption for record payloads.
//!
//! Each envelope uses a fresh ML-KEM-768 encapsulation and a fresh ephemeral
//! X25519 key. HKDF-SHA384 combines both shared secrets, so the key stays
//! secret while at least one of the two schemes is unbroken. AES-256-GCM
//! encrypts the payload.
//!
//! ```text
//! envelope = version(1) || kem_ct(1088) || epk(32) || nonce(12) || ciphertext || tag(16)
//! ```
//!
//! shortcut: one KEM operation per record costs about 1.2 KB of space per
//! record. Change to a per-epoch data key when the record volume grows.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::kem::{Ciphertext, EncapsulationKey, ML_KEM_768};

use super::keys::{Keys, PublicKeys};
use crate::{Error, Result};

/// Format version of the envelope.
const VERSION: u8 = 1;

/// Length of an ML-KEM-768 ciphertext in bytes.
const KEM_CT_LEN: usize = 1088;

/// Length of an X25519 public key in bytes.
const EPK_LEN: usize = 32;

/// Length of the AES-GCM tag in bytes.
const TAG_LEN: usize = 16;

/// Length of the envelope header before the ciphertext.
const HEADER_LEN: usize = 1 + KEM_CT_LEN + EPK_LEN + NONCE_LEN;

/// Domain separation label for the key derivation.
const KDF_LABEL: &[u8] = b"merkle-seal envelope v1";

/// Encrypts `plaintext` to the operator public keys.
///
/// `aad` binds the envelope to its record, so an envelope that moves to a
/// different record does not decrypt.
///
/// # Errors
///
/// Returns [`Error::Key`] when a public key is invalid, and
/// [`Error::Crypto`] when an encryption step fails.
pub fn seal(recipient: &PublicKeys, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let kem_pub = EncapsulationKey::new(&ML_KEM_768, &recipient.ml_kem_768)
        .map_err(|_| Error::Key("ML-KEM-768 public key".into()))?;
    let (kem_ct, kem_ss) = kem_pub.encapsulate()?;

    let ephemeral = EphemeralPrivateKey::generate(&X25519, &aws_lc_rs::rand::SystemRandom::new())?;
    let epk = ephemeral.compute_public_key()?;
    let x_ss = agreement::agree_ephemeral(
        ephemeral,
        UnparsedPublicKey::new(&X25519, &recipient.x25519),
        Error::Crypto("X25519 agreement"),
        |ss| Ok(ss.to_vec()),
    )?;

    let key = derive_key(
        recipient,
        kem_ct.as_ref(),
        epk.as_ref(),
        kem_ss.as_ref(),
        &x_ss,
    )?;

    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce)?;

    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.push(VERSION);
    out.extend_from_slice(kem_ct.as_ref());
    out.extend_from_slice(epk.as_ref());
    out.extend_from_slice(&nonce);

    let mut body = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut body,
    )?;
    out.extend_from_slice(&body);

    Ok(out)
}

/// Decrypts an envelope with the operator private keys.
///
/// # Errors
///
/// Returns [`Error::Format`] when the envelope is too short or has an unknown
/// version, and [`Error::Crypto`] when authentication fails. Authentication
/// fails for a wrong key, a changed ciphertext or a changed `aad`.
pub fn open(keys: &Keys, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
    let parts = Parts::parse(envelope)?;

    let kem_ss = keys.kem().decapsulate(Ciphertext::from(parts.kem_ct))?;
    let x_ss = agreement::agree(
        keys.x25519(),
        UnparsedPublicKey::new(&X25519, parts.epk),
        Error::Crypto("X25519 agreement"),
        |ss| Ok(ss.to_vec()),
    )?;

    let key = derive_key(
        keys.public(),
        parts.kem_ct,
        parts.epk,
        kem_ss.as_ref(),
        &x_ss,
    )?;
    let nonce = Nonce::try_assume_unique_for_key(parts.nonce)?;

    let mut body = parts.body.to_vec();
    let plaintext_len = key
        .open_in_place(nonce, Aad::from(aad), &mut body)
        .map_err(|_| Error::Crypto("envelope authentication failed"))?
        .len();
    body.truncate(plaintext_len);

    Ok(body)
}

/// Derives the AES-256-GCM key from both shared secrets.
///
/// The info string binds the key to the ciphertexts and to the recipient keys.
fn derive_key(
    recipient: &PublicKeys,
    kem_ct: &[u8],
    epk: &[u8],
    kem_ss: &[u8],
    x_ss: &[u8],
) -> Result<LessSafeKey> {
    let ikm = [kem_ss, x_ss].concat();
    let prk = Salt::new(HKDF_SHA384, &[]).extract(&ikm);
    let info = [
        KDF_LABEL,
        kem_ct,
        epk,
        recipient.ml_kem_768.as_slice(),
        recipient.x25519.as_slice(),
    ];
    let okm = prk.expand(&info, &AES_256_GCM)?;

    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

/// Borrowed fields of a parsed envelope.
struct Parts<'a> {
    /// ML-KEM-768 ciphertext.
    kem_ct: &'a [u8],
    /// Ephemeral X25519 public key of the sender.
    epk: &'a [u8],
    /// AES-GCM nonce.
    nonce: &'a [u8],
    /// AES-GCM ciphertext followed by the tag.
    body: &'a [u8],
}

impl<'a> Parts<'a> {
    /// Splits an envelope into its fields and checks the length and version.
    fn parse(envelope: &'a [u8]) -> Result<Self> {
        if envelope.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::Format("envelope too short".into()));
        }

        let (version, rest) = envelope.split_at(1);

        if version != [VERSION] {
            return Err(Error::Format("unknown envelope version".into()));
        }

        let (kem_ct, rest) = rest.split_at(KEM_CT_LEN);
        let (epk, rest) = rest.split_at(EPK_LEN);
        let (nonce, body) = rest.split_at(NONCE_LEN);

        Ok(Self {
            kem_ct,
            epk,
            nonce,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{HEADER_LEN, open, seal};
    use crate::crypto::Keys;

    #[test]
    fn round_trip() {
        let keys = Keys::generate().expect("keys");
        let envelope = seal(keys.public(), b"aad", b"hello").expect("seal");

        assert_eq!(open(&keys, b"aad", &envelope).expect("open"), b"hello");
    }

    #[test]
    fn wrong_key_fails() {
        let keys = Keys::generate().expect("keys");
        let other = Keys::generate().expect("keys");
        let envelope = seal(keys.public(), b"aad", b"hello").expect("seal");

        assert!(open(&other, b"aad", &envelope).is_err());
    }

    #[test]
    fn changed_aad_fails() {
        let keys = Keys::generate().expect("keys");
        let envelope = seal(keys.public(), b"record 1", b"hello").expect("seal");

        assert!(open(&keys, b"record 2", &envelope).is_err());
    }

    #[test]
    fn flipped_bit_fails_in_every_region() {
        let keys = Keys::generate().expect("keys");
        let envelope = seal(keys.public(), b"aad", b"hello").expect("seal");

        for position in [
            1,
            HEADER_LEN - 13,
            HEADER_LEN - 1,
            HEADER_LEN,
            envelope.len() - 1,
        ] {
            let mut tampered = envelope.clone();
            tampered[position] ^= 0x01;
            assert!(open(&keys, b"aad", &tampered).is_err(), "byte {position}");
        }
    }

    #[test]
    fn truncated_envelope_fails() {
        let keys = Keys::generate().expect("keys");

        assert!(open(&keys, b"aad", &[1u8; 20]).is_err());
    }
}

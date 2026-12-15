//! Signed tree heads: the operator signs `(tree size, root, time)` with ML-DSA-65.
//!
//! External timestamps prove when a root existed. The signed tree head proves
//! who committed to the root. ML-DSA-65 (FIPS 204) is a post-quantum scheme.
//!
//! The same key signs crypto-erasure statements, so only the operator can
//! mark a data key as erased on purpose.

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Signer as _, Verifier as _, VerifyingKey};

use super::keys::Keys;
use crate::tree::Hash;

/// Domain separation label of the signed message.
const LABEL: &[u8] = b"merkle-seal sth v1";

/// Builds the exact message that the operator signs.
#[must_use]
pub fn message(tree_size: u64, root: &Hash, created_at: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(LABEL.len() + 8 + root.len() + 4 + created_at.len());
    msg.extend_from_slice(LABEL);
    msg.extend_from_slice(&tree_size.to_be_bytes());
    msg.extend_from_slice(root);
    crate::framing::put_bytes(&mut msg, created_at.as_bytes());

    msg
}

/// Signs a tree head and returns the encoded signature (3309 bytes).
#[must_use]
pub fn sign(keys: &Keys, tree_size: u64, root: &Hash, created_at: &str) -> Vec<u8> {
    let signature: Signature<MlDsa65> = keys.signing().sign(&message(tree_size, root, created_at));

    signature.encode().to_vec()
}

/// Verifies a tree head signature with the operator key in `keys`.
#[must_use]
pub fn verify(
    keys: &Keys,
    tree_size: u64,
    root: &Hash,
    created_at: &str,
    signature: &[u8],
) -> bool {
    verify_with(&keys.verifying(), tree_size, root, created_at, signature)
}

/// Verifies a tree head signature with an encoded ML-DSA-65 public key.
///
/// Third-party verifiers use this function with the published key.
#[must_use]
pub fn verify_with_public(
    public_key: &[u8],
    tree_size: u64,
    root: &Hash,
    created_at: &str,
    signature: &[u8],
) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };

    verify_with(
        &VerifyingKey::decode(&encoded),
        tree_size,
        root,
        created_at,
        signature,
    )
}

/// Domain separation label of a key creation statement.
const DEK_CREATION_LABEL: &[u8] = b"merkle-seal dek created v1";

/// A key creation statement: the operator made this data key.
///
/// The KEK public key is enough to wrap a key, so only this signature
/// shows that an instance of the log made it. The commitment binds the key
/// bytes, so the statement stays valid when the KEK re-wraps the key.
#[derive(Debug, Clone, Copy)]
pub struct DekCreation<'a> {
    /// Id of the data key.
    pub dek_id: u64,
    /// Creation time of the data key, from its `deks` row.
    pub created_at: &'a str,
    /// See [`super::dek::Dek::commitment`].
    pub commitment: &'a [u8; 48],
}

impl DekCreation<'_> {
    /// Builds the exact message that the operator signs.
    fn message(&self) -> Vec<u8> {
        let mut msg = DEK_CREATION_LABEL.to_vec();
        msg.extend_from_slice(&self.dek_id.to_be_bytes());
        crate::framing::put_bytes(&mut msg, self.created_at.as_bytes());
        msg.extend_from_slice(self.commitment);

        msg
    }
}

/// Signs a key creation statement with the operator ML-DSA-65 key.
#[must_use]
pub fn sign_dek_creation(keys: &Keys, creation: &DekCreation<'_>) -> Vec<u8> {
    let signature: Signature<MlDsa65> = keys.signing().sign(&creation.message());

    signature.encode().to_vec()
}

/// Verifies a key creation statement with the operator key in `keys`.
#[must_use]
pub fn verify_dek_creation(keys: &Keys, creation: &DekCreation<'_>, signature: &[u8]) -> bool {
    Signature::<MlDsa65>::try_from(signature).is_ok_and(|signature| {
        keys.verifying()
            .verify(&creation.message(), &signature)
            .is_ok()
    })
}

/// Domain separation label of an erasure statement.
const ERASURE_LABEL: &[u8] = b"merkle-seal dek erased v2";

/// A crypto-erasure statement: which data key was erased, and when.
///
/// The statement names the key by its id, its creation time and the KEK
/// that wrapped it. A signature from one log, or for another key with the
/// same id, does not verify for this key.
#[derive(Debug, Clone, Copy)]
pub struct Erasure<'a> {
    /// Id of the erased data key.
    pub dek_id: u64,
    /// Creation time of the data key, from its `deks` row.
    pub dek_created_at: &'a str,
    /// Id of the KEK that wrapped the key, see [`super::PublicKeys::kek_id`].
    pub kek_id: &'a [u8],
    /// Time of the erasure.
    pub erased_at: &'a str,
}

impl Erasure<'_> {
    /// Builds the exact message that the operator signs.
    fn message(&self) -> Vec<u8> {
        let mut msg = ERASURE_LABEL.to_vec();
        msg.extend_from_slice(&self.dek_id.to_be_bytes());
        crate::framing::put_bytes(&mut msg, self.dek_created_at.as_bytes());
        crate::framing::put_bytes(&mut msg, self.kek_id);
        crate::framing::put_bytes(&mut msg, self.erased_at.as_bytes());

        msg
    }
}

/// Signs an erasure statement with the operator ML-DSA-65 key.
#[must_use]
pub fn sign_erasure(keys: &Keys, erasure: &Erasure<'_>) -> Vec<u8> {
    let signature: Signature<MlDsa65> = keys.signing().sign(&erasure.message());

    signature.encode().to_vec()
}

/// Verifies an erasure statement with the operator key in `keys`.
#[must_use]
pub fn verify_erasure(keys: &Keys, erasure: &Erasure<'_>, signature: &[u8]) -> bool {
    Signature::<MlDsa65>::try_from(signature).is_ok_and(|signature| {
        keys.verifying()
            .verify(&erasure.message(), &signature)
            .is_ok()
    })
}

/// Verifies a tree head signature with a decoded key.
fn verify_with(
    key: &VerifyingKey<MlDsa65>,
    tree_size: u64,
    root: &Hash,
    created_at: &str,
    signature: &[u8],
) -> bool {
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };

    key.verify(&message(tree_size, root, created_at), &signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::{sign, verify, verify_with_public};
    use crate::crypto::Keys;

    #[test]
    fn signature_verifies_and_binds_every_field() {
        let keys = Keys::generate().expect("keys");
        let root = [7u8; 48];
        let sig = sign(&keys, 10, &root, "2026-01-01T00:00:00.000Z");

        assert!(verify(&keys, 10, &root, "2026-01-01T00:00:00.000Z", &sig));
        assert!(verify_with_public(
            &keys.public().ml_dsa_65,
            10,
            &root,
            "2026-01-01T00:00:00.000Z",
            &sig
        ));
        assert!(!verify(&keys, 11, &root, "2026-01-01T00:00:00.000Z", &sig));
        assert!(!verify(
            &keys,
            10,
            &[8u8; 48],
            "2026-01-01T00:00:00.000Z",
            &sig
        ));
        assert!(!verify(&keys, 10, &root, "2026-01-01T00:00:00.001Z", &sig));
        assert!(!verify(
            &keys,
            10,
            &root,
            "2026-01-01T00:00:00.000Z",
            &sig[1..]
        ));
    }

    #[test]
    fn erasure_signature_binds_the_key_context() {
        let keys = Keys::generate().expect("keys");
        let erasure = super::Erasure {
            dek_id: 3,
            dek_created_at: "2026-01-01T00:00:00.000Z",
            kek_id: b"kek a",
            erased_at: "2026-02-01T00:00:00.000Z",
        };
        let sig = super::sign_erasure(&keys, &erasure);

        assert!(super::verify_erasure(&keys, &erasure, &sig));
        for other in [
            super::Erasure {
                dek_id: 4,
                ..erasure
            },
            super::Erasure {
                dek_created_at: "2026-01-01T00:00:00.001Z",
                ..erasure
            },
            super::Erasure {
                kek_id: b"kek b",
                ..erasure
            },
        ] {
            assert!(!super::verify_erasure(&keys, &other, &sig));
        }
    }
}

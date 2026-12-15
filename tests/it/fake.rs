//! An offline sealer that "timestamps" by storing `SHA-384(root.bin)`.

use merkle_seal::seal::{Attestation, BoxFuture, Revocation, Sealer, Status, root_sha384};
use merkle_seal::tree::Hash;
use merkle_seal::{Error, Result};

/// Fake sealer. Its proof is the SHA-384 imprint of the root.
pub struct FakeSealer;

impl Sealer for FakeSealer {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn file_name(&self) -> &'static str {
        "root.fake"
    }

    fn seal<'a>(&'a self, root: &'a Hash) -> BoxFuture<'a, Result<Attestation>> {
        Box::pin(async move {
            Ok(Attestation {
                status: Status::Complete,
                proof: root_sha384(root).to_vec(),
                attested_time: Some("2026-12-15T00:00:00Z".into()),
                detail: None,
            })
        })
    }

    fn check_binding(&self, root: &Hash, proof: &[u8]) -> Result<Revocation> {
        if proof == root_sha384(root) {
            Ok(Revocation::NotApplicable)
        } else {
            Err(Error::Format("fake proof mismatch".into()))
        }
    }
}

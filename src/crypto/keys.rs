//! Operator key material: an ML-DSA-65 signing key and a hybrid
//! ML-KEM-768 + X25519 decryption key.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use aws_lc_rs::agreement::{self, X25519};
use aws_lc_rs::digest;
use aws_lc_rs::encoding::{AsBigEndian as _, Curve25519SeedBin};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ml_dsa::{KeyExport as _, Keypair as _, MlDsa65, Seed, SigningKey, VerifyingKey};
use serde::Serialize;

use crate::{Error, Result};

/// File name of the ML-DSA-65 seed (32 bytes).
const ML_DSA_SEED_FILE: &str = "ml-dsa-65.seed";

/// File name of the ML-KEM-768 decapsulation key (2400 bytes).
const ML_KEM_KEY_FILE: &str = "ml-kem-768.key";

/// File name of the ML-KEM-768 encapsulation key (1184 bytes).
const ML_KEM_PUB_FILE: &str = "ml-kem-768.pub";

/// File name of the X25519 private key (32 bytes).
const X25519_KEY_FILE: &str = "x25519.key";

/// File name of the ML-DSA-65 verifying key, for verifiers.
const ML_DSA_PUB_FILE: &str = "ml-dsa-65.pub";

/// File name of the X25519 public key, for senders.
const X25519_PUB_FILE: &str = "x25519.pub";

/// Public keys of the operator. Share these with verifiers and writers.
#[derive(Debug, Clone, Serialize)]
pub struct PublicKeys {
    /// ML-DSA-65 verifying key (FIPS 204 encoding, 1952 bytes).
    #[serde(with = "hex_bytes")]
    pub ml_dsa_65: Vec<u8>,
    /// ML-KEM-768 encapsulation key (FIPS 203 encoding, 1184 bytes).
    #[serde(with = "hex_bytes")]
    pub ml_kem_768: Vec<u8>,
    /// X25519 public key (32 bytes).
    #[serde(with = "hex_bytes")]
    pub x25519: Vec<u8>,
}

impl PublicKeys {
    /// Returns the id of the KEK: SHA-384 over a label and both KEK public keys.
    ///
    /// The `deks` table stores this id next to each wrapped data key, so the
    /// log can tell which KEK wrapped which key.
    #[must_use]
    pub fn kek_id(&self) -> Vec<u8> {
        let mut ctx = digest::Context::new(&digest::SHA384);
        ctx.update(b"merkle-seal kek id v1");
        ctx.update(&self.ml_kem_768);
        ctx.update(&self.x25519);

        ctx.finish().as_ref().to_vec()
    }
}

/// Serializes byte vectors as lowercase hex strings.
mod hex_bytes {
    /// Writes `bytes` as a hex string.
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }
}

/// Private and public key material of one log operator.
///
/// The type does not implement `Debug`, so private keys do not go into logs.
pub struct Keys {
    /// ML-DSA-65 key that signs tree heads.
    signing: SigningKey<MlDsa65>,
    /// ML-KEM-768 key that decrypts record envelopes.
    kem: DecapsulationKey,
    /// X25519 key that decrypts record envelopes together with `kem`.
    x25519: agreement::PrivateKey,
    /// Public half of all keys.
    public: PublicKeys,
}

impl Keys {
    /// Generates a new set of keys in memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] when the random generator or key generation fails.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed)?;

        let kem = DecapsulationKey::generate(&ML_KEM_768)?;
        let kem_pub = kem.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        let x25519 = agreement::PrivateKey::generate(&X25519)?;

        Self::assemble(&seed, kem, &kem_pub, x25519)
    }

    /// Loads the keys from `dir`, or generates and saves them when `dir` has no keys.
    ///
    /// Private key files get mode `0600` on Unix.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when a file operation fails, [`Error::Key`] when a
    /// key file has the wrong length, and [`Error::Crypto`] when key generation fails.
    pub fn load_or_generate(dir: &Path) -> Result<Self> {
        if dir.join(ML_DSA_SEED_FILE).exists() {
            return Self::load(dir);
        }

        let keys = Self::generate()?;
        keys.save(dir)?;

        Ok(keys)
    }

    /// Loads the keys from `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when a file is missing, [`Error::Key`] when a key
    /// file has the wrong length or format.
    pub fn load(dir: &Path) -> Result<Self> {
        let seed: [u8; 32] = fs::read(dir.join(ML_DSA_SEED_FILE))?
            .try_into()
            .map_err(|_| Error::Key(ML_DSA_SEED_FILE.into()))?;

        let kem = DecapsulationKey::new(&ML_KEM_768, &fs::read(dir.join(ML_KEM_KEY_FILE))?)
            .map_err(|_| Error::Key(ML_KEM_KEY_FILE.into()))?;
        let kem_pub = fs::read(dir.join(ML_KEM_PUB_FILE))?;

        let x25519 =
            agreement::PrivateKey::from_private_key(&X25519, &fs::read(dir.join(X25519_KEY_FILE))?)
                .map_err(|_| Error::Key(X25519_KEY_FILE.into()))?;

        Self::assemble(&seed, kem, &kem_pub, x25519)
    }

    /// Builds the key set and derives the public keys.
    fn assemble(
        seed: &[u8; 32],
        kem: DecapsulationKey,
        kem_pub: &[u8],
        x25519: agreement::PrivateKey,
    ) -> Result<Self> {
        EncapsulationKey::new(&ML_KEM_768, kem_pub)
            .map_err(|_| Error::Key(ML_KEM_PUB_FILE.into()))?;

        let signing = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
        let public = PublicKeys {
            ml_dsa_65: signing.verifying_key().to_bytes().to_vec(),
            ml_kem_768: kem_pub.to_vec(),
            x25519: x25519.compute_public_key()?.as_ref().to_vec(),
        };

        Ok(Self {
            signing,
            kem,
            x25519,
            public,
        })
    }

    /// Returns a copy with the same ML-DSA signing key and a new KEK.
    ///
    /// Use it for a KEK rotation: old seals stay verifiable, because the
    /// signing key does not change.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] when key generation fails.
    pub fn with_new_kek(&self) -> Result<Self> {
        let seed: [u8; 32] = self
            .signing
            .as_seed()
            .as_slice()
            .try_into()
            .map_err(|_| Error::Key(ML_DSA_SEED_FILE.into()))?;
        let kem = DecapsulationKey::generate(&ML_KEM_768)?;
        let kem_pub = kem.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        let x25519 = agreement::PrivateKey::generate(&X25519)?;

        Self::assemble(&seed, kem, &kem_pub, x25519)
    }

    /// Writes all key files into `dir`. Creates `dir` when necessary.
    ///
    /// Private key files get mode `0600` on Unix. Existing key files are not
    /// overwritten.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when a file exists already or a write fails.
    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;

        let x25519_private: Curve25519SeedBin<'_> = self.x25519.as_be_bytes()?;

        write_private(&dir.join(ML_DSA_SEED_FILE), self.signing.as_seed())?;
        write_private(&dir.join(ML_KEM_KEY_FILE), self.kem.key_bytes()?.as_ref())?;
        write_private(&dir.join(X25519_KEY_FILE), x25519_private.as_ref())?;

        fs::write(dir.join(ML_DSA_PUB_FILE), &self.public.ml_dsa_65)?;
        fs::write(dir.join(ML_KEM_PUB_FILE), &self.public.ml_kem_768)?;
        fs::write(dir.join(X25519_PUB_FILE), &self.public.x25519)?;

        Ok(())
    }

    /// Returns the public keys.
    #[must_use]
    pub fn public(&self) -> &PublicKeys {
        &self.public
    }

    /// Returns the ML-DSA-65 signing key.
    pub(crate) fn signing(&self) -> &SigningKey<MlDsa65> {
        &self.signing
    }

    /// Returns the ML-DSA-65 verifying key.
    pub(crate) fn verifying(&self) -> VerifyingKey<MlDsa65> {
        self.signing.verifying_key()
    }

    /// Returns the ML-KEM-768 decapsulation key.
    pub(crate) fn kem(&self) -> &DecapsulationKey {
        &self.kem
    }

    /// Returns the X25519 private key.
    pub(crate) fn x25519(&self) -> &agreement::PrivateKey {
        &self.x25519
    }
}

/// Writes a private key file that only the owner can read.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    options.open(path)?.write_all(bytes)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Keys;

    #[test]
    fn saved_keys_load_back_identically() {
        let dir = tempfile::tempdir().expect("temp dir");
        let generated = Keys::load_or_generate(dir.path()).expect("generate");
        let loaded = Keys::load_or_generate(dir.path()).expect("load");

        assert_eq!(generated.public().ml_dsa_65, loaded.public().ml_dsa_65);
        assert_eq!(generated.public().ml_kem_768, loaded.public().ml_kem_768);
        assert_eq!(generated.public().x25519, loaded.public().x25519);
    }

    #[test]
    fn new_kek_keeps_the_signing_key() {
        let keys = Keys::generate().expect("keys");
        let rotated = keys.with_new_kek().expect("rotate");

        assert_eq!(keys.public().ml_dsa_65, rotated.public().ml_dsa_65);
        assert_ne!(keys.public().kek_id(), rotated.public().kek_id());
    }
}

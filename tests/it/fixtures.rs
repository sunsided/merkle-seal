//! Real proofs from freetsa.org and the OpenTimestamps calendars, captured
//! from one live seal of the weather demo.

use merkle_seal::http;
use merkle_seal::seal::Sealer as _;
use merkle_seal::seal::ots::OpenTimestamps;
use merkle_seal::seal::ots::codec::{Attestation, DetachedFile};
use merkle_seal::seal::tsa::Rfc3161;
use merkle_seal::tree::Hash;

/// The sealed 48-byte Merkle root.
const ROOT: &[u8] = include_bytes!("../fixtures/root.bin");

/// Complete `TimeStampResp` from freetsa.org.
const TSR: &[u8] = include_bytes!("../fixtures/root.tsr");

/// Pending `.ots` file from three calendars.
const OTS: &[u8] = include_bytes!("../fixtures/root.bin.ots");

/// Last bytes of the SHA-384 imprint in the fixture token, just before the serial number.
const ROOT_IMPRINT_TAIL: [u8; 4] = [0xfb, 0x05, 0xf4, 0x9a];

/// Returns the fixture root.
fn root() -> Hash {
    ROOT.try_into().expect("fixture root is 48 bytes")
}

#[test]
fn real_tsa_token_binds_to_root() {
    let tsa = Rfc3161::new(http::client().expect("client"));

    assert!(tsa.check_binding(&root(), TSR).is_ok());
    assert!(tsa.check_binding(&[0u8; 48], TSR).is_err());
}

/// Returns the fixture token with one byte flipped at the first match of `marker`, plus `offset`.
fn flipped_tsr(marker: &[u8], offset: usize) -> Vec<u8> {
    let at = TSR
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("marker is in the fixture")
        + offset;
    let mut tsr = TSR.to_vec();
    tsr[at] ^= 0x01;

    tsr
}

/// Returns the error text of a binding check against the fixture root.
fn binding_error(tsa: &Rfc3161, tsr: &[u8]) -> String {
    tsa.check_binding(&root(), tsr)
        .expect_err("check must fail")
        .to_string()
}

#[test]
fn changed_tsa_token_parts_fail_verification() {
    let tsa = Rfc3161::new(http::client().expect("client"));

    // The serial number inside TSTInfo: the signed messageDigest no longer matches.
    let serial = [0x02, 0x04];
    let tst_info = flipped_tsr(&[&ROOT_IMPRINT_TAIL[..], &serial[..]].concat(), 6);
    assert!(binding_error(&tsa, &tst_info).contains("messageDigest"));

    // The signingTime attribute: the signature over the signed attributes fails.
    let signing_time = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
    assert!(binding_error(&tsa, &flipped_tsr(&signing_time, 15)).contains("signature"));

    // The last byte of the signature value.
    let mut signature = TSR.to_vec();
    *signature.last_mut().expect("non-empty") ^= 0x01;
    assert!(binding_error(&tsa, &signature).contains("signature"));
}

#[test]
fn tsa_token_needs_the_pinned_root() {
    let tsa = Rfc3161::new(http::client().expect("client"))
        .with_trust_anchor(merkle_seal::seal::tsa::FREETSA_ROOT[..100].to_vec());
    assert!(binding_error(&tsa, TSR).contains("root"));

    let other = Rfc3161::new(http::client().expect("client"))
        .with_trust_anchor(include_bytes!("../../src/seal/tsa/freetsa-root.der").to_vec());
    assert!(other.check_binding(&root(), TSR).is_ok());
}

#[test]
fn real_ots_file_round_trips_and_binds_to_root() {
    let file = DetachedFile::parse(OTS).expect("parse");
    let ots = OpenTimestamps::new(http::client().expect("client"));

    assert_eq!(file.to_bytes().expect("serialize"), OTS);
    assert!(ots.check_binding(&root(), OTS).is_ok());
    assert!(ots.check_binding(&[0u8; 48], OTS).is_err());
}

#[test]
fn real_pending_calendars_are_trusted_for_upgrade() {
    let file = DetachedFile::parse(OTS).expect("parse");
    let uris: Vec<&str> = file
        .timestamp
        .all_attestations()
        .into_iter()
        .filter_map(|(_, a)| match a {
            Attestation::Pending(uri) => Some(uri.as_str()),
            _ => None,
        })
        .collect();

    assert_eq!(uris.len(), 3);

    for uri in uris {
        assert!(OpenTimestamps::is_trusted_calendar(uri), "{uri}");
    }
}

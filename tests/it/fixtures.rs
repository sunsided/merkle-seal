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

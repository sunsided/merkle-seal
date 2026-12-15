//! OpenTimestamps sealer: free, Bitcoin-anchored timestamps.
//!
//! The sealer stamps `root.bin` like the reference client does:
//!
//! ```text
//! digest     = SHA-256(root.bin)
//! commitment = SHA-256(digest || nonce16)    -> POST <calendar>/digest
//! ```
//!
//! The calendars answer at once with a pending attestation. A few hours
//! later the calendar commits to Bitcoin, and [`OpenTimestamps::upgrade`]
//! fetches the complete path. Verify the result with
//! `ots verify root.bin.ots` next to `root.bin`.

pub mod codec;

use codec::{Attestation as OtsAttestation, DetachedFile, Op, Timestamp};

use super::{Attestation, BoxFuture, Revocation, Sealer, Status, root_sha256};
use crate::tree::Hash;
use crate::{Error, Result};

/// Backend name.
const NAME: &str = "ots";

/// Public aggregation servers that the sealer submits to.
pub const DEFAULT_CALENDARS: &[&str] = &[
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
];

/// Host suffixes of calendars that the upgrade may contact.
///
/// Pending attestations carry a URI from the calendar response. This list
/// stops a hostile response from making the sealer call any other host.
const TRUSTED_CALENDAR_SUFFIXES: &[&str] = &[
    ".calendar.opentimestamps.org",
    ".calendar.eternitywall.com",
    ".calendar.catallaxy.com",
];

/// Largest calendar response that the sealer accepts.
const MAX_RESPONSE_LEN: usize = 64 * 1024;

/// Length of the random nonce that hides the root from the calendar.
const NONCE_LEN: usize = 16;

/// OpenTimestamps sealer.
#[derive(Debug, Clone)]
pub struct OpenTimestamps {
    /// HTTP client with PQ-hybrid TLS.
    client: reqwest::Client,
    /// Calendar base URLs to submit to.
    calendars: Vec<String>,
}

impl OpenTimestamps {
    /// Creates a sealer that submits to [`DEFAULT_CALENDARS`].
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            calendars: DEFAULT_CALENDARS.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// Submits a commitment to all calendars and merges the answers.
    async fn submit(&self, commitment: &[u8]) -> Result<Timestamp> {
        let mut merged = Timestamp::new(commitment.to_vec());
        let mut errors = Vec::new();

        for calendar in &self.calendars {
            match self.submit_one(calendar, commitment).await {
                Ok(answer) => merged.merge(answer),
                Err(e) => {
                    tracing::warn!(calendar, error = %e, "calendar submission failed");
                    errors.push(format!("{calendar}: {e}"));
                }
            }
        }

        if merged.attestations.is_empty() && merged.ops.is_empty() {
            return Err(sealer_error(format!(
                "no calendar accepted: {}",
                errors.join("; ")
            )));
        }

        Ok(merged)
    }

    /// Submits a commitment to one calendar.
    async fn submit_one(&self, calendar: &str, commitment: &[u8]) -> Result<Timestamp> {
        let response = self
            .client
            .post(format!("{calendar}/digest"))
            .header("Accept", "application/vnd.opentimestamps.v1")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(commitment.to_vec())
            .send()
            .await?
            .error_for_status()?;

        Timestamp::parse(commitment.to_vec(), &read_limited(response).await?)
    }

    /// Asks the calendar at `uri` for the complete timestamp of `msg`.
    ///
    /// Returns `Ok(None)` while the calendar has no Bitcoin commitment yet.
    async fn fetch_upgrade(&self, uri: &str, msg: &[u8]) -> Result<Option<Timestamp>> {
        let Some(host) = trusted_calendar_host(uri) else {
            return Err(sealer_error(format!("untrusted calendar URI {uri}")));
        };

        // The request URL is rebuilt from the checked host, never from the raw URI.
        let response = self
            .client
            .get(format!("https://{host}/timestamp/{}", hex::encode(msg)))
            .header("Accept", "application/vnd.opentimestamps.v1")
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let body = read_limited(response.error_for_status()?).await?;

        Ok(Some(Timestamp::parse(msg.to_vec(), &body)?))
    }

    /// Builds the `.ots` file and its status for a new seal.
    fn build(root: &Hash, nonce: &[u8], calendars: Timestamp) -> Result<Attestation> {
        let digest = root_sha256(root);
        let mut tree = Timestamp::new(digest.to_vec());
        let commitment = tree
            .push_op(Op::Append(nonce.to_vec()))?
            .push_op(Op::Sha256)?;
        commitment.merge(calendars);

        attestation_for(&DetachedFile {
            digest,
            timestamp: tree,
        })
    }

    /// Runs one upgrade pass over a parsed file.
    async fn upgrade_file(&self, mut file: DetachedFile) -> Result<Option<Attestation>> {
        let pending: Vec<(Vec<u8>, String)> = file
            .timestamp
            .all_attestations()
            .into_iter()
            .filter_map(|(msg, a)| match a {
                OtsAttestation::Pending(uri) => Some((msg.to_vec(), uri.clone())),
                _ => None,
            })
            .collect();

        let mut changed = false;

        for (msg, uri) in pending {
            // One failing calendar must not block upgrades from the others.
            let upgrade = match self.fetch_upgrade(&uri, &msg).await {
                Ok(Some(upgrade)) => upgrade,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(calendar = uri, error = %e, "calendar upgrade failed");
                    continue;
                }
            };

            if let Some(node) = file.timestamp.find_mut(&msg) {
                node.merge(upgrade);
                changed = true;
            }
        }

        if !changed {
            return Ok(None);
        }

        Ok(Some(attestation_for(&file)?))
    }
}

impl Sealer for OpenTimestamps {
    fn name(&self) -> &'static str {
        NAME
    }

    fn file_name(&self) -> &'static str {
        "root.bin.ots"
    }

    fn seal<'a>(&'a self, root: &'a Hash) -> BoxFuture<'a, Result<Attestation>> {
        Box::pin(async move {
            let mut nonce = [0u8; NONCE_LEN];
            aws_lc_rs::rand::fill(&mut nonce)?;

            let digest = root_sha256(root);
            let commitment = Op::Sha256.apply(&[digest.as_slice(), &nonce].concat())?;
            let calendars = self.submit(&commitment).await?;

            Self::build(root, &nonce, calendars)
        })
    }

    fn upgrade<'a>(&'a self, proof: &'a [u8]) -> BoxFuture<'a, Result<Option<Attestation>>> {
        Box::pin(async move { self.upgrade_file(DetachedFile::parse(proof)?).await })
    }

    fn check_binding(&self, root: &Hash, proof: &[u8]) -> Result<Revocation> {
        let file = DetachedFile::parse(proof)?;

        if file.digest != root_sha256(root) {
            return Err(Error::Format(
                "OTS file digest does not match the root".into(),
            ));
        }

        Ok(Revocation::NotApplicable)
    }
}

/// Serializes the file and derives its status from the attestations.
fn attestation_for(file: &DetachedFile) -> Result<Attestation> {
    let block = file
        .timestamp
        .all_attestations()
        .into_iter()
        .filter_map(|(_, a)| match a {
            OtsAttestation::Bitcoin(height) => Some(*height),
            _ => None,
        })
        .min();

    let (status, detail) = match block {
        Some(height) => (Status::Complete, format!("Bitcoin block {height}")),
        None => (
            Status::Pending,
            "waiting for Bitcoin confirmation".to_owned(),
        ),
    };

    Ok(Attestation {
        status,
        proof: file.to_bytes()?,
        attested_time: None,
        detail: Some(detail),
    })
}

impl OpenTimestamps {
    /// Returns true when the upgrade may contact the calendar at `uri`.
    #[must_use]
    pub fn is_trusted_calendar(uri: &str) -> bool {
        is_trusted_calendar(uri)
    }
}

/// Returns true when `uri` is HTTPS and on a trusted calendar host.
fn is_trusted_calendar(uri: &str) -> bool {
    trusted_calendar_host(uri).is_some()
}

/// Parses `uri` and returns its host when the calendar is trusted.
///
/// The URI must use HTTPS, have no user, password, port, query or
/// fragment, have an empty path, and have a host on the allow list.
fn trusted_calendar_host(uri: &str) -> Option<String> {
    let url = reqwest::Url::parse(uri).ok()?;
    let plain = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && matches!(url.path(), "" | "/");
    let host = url.host_str()?.to_ascii_lowercase();

    (plain
        && TRUSTED_CALENDAR_SUFFIXES
            .iter()
            .any(|suffix| host.ends_with(suffix)))
    .then_some(host)
}

/// Reads a calendar response body of at most [`MAX_RESPONSE_LEN`] bytes.
async fn read_limited(response: reqwest::Response) -> Result<Vec<u8>> {
    crate::http::read_limited(response, MAX_RESPONSE_LEN).await
}

/// Builds a sealer error for this backend.
fn sealer_error(message: String) -> Error {
    Error::Sealer {
        backend: NAME,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        OpenTimestamps, Sealer as _, codec::Attestation as OtsAttestation, is_trusted_calendar,
    };
    use crate::seal::Status;
    use crate::seal::ots::codec::Timestamp;

    #[test]
    fn calendar_allow_list() {
        assert!(is_trusted_calendar(
            "https://alice.btc.calendar.opentimestamps.org"
        ));
        assert!(is_trusted_calendar(
            "https://finney.calendar.eternitywall.com"
        ));
        assert!(!is_trusted_calendar(
            "http://alice.btc.calendar.opentimestamps.org"
        ));
        assert!(!is_trusted_calendar(
            "https://evil.example/x.calendar.opentimestamps.org"
        ));
        assert!(!is_trusted_calendar(
            "https://calendar.opentimestamps.org.evil.example"
        ));
        assert!(!is_trusted_calendar(
            "https://user@alice.btc.calendar.opentimestamps.org"
        ));
        assert!(!is_trusted_calendar(
            "https://alice.btc.calendar.opentimestamps.org:8443"
        ));
        assert!(!is_trusted_calendar(
            "https://alice.btc.calendar.opentimestamps.org/x"
        ));
        assert!(!is_trusted_calendar(
            "https://evil.example\\@alice.btc.calendar.opentimestamps.org"
        ));
    }

    #[test]
    fn built_file_binds_to_root_and_is_pending() {
        let root = [5u8; 48];
        let mut calendar = Timestamp::new(vec![0; 32]);
        calendar.attestations.push(OtsAttestation::Pending(
            "https://alice.btc.calendar.opentimestamps.org".into(),
        ));

        let nonce = [9u8; 16];
        let digest = super::root_sha256(&root);
        calendar.msg = super::Op::Sha256
            .apply(&[digest.as_slice(), &nonce].concat())
            .expect("hash output is short");

        let attestation = OpenTimestamps::build(&root, &nonce, calendar).expect("build");
        let sealer = OpenTimestamps::new(crate::http::client().expect("client"));

        assert_eq!(attestation.status, Status::Pending);
        assert!(sealer.check_binding(&root, &attestation.proof).is_ok());
        assert!(
            sealer
                .check_binding(&[6u8; 48], &attestation.proof)
                .is_err()
        );
    }
}

//! RFC 3161 time-stamp authority sealer.
//!
//! The sealer sends the SHA-384 imprint of `root.bin` to a TSA and stores the
//! complete `TimeStampResp`. The answer is final at once.
//!
//! The library verifies each token completely: the CMS
//! signature, the signed attributes, and the certificate chain to a pinned
//! root at the token's `genTime`. By default the root is the freetsa.org
//! root CA, pinned by its SHA-256 fingerprint
//! `a6379e7c…1d18aabc`; set another with [`Rfc3161::with_trust_anchor`].
//!
//! The TSA signs with classical algorithms (ECDSA P-384, under an RSA-4096
//! root at freetsa.org). The operator ML-DSA signature on the tree head gives
//! the post-quantum protection.

mod crl;
mod der;
mod ocsp;
mod token;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::UnixTime;

use der::Reader;

use super::{Attestation, BoxFuture, Revocation, Sealer, Status, root_sha384};
use crate::tree::Hash;
use crate::{Error, Result};
use crl::Crl;
use ocsp::{Answer, Query};

/// Backend name.
const NAME: &str = "tsa";

/// Default free TSA endpoint.
pub const DEFAULT_URL: &str = "https://freetsa.org/tsr";

/// DER of `AlgorithmIdentifier { id-sha384, NULL }`.
const SHA384_ALGORITHM: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
];

/// Contents of the `id-sha384` object identifier.
const SHA384_OID: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

/// DER of the freetsa.org root CA certificate, the default trust anchor.
///
/// SHA-256 fingerprint
/// `a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc`.
pub const FREETSA_ROOT: &[u8] = include_bytes!("tsa/freetsa-root.der");

/// CRL of the freetsa.org root CA, which covers the TSA certificate.
pub const FREETSA_CRL_URL: &str = "http://www.freetsa.org/crl/root_ca.crl";

/// OCSP responder of the freetsa.org root CA.
pub const FREETSA_OCSP_URL: &str = "http://www.freetsa.org:2560";

/// Largest OCSP response that the sealer accepts.
const MAX_OCSP_LEN: usize = 64 * 1024;

/// Time after which [`Sealer::refresh`] asks the OCSP responder again about a certificate.
const OCSP_MAX_AGE: Duration = Duration::from_secs(3600);

/// Largest CRL that the sealer accepts.
const MAX_CRL_LEN: usize = 1024 * 1024;

/// Time after which [`Sealer::refresh`] loads the CRL again, so a new revocation shows within it.
const CRL_MAX_AGE: Duration = Duration::from_secs(3600);

/// Largest TSA response that the sealer accepts.
const MAX_RESPONSE_LEN: usize = 64 * 1024;

/// RFC 3161 sealer.
#[derive(Debug, Clone)]
pub struct Rfc3161 {
    /// HTTP client with PQ-hybrid TLS.
    client: reqwest::Client,
    /// TSA endpoint URL.
    url: String,
    /// DER of the root certificate that every token must chain to.
    trust_anchor: Vec<u8>,
    /// Where [`Sealer::refresh`] loads the CRL. `None` when only [`Rfc3161::with_crl`] supplies one.
    crl_url: Option<String>,
    /// Last CRL that loaded, shared by all clones, with the time it loaded.
    crl: Arc<RwLock<Option<(Crl, Instant)>>>,
    /// OCSP responder URL. `None` turns OCSP off.
    ocsp_url: Option<String>,
    /// Verified OCSP answers by TSA certificate DER, with the time they loaded.
    /// `None` marks a certificate that a check saw and that the next refresh asks about.
    ocsp: Arc<RwLock<OcspCache>>,
    /// Time of the last CRL download, also a failed one, so a blocked source costs one
    /// timeout per [`CRL_MAX_AGE`], not one per seal.
    crl_tried: Arc<Mutex<Option<Instant>>>,
    /// Time of the last OCSP query per TSA certificate DER, also a failed one.
    ocsp_tried: Arc<Mutex<HashMap<Vec<u8>, Instant>>>,
}

/// Verified OCSP answers by TSA certificate DER, with the time they loaded.
type OcspCache = HashMap<Vec<u8>, Option<(Answer, Instant)>>;

impl Rfc3161 {
    /// Creates a sealer for the TSA at [`DEFAULT_URL`].
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self::with_url(client, DEFAULT_URL)
    }

    /// Creates a sealer for the TSA at `url`, with [`FREETSA_ROOT`] as trust anchor.
    ///
    /// For another TSA, also set its root with [`Rfc3161::with_trust_anchor`].
    #[must_use]
    pub fn with_url(client: reqwest::Client, url: &str) -> Self {
        Self {
            client,
            url: url.to_owned(),
            trust_anchor: FREETSA_ROOT.to_vec(),
            crl_url: Some(FREETSA_CRL_URL.to_owned()),
            crl: Arc::default(),
            ocsp_url: Some(FREETSA_OCSP_URL.to_owned()),
            ocsp: Arc::default(),
            crl_tried: Arc::default(),
            ocsp_tried: Arc::default(),
        }
    }

    /// Sets the OCSP responder. `None` turns OCSP off.
    ///
    /// The URL is fixed here and never taken from a certificate, so token
    /// contents cannot send the sealer to other hosts.
    #[must_use]
    pub fn with_ocsp_url(mut self, url: Option<&str>) -> Self {
        self.ocsp_url = url.map(str::to_owned);
        self
    }

    /// Asks the responder about every TSA certificate that is new or whose answer is old.
    ///
    /// A failure only logs a warning; the status of that certificate stays as it was.
    async fn refresh_ocsp(&self) {
        if self.ocsp_url.is_none() {
            return;
        }

        let certs: Vec<Vec<u8>> = self
            .ocsp
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let due: Vec<Vec<u8>> = {
            let mut tried = self
                .ocsp_tried
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            certs
                .into_iter()
                .filter(|cert| {
                    let due = tried
                        .get(cert)
                        .is_none_or(|at| at.elapsed() >= OCSP_MAX_AGE);
                    if due {
                        tried.insert(cert.clone(), Instant::now());
                    }
                    due
                })
                .collect()
        };

        for cert in due {
            if let Err(e) = self.query_ocsp(&cert).await {
                tracing::warn!(error = %e, "TSA OCSP query failed; the cached status stays");
            }
        }
    }

    /// Asks the responder about one TSA certificate and caches the verified answer.
    async fn query_ocsp(&self, tsa_cert: &[u8]) -> Result<()> {
        let Some(url) = &self.ocsp_url else {
            return Ok(());
        };
        let mut nonce = [0u8; 16];
        aws_lc_rs::rand::fill(&mut nonce)?;
        let query = Query::new(tsa_cert, &self.trust_anchor, nonce)?;
        let response = self
            .client
            .post(url)
            .header("Content-Type", "application/ocsp-request")
            .body(query.request.clone())
            .send()
            .await?
            .error_for_status()?;
        let body = crate::http::read_limited(response, MAX_OCSP_LEN).await?;
        let answer = query.verify(
            &body,
            &self.trust_anchor,
            self.cached_crl().as_ref(),
            UnixTime::now(),
        )?;
        let mut cache = self.ocsp.write().unwrap_or_else(PoisonError::into_inner);
        let entry = cache.entry(tsa_cert.to_vec()).or_default();

        // A revocation sticks: a later "good" must not clear it.
        if entry.as_ref().is_some_and(|(old, _)| old.is_revoked()) && !answer.is_revoked() {
            return Err(Error::Format(
                "TSA OCSP check: a revoked certificate shows as good; keeping the revocation"
                    .into(),
            ));
        }

        *entry = Some((answer, Instant::now()));

        Ok(())
    }

    /// Returns a copy of the cached CRL.
    fn cached_crl(&self) -> Option<Crl> {
        self.crl
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(crl, _)| crl.clone())
    }

    /// Sets where [`Sealer::refresh`] loads the CRL. `None` turns loading off.
    #[must_use]
    pub fn with_crl_url(mut self, url: Option<&str>) -> Self {
        self.crl_url = url.map(str::to_owned);
        self
    }

    /// Loads a CRL (PEM or DER) now, for example for an audit without network.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the bytes are not a CRL.
    pub fn with_crl(self, crl: &[u8]) -> Result<Self> {
        self.store_crl(Crl::parse(crl)?)?;
        Ok(self)
    }

    /// Caches a CRL that the trust anchor signed and that is not older than the cached one.
    ///
    /// The CRL comes over plain HTTP. Without these checks, someone on the
    /// path could replace a good CRL with garbage (status unknown), or with an
    /// older one that is still current and hides a revocation.
    ///
    /// shortcut: only CRLs signed by the trust anchor itself are accepted. A TSA
    /// under an intermediate CA gets status unknown; add the intermediate when needed.
    fn store_crl(&self, crl: Crl) -> Result<()> {
        crl.check_signed_by(&self.trust_anchor)?;

        let mut cached = self.crl.write().unwrap_or_else(PoisonError::into_inner);

        if let Some((old, _)) = cached.as_ref()
            && crl.is_older_than(old)
        {
            return Err(Error::Format(
                "TSA revocation check: the new CRL is older than the cached one".into(),
            ));
        }

        *cached = Some((crl, Instant::now()));

        Ok(())
    }

    /// Returns true when no download was tried for [`CRL_MAX_AGE`], and records this attempt.
    fn crl_is_due(&self) -> bool {
        let mut tried = self
            .crl_tried
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let due = tried.is_none_or(|at| at.elapsed() >= CRL_MAX_AGE);

        if due {
            *tried = Some(Instant::now());
        }

        due
    }

    /// Downloads the CRL from `crl_url` and caches it. Does nothing without a URL.
    async fn load_crl(&self) -> Result<()> {
        let Some(url) = &self.crl_url else {
            return Ok(());
        };
        let response = self.client.get(url).send().await?.error_for_status()?;
        let crl = Crl::parse(&crate::http::read_limited(response, MAX_CRL_LEN).await?)?;

        // The lock is taken only after the download, never across an await.
        self.store_crl(crl)
    }

    /// Sets the DER root certificate that every token must chain to.
    #[must_use]
    pub fn with_trust_anchor(mut self, root_der: Vec<u8>) -> Self {
        self.trust_anchor = root_der;
        self
    }

    /// Checks a complete response: the token signature, its chain, and the imprint.
    ///
    /// Returns the token and the revocation status of its TSA certificate.
    fn verify(&self, response: &[u8], imprint: &[u8; 48]) -> Result<(TstInfo, Revocation)> {
        let info = TstInfo::parse_response(response)?;

        if info.hash_oid != SHA384_OID || info.hashed_message != imprint {
            return Err(Error::Format("TSA imprint does not match the root".into()));
        }

        let now = UnixTime::now();
        let checked = token::verify(
            signed_data(response)?,
            &self.trust_anchor,
            &info.gen_time,
            self.cached_crl().as_ref(),
            now,
        )?;
        let ocsp = if self.ocsp_url.is_some() {
            let mut cache = self.ocsp.write().unwrap_or_else(PoisonError::into_inner);
            let answer = cache.entry(checked.tsa_cert).or_default();
            ocsp::status(answer.as_ref().map(|(a, _)| a), checked.gen_time, now)?
        } else {
            Revocation::NotApplicable
        };

        Ok((info, ocsp::combine(checked.crl, &ocsp)))
    }

    /// Sends a request and returns the raw response body.
    async fn post(&self, request: Vec<u8>) -> Result<Vec<u8>> {
        let response = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/timestamp-query")
            .body(request)
            .send()
            .await?
            .error_for_status()?;

        crate::http::read_limited(response, MAX_RESPONSE_LEN).await
    }
}

impl Sealer for Rfc3161 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn file_name(&self) -> &'static str {
        "root.tsr"
    }

    fn seal<'a>(&'a self, root: &'a Hash) -> BoxFuture<'a, Result<Attestation>> {
        Box::pin(async move {
            if self.crl_is_due()
                && let Err(e) = self.load_crl().await
            {
                tracing::warn!(error = %e, "TSA CRL did not load; revocation status unknown");
            }

            let nonce = random_nonce()?;
            let imprint = root_sha384(root);
            let response = self.post(build_request(&imprint, nonce)).await?;
            self.verify(&response, &imprint)?;
            // The check above marked a new TSA certificate; ask about it now, then check again.
            self.refresh_ocsp().await;
            let (info, revocation) = self.verify(&response, &imprint)?;

            if info.nonce.as_deref() != Some(nonce.as_slice()) {
                return Err(sealer_error("TSA answer does not match the request".into()));
            }

            Ok(Attestation {
                status: Status::Complete,
                proof: response,
                attested_time: Some(info.gen_time.clone()),
                detail: Some(format!(
                    "serial {}, {}",
                    hex::encode(&info.serial),
                    revocation_note(&revocation)
                )),
            })
        })
    }

    fn refresh(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let crl = if self.crl_is_due() {
                self.load_crl().await
            } else {
                Ok(())
            };

            self.refresh_ocsp().await;

            crl
        })
    }

    fn check_binding(&self, root: &Hash, proof: &[u8]) -> Result<Revocation> {
        self.verify(proof, &root_sha384(root))
            .map(|(_, revocation)| revocation)
    }
}

/// Returns a short note on the revocation status, for the attestation detail.
fn revocation_note(revocation: &Revocation) -> String {
    match revocation {
        Revocation::NotApplicable => "no certificate".to_owned(),
        Revocation::Good(detail) => format!("certificate good ({detail})"),
        Revocation::Unknown(why) => format!("revocation unknown ({why})"),
    }
}

/// Returns an 8-byte positive nonce with a minimal DER encoding.
fn random_nonce() -> Result<[u8; 8]> {
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce)?;
    // Clear the sign bit and set a low bit, so the first byte is 0x01..=0x7f.
    nonce[0] = (nonce[0] & 0x7f) | 0x01;

    Ok(nonce)
}

/// Builds the DER `TimeStampReq` for a SHA-384 imprint.
///
/// ```text
/// TimeStampReq ::= SEQUENCE {
///   version INTEGER (1), messageImprint MessageImprint,
///   nonce INTEGER, certReq BOOLEAN (TRUE) }
/// ```
fn build_request(imprint: &[u8; 48], nonce: [u8; 8]) -> Vec<u8> {
    let mut message_imprint = vec![0x30, 0x41];
    message_imprint.extend_from_slice(&SHA384_ALGORITHM);
    message_imprint.extend_from_slice(&[0x04, 0x30]);
    message_imprint.extend_from_slice(imprint);

    let mut body = vec![0x02, 0x01, 0x01];
    body.extend_from_slice(&message_imprint);
    body.extend_from_slice(&[0x02, 0x08]);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&[0x01, 0x01, 0xff]);

    let len = u8::try_from(body.len()).expect("request body is 83 bytes");
    let mut out = vec![0x30, len];
    out.extend_from_slice(&body);

    out
}

/// The fields of a `TSTInfo` that the sealer checks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TstInfo {
    /// Contents of the hash algorithm OID of the message imprint.
    hash_oid: Vec<u8>,
    /// Hashed message of the imprint.
    hashed_message: Vec<u8>,
    /// Serial number of the token.
    serial: Vec<u8>,
    /// Generation time as RFC 3339 UTC.
    gen_time: String,
    /// Nonce of the request, when the TSA echoes it.
    nonce: Option<Vec<u8>>,
}

impl TstInfo {
    /// Extracts the `TSTInfo` from a complete `TimeStampResp`.
    ///
    /// ```text
    /// TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo }
    /// ContentInfo   ::= SEQUENCE { contentType OID, [0] SignedData }
    /// SignedData    ::= SEQUENCE { version, digestAlgorithms SET,
    ///                              encapContentInfo SEQUENCE { OID, [0] OCTET STRING }, ... }
    /// ```
    fn parse_response(response: &[u8]) -> Result<Self> {
        let mut signed_data = signed_data(response)?;
        signed_data.expect(der::INTEGER)?;
        signed_data.expect(der::SET)?;

        let mut encap = signed_data.nested(der::SEQUENCE)?;
        encap.expect(der::OID)?;
        let tst_info = encap.nested(der::CONTEXT_0)?.expect(der::OCTET_STRING)?;

        Self::parse(tst_info)
    }

    /// Parses a DER `TSTInfo`.
    ///
    /// ```text
    /// TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber,
    ///                        genTime, accuracy OPTIONAL, ordering OPTIONAL,
    ///                        nonce OPTIONAL, ... }
    /// ```
    fn parse(der_bytes: &[u8]) -> Result<Self> {
        let mut info = Reader::new(der_bytes).nested(der::SEQUENCE)?;
        info.expect(der::INTEGER)?;
        info.expect(der::OID)?;

        let mut imprint = info.nested(der::SEQUENCE)?;
        let hash_oid = imprint.nested(der::SEQUENCE)?.expect(der::OID)?.to_vec();
        let hashed_message = imprint.expect(der::OCTET_STRING)?.to_vec();

        let serial = info.expect(der::INTEGER)?.to_vec();
        let gen_time = format_generalized_time(info.expect(der::GENERALIZED_TIME)?)?;
        let nonce = find_nonce(info)?;

        Ok(Self {
            hash_oid,
            hashed_message,
            serial,
            gen_time,
            nonce,
        })
    }
}

/// Returns a reader over the contents of the CMS `SignedData` in a `TimeStampResp`.
///
/// Checks the PKI status on the way.
fn signed_data(response: &[u8]) -> Result<Reader<'_>> {
    let mut resp = Reader::new(response).nested(der::SEQUENCE)?;
    check_status(resp.nested(der::SEQUENCE)?)?;

    let mut content_info = resp.nested(der::SEQUENCE)?;
    content_info.expect(der::OID)?;

    content_info.nested(der::CONTEXT_0)?.nested(der::SEQUENCE)
}

/// Checks that `PKIStatusInfo.status` is `granted` (0) or `grantedWithMods` (1).
fn check_status(mut status_info: Reader<'_>) -> Result<()> {
    match status_info.expect(der::INTEGER)? {
        [0 | 1] => Ok(()),
        other => Err(sealer_error(format!(
            "TSA rejected the request, status {other:?}"
        ))),
    }
}

/// Returns the optional nonce after `genTime`, skipping `accuracy` and `ordering`.
fn find_nonce(mut rest: Reader<'_>) -> Result<Option<Vec<u8>>> {
    while let Some(tag) = rest.peek_tag() {
        let (_, contents) = rest.any()?;

        if tag == der::INTEGER {
            return Ok(Some(contents.to_vec()));
        }
    }

    Ok(None)
}

/// Converts a `GeneralizedTime` (`YYYYMMDDHHMMSS[.f]Z`) to RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.f]Z`).
fn format_generalized_time(raw: &[u8]) -> Result<String> {
    let text =
        std::str::from_utf8(raw).map_err(|_| Error::Format("genTime is not ASCII".into()))?;

    let valid = text.len() >= 15
        && text.ends_with('Z')
        && text
            .get(..14)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()));

    if !valid {
        return Err(Error::Format(format!("unsupported genTime {text:?}")));
    }

    let part = |range: std::ops::Range<usize>| text.get(range).unwrap_or_default();

    Ok(format!(
        "{}-{}-{}T{}:{}:{}{}",
        part(0..4),
        part(4..6),
        part(6..8),
        part(8..10),
        part(10..12),
        part(12..14),
        part(14..text.len()),
    ))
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
    use super::{Rfc3161, TstInfo, build_request, format_generalized_time};

    /// Returns a sealer with the test PKI root as trust anchor.
    fn test_pki_sealer() -> Rfc3161 {
        Rfc3161::new(crate::http::client().expect("client"))
            .with_trust_anchor(include_bytes!("../../tests/fixtures/test-pki/ca.der").to_vec())
    }

    #[test]
    fn crl_from_another_issuer_is_not_cached() {
        let sealer = Rfc3161::new(crate::http::client().expect("client"));
        let foreign = include_bytes!("../../tests/fixtures/other-ca.crl");
        let mut forged =
            include_bytes!("../../tests/fixtures/test-pki/key-compromise.crl").to_vec();
        let last = forged.len() - 1;
        forged[last] ^= 1;

        assert!(sealer.clone().with_crl(foreign).is_err());
        assert!(sealer.clone().with_crl(&forged).is_err());
        assert!(test_pki_sealer().with_crl(&forged).is_err());
        assert!(
            sealer
                .with_crl(include_bytes!("../../tests/fixtures/freetsa.crl"))
                .is_ok()
        );
    }

    #[test]
    fn ocsp_good_does_not_override_a_crl_revocation() {
        let sealer = test_pki_sealer()
            .with_crl(include_bytes!(
                "../../tests/fixtures/test-pki/key-compromise.crl"
            ))
            .expect("CRL");
        let tsr = include_bytes!("../../tests/fixtures/test-pki/test.tsr");
        let root = include_bytes!("../../tests/fixtures/test-pki/ca.der");
        let cert = super::token::tests::certs_of(tsr).remove(0);
        let good = super::Query::new(&cert, root, [7; 16])
            .expect("query")
            .verify(
                include_bytes!("../../tests/fixtures/test-pki/ocsp-good.der"),
                root,
                Some(
                    &super::Crl::parse(include_bytes!(
                        "../../tests/fixtures/test-pki/older-empty.crl"
                    ))
                    .expect("CRL"),
                ),
                super::token::tests::at("2026-12-15T13:10:00Z"),
            )
            .expect("verify");
        sealer
            .ocsp
            .write()
            .expect("lock")
            .insert(cert, Some((good, std::time::Instant::now())));

        let info = TstInfo::parse_response(tsr).expect("TSTInfo");
        let imprint: [u8; 48] = info.hashed_message.as_slice().try_into().expect("SHA-384");
        let error = sealer
            .verify(tsr, &imprint)
            .expect_err("revoked")
            .to_string();
        assert!(error.contains("KeyCompromise"), "{error}");
    }

    #[test]
    fn older_crl_cannot_hide_a_revocation() {
        let sealer = test_pki_sealer()
            .with_crl(include_bytes!(
                "../../tests/fixtures/test-pki/key-compromise.crl"
            ))
            .expect("newer CRL");
        let older = super::Crl::parse(include_bytes!(
            "../../tests/fixtures/test-pki/older-empty.crl"
        ))
        .expect("parse");

        assert!(sealer.store_crl(older).is_err());

        let tsr = include_bytes!("../../tests/fixtures/test-pki/test.tsr");
        let info = TstInfo::parse_response(tsr).expect("TSTInfo");
        let imprint: [u8; 48] = info.hashed_message.as_slice().try_into().expect("SHA-384");
        let error = sealer
            .verify(tsr, &imprint)
            .expect_err("revoked")
            .to_string();
        assert!(error.contains("KeyCompromise"), "{error}");
    }

    /// Wraps `contents` in a DER element with a short or 2-byte length.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];

        match u8::try_from(contents.len()) {
            Ok(len) if len < 0x80 => out.push(len),
            _ => {
                let len = u16::try_from(contents.len()).expect("test element is short");
                out.push(0x82);
                out.extend_from_slice(&len.to_be_bytes());
            }
        }

        out.extend_from_slice(contents);

        out
    }

    /// Builds a minimal `TimeStampResp` around a `TSTInfo` for `imprint`.
    fn response(status: u8, imprint: &[u8], nonce: &[u8]) -> Vec<u8> {
        let alg = tlv(0x30, &tlv(0x06, &super::SHA384_OID));
        let tst_info = tlv(
            0x30,
            &[
                tlv(0x02, &[1]),
                tlv(0x06, &[0x2a, 0x03]),
                tlv(0x30, &[alg, tlv(0x04, imprint)].concat()),
                tlv(0x02, &[0x12, 0x34]),
                tlv(0x18, b"20261215120000Z"),
                tlv(0x30, &tlv(0x02, &[1])),
                tlv(0x02, nonce),
            ]
            .concat(),
        );
        let encap = tlv(
            0x30,
            &[tlv(0x06, &[0x2a]), tlv(0xa0, &tlv(0x04, &tst_info))].concat(),
        );
        let signed = tlv(0x30, &[tlv(0x02, &[3]), tlv(0x31, &[]), encap].concat());
        let content_info = tlv(0x30, &[tlv(0x06, &[0x2a]), tlv(0xa0, &signed)].concat());

        tlv(
            0x30,
            &[tlv(0x30, &tlv(0x02, &[status])), content_info].concat(),
        )
    }

    #[test]
    fn request_has_the_expected_der_layout() {
        let request = build_request(&[0xab; 48], [0x11; 8]);
        let expected = [
            &[0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x41][..],
            &super::SHA384_ALGORITHM,
            &[0x04, 0x30],
            &[0xab; 48],
            &[0x02, 0x08],
            &[0x11; 8],
            &[0x01, 0x01, 0xff],
        ]
        .concat();

        assert_eq!(request, expected);
    }

    #[test]
    fn response_fields_are_extracted() {
        let info = TstInfo::parse_response(&response(0, &[0xcd; 48], &[0x42; 8])).expect("parse");

        assert_eq!(info.hashed_message, [0xcd; 48]);
        assert_eq!(info.hash_oid, super::SHA384_OID);
        assert_eq!(info.serial, [0x12, 0x34]);
        assert_eq!(info.gen_time, "2026-12-15T12:00:00Z");
        assert_eq!(info.nonce.as_deref(), Some(&[0x42; 8][..]));
    }

    #[test]
    fn rejected_status_fails() {
        assert!(TstInfo::parse_response(&response(2, &[0xcd; 48], &[1])).is_err());
    }

    #[test]
    fn generalized_time_with_fraction() {
        assert_eq!(
            format_generalized_time(b"20261215120000.123Z").expect("valid"),
            "2026-12-15T12:00:00.123Z"
        );
        assert!(format_generalized_time(b"2026121512Z").is_err());
    }
}

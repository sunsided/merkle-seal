//! Online revocation check of the TSA certificate (OCSP, RFC 6960).
//!
//! The sealer asks the CA's responder about the TSA certificate and caches
//! the verified answer. It accepts an answer only when all of these hold:
//!
//! 1. The response is `successful` and of type `id-pkix-ocsp-basic`.
//! 2. The trust anchor signed it, or a responder certificate that the anchor
//!    issued directly, that has the `OCSPSigning` extended key usage, that is
//!    valid now, and that a current cached CRL does not list. Without a current
//!    CRL, a delegated responder is not trusted.
//! 3. It carries the nonce of the request, so an old answer cannot be replayed.
//! 4. It holds an entry for the certificate that the sealer asked about.
//! 5. Its `thisUpdate` is not in the future.
//!
//! RFC 3161 section 4 then decides about a revoked certificate, as for the CRL.

use aws_lc_rs::digest;
use rustls::pki_types::{CertificateDer, UnixTime};
use webpki::{EndEntityCert, KeyUsage, RevocationReason};

use super::crl::{self, Crl};
use super::der::{self, Reader, encode};
use crate::seal::Revocation;
use crate::{Error, Result};

/// OID of SHA-1 (1.3.14.3.2.26), the hash of the `CertID` that responders support best.
const SHA1_OID: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];

/// OID of SHA-256 (2.16.840.1.101.3.4.2.1).
const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// OID of `id-pkix-ocsp-basic` (1.3.6.1.5.5.7.48.1.1).
const BASIC_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// OID of `id-pkix-ocsp-nonce` (1.3.6.1.5.5.7.48.1.2).
const NONCE_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];

/// OID of `id-kp-OCSPSigning` (1.3.6.1.5.5.7.3.9).
const OCSP_SIGNING_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];

/// Largest clock difference that a `thisUpdate` in the future may show, in seconds.
const MAX_CLOCK_SKEW: u64 = 300;

/// Time that an answer without `nextUpdate` stays usable, in seconds.
const MAX_ANSWER_AGE: u64 = 2 * 3600;

/// One question to the responder: the certificate and a fresh nonce.
#[derive(Debug, Clone)]
pub struct Query {
    /// DER of the `OCSPRequest`.
    pub request: Vec<u8>,
    /// Raw `serialNumber` of the TSA certificate.
    serial: Vec<u8>,
    /// Raw issuer `Name` of the TSA certificate.
    issuer_name: Vec<u8>,
    /// Contents of the anchor's `subjectPublicKey` BIT STRING, without the unused-bits byte.
    issuer_key: Vec<u8>,
    /// Nonce that the answer must repeat.
    nonce: [u8; 16],
}

/// Status that a verified answer gives for the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    /// Not revoked.
    Good,
    /// Revoked at `at`, with the reason when the responder gives one.
    Revoked {
        /// Revocation time.
        at: UnixTime,
        /// CRL reason code.
        reason: Option<RevocationReason>,
    },
    /// The responder does not know the certificate.
    Unknown,
}

/// A verified answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// Status of the certificate.
    pub status: CertStatus,
    /// Time at which the status was correct.
    pub this_update: UnixTime,
    /// End of validity. Without it, [`MAX_ANSWER_AGE`] after `this_update` applies.
    pub next_update: Option<UnixTime>,
}

impl Query {
    /// Builds the request for `tsa_cert_der`, which `anchor_der` issued.
    ///
    /// shortcut: the issuer key hash is that of the anchor, so a TSA under an
    /// intermediate CA gets no matching entry (status unknown); pass the
    /// intermediate as issuer when such a TSA is needed.
    ///
    /// ```text
    /// OCSPRequest ::= SEQUENCE { tbsRequest SEQUENCE {
    ///   requestList SEQUENCE OF Request SEQUENCE { reqCert CertID },
    ///   requestExtensions [2] EXPLICIT Extensions } }
    /// CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash OCTET STRING,
    ///   issuerKeyHash OCTET STRING, serialNumber INTEGER }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when a certificate is malformed.
    pub fn new(tsa_cert_der: &[u8], anchor_der: &[u8], nonce: [u8; 16]) -> Result<Self> {
        let serial = crl::serial(tsa_cert_der)?.to_vec();
        let issuer_name = issuer_name(tsa_cert_der)?.to_vec();
        let issuer_key = subject_key(anchor_der)?.to_vec();
        let cert_id = encode(
            der::SEQUENCE,
            &[
                encode(
                    der::SEQUENCE,
                    &[encode(der::OID, SHA1_OID), encode(der::NULL, &[])].concat(),
                ),
                encode(der::OCTET_STRING, &sha(SHA1_OID, &issuer_name)?),
                encode(der::OCTET_STRING, &sha(SHA1_OID, &issuer_key)?),
                encode(der::INTEGER, &serial),
            ]
            .concat(),
        );
        let nonce_ext = encode(
            der::SEQUENCE,
            &[
                encode(der::OID, NONCE_OID),
                encode(der::OCTET_STRING, &encode(der::OCTET_STRING, &nonce)),
            ]
            .concat(),
        );
        let tbs = [
            encode(der::SEQUENCE, &encode(der::SEQUENCE, &cert_id)),
            encode(der::CONTEXT_2, &encode(der::SEQUENCE, &nonce_ext)),
        ]
        .concat();

        Ok(Self {
            request: encode(der::SEQUENCE, &encode(der::SEQUENCE, &tbs)),
            serial,
            issuer_name,
            issuer_key,
            nonce,
        })
    }

    /// Verifies a response to this query and returns its answer.
    ///
    /// `crl` is the cached CRL, used to check the responder certificate.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when any check in the module docs fails.
    pub fn verify(
        &self,
        response: &[u8],
        anchor_der: &[u8],
        crl: Option<&Crl>,
        now: UnixTime,
    ) -> Result<Answer> {
        let basic = basic_response(response)?;
        let mut parts = Reader::new(basic).nested(der::SEQUENCE)?;
        let tbs = parts.raw()?;
        parts.expect(der::SEQUENCE)?;
        let [0, signature @ ..] = parts.expect(der::BIT_STRING)? else {
            return Err(invalid("signature has unused bits"));
        };
        let certs = if parts.peek_tag() == Some(der::CONTEXT_0) {
            let mut bag = parts.nested(der::CONTEXT_0)?.nested(der::SEQUENCE)?;
            let mut certs = Vec::new();
            while !bag.is_empty() {
                certs.push(bag.raw()?);
            }
            certs
        } else {
            Vec::new()
        };

        check_signer(tbs, signature, &certs, anchor_der, crl, now)?;
        self.read_answer(tbs, now)
    }

    /// Reads the `ResponseData` after its signature verified.
    ///
    /// ```text
    /// ResponseData ::= SEQUENCE { version [0] EXPLICIT OPTIONAL, responderID ([1] | [2]),
    ///   producedAt GeneralizedTime, responses SEQUENCE OF SingleResponse,
    ///   responseExtensions [1] EXPLICIT Extensions OPTIONAL }
    /// ```
    fn read_answer(&self, tbs: &[u8], now: UnixTime) -> Result<Answer> {
        let mut data = Reader::new(tbs).nested(der::SEQUENCE)?;

        if data.peek_tag() == Some(der::CONTEXT_0) {
            data.expect(der::CONTEXT_0)?;
        }

        data.any()?;
        data.expect(der::GENERALIZED_TIME)?;
        let mut responses = data.nested(der::SEQUENCE)?;
        let extensions = if data.peek_tag() == Some(der::CONTEXT_1) {
            data.nested(der::CONTEXT_1)?.expect(der::SEQUENCE)?
        } else {
            &[]
        };

        if nonce_of(extensions)? != Some(self.nonce.as_slice()) {
            return Err(invalid("the answer does not repeat the nonce"));
        }

        while !responses.is_empty() {
            if let Some(answer) = self.single(responses.nested(der::SEQUENCE)?)? {
                if answer.this_update.as_secs() > now.as_secs().saturating_add(MAX_CLOCK_SKEW) {
                    return Err(invalid("thisUpdate is in the future"));
                }

                return Ok(answer);
            }
        }

        Err(invalid("the answer has no entry for the TSA certificate"))
    }

    /// Reads one `SingleResponse`. Returns `None` when it is about another certificate.
    ///
    /// ```text
    /// SingleResponse ::= SEQUENCE { certID CertID, certStatus CHOICE { good [0] IMPLICIT NULL,
    ///   revoked [1] IMPLICIT RevokedInfo, unknown [2] IMPLICIT NULL },
    ///   thisUpdate GeneralizedTime, nextUpdate [0] EXPLICIT GeneralizedTime OPTIONAL, ... }
    /// RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
    ///   revocationReason [0] EXPLICIT CRLReason OPTIONAL }
    /// ```
    fn single(&self, mut single: Reader<'_>) -> Result<Option<Answer>> {
        if !self.matches(single.nested(der::SEQUENCE)?)? {
            return Ok(None);
        }

        let status = match single.any()? {
            (0x80, _) => CertStatus::Good,
            (0xa1, info) => revoked_info(info)?,
            (0x82, _) => CertStatus::Unknown,
            _ => return Err(invalid("unknown certStatus")),
        };
        let this_update =
            crl::der_time(der::GENERALIZED_TIME, single.expect(der::GENERALIZED_TIME)?)?;
        let next_update = if single.peek_tag() == Some(der::CONTEXT_0) {
            let raw = single
                .nested(der::CONTEXT_0)?
                .expect(der::GENERALIZED_TIME)?;
            Some(crl::der_time(der::GENERALIZED_TIME, raw)?)
        } else {
            None
        };

        Ok(Some(Answer {
            status,
            this_update,
            next_update,
        }))
    }

    /// Returns true when `cert_id` names the certificate of this query.
    ///
    /// The responder may hash with SHA-1 or SHA-256; the check recomputes
    /// the hashes with the algorithm that the answer names.
    fn matches(&self, mut cert_id: Reader<'_>) -> Result<bool> {
        let hash_oid = cert_id.nested(der::SEQUENCE)?.expect(der::OID)?;

        if hash_oid != SHA1_OID && hash_oid != SHA256_OID {
            return Ok(false);
        }

        let name_hash = cert_id.expect(der::OCTET_STRING)?;
        let key_hash = cert_id.expect(der::OCTET_STRING)?;
        let serial = cert_id.expect(der::INTEGER)?;

        Ok(serial == self.serial.as_slice()
            && name_hash == sha(hash_oid, &self.issuer_name)?.as_slice()
            && key_hash == sha(hash_oid, &self.issuer_key)?.as_slice())
    }
}

impl Answer {
    /// Returns true when the answer may still be used at `now`.
    #[must_use]
    pub fn is_current(&self, now: UnixTime) -> bool {
        let until = self.next_update.map_or_else(
            || self.this_update.as_secs().saturating_add(MAX_ANSWER_AGE),
            |next| next.as_secs(),
        );

        now.as_secs() < until
    }

    /// Returns true when this answer revokes the certificate.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        matches!(self.status, CertStatus::Revoked { .. })
    }
}

/// Turns a cached answer into a revocation status for a token from `gen_time`.
///
/// # Errors
///
/// Returns [`Error::Format`] when the answer revokes the certificate and RFC
/// 3161 section 4 says that the token does not outlive the revocation. A
/// revocation counts even when the answer is no longer current.
pub fn status(answer: Option<&Answer>, gen_time: UnixTime, now: UnixTime) -> Result<Revocation> {
    let Some(answer) = answer else {
        return Ok(Revocation::Unknown("no OCSP answer yet".into()));
    };
    let dated = format!("OCSP of {}", crl::date(answer.this_update));

    match answer.status {
        CertStatus::Revoked { at, reason } if crl::token_survives(reason, at, gen_time) => {
            Ok(Revocation::Good(format!(
                "{dated}: revoked {} ({:?}), after the timestamp",
                crl::date(at),
                reason.unwrap_or(RevocationReason::Unspecified)
            )))
        }
        CertStatus::Revoked { at, reason } => Err(invalid(&format!(
            "TSA certificate revoked {} ({}); its tokens are not trusted",
            crl::date(at),
            reason.map_or_else(|| "no reason code".to_owned(), |r| format!("{r:?}"))
        ))),
        _ if !answer.is_current(now) => Ok(Revocation::Unknown(format!("{dated} is out of date"))),
        CertStatus::Good => Ok(Revocation::Good(format!("{dated}: good"))),
        CertStatus::Unknown => Ok(Revocation::Unknown(format!(
            "{dated}: the responder does not know the certificate"
        ))),
    }
}

/// Combines the CRL status and the OCSP status. Revocations are already errors.
///
/// The result is good when one source is good, and unknown only when both are.
#[must_use]
pub fn combine(crl: Revocation, ocsp: &Revocation) -> Revocation {
    if *ocsp == Revocation::NotApplicable {
        return crl;
    }

    let text = |r: &Revocation| match r {
        Revocation::NotApplicable => String::new(),
        Revocation::Good(t) | Revocation::Unknown(t) => t.clone(),
    };
    let both = format!("{}; {}", text(&crl), text(ocsp));

    if matches!(crl, Revocation::Good(_)) || matches!(ocsp, Revocation::Good(_)) {
        Revocation::Good(both)
    } else {
        Revocation::Unknown(both)
    }
}

/// Returns the `BasicOCSPResponse` bytes of a successful response.
///
/// ```text
/// OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED,
///   responseBytes [0] EXPLICIT SEQUENCE { responseType OID, response OCTET STRING } OPTIONAL }
/// ```
fn basic_response(response: &[u8]) -> Result<&[u8]> {
    let mut outer = Reader::new(response).nested(der::SEQUENCE)?;

    if outer.expect(der::ENUMERATED)? != [0] {
        return Err(invalid("the responder did not answer successfully"));
    }

    let mut bytes = outer.nested(der::CONTEXT_0)?.nested(der::SEQUENCE)?;

    if bytes.expect(der::OID)? != BASIC_OID {
        return Err(invalid("the answer is not a basic OCSP response"));
    }

    bytes.expect(der::OCTET_STRING)
}

/// Checks that the anchor, or a responder that it authorized, signed `tbs`.
fn check_signer(
    tbs: &[u8],
    signature: &[u8],
    certs: &[&[u8]],
    anchor_der: &[u8],
    crl: Option<&Crl>,
    now: UnixTime,
) -> Result<()> {
    let anchor_cert = CertificateDer::from(anchor_der);
    let anchor = EndEntityCert::try_from(&anchor_cert)
        .map_err(|e| invalid(&format!("trust anchor: {e}")))?;

    if super::token::signed_by(&anchor, tbs, signature) {
        return Ok(());
    }

    let trust = [webpki::anchor_from_trusted_cert(&anchor_cert)
        .map_err(|e| invalid(&format!("trust anchor: {e}")))?];

    for cert_der in certs {
        let cert = CertificateDer::from(*cert_der);
        let Ok(responder) = EndEntityCert::try_from(&cert) else {
            continue;
        };
        // No intermediates: the anchor must issue the responder certificate directly.
        let authorized = responder
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &trust,
                &[],
                now,
                KeyUsage::required(OCSP_SIGNING_OID),
                None,
                None,
            )
            .is_ok();

        if authorized && super::token::signed_by(&responder, tbs, signature) {
            // The responder certificate has no id-pkix-ocsp-nocheck, so its own status needs a
            // current CRL. Without one, a revoked responder key could vouch for anything.
            let crl = crl.filter(|c| c.is_current(now) && c.check_signed_by(anchor_der).is_ok());

            return match crl {
                Some(crl) if !crl.lists(cert_der) => Ok(()),
                Some(_) => Err(invalid("the CRL revokes the responder certificate")),
                _ => Err(invalid(
                    "no current CRL to check the delegated responder certificate",
                )),
            };
        }
    }

    Err(invalid("no authorized responder signed the answer"))
}

/// Reads the nonce from `Extensions` contents. Returns `None` without a nonce.
///
/// RFC 8954: the extension value is an OCTET STRING that holds the nonce as OCTET STRING.
fn nonce_of(extensions: &[u8]) -> Result<Option<&[u8]>> {
    let mut list = Reader::new(extensions);

    while !list.is_empty() {
        let mut extension = list.nested(der::SEQUENCE)?;

        if extension.expect(der::OID)? == NONCE_OID {
            if extension.peek_tag() == Some(0x01) {
                extension.any()?;
            }

            let value = extension.expect(der::OCTET_STRING)?;

            return Ok(Some(Reader::new(value).expect(der::OCTET_STRING)?));
        }
    }

    Ok(None)
}

/// Reads `RevokedInfo` contents.
fn revoked_info(info: &[u8]) -> Result<CertStatus> {
    let mut info = Reader::new(info);
    let at = crl::der_time(der::GENERALIZED_TIME, info.expect(der::GENERALIZED_TIME)?)?;
    let reason = if info.peek_tag() == Some(der::CONTEXT_0) {
        match info.nested(der::CONTEXT_0)?.expect(der::ENUMERATED)? {
            [code] => {
                Some(RevocationReason::try_from(*code).map_err(|_| invalid("unknown CRL reason"))?)
            }
            _ => return Err(invalid("malformed CRL reason")),
        }
    } else {
        None
    };

    Ok(CertStatus::Revoked { at, reason })
}

/// Returns the raw issuer `Name` of a certificate.
///
/// ```text
/// TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer Name, ... }
/// ```
fn issuer_name(cert_der: &[u8]) -> Result<&[u8]> {
    let mut tbs = tbs(cert_der)?;
    tbs.expect(der::INTEGER)?;
    tbs.expect(der::SEQUENCE)?;

    tbs.raw()
}

/// Returns the contents of the `subjectPublicKey` BIT STRING, without the unused-bits byte.
fn subject_key(cert_der: &[u8]) -> Result<&[u8]> {
    let mut tbs = tbs(cert_der)?;

    for _ in 0..5 {
        // serialNumber, signature, issuer, validity, subject
        tbs.any()?;
    }

    let mut spki = tbs.nested(der::SEQUENCE)?;
    spki.expect(der::SEQUENCE)?;
    let [0, key @ ..] = spki.expect(der::BIT_STRING)? else {
        return Err(invalid("subjectPublicKey has unused bits"));
    };

    Ok(key)
}

/// Returns a reader on the `TBSCertificate` fields after the optional version.
fn tbs(cert_der: &[u8]) -> Result<Reader<'_>> {
    let mut tbs = Reader::new(cert_der)
        .nested(der::SEQUENCE)?
        .nested(der::SEQUENCE)?;

    if tbs.peek_tag() == Some(der::CONTEXT_0) {
        tbs.expect(der::CONTEXT_0)?;
    }

    Ok(tbs)
}

/// Hashes `data` with the algorithm `oid` names (SHA-1 or SHA-256).
fn sha(oid: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let algorithm = if oid == SHA1_OID {
        &digest::SHA1_FOR_LEGACY_USE_ONLY
    } else if oid == SHA256_OID {
        &digest::SHA256
    } else {
        return Err(invalid("unsupported CertID hash"));
    };

    Ok(digest::digest(algorithm, data).as_ref().to_vec())
}

/// Builds a format error for the OCSP check.
fn invalid(what: &str) -> Error {
    Error::Format(format!("TSA OCSP check: {what}"))
}

#[cfg(test)]
mod tests {
    use super::{CertStatus, Crl, Query};
    use crate::seal::Revocation;
    use rustls::pki_types::UnixTime;

    /// The pinned freetsa.org root.
    const ROOT: &[u8] = include_bytes!("freetsa-root.der");

    /// An answer of the freetsa.org responder from 2026-12-15, to a request with [`NONCE`].
    const ANSWER: &[u8] = include_bytes!("../../../tests/fixtures/freetsa.ocsp");

    /// Nonce of the request that produced [`ANSWER`].
    const NONCE: [u8; 16] = [
        0xe2, 0x14, 0xf7, 0xdd, 0xb5, 0xc4, 0x37, 0xab, 0x2a, 0xa9, 0x2b, 0xaa, 0x2b, 0xab, 0xe5,
        0xbc,
    ];

    /// Returns a time from an RFC 3339 string.
    fn at(rfc3339: &str) -> UnixTime {
        super::super::token::tests::at(rfc3339)
    }

    /// Returns the TSA certificate of the fixture token.
    fn tsa_cert() -> Vec<u8> {
        super::super::token::tests::fixture_certs().remove(0)
    }

    /// Root of the test PKI.
    const TEST_ROOT: &[u8] = include_bytes!("../../../tests/fixtures/test-pki/ca.der");

    /// Token of the test PKI, from 2026-12-15T12:52:15Z.
    const TEST_TSR: &[u8] = include_bytes!("../../../tests/fixtures/test-pki/test.tsr");

    /// Time inside the validity of all test answers.
    const NOW: &str = "2026-12-15T13:10:00Z";

    /// Returns the query that produced the test PKI answers (nonce `07` × 16).
    fn test_query() -> Query {
        let cert = super::super::token::tests::certs_of(TEST_TSR).remove(0);
        Query::new(&cert, TEST_ROOT, [7; 16]).expect("query")
    }

    /// Verifies a test PKI answer.
    fn test_answer(answer: &[u8]) -> crate::Result<super::Answer> {
        test_query().verify(answer, TEST_ROOT, Some(&test_crl()), at(NOW))
    }

    /// Returns a current CRL of the test PKI that lists nothing.
    fn test_crl() -> Crl {
        Crl::parse(include_bytes!(
            "../../../tests/fixtures/test-pki/older-empty.crl"
        ))
        .expect("CRL")
    }

    /// Returns the freetsa CRL, current at the test times.
    fn freetsa_crl() -> Crl {
        Crl::parse(include_bytes!("../../../tests/fixtures/freetsa.crl")).expect("CRL")
    }

    /// Returns the revocation status of the test token for a test PKI answer.
    fn test_status(answer: &[u8]) -> crate::Result<Revocation> {
        let answer = test_answer(answer).expect("verify");
        super::status(Some(&answer), at("2026-12-15T12:52:15Z"), at(NOW))
    }

    #[test]
    fn test_pki_answers_follow_rfc_3161() {
        assert!(matches!(
            test_status(include_bytes!(
                "../../../tests/fixtures/test-pki/ocsp-good.der"
            )),
            Ok(Revocation::Good(_))
        ));
        let kept = test_status(include_bytes!(
            "../../../tests/fixtures/test-pki/ocsp-superseded.der"
        ))
        .expect("superseded keeps the token");
        assert!(
            matches!(&kept, Revocation::Good(d) if d.contains("Superseded")),
            "{kept:?}"
        );
        let error = test_status(include_bytes!(
            "../../../tests/fixtures/test-pki/ocsp-key-compromise.der"
        ))
        .expect_err("key compromise")
        .to_string();
        assert!(error.contains("KeyCompromise"), "{error}");
        assert!(matches!(
            test_status(include_bytes!(
                "../../../tests/fixtures/test-pki/ocsp-unknown.der"
            )),
            Ok(Revocation::Unknown(_))
        ));
    }

    #[test]
    fn answers_from_unauthorized_responders_are_refused() {
        for (name, answer) in [
            (
                "no OCSPSigning",
                &include_bytes!("../../../tests/fixtures/test-pki/ocsp-no-eku.der")[..],
            ),
            (
                "other CA",
                include_bytes!("../../../tests/fixtures/test-pki/ocsp-foreign.der"),
            ),
        ] {
            let error = test_answer(answer).expect_err(name).to_string();
            assert!(error.contains("no authorized responder"), "{name}: {error}");
        }
    }

    #[test]
    fn delegated_responder_needs_a_current_crl_that_does_not_list_it() {
        let good = include_bytes!("../../../tests/fixtures/test-pki/ocsp-good.der");
        let revoked = Crl::parse(include_bytes!(
            "../../../tests/fixtures/test-pki/responder-revoked.crl"
        ))
        .expect("CRL");
        let expired = Crl::parse(include_bytes!(
            "../../../tests/fixtures/test-pki/expired-empty.crl"
        ))
        .expect("CRL");

        for (name, crl, now, expected) in [
            ("no CRL", None, NOW, "no current CRL"),
            ("CRL out of date", Some(expired), NOW, "no current CRL"),
            (
                "CRL of another CA",
                Some(freetsa_crl()),
                NOW,
                "no current CRL",
            ),
            (
                "responder revoked",
                Some(revoked),
                NOW,
                "revokes the responder",
            ),
        ] {
            let error = test_query()
                .verify(good, TEST_ROOT, crl.as_ref(), at(now))
                .expect_err(name)
                .to_string();
            assert!(error.contains(expected), "{name}: {error}");
        }
    }

    #[test]
    fn answers_for_another_request_are_refused() {
        let good = include_bytes!("../../../tests/fixtures/test-pki/ocsp-good.der");
        let cert = super::super::token::tests::certs_of(TEST_TSR).remove(0);
        let other_nonce = Query::new(&cert, TEST_ROOT, [8; 16]).expect("query");
        let error = other_nonce
            .verify(good, TEST_ROOT, Some(&test_crl()), at(NOW))
            .expect_err("nonce")
            .to_string();
        assert!(error.contains("nonce"), "{error}");

        // Same nonce and issuer, but the query is about another certificate.
        let other_cert = super::super::token::tests::fixture_certs().remove(0);
        let mut other_serial = Query::new(&other_cert, TEST_ROOT, [7; 16]).expect("query");
        other_serial
            .issuer_name
            .clone_from(&test_query().issuer_name);
        let error = other_serial
            .verify(good, TEST_ROOT, Some(&test_crl()), at(NOW))
            .expect_err("serial")
            .to_string();
        assert!(error.contains("no entry"), "{error}");

        // freetsa answered at 12:59:30; its responder certificate is valid since 2019.
        let error = Query::new(&tsa_cert(), ROOT, NONCE)
            .expect("query")
            .verify(
                ANSWER,
                ROOT,
                Some(&freetsa_crl()),
                at("2026-12-15T12:50:00Z"),
            )
            .expect_err("future thisUpdate")
            .to_string();
        assert!(error.contains("future"), "{error}");
    }

    #[test]
    fn old_answer_is_unknown_but_a_revocation_still_counts() {
        let gen_time = at("2026-12-15T12:52:15Z");
        let freetsa = Query::new(&tsa_cert(), ROOT, NONCE)
            .expect("query")
            .verify(
                ANSWER,
                ROOT,
                Some(&freetsa_crl()),
                at("2026-12-15T13:00:00Z"),
            )
            .expect("verify");
        assert!(matches!(
            super::status(Some(&freetsa), gen_time, at("2026-12-16T00:00:00Z")),
            Ok(Revocation::Unknown(_))
        ));

        let revoked = test_answer(include_bytes!(
            "../../../tests/fixtures/test-pki/ocsp-key-compromise.der"
        ))
        .expect("verify");
        assert!(super::status(Some(&revoked), gen_time, at("2200-01-01T00:00:00Z")).is_err());
    }

    #[test]
    fn freetsa_answer_verifies_and_says_good() {
        let query = Query::new(&tsa_cert(), ROOT, NONCE).expect("query");
        let answer = query
            .verify(
                ANSWER,
                ROOT,
                Some(&freetsa_crl()),
                at("2026-12-15T13:00:00Z"),
            )
            .expect("verify");

        assert_eq!(answer.status, CertStatus::Good);
        assert!(answer.is_current(at("2026-12-15T14:00:00Z")));
        assert!(!answer.is_current(at("2026-12-15T15:00:00Z")));
    }
}

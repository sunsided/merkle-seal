//! Verification of an RFC 3161 time-stamp token: CMS signature and certificate chain.
//!
//! The token is a CMS `SignedData` (RFC 5652) over a `TSTInfo`. The check
//! follows RFC 3161 section 2.4 and RFC 5816:
//!
//! ```mermaid
//! flowchart TD
//!     A[eContentType is id-ct-TSTInfo] --> B[signed attributes]
//!     B --> C[contentType = id-ct-TSTInfo]
//!     B --> D[messageDigest = H of TSTInfo]
//!     B --> E[signingCertificateV2 names the signer certificate by hash]
//!     E --> F[signature over the signed attributes, signer key]
//!     F --> G[chain to the pinned root at genTime, EKU timeStamping]
//! ```
//!
//! The trust anchor is pinned by the caller. A root that the token carries
//! is never trusted: anyone can put a self-signed root into a token.
//!
//! Not checked: revocation (CRL, OCSP), and validity after the TSA
//! certificate expires (that needs an evidence record, RFC 4998).

use aws_lc_rs::digest;
use rustls::pki_types::{CertificateDer, UnixTime};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::der::{self, Reader};
use crate::{Error, Result};

/// OID `id-ct-TSTInfo` (1.2.840.113549.1.9.16.1.4), DER contents.
const TST_INFO_OID: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];

/// OID of the `contentType` attribute (1.2.840.113549.1.9.3).
const CONTENT_TYPE_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];

/// OID of the `messageDigest` attribute (1.2.840.113549.1.9.4).
const MESSAGE_DIGEST_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];

/// OID of the `signingCertificateV2` attribute (1.2.840.113549.1.9.16.2.47).
const SIGNING_CERT_V2_OID: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
];

/// OID `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8), DER contents.
const TIME_STAMPING_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// OID prefix of the SHA-2 family (2.16.840.1.101.3.4.2), DER contents.
const SHA2_OID_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];

/// Parts of a CMS `SignedData` that the check needs. All slices borrow the response.
struct SignedData<'a> {
    /// Contents of the encapsulated `TSTInfo` OCTET STRING.
    tst_info: &'a [u8],
    /// Certificates that the token carries, as complete DER elements.
    certs: Vec<&'a [u8]>,
    /// Digest algorithm of the signer, from `SignerInfo.digestAlgorithm`.
    digest: &'static digest::Algorithm,
    /// Complete DER element of `signedAttrs`, with its `[0]` tag as received.
    signed_attrs: &'a [u8],
    /// Signature value over the signed attributes.
    signature: &'a [u8],
}

/// Verifies the signature and certificate chain of a `TimeStampToken`.
///
/// `signed_data` is a reader over the contents of the CMS `SignedData`
/// sequence, `anchor_der` is the pinned root certificate, and `gen_time`
/// is the token's `genTime` (RFC 3339), at which the chain must be valid.
///
/// # Errors
///
/// Returns [`Error::Format`] with the first failed check.
pub(super) fn verify(signed_data: Reader<'_>, anchor_der: &[u8], gen_time: &str) -> Result<()> {
    let token = SignedData::parse(signed_data)?;
    let cert_hash = token.check_attributes()?;
    let cert_der = token.signer_cert(&cert_hash)?;
    let tsa_cert = EndEntityCert::try_from(&cert_der)
        .map_err(|e| invalid(&format!("signer certificate: {e}")))?;

    verify_signature(
        &tsa_cert,
        &token.signed_attrs_for_signature(),
        token.signature,
    )?;
    verify_chain(&tsa_cert, &token.certs, anchor_der, gen_time)
}

impl<'a> SignedData<'a> {
    /// Parses the fields of `SignedData` that the check needs.
    ///
    /// ```text
    /// SignedData ::= SEQUENCE { version, digestAlgorithms SET,
    ///   encapContentInfo SEQUENCE { eContentType OID, [0] { OCTET STRING } },
    ///   certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL,
    ///   signerInfos SET OF SignerInfo }
    /// ```
    fn parse(mut signed_data: Reader<'a>) -> Result<Self> {
        signed_data.expect(der::INTEGER)?;
        signed_data.expect(der::SET)?;

        let mut encap = signed_data.nested(der::SEQUENCE)?;
        if encap.expect(der::OID)? != TST_INFO_OID {
            return Err(invalid("eContentType is not id-ct-TSTInfo"));
        }
        let tst_info = encap.nested(der::CONTEXT_0)?.expect(der::OCTET_STRING)?;

        let mut certs = Vec::new();
        if signed_data.peek_tag() == Some(der::CONTEXT_0) {
            let mut bag = signed_data.nested(der::CONTEXT_0)?;
            while !bag.is_empty() {
                certs.push(bag.raw()?);
            }
        }

        if signed_data.peek_tag() == Some(der::CONTEXT_1) {
            signed_data.any()?;
        }

        let mut signer_infos = signed_data.nested(der::SET)?;
        let signer_info = signer_infos.nested(der::SEQUENCE)?;
        if !signer_infos.is_empty() {
            return Err(invalid("more than one SignerInfo"));
        }

        Self::with_signer_info(tst_info, certs, signer_info)
    }

    /// Reads the `SignerInfo` fields.
    ///
    /// ```text
    /// SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm,
    ///   signedAttrs [0] IMPLICIT, signatureAlgorithm, signature OCTET STRING, ... }
    /// ```
    fn with_signer_info(
        tst_info: &'a [u8],
        certs: Vec<&'a [u8]>,
        mut signer_info: Reader<'a>,
    ) -> Result<Self> {
        signer_info.expect(der::INTEGER)?;
        // The sid is unsigned. The signed signingCertificateV2 attribute identifies the signer instead.
        signer_info.any()?;

        let digest = sha2(signer_info.nested(der::SEQUENCE)?.expect(der::OID)?)?;

        if signer_info.peek_tag() != Some(der::CONTEXT_0) {
            return Err(invalid("SignerInfo has no signed attributes"));
        }

        let signed_attrs = signer_info.raw()?;
        signer_info.expect(der::SEQUENCE)?;
        let signature = signer_info.expect(der::OCTET_STRING)?;

        Ok(Self {
            tst_info,
            certs,
            digest,
            signed_attrs,
            signature,
        })
    }

    /// Checks the signed attributes and returns the signer certificate hash.
    ///
    /// The hash comes from `signingCertificateV2`, with its hash algorithm.
    fn check_attributes(&self) -> Result<(&'static digest::Algorithm, Vec<u8>)> {
        let mut attrs = Reader::new(self.signed_attrs).nested(der::CONTEXT_0)?;
        let mut content_type_ok = false;
        let mut digest_ok = false;
        let mut cert_hash = None;

        while !attrs.is_empty() {
            let mut attr = attrs.nested(der::SEQUENCE)?;
            let oid = attr.expect(der::OID)?;
            let mut values = attr.nested(der::SET)?;

            match oid {
                CONTENT_TYPE_OID => content_type_ok = values.expect(der::OID)? == TST_INFO_OID,
                MESSAGE_DIGEST_OID => {
                    digest_ok = values.expect(der::OCTET_STRING)?
                        == digest::digest(self.digest, self.tst_info).as_ref();
                }
                SIGNING_CERT_V2_OID => cert_hash = Some(first_ess_cert_id(values)?),
                _ => {}
            }
        }

        if !content_type_ok {
            return Err(invalid("contentType attribute is not id-ct-TSTInfo"));
        }

        if !digest_ok {
            return Err(invalid("messageDigest does not match the TSTInfo"));
        }

        cert_hash.ok_or_else(|| invalid("no signingCertificateV2 attribute"))
    }

    /// Returns the certificate whose hash `signingCertificateV2` names.
    fn signer_cert(
        &self,
        (alg, hash): &(&'static digest::Algorithm, Vec<u8>),
    ) -> Result<CertificateDer<'a>> {
        self.certs
            .iter()
            .find(|cert| digest::digest(alg, cert).as_ref() == hash.as_slice())
            .map(|cert| CertificateDer::from(*cert))
            .ok_or_else(|| invalid("the token does not carry the signer certificate"))
    }

    /// Returns the signed attributes as signed: the `[0]` tag replaced by `SET` (RFC 5652, 5.4).
    fn signed_attrs_for_signature(&self) -> Vec<u8> {
        let mut bytes = self.signed_attrs.to_vec();

        if let Some(tag) = bytes.first_mut() {
            *tag = der::SET;
        }

        bytes
    }
}

/// Reads the first `ESSCertIDv2` of a `signingCertificateV2` value.
///
/// ```text
/// SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies OPTIONAL }
/// ESSCertIDv2 ::= SEQUENCE { hashAlgorithm DEFAULT sha256, certHash OCTET STRING, issuerSerial OPTIONAL }
/// ```
fn first_ess_cert_id(mut values: Reader<'_>) -> Result<(&'static digest::Algorithm, Vec<u8>)> {
    let mut cert_id = values
        .nested(der::SEQUENCE)?
        .nested(der::SEQUENCE)?
        .nested(der::SEQUENCE)?;

    let alg = if cert_id.peek_tag() == Some(der::SEQUENCE) {
        sha2(cert_id.nested(der::SEQUENCE)?.expect(der::OID)?)?
    } else {
        &digest::SHA256
    };

    Ok((alg, cert_id.expect(der::OCTET_STRING)?.to_vec()))
}

/// Verifies the CMS signature with the signer certificate's key.
///
/// The signer may use any algorithm that webpki supports for its key type.
fn verify_signature(signer: &EndEntityCert<'_>, message: &[u8], signature: &[u8]) -> Result<()> {
    let verified = webpki::ALL_VERIFICATION_ALGS
        .iter()
        .any(|alg| signer.verify_signature(*alg, message, signature).is_ok());

    if verified {
        Ok(())
    } else {
        Err(invalid("the token signature does not verify"))
    }
}

/// Verifies that `signer` chains to the pinned root, is valid at `gen_time` and may time-stamp.
fn verify_chain(
    signer: &EndEntityCert<'_>,
    certs: &[&[u8]],
    anchor_der: &[u8],
    gen_time: &str,
) -> Result<()> {
    let anchor_cert = CertificateDer::from(anchor_der);
    let anchor = anchor_from_trusted_cert(&anchor_cert)
        .map_err(|e| invalid(&format!("pinned TSA root: {e}")))?;
    let intermediates: Vec<CertificateDer<'_>> =
        certs.iter().map(|c| CertificateDer::from(*c)).collect();

    signer
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &intermediates,
            unix_time(gen_time)?,
            KeyUsage::required(TIME_STAMPING_OID),
            None,
            None,
        )
        .map(|_| ())
        .map_err(|e| invalid(&format!("TSA certificate chain: {e}")))
}

/// Converts an RFC 3339 time to [`UnixTime`].
fn unix_time(rfc3339: &str) -> Result<UnixTime> {
    let time = OffsetDateTime::parse(rfc3339, &Rfc3339)
        .map_err(|_| invalid("genTime is not a valid time"))?;
    let seconds =
        u64::try_from(time.unix_timestamp()).map_err(|_| invalid("genTime is before 1970"))?;

    Ok(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        seconds,
    )))
}

/// Maps a SHA-2 OID to its digest algorithm.
fn sha2(oid: &[u8]) -> Result<&'static digest::Algorithm> {
    match oid.strip_prefix(SHA2_OID_PREFIX) {
        Some([0x01]) => Ok(&digest::SHA256),
        Some([0x02]) => Ok(&digest::SHA384),
        Some([0x03]) => Ok(&digest::SHA512),
        _ => Err(invalid("unsupported digest algorithm")),
    }
}

/// Builds the error for a failed token check.
fn invalid(what: &str) -> Error {
    Error::Format(format!("TSA token invalid: {what}"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::verify_chain;
    use rustls::pki_types::CertificateDer;
    use webpki::EndEntityCert;

    /// The pinned freetsa.org root.
    const ROOT: &[u8] = include_bytes!("freetsa-root.der");

    /// Returns the certificates in the fixture token, leaf first.
    fn fixture_certs() -> Vec<Vec<u8>> {
        let response = include_bytes!("../../../tests/fixtures/root.tsr");
        let signed = super::super::signed_data(response).expect("signed data");
        let parsed = super::SignedData::parse(signed).expect("parse");

        parsed.certs.iter().map(|c| c.to_vec()).collect()
    }

    #[test]
    fn chain_is_invalid_after_the_leaf_expires() {
        let certs = fixture_certs();
        let refs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        let leaf = CertificateDer::from(certs[0].as_slice());
        let leaf = EndEntityCert::try_from(&leaf).expect("leaf");

        assert!(verify_chain(&leaf, &refs, ROOT, "2026-12-15T10:00:00Z").is_ok());
        assert!(verify_chain(&leaf, &refs, ROOT, "2041-01-01T00:00:00Z").is_err());
        assert!(verify_chain(&leaf, &refs, ROOT, "2026-01-01T00:00:00Z").is_err());
    }

    #[test]
    fn token_root_is_not_a_trust_anchor() {
        let certs = fixture_certs();
        let refs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        let leaf = CertificateDer::from(certs[0].as_slice());
        let leaf = EndEntityCert::try_from(&leaf).expect("leaf");

        // The leaf itself is no valid anchor for its own chain.
        assert!(verify_chain(&leaf, &refs, &certs[0], "2026-12-15T10:00:00Z").is_err());
    }
}

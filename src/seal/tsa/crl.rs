//! Revocation check of the TSA certificate against a certificate revocation list (CRL).
//!
//! The CRL comes from the TSA's CA over plain HTTP. Trust comes from its
//! signature, which must verify with the key of the certificate that issued
//! the TSA certificate. webpki checks the signature and looks up the serial.
//!
//! A revoked TSA certificate does not always make a token invalid. RFC 3161
//! section 4 says: when the reason code is unspecified (0), affiliationChanged
//! (3), superseded (4) or cessationOfOperation (5), tokens from before the
//! revocation time stay valid. With any other reason, or with no reason code,
//! all tokens of that key are invalid, because a compromised key can backdate
//! `genTime`.
//!
//! When no current CRL is available, the status is unknown. That is not an
//! error: the token is still valid in all other respects.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use time::OffsetDateTime;
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationCheckDepth, RevocationOptionsBuilder, RevocationReason, UnknownStatusPolicy,
};

use super::der::{self, Reader};
use crate::seal::Revocation;
use crate::{Error, Result};

/// DER tag of `UTCTime`.
const UTC_TIME: u8 = 0x17;

/// A parsed CRL with its validity period.
#[derive(Debug, Clone)]
pub struct Crl {
    /// DER of the `CertificateList`.
    der: Vec<u8>,
    /// Issue time of the CRL.
    this_update: UnixTime,
    /// Time of the next CRL. `None` when the CRL does not say, so it never counts as current.
    next_update: Option<UnixTime>,
}

impl Crl {
    /// Parses a CRL in PEM or DER form.
    ///
    /// This does not check the signature; [`status`] does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the bytes are not a CRL.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let der = match CertificateRevocationListDer::from_pem_slice(bytes) {
            Ok(pem) => pem.as_ref().to_vec(),
            Err(_) => bytes.to_vec(),
        };

        BorrowedCertRevocationList::from_der(&der).map_err(|e| invalid(&format!("CRL: {e}")))?;
        let (this_update, next_update) = validity(&der)?;

        Ok(Self {
            der,
            this_update,
            next_update,
        })
    }

    /// Checks that the key of the certificate `issuer_der` signed this CRL.
    ///
    /// The sealer calls it before it caches a CRL, so a CRL from the network
    /// path can never replace one that the pinned root signed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the signature does not verify.
    pub fn check_signed_by(&self, issuer_der: &[u8]) -> Result<()> {
        // CertificateList ::= SEQUENCE { tbsCertList SEQUENCE, signatureAlgorithm SEQUENCE, signature BIT STRING }
        let mut list = Reader::new(&self.der).nested(der::SEQUENCE)?;
        let tbs = list.raw()?;
        list.expect(der::SEQUENCE)?;
        let [0, signature @ ..] = list.expect(der::BIT_STRING)? else {
            return Err(invalid("CRL signature has unused bits"));
        };
        let issuer = CertificateDer::from(issuer_der);
        let issuer = EndEntityCert::try_from(&issuer)
            .map_err(|e| invalid(&format!("CRL issuer certificate: {e}")))?;
        if super::token::signed_by(&issuer, tbs, signature) {
            Ok(())
        } else {
            Err(invalid("the pinned root did not sign the CRL"))
        }
    }

    /// Returns true when this CRL lists the certificate `cert_der`.
    ///
    /// Call it only for a CRL that [`Crl::check_signed_by`] accepted.
    #[must_use]
    pub fn lists(&self, cert_der: &[u8]) -> bool {
        let Ok(serial) = serial(cert_der) else {
            return false;
        };

        BorrowedCertRevocationList::from_der(&self.der)
            .ok()
            .map(CertRevocationList::from)
            .is_some_and(|list| list.find_serial(serial).ok().flatten().is_some())
    }

    /// Returns true when this CRL is older than `other`, so it must not replace it.
    #[must_use]
    pub fn is_older_than(&self, other: &Self) -> bool {
        self.this_update.as_secs() < other.this_update.as_secs()
    }

    /// Returns true when `now` is before the CRL's `nextUpdate`.
    #[must_use]
    pub fn is_current(&self, now: UnixTime) -> bool {
        self.next_update.is_some_and(|next| now < next)
    }
}

/// Checks the revocation status of `tsa_cert` for a token made at `gen_time`.
///
/// Call this only after the chain to `anchor_der` verified. `now` decides
/// whether the CRL is current.
///
/// # Errors
///
/// Returns [`Error::Format`] when the CRL revokes the certificate for this
/// token (see the module docs), or revokes a CA certificate above it.
pub(super) fn status(
    tsa_cert: &EndEntityCert<'_>,
    cert_der: &[u8],
    chain: &[CertificateDer<'_>],
    anchors: &[rustls::pki_types::TrustAnchor<'_>],
    gen_time: UnixTime,
    crl: Option<&Crl>,
    now: UnixTime,
) -> Result<Revocation> {
    let Some(crl) = crl else {
        return Ok(Revocation::Unknown("no CRL loaded".into()));
    };

    if !crl.is_current(now) {
        return Ok(Revocation::Unknown(format!(
            "CRL of {} is out of date",
            date(crl.this_update)
        )));
    }

    let list = CertRevocationList::from(
        BorrowedCertRevocationList::from_der(&crl.der)
            .map_err(|e| invalid(&format!("CRL: {e}")))?,
    );
    let lists = [&list];
    let options = RevocationOptionsBuilder::new(&lists)
        .map_err(|_| invalid("CRL list is empty"))?
        .with_depth(RevocationCheckDepth::Chain)
        .with_status_policy(UnknownStatusPolicy::Deny)
        // Freshness is checked against now above; webpki would check it at genTime.
        .with_expiration_policy(ExpirationPolicy::Ignore)
        .build();
    let checked = tsa_cert.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        chain,
        gen_time,
        KeyUsage::required(super::token::TIME_STAMPING_OID),
        Some(options),
        None,
    );
    let listed = format!("CRL of {}", date(crl.this_update));

    match checked {
        Ok(_) => Ok(Revocation::Good(format!("{listed}, not listed"))),
        Err(webpki::Error::CertRevoked) => revoked(&list, cert_der, gen_time, &listed),
        Err(e) => Ok(Revocation::Unknown(format!("{listed} does not apply: {e}"))),
    }
}

/// Decides about a certificate that the verified CRL lists.
///
/// webpki reports `CertRevoked` only after the CRL signature verified.
fn revoked(
    list: &CertRevocationList<'_>,
    cert_der: &[u8],
    gen_time: UnixTime,
    listed: &str,
) -> Result<Revocation> {
    let Some(entry) = list
        .find_serial(serial(cert_der)?)
        .map_err(|e| invalid(&format!("CRL: {e}")))?
    else {
        return Err(invalid(
            "a CA certificate above the TSA certificate is revoked",
        ));
    };
    let when = date(entry.revocation_date);

    if token_survives(entry.reason_code, entry.revocation_date, gen_time) {
        Ok(Revocation::Good(format!(
            "{listed}: revoked {when} ({:?}), after the timestamp",
            entry.reason_code.unwrap_or(RevocationReason::Unspecified)
        )))
    } else {
        Err(invalid(&format!(
            "TSA certificate revoked {when} ({}); its tokens are not trusted",
            entry
                .reason_code
                .map_or_else(|| "no reason code".to_owned(), |r| format!("{r:?}"))
        )))
    }
}

/// Applies RFC 3161 section 4: does a token from `gen_time` stay valid?
///
/// Only the reasons that do not suggest a key compromise keep tokens from
/// before the revocation. A missing reason code invalidates all tokens.
pub(super) fn token_survives(
    reason: Option<RevocationReason>,
    revoked_at: UnixTime,
    gen_time: UnixTime,
) -> bool {
    let harmless = matches!(
        reason,
        Some(
            RevocationReason::Unspecified
                | RevocationReason::AffiliationChanged
                | RevocationReason::Superseded
                | RevocationReason::CessationOfOperation
        )
    );

    harmless && gen_time.as_secs() < revoked_at.as_secs()
}

/// Returns the raw `serialNumber` bytes of a certificate, as the CRL lists them.
///
/// ```text
/// Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL, serialNumber INTEGER, ... }, ... }
/// ```
pub(super) fn serial(cert_der: &[u8]) -> Result<&[u8]> {
    let mut tbs = Reader::new(cert_der)
        .nested(der::SEQUENCE)?
        .nested(der::SEQUENCE)?;

    if tbs.peek_tag() == Some(der::CONTEXT_0) {
        tbs.expect(der::CONTEXT_0)?;
    }

    tbs.expect(der::INTEGER)
}

/// Reads `thisUpdate` and `nextUpdate` from a CRL.
///
/// ```text
/// CertificateList ::= SEQUENCE { tbsCertList SEQUENCE { version INTEGER OPTIONAL,
///   signature SEQUENCE, issuer SEQUENCE, thisUpdate Time, nextUpdate Time OPTIONAL, ... }, ... }
/// ```
fn validity(crl_der: &[u8]) -> Result<(UnixTime, Option<UnixTime>)> {
    let mut tbs = Reader::new(crl_der)
        .nested(der::SEQUENCE)?
        .nested(der::SEQUENCE)?;

    if tbs.peek_tag() == Some(der::INTEGER) {
        tbs.expect(der::INTEGER)?;
    }

    tbs.expect(der::SEQUENCE)?;
    tbs.expect(der::SEQUENCE)?;
    let (tag, raw) = tbs.any()?;
    let this_update = der_time(tag, raw)?;
    let next_update = match tbs.peek_tag() {
        Some(tag @ (UTC_TIME | der::GENERALIZED_TIME)) => {
            let (_, raw) = tbs.any()?;
            Some(der_time(tag, raw)?)
        }
        _ => None,
    };

    Ok((this_update, next_update))
}

/// Parses a DER `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`).
///
/// RFC 5280 maps `UTCTime` years 50 to 99 to 1950 to 1999, and 00 to 49 to 2000 to 2049.
pub(super) fn der_time(tag: u8, raw: &[u8]) -> Result<UnixTime> {
    let text = std::str::from_utf8(raw).map_err(|_| invalid("CRL time is not ASCII"))?;
    let full = match (tag, text.get(..2).and_then(|y| y.parse::<u8>().ok())) {
        (UTC_TIME, Some(yy)) if yy >= 50 => format!("19{text}"),
        (UTC_TIME, Some(_)) => format!("20{text}"),
        (der::GENERALIZED_TIME, _) => text.to_owned(),
        _ => return Err(invalid("CRL time has an unknown format")),
    };
    let format = time::macros::format_description!("[year][month][day][hour][minute][second]Z");
    let seconds = time::PrimitiveDateTime::parse(&full, format)
        .map_err(|_| invalid(&format!("unsupported CRL time {text:?}")))?
        .assume_utc()
        .unix_timestamp();
    let seconds = u64::try_from(seconds).map_err(|_| invalid("CRL time is before 1970"))?;

    Ok(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        seconds,
    )))
}

/// Formats a time as `YYYY-MM-DD`, for messages.
pub(super) fn date(time: UnixTime) -> String {
    i64::try_from(time.as_secs())
        .ok()
        .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        .map_or_else(|| "an unknown date".to_owned(), |t| t.date().to_string())
}

/// Builds a format error for the revocation check.
fn invalid(what: &str) -> Error {
    Error::Format(format!("TSA revocation check: {what}"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::{Crl, RevocationReason, UnixTime, token_survives};

    /// Returns the DER of a parsed CRL, for tests that change bytes.
    pub(in crate::seal::tsa) fn der_of(crl: &Crl) -> Vec<u8> {
        crl.der.clone()
    }

    /// The freetsa.org CRL, captured 2026-12-15 (thisUpdate 2026-09-18, nextUpdate 2027-09-18).
    const CRL: &[u8] = include_bytes!("../../../tests/fixtures/freetsa.crl");

    /// Returns a time from seconds since the epoch.
    fn at(seconds: u64) -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(seconds))
    }

    #[test]
    fn crl_validity_comes_from_the_der() {
        let crl = Crl::parse(CRL).expect("parse");

        assert_eq!(crl.this_update.as_secs(), 1_789_727_455);
        assert!(crl.is_current(at(1_797_000_000)));
        assert!(!crl.is_current(at(1_821_263_456)));
    }

    #[test]
    fn rfc_3161_keeps_old_tokens_only_for_harmless_reasons() {
        let revoked = at(2_000);
        let (before, after) = (at(1_000), at(3_000));

        for reason in [
            RevocationReason::Unspecified,
            RevocationReason::AffiliationChanged,
            RevocationReason::Superseded,
            RevocationReason::CessationOfOperation,
        ] {
            assert!(token_survives(Some(reason), revoked, before), "{reason:?}");
            assert!(!token_survives(Some(reason), revoked, after), "{reason:?}");
        }

        for reason in [
            RevocationReason::KeyCompromise,
            RevocationReason::CaCompromise,
            RevocationReason::CertificateHold,
            RevocationReason::PrivilegeWithdrawn,
            RevocationReason::AaCompromise,
            RevocationReason::RemoveFromCrl,
        ] {
            assert!(!token_survives(Some(reason), revoked, before), "{reason:?}");
        }

        assert!(!token_survives(None, revoked, before));
    }
}

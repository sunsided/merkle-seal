# Test PKI for the TSA revocation check

Made with OpenSSL on 2026-12-15. The keys are not kept.

- `ca.der`: root CA (P-256, keyCertSign + cRLSign).
- `test.tsr`: RFC 3161 response (SHA-384 imprint) from a TSA certificate
  (serial `7F01`, EKU timeStamping) that `ca.der` issued.
- `superseded.crl`: the CA revokes the TSA certificate 2 s after the token's
  genTime, reason superseded. The token stays valid (RFC 3161 section 4).
- `key-compromise.crl`: the same revocation with reason keyCompromise. The
  token is not trusted.
- `older-empty.crl`: an empty CRL from the same CA with thisUpdate
  2026-01-01, still current. A replay of it must not replace a newer CRL
  that lists the revocation.
- `ocsp-*.der`: OCSP answers to a request for the TSA certificate with
  nonce `07` × 16. `good`, `superseded`, `key-compromise` and `unknown`
  come from a responder that `ca.der` issued with EKU OCSPSigning;
  `no-eku` from one without that EKU; `foreign` from one that an
  unrelated CA issued.
- `responder-revoked.crl`: revokes the OCSP responder certificate
  (serial `5001`, keyCompromise), so its answers must be refused.
- `expired-empty.crl`: an empty CRL from `ca.der` whose nextUpdate
  (2026-06-01) has passed.

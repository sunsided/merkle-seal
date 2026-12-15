# Test PKI for the TSA revocation check

Made with OpenSSL on 2026-12-15. The keys are not kept.

- `ca.der`: root CA (P-256, keyCertSign + cRLSign).
- `test.tsr`: RFC 3161 response (SHA-384 imprint) from a TSA certificate
  (serial `7F01`, EKU timeStamping) that `ca.der` issued.
- `superseded.crl`: the CA revokes the TSA certificate 2 s after the token's
  genTime, reason superseded. The token stays valid (RFC 3161 section 4).
- `key-compromise.crl`: the same revocation with reason keyCompromise. The
  token is not trusted.

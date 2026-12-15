//! HTTP client with post-quantum hybrid TLS key exchange.
//!
//! The client uses rustls with the aws-lc-rs provider and offers
//! `X25519MLKEM768` as the first key exchange group. A server without
//! ML-KEM support negotiates classical X25519 or ECDHE instead. The
//! platform trust store verifies server certificates.

use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls_platform_verifier::BuilderVerifierExt as _;

use crate::{Error, Result};

/// Timeout for one complete request to an external service.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds the shared HTTP client for sealers and data sources.
///
/// # Errors
///
/// Returns [`Error::Crypto`] when the TLS configuration is invalid, and
/// [`Error::Http`] when reqwest cannot build the client.
pub fn client() -> Result<reqwest::Client> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP384R1,
        kx_group::SECP256R1,
    ];

    let tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Crypto("TLS protocol versions"))?
        .with_platform_verifier()
        .map_err(|_| Error::Crypto("TLS platform verifier"))?
        .with_no_client_auth();

    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .user_agent(concat!("merkle-seal/", env!("CARGO_PKG_VERSION")))
        .timeout(REQUEST_TIMEOUT)
        .build()?;

    Ok(client)
}

/// Reads a response body, but stops as soon as it exceeds `max` bytes.
///
/// The body is read chunk by chunk, so an oversized answer never gets
/// buffered in full.
///
/// # Errors
///
/// Returns [`Error::Format`] when the body is longer than `max`, and
/// [`Error::Http`] when reading fails.
pub async fn read_limited(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let too_large = || Error::Format(format!("response is larger than {max} bytes"));

    if response
        .content_length()
        .is_some_and(|len| usize::try_from(len).map_or(true, |len| len > max))
    {
        return Err(too_large());
    }

    let mut body = Vec::new();

    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > max {
            return Err(too_large());
        }

        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

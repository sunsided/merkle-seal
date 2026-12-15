//! Unambiguous byte framing for hashed and signed messages.

/// Appends `bytes` with a 4-byte big-endian length prefix.
///
/// # Panics
///
/// Panics when `bytes` is longer than `u32::MAX`. Callers pass short
/// strings and envelopes that the store limits to far less.
pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("framed field is shorter than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

//! Minimal DER reader: just enough to walk a time-stamp response and its CMS token.
//!
//! The reader supports single-byte tags and definite lengths of at most
//! four bytes. It rejects all other encodings.

use crate::{Error, Result};

/// Tag of `INTEGER`.
pub const INTEGER: u8 = 0x02;

/// Tag of `BIT STRING`.
pub const BIT_STRING: u8 = 0x03;

/// Tag of `OCTET STRING`.
pub const OCTET_STRING: u8 = 0x04;

/// Tag of `NULL`.
pub const NULL: u8 = 0x05;

/// Tag of `ENUMERATED`.
pub const ENUMERATED: u8 = 0x0a;

/// Tag of `OBJECT IDENTIFIER`.
pub const OID: u8 = 0x06;

/// Tag of `GeneralizedTime`.
pub const GENERALIZED_TIME: u8 = 0x18;

/// Tag of `SEQUENCE`.
pub const SEQUENCE: u8 = 0x30;

/// Tag of `SET`.
pub const SET: u8 = 0x31;

/// Tag of `[0] EXPLICIT` (context-specific, constructed).
pub const CONTEXT_0: u8 = 0xa0;

/// Tag of `[1]` (context-specific, constructed).
pub const CONTEXT_1: u8 = 0xa1;

/// Tag of `[2]` (context-specific, constructed).
pub const CONTEXT_2: u8 = 0xa2;

/// Encodes one DER element with `tag` around `contents`.
///
/// # Panics
///
/// Panics when `contents` is longer than 4 GiB, which no request that this crate builds is.
#[must_use]
pub fn encode(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = u32::try_from(contents.len()).expect("DER element is shorter than 4 GiB");
    let mut out = vec![tag];

    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            let long = bytes.get(skip..).unwrap_or_default();
            out.push(0x80 | u8::try_from(long.len()).expect("at most 4 length bytes"));
            out.extend_from_slice(long);
        }
    }

    out.extend_from_slice(contents);

    out
}

/// A cursor over a sequence of DER elements.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    /// Bytes that are not read yet.
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Creates a reader over `input`.
    #[must_use]
    pub fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns the tag of the next element without reading it.
    #[must_use]
    pub fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    /// Reads the next element and returns its tag and contents.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a truncated element, a multi-byte tag,
    /// an indefinite length or a length longer than four bytes.
    pub fn any(&mut self) -> Result<(u8, &'a [u8])> {
        let [tag, first_len, rest @ ..] = self.input else {
            return Err(malformed("element header"));
        };

        if tag & 0x1f == 0x1f {
            return Err(malformed("multi-byte tag"));
        }

        let (len, rest) = read_length(*first_len, rest)?;

        if rest.len() < len {
            return Err(malformed("element contents"));
        }

        let (contents, rest) = rest.split_at(len);
        self.input = rest;

        Ok((*tag, contents))
    }

    /// Reads the next element and returns all its bytes: tag, length and contents.
    ///
    /// Signatures in X.509 and CMS cover these exact bytes, so callers must
    /// not re-encode them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a malformed element.
    pub fn raw(&mut self) -> Result<&'a [u8]> {
        let start = self.input;
        self.any()?;
        let used = start.len() - self.input.len();

        start.get(..used).ok_or_else(|| malformed("element bounds"))
    }

    /// Returns true when all elements were read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    /// Reads the next element and checks that its tag is `tag`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a malformed element or a different tag.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let (actual, contents) = self.any()?;

        if actual != tag {
            return Err(Error::Format(format!(
                "expected DER tag 0x{tag:02x}, found 0x{actual:02x}"
            )));
        }

        Ok(contents)
    }

    /// Reads a constructed element with tag `tag` and returns a reader over its contents.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a malformed element or a different tag.
    pub fn nested(&mut self, tag: u8) -> Result<Reader<'a>> {
        Ok(Reader::new(self.expect(tag)?))
    }
}

/// Decodes a DER length that starts with `first`.
fn read_length(first: u8, rest: &[u8]) -> Result<(usize, &[u8])> {
    if first < 0x80 {
        return Ok((usize::from(first), rest));
    }

    let count = usize::from(first & 0x7f);

    if count == 0 || count > 4 || rest.len() < count {
        return Err(malformed("element length"));
    }

    let (len_bytes, rest) = rest.split_at(count);
    let len = len_bytes
        .iter()
        .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));

    Ok((len, rest))
}

/// Builds a format error for a DER structure.
fn malformed(what: &str) -> Error {
    Error::Format(format!("malformed DER {what}"))
}

#[cfg(test)]
mod tests {
    use super::{INTEGER, Reader, SEQUENCE};

    #[test]
    fn reads_nested_short_and_long_forms() {
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend_from_slice(&[7u8; 0x80]);
        let input = [&[SEQUENCE, 0x03, INTEGER, 0x01, 0x05][..], &long].concat();

        let mut reader = Reader::new(&input);
        let mut seq = reader.nested(SEQUENCE).expect("sequence");

        assert_eq!(seq.expect(INTEGER).expect("integer"), [5]);
        assert!(seq.peek_tag().is_none());
        assert_eq!(reader.expect(0x04).expect("octets").len(), 0x80);
        assert!(reader.peek_tag().is_none());
    }

    #[test]
    fn rejects_bad_encodings() {
        assert!(Reader::new(&[SEQUENCE]).any().is_err());
        assert!(Reader::new(&[SEQUENCE, 0x80]).any().is_err());
        assert!(Reader::new(&[SEQUENCE, 0x85, 1, 1, 1, 1, 1]).any().is_err());
        assert!(Reader::new(&[SEQUENCE, 0x05, 0x00]).any().is_err());
        assert!(Reader::new(&[0x1f, 0x01, 0x00]).any().is_err());
        assert!(
            Reader::new(&[INTEGER, 0x01, 0x00])
                .expect(SEQUENCE)
                .is_err()
        );
    }
}

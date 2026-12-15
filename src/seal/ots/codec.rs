//! Binary codec for OpenTimestamps proofs.
//!
//! A timestamp is a tree. Each node holds a message, zero or more
//! attestations, and zero or more operations. Each operation transforms the
//! message and leads to a child node. Only the operations that calendars and
//! Bitcoin paths use are supported.
//!
//! shortcut: SHA-1, RIPEMD-160 and Keccak-256 operations are rejected. Add
//! them when a calendar starts to use them.

use crate::{Error, Result};

/// Magic header of a detached `.ots` file.
pub const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";

/// Major version of the `.ots` file format.
pub const MAJOR_VERSION: u8 = 1;

/// Tag of the SHA-256 operation.
pub const TAG_SHA256: u8 = 0x08;

/// Tag of the append operation.
const TAG_APPEND: u8 = 0xf0;

/// Tag of the prepend operation.
const TAG_PREPEND: u8 = 0xf1;

/// Tag of the reverse operation.
const TAG_REVERSE: u8 = 0xf2;

/// Tag of the hexlify operation.
const TAG_HEXLIFY: u8 = 0xf3;

/// Marker for "another branch follows".
const TAG_FORK: u8 = 0xff;

/// Marker for an attestation.
const TAG_ATTESTATION: u8 = 0x00;

/// Attestation tag of a pending calendar attestation.
const PENDING_TAG: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

/// Attestation tag of a Bitcoin block header attestation.
const BITCOIN_TAG: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];

/// Largest message that an operation may produce, as in the reference client.
const MAX_MSG_LEN: usize = 4096;

/// Largest variable-length byte field.
const MAX_VARBYTES: usize = 8192;

/// Largest nesting depth of the timestamp tree.
const MAX_DEPTH: usize = 256;

/// Largest calendar URI length, as in the reference client.
const MAX_URI_LEN: usize = 1000;

/// One message transformation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `msg = SHA-256(msg)`.
    Sha256,
    /// `msg = msg || arg`.
    Append(Vec<u8>),
    /// `msg = arg || msg`.
    Prepend(Vec<u8>),
    /// `msg = reverse(msg)`.
    Reverse,
    /// `msg = lowercase_hex(msg)`.
    Hexlify,
}

impl Op {
    /// Applies the operation to `msg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the result is longer than 4096 bytes.
    pub fn apply(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Self::Sha256 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, msg)
                .as_ref()
                .to_vec(),
            Self::Append(arg) => [msg, arg].concat(),
            Self::Prepend(arg) => [arg.as_slice(), msg].concat(),
            Self::Reverse => msg.iter().rev().copied().collect(),
            Self::Hexlify => hex::encode(msg).into_bytes(),
        };

        if out.len() > MAX_MSG_LEN {
            return Err(Error::Format("OTS message too long".into()));
        }

        Ok(out)
    }

    /// Writes the tag and the argument of the operation.
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Sha256 => out.push(TAG_SHA256),
            Self::Append(arg) => {
                out.push(TAG_APPEND);
                write_varbytes(out, arg);
            }
            Self::Prepend(arg) => {
                out.push(TAG_PREPEND);
                write_varbytes(out, arg);
            }
            Self::Reverse => out.push(TAG_REVERSE),
            Self::Hexlify => out.push(TAG_HEXLIFY),
        }
    }
}

/// A claim that a message existed at some point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attestation {
    /// The calendar at this URI promises a later Bitcoin attestation.
    Pending(String),
    /// The message is the Merkle root of this Bitcoin block.
    Bitcoin(u64),
    /// An attestation type that this codec does not know. It is kept as is.
    Unknown {
        /// Attestation type tag.
        tag: [u8; 8],
        /// Raw payload.
        payload: Vec<u8>,
    },
}

impl Attestation {
    /// Writes the attestation, without the leading `0x00` marker.
    fn write(&self, out: &mut Vec<u8>) {
        let (tag, payload) = match self {
            Self::Pending(uri) => {
                let mut payload = Vec::new();
                write_varbytes(&mut payload, uri.as_bytes());
                (PENDING_TAG, payload)
            }
            Self::Bitcoin(height) => {
                let mut payload = Vec::new();
                write_varuint(&mut payload, *height);
                (BITCOIN_TAG, payload)
            }
            Self::Unknown { tag, payload } => (*tag, payload.clone()),
        };

        out.extend_from_slice(&tag);
        write_varbytes(out, &payload);
    }
}

/// One node of a timestamp tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    /// Message at this node.
    pub msg: Vec<u8>,
    /// Attestations of `msg`.
    pub attestations: Vec<Attestation>,
    /// Operations on `msg` and the child node each one leads to.
    pub ops: Vec<(Op, Timestamp)>,
}

impl Timestamp {
    /// Creates a node with no attestations and no operations.
    #[must_use]
    pub fn new(msg: Vec<u8>) -> Self {
        Self {
            msg,
            attestations: Vec::new(),
            ops: Vec::new(),
        }
    }

    /// Adds `op` as a new branch and returns the child node.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the result is longer than 4096 bytes.
    ///
    /// # Panics
    ///
    /// Does not panic: the branch is pushed right before it is returned.
    pub fn push_op(&mut self, op: Op) -> Result<&mut Timestamp> {
        let child = Timestamp::new(op.apply(&self.msg)?);
        self.ops.push((op, child));

        Ok(&mut self.ops.last_mut().expect("branch was pushed above").1)
    }

    /// Merges `other` into `self`. Both must have the same message.
    ///
    /// Equal operations merge recursively. Equal attestations appear once.
    pub fn merge(&mut self, other: Timestamp) {
        debug_assert_eq!(self.msg, other.msg, "merge needs equal messages");

        for attestation in other.attestations {
            if !self.attestations.contains(&attestation) {
                self.attestations.push(attestation);
            }
        }

        for (op, child) in other.ops {
            match self.ops.iter_mut().find(|(existing, _)| *existing == op) {
                Some((_, own)) => own.merge(child),
                None => self.ops.push((op, child)),
            }
        }
    }

    /// Returns all attestations in the tree with the message they attest.
    #[must_use]
    pub fn all_attestations(&self) -> Vec<(&[u8], &Attestation)> {
        let mut out = Vec::new();
        let mut stack = vec![self];

        while let Some(node) = stack.pop() {
            out.extend(node.attestations.iter().map(|a| (node.msg.as_slice(), a)));
            stack.extend(node.ops.iter().map(|(_, child)| child));
        }

        out
    }

    /// Returns a mutable reference to the first node with message `msg`.
    pub fn find_mut(&mut self, msg: &[u8]) -> Option<&mut Timestamp> {
        if self.msg == msg {
            return Some(self);
        }

        self.ops
            .iter_mut()
            .find_map(|(_, child)| child.find_mut(msg))
    }

    /// Serializes the tree in the OpenTimestamps format.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when a node has neither attestations nor operations.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<()> {
        let count = self.attestations.len() + self.ops.len();

        if count == 0 {
            return Err(Error::Format("OTS node without branches".into()));
        }

        let mut index = 0;

        for attestation in &self.attestations {
            index += 1;
            write_fork_marker(out, index, count);
            out.push(TAG_ATTESTATION);
            attestation.write(out);
        }

        for (op, child) in &self.ops {
            index += 1;
            write_fork_marker(out, index, count);
            op.write(out);
            child.write(out)?;
        }

        Ok(())
    }

    /// Parses a timestamp tree for the start message `msg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] on malformed input, unsupported operations,
    /// too deep trees and trailing bytes.
    pub fn parse(msg: Vec<u8>, input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input, depth: 0 };
        let timestamp = reader.timestamp(msg)?;

        if !reader.input.is_empty() {
            return Err(Error::Format("trailing bytes after OTS timestamp".into()));
        }

        Ok(timestamp)
    }
}

/// Writes `0xff` before every branch except the last one.
fn write_fork_marker(out: &mut Vec<u8>, index: usize, count: usize) {
    if index < count {
        out.push(TAG_FORK);
    }
}

/// A detached `.ots` file for a SHA-256 file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedFile {
    /// SHA-256 digest of the stamped file.
    pub digest: [u8; 32],
    /// Timestamp tree that starts at `digest`.
    pub timestamp: Timestamp,
}

impl DetachedFile {
    /// Serializes the `.ots` file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the tree has an empty node.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::from(MAGIC);
        out.push(MAJOR_VERSION);
        out.push(TAG_SHA256);
        out.extend_from_slice(&self.digest);
        self.timestamp.write(&mut out)?;

        Ok(out)
    }

    /// Parses an `.ots` file whose file hash operation is SHA-256.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a wrong header, version or hash
    /// operation, and for a malformed timestamp.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let rest = input
            .strip_prefix(MAGIC)
            .ok_or_else(|| Error::Format("not an OTS file".into()))?;

        let Some((&[version, file_op], rest)) = rest.split_first_chunk::<2>() else {
            return Err(Error::Format("OTS header too short".into()));
        };

        if version != MAJOR_VERSION || file_op != TAG_SHA256 {
            return Err(Error::Format("unsupported OTS version or file hash".into()));
        }

        let Some((digest, rest)) = rest.split_first_chunk::<32>() else {
            return Err(Error::Format("OTS digest too short".into()));
        };

        Ok(Self {
            digest: *digest,
            timestamp: Timestamp::parse(digest.to_vec(), rest)?,
        })
    }
}

/// Cursor over OTS input with a depth counter.
struct Reader<'a> {
    /// Bytes that are not read yet.
    input: &'a [u8],
    /// Current nesting depth.
    depth: usize,
}

impl Reader<'_> {
    /// Reads one byte.
    fn byte(&mut self) -> Result<u8> {
        let (&first, rest) = self
            .input
            .split_first()
            .ok_or_else(|| Error::Format("OTS input ends too early".into()))?;
        self.input = rest;

        Ok(first)
    }

    /// Reads exactly `len` bytes.
    fn bytes(&mut self, len: usize) -> Result<&[u8]> {
        if self.input.len() < len {
            return Err(Error::Format("OTS input ends too early".into()));
        }

        let (head, rest) = self.input.split_at(len);
        self.input = rest;

        Ok(head)
    }

    /// Reads an unsigned LEB128 integer of at most 63 bits.
    fn varuint(&mut self) -> Result<u64> {
        let mut value = 0u64;

        for shift in (0..63).step_by(7) {
            let b = self.byte()?;
            value |= u64::from(b & 0x7f) << shift;

            if b & 0x80 == 0 {
                return Ok(value);
            }
        }

        Err(Error::Format("OTS varuint too long".into()))
    }

    /// Reads a length-prefixed byte string of at most `max` bytes.
    fn varbytes(&mut self, max: usize) -> Result<Vec<u8>> {
        let len = usize::try_from(self.varuint()?)
            .ok()
            .filter(|len| *len <= max)
            .ok_or_else(|| Error::Format("OTS byte field too long".into()))?;

        Ok(self.bytes(len)?.to_vec())
    }

    /// Reads one timestamp node for message `msg`.
    fn timestamp(&mut self, msg: Vec<u8>) -> Result<Timestamp> {
        self.depth += 1;

        if self.depth > MAX_DEPTH {
            return Err(Error::Format("OTS tree too deep".into()));
        }

        let mut node = Timestamp::new(msg);
        let mut tag = self.byte()?;

        while tag == TAG_FORK {
            let branch_tag = self.byte()?;
            self.branch(&mut node, branch_tag)?;
            tag = self.byte()?;
        }

        self.branch(&mut node, tag)?;
        self.depth -= 1;

        Ok(node)
    }

    /// Reads one branch (an attestation or an operation) into `node`.
    fn branch(&mut self, node: &mut Timestamp, tag: u8) -> Result<()> {
        if tag == TAG_ATTESTATION {
            let attestation = self.attestation()?;
            node.attestations.push(attestation);

            return Ok(());
        }

        let op = self.op(tag)?;
        let child = self.timestamp(op.apply(&node.msg)?)?;
        node.ops.push((op, child));

        Ok(())
    }

    /// Reads an operation with tag `tag`.
    fn op(&mut self, tag: u8) -> Result<Op> {
        match tag {
            TAG_SHA256 => Ok(Op::Sha256),
            TAG_APPEND => Ok(Op::Append(self.varbytes(MAX_MSG_LEN)?)),
            TAG_PREPEND => Ok(Op::Prepend(self.varbytes(MAX_MSG_LEN)?)),
            TAG_REVERSE => Ok(Op::Reverse),
            TAG_HEXLIFY => Ok(Op::Hexlify),
            other => Err(Error::Format(format!(
                "unsupported OTS operation 0x{other:02x}"
            ))),
        }
    }

    /// Reads an attestation after its `0x00` marker.
    fn attestation(&mut self) -> Result<Attestation> {
        let tag: [u8; 8] = self.bytes(8)?.try_into().expect("bytes(8) returns 8 bytes");
        let payload = self.varbytes(MAX_VARBYTES)?;
        let mut inner = Reader {
            input: &payload,
            depth: 0,
        };

        let attestation = match tag {
            PENDING_TAG => {
                let uri = String::from_utf8(inner.varbytes(MAX_URI_LEN)?)
                    .map_err(|_| Error::Format("OTS calendar URI is not UTF-8".into()))?;
                Attestation::Pending(uri)
            }
            BITCOIN_TAG => Attestation::Bitcoin(inner.varuint()?),
            _ => return Ok(Attestation::Unknown { tag, payload }),
        };

        if !inner.input.is_empty() {
            return Err(Error::Format("trailing bytes in OTS attestation".into()));
        }

        Ok(attestation)
    }
}

/// Writes an unsigned LEB128 integer.
fn write_varuint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = u8::try_from(value & 0x7f).expect("value is masked to 7 bits");
        value >>= 7;

        if value == 0 {
            out.push(low);
            return;
        }

        out.push(low | 0x80);
    }
}

/// Writes a length-prefixed byte string.
fn write_varbytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_varuint(out, u64::try_from(bytes.len()).expect("usize fits in u64"));
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::{Attestation, DetachedFile, Op, Timestamp};

    /// Builds a detached file with a nonce, a fork and two attestation kinds.
    fn sample() -> DetachedFile {
        let digest = [0x11; 32];
        let mut root = Timestamp::new(digest.to_vec());
        let commitment = root
            .push_op(Op::Append(vec![0xaa; 16]))
            .and_then(|n| n.push_op(Op::Sha256))
            .expect("short messages");

        commitment.attestations.push(Attestation::Pending(
            "https://alice.btc.calendar.opentimestamps.org".into(),
        ));
        commitment
            .push_op(Op::Prepend(vec![1, 2, 3]))
            .and_then(|n| n.push_op(Op::Sha256))
            .expect("short messages")
            .attestations
            .push(Attestation::Bitcoin(876_543));

        DetachedFile {
            digest,
            timestamp: root,
        }
    }

    #[test]
    fn file_round_trips() {
        let file = sample();
        let bytes = file.to_bytes().expect("serialize");

        assert_eq!(DetachedFile::parse(&bytes).expect("parse"), file);
    }

    #[test]
    fn attestations_are_found_with_their_messages() {
        let file = sample();
        let found = file.timestamp.all_attestations();

        assert_eq!(found.len(), 2);
        assert!(
            found
                .iter()
                .any(|(_, a)| **a == Attestation::Bitcoin(876_543))
        );
    }

    #[test]
    fn merge_combines_equal_branches() {
        let mut a = sample().timestamp;
        let b = sample().timestamp;
        a.merge(b);

        assert_eq!(a, sample().timestamp);
    }

    #[test]
    fn malformed_input_is_rejected() {
        let bytes = sample().to_bytes().expect("serialize");

        assert!(DetachedFile::parse(&bytes[..bytes.len() - 1]).is_err());
        assert!(DetachedFile::parse(&[bytes.as_slice(), &[0]].concat()).is_err());
        assert!(DetachedFile::parse(&bytes[1..]).is_err());
        assert!(Timestamp::parse(vec![0; 32], &[0x02]).is_err());
        assert!(Timestamp::parse(vec![0; 32], &[0x08; 300]).is_err());
    }
}

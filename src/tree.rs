//! Append-only Merkle tree with the RFC 6962 / RFC 9162 structure.
//!
//! The tree has no I/O. It works on a slice of leaf hashes. Each tree size `n`
//! has exactly one root, so a root that a seal records stays valid when the
//! log grows.
//!
//! ```mermaid
//! graph TD
//!     R["root(5) = node(k=4)"] --> A["root(0..4)"]
//!     R --> E["leaf 4"]
//!     A --> B["root(0..2)"]
//!     A --> C["root(2..4)"]
//!     B --> L0["leaf 0"]
//!     B --> L1["leaf 1"]
//!     C --> L2["leaf 2"]
//!     C --> L3["leaf 3"]
//! ```
//!
//! The split point `k` is the largest power of two that is smaller than `n`.
//! All recursion follows this split, so the depth is at most 64.

use aws_lc_rs::digest;

/// Hash function and domain separation for a Merkle tree.
pub trait TreeHasher {
    /// Fixed-size hash output.
    type Hash: Copy + Eq + AsRef<[u8]> + std::fmt::Debug;

    /// Returns the root of the empty tree, `H("")`.
    fn empty() -> Self::Hash;

    /// Returns the leaf hash `H(0x00 || data)`.
    fn leaf(data: &[u8]) -> Self::Hash;

    /// Returns the interior node hash `H(0x01 || left || right)`.
    fn node(left: &Self::Hash, right: &Self::Hash) -> Self::Hash;
}

/// SHA-384 tree hasher. This is the hasher that the audit log uses.
///
/// SHA-384 keeps 192 bits of preimage security against Grover search.
#[derive(Debug, Clone, Copy)]
pub struct Sha384;

/// A SHA-384 hash value: a leaf, an interior node or a root.
pub type Hash = [u8; 48];

impl TreeHasher for Sha384 {
    type Hash = Hash;

    fn empty() -> Hash {
        hash_parts(&digest::SHA384, &[])
    }

    fn leaf(data: &[u8]) -> Hash {
        hash_parts(&digest::SHA384, &[&[0x00], data])
    }

    fn node(left: &Hash, right: &Hash) -> Hash {
        hash_parts(&digest::SHA384, &[&[0x01], left, right])
    }
}

/// Hashes the concatenation of `parts` into a fixed-size array.
///
/// # Panics
///
/// Panics when `N` is not the output length of `alg`. All callers in this
/// crate pair the algorithm with its own output length.
fn hash_parts<const N: usize>(alg: &'static digest::Algorithm, parts: &[&[u8]]) -> [u8; N] {
    let mut ctx = digest::Context::new(alg);

    for part in parts {
        ctx.update(part);
    }

    ctx.finish()
        .as_ref()
        .try_into()
        .expect("caller pairs the digest algorithm with its output length")
}

/// Returns the largest power of two that is smaller than `n`.
///
/// `n` must be at least 2.
fn split(n: usize) -> usize {
    debug_assert!(n >= 2, "split needs at least two leaves");
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Computes the Merkle tree hash of `leaves` (RFC 9162, section 2.1.1).
///
/// The recursion depth is at most `log2(leaves.len()) + 1`.
#[must_use]
pub fn root<H: TreeHasher>(leaves: &[H::Hash]) -> H::Hash {
    match leaves {
        [] => H::empty(),
        [single] => *single,
        _ => {
            let k = split(leaves.len());
            H::node(&root::<H>(&leaves[..k]), &root::<H>(&leaves[k..]))
        }
    }
}

/// Computes the inclusion proof for leaf `index` in the tree of the first
/// `size` leaves (RFC 9162, section 2.1.3.1).
///
/// Returns `None` when `index >= size` or when `size > leaves.len()`.
#[must_use]
pub fn inclusion_proof<H: TreeHasher>(
    leaves: &[H::Hash],
    index: usize,
    size: usize,
) -> Option<Vec<H::Hash>> {
    if index >= size || size > leaves.len() {
        return None;
    }

    let mut path = Vec::new();
    collect_path::<H>(&leaves[..size], index, &mut path);

    Some(path)
}

/// Appends the audit path of `index` in `leaves` to `path`, leaf level first.
fn collect_path<H: TreeHasher>(leaves: &[H::Hash], index: usize, path: &mut Vec<H::Hash>) {
    if leaves.len() <= 1 {
        return;
    }

    let k = split(leaves.len());

    if index < k {
        collect_path::<H>(&leaves[..k], index, path);
        path.push(root::<H>(&leaves[k..]));
    } else {
        collect_path::<H>(&leaves[k..], index - k, path);
        path.push(root::<H>(&leaves[..k]));
    }
}

/// Verifies an inclusion proof (RFC 9162, section 2.1.3.2).
#[must_use]
pub fn verify_inclusion<H: TreeHasher>(
    leaf: &H::Hash,
    index: u64,
    size: u64,
    path: &[H::Hash],
    expected_root: &H::Hash,
) -> bool {
    if index >= size {
        return false;
    }

    let mut f_n = index;
    let mut s_n = size - 1;
    let mut r = *leaf;

    for p in path {
        if s_n == 0 {
            return false;
        }

        if f_n & 1 == 1 || f_n == s_n {
            r = H::node(p, &r);
            strip_right_edge(&mut f_n, &mut s_n);
        } else {
            r = H::node(&r, p);
        }

        f_n >>= 1;
        s_n >>= 1;
    }

    s_n == 0 && r == *expected_root
}

/// Shifts both indices right while `f_n` is even and not zero.
///
/// This skips the levels where the node at `f_n` is the right edge of the
/// tree and has no sibling.
fn strip_right_edge(f_n: &mut u64, s_n: &mut u64) {
    while *f_n & 1 == 0 && *f_n != 0 {
        *f_n >>= 1;
        *s_n >>= 1;
    }
}

/// Computes the consistency proof between the tree of the first `old` leaves
/// and the tree of the first `new` leaves (RFC 9162, section 2.1.4.1).
///
/// Returns `None` unless `0 < old <= new <= leaves.len()`.
#[must_use]
pub fn consistency_proof<H: TreeHasher>(
    leaves: &[H::Hash],
    old: usize,
    new: usize,
) -> Option<Vec<H::Hash>> {
    if old == 0 || old > new || new > leaves.len() {
        return None;
    }

    let mut proof = Vec::new();
    collect_subproof::<H>(&leaves[..new], old, true, &mut proof);

    Some(proof)
}

/// Appends `SUBPROOF(m, leaves, complete)` to `proof`.
fn collect_subproof<H: TreeHasher>(
    leaves: &[H::Hash],
    m: usize,
    complete: bool,
    proof: &mut Vec<H::Hash>,
) {
    if m == leaves.len() {
        if !complete {
            proof.push(root::<H>(leaves));
        }

        return;
    }

    let k = split(leaves.len());

    if m <= k {
        collect_subproof::<H>(&leaves[..k], m, complete, proof);
        proof.push(root::<H>(&leaves[k..]));
    } else {
        collect_subproof::<H>(&leaves[k..], m - k, false, proof);
        proof.push(root::<H>(&leaves[..k]));
    }
}

/// Verifies a consistency proof (RFC 9162, section 2.1.4.2).
#[must_use]
pub fn verify_consistency<H: TreeHasher>(
    old_size: u64,
    new_size: u64,
    old_root: &H::Hash,
    new_root: &H::Hash,
    proof: &[H::Hash],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }

    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }

    let mut nodes = Vec::with_capacity(proof.len() + 1);

    if old_size.is_power_of_two() {
        nodes.push(*old_root);
    }

    nodes.extend_from_slice(proof);

    let Some((first, rest)) = nodes.split_first() else {
        return false;
    };

    let mut f_n = old_size - 1;
    let mut s_n = new_size - 1;

    while f_n & 1 == 1 {
        f_n >>= 1;
        s_n >>= 1;
    }

    let mut f_r = *first;
    let mut s_r = *first;

    for c in rest {
        if s_n == 0 {
            return false;
        }

        if f_n & 1 == 1 || f_n == s_n {
            f_r = H::node(c, &f_r);
            s_r = H::node(c, &s_r);
            strip_right_edge(&mut f_n, &mut s_n);
        } else {
            s_r = H::node(&s_r, c);
        }

        f_n >>= 1;
        s_n >>= 1;
    }

    f_r == *old_root && s_r == *new_root && s_n == 0
}

#[cfg(test)]
mod tests {
    use super::{
        Sha384, TreeHasher, consistency_proof, digest, hash_parts, inclusion_proof, root,
        verify_consistency, verify_inclusion,
    };

    /// SHA-256 hasher. It exists only to check the structure against the
    /// RFC 6962 reference vectors.
    struct Sha256;

    impl TreeHasher for Sha256 {
        type Hash = [u8; 32];

        fn empty() -> [u8; 32] {
            hash_parts(&digest::SHA256, &[])
        }

        fn leaf(data: &[u8]) -> [u8; 32] {
            hash_parts(&digest::SHA256, &[&[0x00], data])
        }

        fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
            hash_parts(&digest::SHA256, &[&[0x01], left, right])
        }
    }

    /// Leaf inputs of the certificate-transparency reference test vectors.
    const RFC6962_LEAVES: [&[u8]; 8] = [
        b"",
        b"\x00",
        b"\x10",
        b"\x20\x21",
        b"\x30\x31",
        b"\x40\x41\x42\x43",
        b"\x50\x51\x52\x53\x54\x55\x56\x57",
        b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
    ];

    /// Expected roots for the first 1..=8 reference leaves.
    const RFC6962_ROOTS: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    /// Builds `n` distinct SHA-384 leaves.
    fn leaves(n: usize) -> Vec<[u8; 48]> {
        (0..n).map(|i| Sha384::leaf(&i.to_be_bytes())).collect()
    }

    #[test]
    fn rfc6962_reference_roots() {
        let hashed: Vec<_> = RFC6962_LEAVES.iter().map(|d| Sha256::leaf(d)).collect();

        assert_eq!(
            hex::encode(root::<Sha256>(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        for (n, expected) in RFC6962_ROOTS.iter().enumerate() {
            assert_eq!(
                hex::encode(root::<Sha256>(&hashed[..=n])),
                *expected,
                "size {}",
                n + 1
            );
        }
    }

    #[test]
    fn inclusion_round_trips_and_rejects_tampering() {
        let all = leaves(64);

        for size in 1..=64 {
            let tree_root = root::<Sha384>(&all[..size]);

            for index in 0..size {
                let path = inclusion_proof::<Sha384>(&all, index, size).expect("valid range");
                let (i, n) = (index as u64, size as u64);
                assert!(verify_inclusion::<Sha384>(
                    &all[index],
                    i,
                    n,
                    &path,
                    &tree_root
                ));

                let mut bad_leaf = all[index];
                bad_leaf[0] ^= 1;
                assert!(!verify_inclusion::<Sha384>(
                    &bad_leaf, i, n, &path, &tree_root
                ));

                if let Some(first) = path.first() {
                    let mut bad_path = path.clone();
                    bad_path[0] = Sha384::node(first, first);
                    assert!(!verify_inclusion::<Sha384>(
                        &all[index],
                        i,
                        n,
                        &bad_path,
                        &tree_root
                    ));
                }
            }
        }
    }

    #[test]
    fn consistency_round_trips_and_rejects_tampering() {
        let all = leaves(64);

        for new in 1..=64 {
            let new_root = root::<Sha384>(&all[..new]);

            for old in 1..=new {
                let old_root = root::<Sha384>(&all[..old]);
                let proof = consistency_proof::<Sha384>(&all, old, new).expect("valid range");
                let (m, n) = (old as u64, new as u64);
                assert!(verify_consistency::<Sha384>(
                    m, n, &old_root, &new_root, &proof
                ));

                let mut bad_root = old_root;
                bad_root[5] ^= 1;
                assert!(!verify_consistency::<Sha384>(
                    m, n, &bad_root, &new_root, &proof
                ));
            }
        }
    }

    #[test]
    fn out_of_range_requests_return_none() {
        let all = leaves(4);

        assert!(inclusion_proof::<Sha384>(&all, 4, 4).is_none());
        assert!(inclusion_proof::<Sha384>(&all, 0, 5).is_none());
        assert!(consistency_proof::<Sha384>(&all, 0, 4).is_none());
        assert!(consistency_proof::<Sha384>(&all, 3, 2).is_none());
    }
}

//! Unit tests for the Merkle tree helpers in `src/merkle.rs`.
//! Moved from inline `#[cfg(test)]` per project convention:
//! both `merkle_root` and `session_leaf` are public and need no private access.

use sha2::{Digest, Sha256};
use zemtik::merkle::{merkle_root, session_leaf};

#[test]
fn merkle_root_empty_is_zeros() {
    assert_eq!(merkle_root(&[]), [0u8; 32]);
}

#[test]
fn merkle_root_single_leaf_is_leaf() {
    let leaf = [0x42u8; 32];
    assert_eq!(merkle_root(&[leaf]), leaf);
}

#[test]
fn merkle_root_two_leaves() {
    let left = [0x01u8; 32];
    let right = [0x02u8; 32];
    let mut hasher = Sha256::new();
    hasher.update([0x01u8]);
    hasher.update(left);
    hasher.update(right);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(merkle_root(&[left, right]), expected);
}

#[test]
fn merkle_root_odd_leaves_duplicates_last() {
    let a = [0x01u8; 32];
    let b = [0x02u8; 32];
    let c = [0x03u8; 32];
    // c is duplicated to make 4 leaves: a,b,c,c → two pairs
    let root_with_dup = merkle_root(&[a, b, c, c]);
    assert_eq!(merkle_root(&[a, b, c]), root_with_dup);
}

#[test]
fn session_leaf_is_rfc6962_prefix() {
    let req = [0x01u8; 32];
    let resp = [0x02u8; 32];
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(req);
    hasher.update(resp);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(session_leaf(&req, &resp), expected);
}

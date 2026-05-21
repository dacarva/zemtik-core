use sha2::{Digest, Sha256};

/// Compute a Merkle root from a list of leaf hashes using RFC6962 binary tree hashing.
///
/// Empty list: returns all-zeros (convention, not valid in production sessions).
/// Single leaf: returns the leaf hash directly (no parent needed).
/// Otherwise: pairs leaves and computes interior nodes as SHA-256(0x01 || left || right).
/// Odd number of leaves: the last leaf is duplicated (same as Bitcoin, RFC 6962).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    if leaves.len() == 1 {
        return leaves[0];
    }

    let mut current: Vec<[u8; 32]> = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        let mut i = 0;
        while i < current.len() {
            let left = current[i];
            let right = if i + 1 < current.len() {
                current[i + 1]
            } else {
                current[i] // duplicate last leaf for odd-length
            };
            let mut hasher = Sha256::new();
            hasher.update([0x01]); // RFC6962 interior node prefix
            hasher.update(left);
            hasher.update(right);
            next.push(hasher.finalize().into());
            i += 2;
        }
        current = next;
    }
    current[0]
}

/// Compute a single Merkle leaf for a session exchange.
///
/// Input: SHA-256 hashes of the request and response bytes.
/// Algorithm: SHA-256(0x00 || req_hash || resp_hash) — RFC6962 leaf prefix.
///
/// This is the canonical leaf format for sessions recorded in `receipts.db`.
pub fn session_leaf(req_hash: &[u8; 32], resp_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(req_hash);
    hasher.update(resp_hash);
    hasher.finalize().into()
}

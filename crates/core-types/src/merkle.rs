//! Generic binary Merkle inclusion verifier mirroring `lean/monetary-invariants/MonetaryInvariants/MerkleSpec.lean`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    pub dir: Direction,
    pub sibling: u64,
}

/// Recomputes the Merkle root from a leaf digest and bottom-up proof steps using compression function `hash`.
pub fn compute_root<F>(hash: F, leaf: u64, proof: &[ProofStep]) -> u64
where
    F: Fn(u64, u64) -> u64,
{
    let mut cur = leaf;
    for step in proof {
        cur = match step.dir {
            Direction::Left => hash(cur, step.sibling),
            Direction::Right => hash(step.sibling, cur),
        };
    }
    cur
}

/// Verifies whether `(leaf, proof)` authenticates against `expected_root` under the abstract
/// `MerkleSpec.lean` model.
///
/// **WARNING:** This abstract verifier mirrors `MerkleSpec.lean` (for differential vector tests
/// only) and performs neither leaf/node domain separation nor tree-depth checks. Consensus code
/// MUST NOT use it. Use [`verify_domain_merkle_proof`] once it is admitted (ARCHITECTURE.md §8(a)).
pub fn verify_merkle_proof<F>(hash: F, leaf: u64, proof: &[ProofStep], expected_root: u64) -> bool
where
    F: Fn(u64, u64) -> u64,
{
    compute_root(hash, leaf, proof) == expected_root
}

/// Deterministic 64-bit mixing compression function matching `ExportVectors.lean` for cross-language vector verification.
/// NOTE: For differential Lean <-> Rust testing only; NOT a cryptographic hash function.
pub fn test_mix_hash(a: u64, b: u64) -> u64 {
    a.wrapping_mul(6364136223846793005)
        .wrapping_add(b.wrapping_mul(1442695040888963407))
        .wrapping_add(1)
}

// ---------------------------------------------------------------------------------------------
// Domain-separated Merkle tree (Lean spec, proofs and vectors: `lean/domain-merkle`)
// ---------------------------------------------------------------------------------------------
//
// Tree shape (normative for `verify_domain_merkle_proof`, `domain_merkle_root`,
// `domain_merkle_proof`):
//
// 1. For `n = leaf_count >= 1`, let `d = expected_merkle_depth(n) = ceil(log2 n)` and `w = 2^d`.
// 2. Leaf level (width `w`): position `i < n` holds `H(LEAF_DOMAIN_TAG || leaf_bytes_i)`;
//    positions `n <= i < w` hold the fixed sentinel `padding_digest() = H(PADDING_DOMAIN_TAG)`.
//    The last leaf is NEVER duplicated (Bitcoin-style duplication is what makes
//    CVE-2012-2459 possible).
// 3. Every internal node is `H(NODE_DOMAIN_TAG || left || right)`, including all-padding subtrees.
// 4. A proof for index `i` is exactly `d` sibling digests, bottom-up; the bit `(i >> k) & 1`
//    selects whether the running digest is the left (0) or right (1) input at level `k`.
//
// Hash contract: `hash_domain(tag, data)` MUST compute a collision-resistant `H(tag || data)`
// with `tag` absorbed as a one-byte prefix in the same instance (not a per-tag key or
// personalization that changes the security reduction). The three tags make leaf digests,
// internal nodes, and padding pairwise distinct under collision resistance.

/// Domain separation prefix for leaf digests (`0x00 || leaf_bytes`).
pub const LEAF_DOMAIN_TAG: u8 = 0x00;

/// Domain separation prefix for internal Merkle nodes (`0x01 || left || right`).
pub const NODE_DOMAIN_TAG: u8 = 0x01;

/// Domain separation prefix for the padding sentinel (`0x02`, empty payload).
pub const PADDING_DOMAIN_TAG: u8 = 0x02;

/// Padding digest `H(PADDING_DOMAIN_TAG)` filling leaf positions `leaf_count..2^depth`.
#[inline]
pub fn padding_digest<H>(hash_domain: &H) -> [u8; 32]
where
    H: Fn(u8, &[u8]) -> [u8; 32],
{
    hash_domain(PADDING_DOMAIN_TAG, &[])
}

/// Exact binary Merkle tree depth `ceil(log2(leaf_count))` for a non-empty tree (`None` if `leaf_count == 0`).
///
/// Single-leaf trees (`leaf_count == 1`) have depth `0`.
#[inline]
pub const fn expected_merkle_depth(leaf_count: u64) -> Option<usize> {
    if leaf_count == 0 {
        None
    } else if leaf_count == 1 {
        Some(0)
    } else {
        Some((64 - (leaf_count - 1).leading_zeros()) as usize)
    }
}

/// Computes a domain-separated internal node hash `H(NODE_DOMAIN_TAG || left || right)`.
#[inline]
pub fn hash_internal_node<H>(hash_domain: &H, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32]
where
    H: Fn(u8, &[u8]) -> [u8; 32],
{
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    hash_domain(NODE_DOMAIN_TAG, &buf)
}

/// Domain-separated, depth-checked Merkle inclusion verifier (fixes PR #46).
///
/// Verifies that `leaf_bytes` sits at `leaf_index` in the padded tree described in the
/// "Tree shape" section above, whose root is `expected_root`.
///
/// Security properties (assuming `hash_domain` meets the hash contract above):
/// 1. **Leaf/node separation:** the `0x00` leaf and `0x01` node tags stop an internal node from
///    verifying as a leaf (the second-preimage forgery from PR #46).
/// 2. **Exact depth:** `proof.len() == expected_merkle_depth(leaf_count)` and
///    `leaf_index < leaf_count` reject empty or truncated proofs for multi-leaf trees. Valid
///    single-leaf trees (`leaf_count == 1`, empty proof) are still accepted.
/// 3. **No duplicate-leaf ambiguity (CVE-2012-2459):** this holds *because builders pad with
///    [`padding_digest`] and never duplicate the last leaf*. No real leaf digest can equal the
///    padding sentinel, so `{a, b, c}` and `{a, b, c, c}` have different roots, and no proof can
///    put a real leaf in a padding position.
///
/// **`leaf_count` is caller-supplied and NOT authenticated by this function.** Lying about it can
/// never make a non-member verify without a hash collision on that opening's path (Lean:
/// `SoundnessStmt`, `PaddingStmt`, `CrossDepthSoundnessStmt`). But two counts with the same depth
/// (e.g. 5 and 8) accept the same proofs. Consensus callers MUST take `leaf_count` from committed
/// data (e.g. a header or transaction field covered by the signature or PoW), never from the prover.
///
/// Status: prototype, not admitted to consensus. `DomainMerkleSpec.lean` specifies and proves a Lean
/// model of this function; CI compares the two on test vectors only. Do not call from consensus code
/// until it is admitted under ARCHITECTURE.md §8(a) (registry entry in `lean/consensus-registry.yaml`).
pub fn verify_domain_merkle_proof<H>(
    hash_domain: H,
    leaf_bytes: &[u8],
    leaf_index: u64,
    leaf_count: u64,
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool
where
    H: Fn(u8, &[u8]) -> [u8; 32],
{
    let Some(depth) = expected_merkle_depth(leaf_count) else {
        return false;
    };
    if leaf_index >= leaf_count || proof.len() != depth {
        return false;
    }

    let mut cur = hash_domain(LEAF_DOMAIN_TAG, leaf_bytes);
    let mut idx = leaf_index;
    for sibling in proof {
        cur = if (idx & 1) == 0 {
            hash_internal_node(&hash_domain, &cur, sibling)
        } else {
            hash_internal_node(&hash_domain, sibling, &cur)
        };
        idx >>= 1;
    }
    cur == *expected_root
}

/// Leaf level of the padded tree: leaf digests followed by [`padding_digest`] up to `2^depth`.
#[allow(clippy::question_mark)]
fn padded_leaf_level<H, L>(hash_domain: &H, leaves: &[L]) -> Option<Vec<[u8; 32]>>
where
    H: Fn(u8, &[u8]) -> [u8; 32],
    L: AsRef<[u8]>,
{
    // Written for the Lean proof in `verification/rules-aeneas`: the translator has no model for `?`
    // on an `Option`, nor for `map` and `collect` on an iterator.
    let Some(depth) = expected_merkle_depth(leaves.len() as u64) else {
        return None;
    };
    if depth >= usize::BITS as usize {
        return None;
    }
    let width = 1usize << depth;
    let mut level = Vec::new();
    for leaf in leaves {
        level.push(hash_domain(LEAF_DOMAIN_TAG, leaf.as_ref()));
    }
    level.resize(width, padding_digest(hash_domain));
    Some(level)
}

fn next_level<H>(hash_domain: &H, level: &[[u8; 32]]) -> Vec<[u8; 32]>
where
    H: Fn(u8, &[u8]) -> [u8; 32],
{
    let mut next = Vec::new();
    for pair in level.chunks_exact(2) {
        next.push(hash_internal_node(hash_domain, &pair[0], &pair[1]));
    }
    next
}

/// Reference builder: the domain-separated root of `leaves` (`None` for an empty tree).
///
/// Status: prototype, not admitted to consensus (see [`verify_domain_merkle_proof`]).
#[allow(clippy::question_mark)] // see the comment in `padded_leaf_level`
pub fn domain_merkle_root<H, L>(hash_domain: H, leaves: &[L]) -> Option<[u8; 32]>
where
    H: Fn(u8, &[u8]) -> [u8; 32],
    L: AsRef<[u8]>,
{
    let Some(mut level) = padded_leaf_level(&hash_domain, leaves) else {
        return None;
    };
    while level.len() > 1 {
        level = next_level(&hash_domain, &level);
    }
    Some(level[0]) // The width is a power of two, so exactly one digest is left.
}

/// Reference builder: the inclusion proof for `leaves[leaf_index]`
/// (`None` if `leaf_index >= leaves.len()`).
///
/// Status: prototype, not admitted to consensus (see [`verify_domain_merkle_proof`]).
pub fn domain_merkle_proof<H, L>(hash_domain: H, leaves: &[L], leaf_index: usize) -> Option<Vec<[u8; 32]>>
where
    H: Fn(u8, &[u8]) -> [u8; 32],
    L: AsRef<[u8]>,
{
    if leaf_index >= leaves.len() {
        return None;
    }
    let mut level = padded_leaf_level(&hash_domain, leaves)?;
    let mut idx = leaf_index;
    let mut proof = Vec::new();
    while level.len() > 1 {
        proof.push(level[idx ^ 1]);
        level = next_level(&hash_domain, &level);
        idx >>= 1;
    }
    Some(proof)
}

#[cfg(test)]
mod domain_tests {
    use super::*;

    /// Simple deterministic 32-byte domain-separated mixer for unit tests (not cryptographic).
    fn test_domain_hash32(tag: u8, data: &[u8]) -> [u8; 32] {
        let mut state = [0u64; 4];
        state[0] = (tag as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (data.len() as u64);
        for (i, &b) in data.iter().enumerate() {
            let lane = i & 3;
            state[lane] = state[lane]
                .rotate_left(13)
                .wrapping_mul(6364136223846793005)
                .wrapping_add((b as u64).wrapping_add(i as u64));
        }
        let mut out = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[test]
    fn domain_merkle_accepts_single_leaf_and_rejects_second_preimage_and_empty_multi_leaf() {
        // 1. Valid single-leaf tree (depth 0, empty proof)
        let single_leaf = b"tx0";
        let single_root = test_domain_hash32(LEAF_DOMAIN_TAG, single_leaf);
        assert!(verify_domain_merkle_proof(
            test_domain_hash32,
            single_leaf,
            0,
            1,
            &[],
            &single_root
        ));
        assert!(!verify_domain_merkle_proof(
            test_domain_hash32,
            single_leaf,
            0,
            0,
            &[],
            &single_root
        ));

        // 2. 4-leaf tree (depth 2)
        let l0 = test_domain_hash32(LEAF_DOMAIN_TAG, b"tx0");
        let l1 = test_domain_hash32(LEAF_DOMAIN_TAG, b"tx1");
        let l2 = test_domain_hash32(LEAF_DOMAIN_TAG, b"tx2");
        let l3 = test_domain_hash32(LEAF_DOMAIN_TAG, b"tx3");
        let n01 = hash_internal_node(&test_domain_hash32, &l0, &l1);
        let n23 = hash_internal_node(&test_domain_hash32, &l2, &l3);
        let root = hash_internal_node(&test_domain_hash32, &n01, &n23);

        assert!(verify_domain_merkle_proof(
            test_domain_hash32,
            b"tx0",
            0,
            4,
            &[l1, n23],
            &root
        ));
        assert!(verify_domain_merkle_proof(
            test_domain_hash32,
            b"tx3",
            3,
            4,
            &[l2, n01],
            &root
        ));

        // 3. Reject internal-node second-preimage forgery (PR #46):
        // presenting (l0 || l1) as leaf with 1-step proof [n23] MUST fail.
        let mut forged_leaf = [0u8; 64];
        forged_leaf[..32].copy_from_slice(&l0);
        forged_leaf[32..].copy_from_slice(&l1);
        assert!(!verify_domain_merkle_proof(
            test_domain_hash32,
            &forged_leaf,
            0,
            4,
            &[n23],
            &root
        ));
        // Even if attacker lies about leaf_count=2, domain tag 0x00 != 0x01 blocks it!
        assert!(!verify_domain_merkle_proof(
            test_domain_hash32,
            &forged_leaf,
            0,
            2,
            &[n23],
            &root
        ));

        // 4. Reject empty proof against multi-leaf root (PR #46)
        assert!(!verify_domain_merkle_proof(
            test_domain_hash32,
            &root,
            0,
            4,
            &[],
            &root
        ));

        // 5. Reject out-of-range leaf_index
        assert!(!verify_domain_merkle_proof(
            test_domain_hash32,
            b"tx0",
            4,
            4,
            &[l1, n23],
            &root
        ));

        // 6. Reference builder reproduces the hand-built 4-leaf tree.
        let leaves: [&[u8]; 4] = [b"tx0", b"tx1", b"tx2", b"tx3"];
        assert_eq!(domain_merkle_root(test_domain_hash32, &leaves), Some(root));
        assert_eq!(domain_merkle_proof(test_domain_hash32, &leaves, 0), Some(vec![l1, n23]));
    }

    fn leaves_of(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("tx{i}").into_bytes()).collect()
    }

    #[test]
    fn builder_and_verifier_agree_for_every_index_and_reject_tampering() {
        assert_eq!(domain_merkle_root(test_domain_hash32, &leaves_of(0)), None);
        for n in 1..=17usize {
            let leaves = leaves_of(n);
            let root = domain_merkle_root(test_domain_hash32, &leaves).unwrap();
            let depth = expected_merkle_depth(n as u64).unwrap();
            assert_eq!(domain_merkle_proof(test_domain_hash32, &leaves, n), None);

            for (i, leaf) in leaves.iter().enumerate() {
                let proof = domain_merkle_proof(test_domain_hash32, &leaves, i).unwrap();
                assert_eq!(proof.len(), depth, "n={n} i={i}");
                assert!(
                    verify_domain_merkle_proof(test_domain_hash32, leaf, i as u64, n as u64, &proof, &root),
                    "valid proof rejected: n={n} i={i}"
                );

                // Any single-bit flip in any sibling must fail.
                for k in 0..proof.len() {
                    for bit in [0usize, 7, 128, 255] {
                        let mut bad = proof.clone();
                        bad[k][bit / 8] ^= 1 << (bit % 8);
                        assert!(
                            !verify_domain_merkle_proof(test_domain_hash32, leaf, i as u64, n as u64, &bad, &root),
                            "tampered sibling accepted: n={n} i={i} k={k} bit={bit}"
                        );
                    }
                }
                // Wrong index (same leaf, same proof) must fail for every other real index.
                for j in (0..n).filter(|&j| j != i) {
                    assert!(
                        !verify_domain_merkle_proof(test_domain_hash32, leaf, j as u64, n as u64, &proof, &root),
                        "wrong index accepted: n={n} i={i} j={j}"
                    );
                }
                // A leaf_count with a different depth must fail.
                assert!(!verify_domain_merkle_proof(
                    test_domain_hash32,
                    leaf,
                    i as u64,
                    2 * n as u64 + 1,
                    &proof,
                    &root
                ));
                // Truncated / extended proofs must fail.
                if depth > 0 {
                    assert!(!verify_domain_merkle_proof(
                        test_domain_hash32,
                        leaf,
                        i as u64,
                        n as u64,
                        &proof[..depth - 1],
                        &root
                    ));
                }
                let mut longer = proof.clone();
                longer.push(root);
                assert!(!verify_domain_merkle_proof(
                    test_domain_hash32,
                    leaf,
                    i as u64,
                    n as u64,
                    &longer,
                    &root
                ));
            }
        }
    }

    #[test]
    fn odd_trees_have_no_duplicate_leaf_ambiguity_cve_2012_2459() {
        for n in [3usize, 5, 6, 7, 9] {
            let leaves = leaves_of(n);
            let root = domain_merkle_root(test_domain_hash32, &leaves).unwrap();

            // Bitcoin-style "duplicate the last leaf up to a power of two" yields a DIFFERENT root.
            let mut dup = leaves.clone();
            while !dup.len().is_power_of_two() {
                dup.push(dup.last().unwrap().clone());
            }
            let dup_root = domain_merkle_root(test_domain_hash32, &dup).unwrap();
            assert_ne!(root, dup_root, "n={n}: padded root collides with duplicated-leaf root");

            // No real leaf can be proven at a padding position, even if leaf_count is overstated
            // to the full width: the proof the builder gives for the duplicate tree fails here.
            let width = dup.len();
            let last = leaves.last().unwrap();
            for pad_idx in n..width {
                let forged = domain_merkle_proof(test_domain_hash32, &dup, pad_idx).unwrap();
                assert!(
                    !verify_domain_merkle_proof(test_domain_hash32, last, pad_idx as u64, width as u64, &forged, &root),
                    "n={n}: last leaf proven at padding index {pad_idx}"
                );
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn stub_hash(tag: u8, data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = tag;
        out[1] = data.len() as u8;
        if !data.is_empty() {
            out[2] = data[0] ^ data[data.len() - 1];
        }
        out
    }

    /// Bounded: one to four one-byte leaves. The builder gives the tree written out by hand.
    #[kani::proof]
    #[kani::unwind(36)]
    fn domain_root_is_the_padded_tree() {
        let leaves: [[u8; 1]; 4] = kani::any();
        let node = |a: [u8; 32], b: [u8; 32]| {
            let mut data = [0u8; 64];
            data[..32].copy_from_slice(&a);
            data[32..].copy_from_slice(&b);
            stub_hash(NODE_DOMAIN_TAG, &data)
        };
        let [a, b, c, d] = [0, 1, 2, 3].map(|i| stub_hash(LEAF_DOMAIN_TAG, &leaves[i]));
        let pad = stub_hash(PADDING_DOMAIN_TAG, &[]);
        let root = |n: usize| domain_merkle_root(stub_hash, &leaves[..n]);
        assert!(root(1) == Some(a));
        assert!(root(2) == Some(node(a, b)));
        assert!(root(3) == Some(node(node(a, b), node(c, pad))));
        assert!(root(4) == Some(node(node(a, b), node(c, d))));
    }

    #[kani::proof]
    fn expected_depth_is_ceiling_log2() {
        let n: u64 = kani::any();
        match expected_merkle_depth(n) {
            None => assert_eq!(n, 0),
            Some(0) => assert_eq!(n, 1),
            Some(d) => {
                assert!(d <= 64);
                assert!((n as u128) > (1u128 << (d - 1)));
                assert!((n as u128) <= (1u128 << d));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(36)]
    fn verify_domain_bounded_depth_rejections() {
        let leaf_index: u64 = kani::any();
        let leaf_count: u64 = kani::any();
        kani::assume(leaf_count <= 16);
        let proof = [[7u8; 32]; 4];
        let proof_len: usize = kani::any();
        kani::assume(proof_len <= 4);
        // Symbolic root: a fixed root unreachable from stub_hash would make
        // ok always false and the rejection assertions vacuous.
        let root: [u8; 32] = kani::any();
        let ok = verify_domain_merkle_proof(
            stub_hash,
            b"leaf",
            leaf_index,
            leaf_count,
            &proof[..proof_len],
            &root,
        );
        if leaf_count == 0 || leaf_index >= leaf_count {
            assert!(!ok);
        }
        if let Some(depth) = expected_merkle_depth(leaf_count) {
            if proof_len != depth {
                assert!(!ok);
            }
        }
    }
}

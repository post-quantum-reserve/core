//! Randomized property tests for the domain-separated Merkle tree (issue #55).
//!
//! The unit tests in `merkle.rs` enumerate `n = 1..=17` with fixed leaves and fixed bit
//! flips. These tests extend coverage to random tree sizes (`n` in `1..=1024`), random
//! leaves, random indices, and random mutations, checking the five properties from the
//! issue:
//!
//! 1. **Completeness:** `domain_merkle_proof` output verifies against `domain_merkle_root`.
//! 2. **Mutation soundness:** flipping any random bit of any sibling, flipping any bit of
//!    `leaf_bytes`, changing `leaf_index` to a different real index, and truncating,
//!    extending, or reordering the proof all make verification fail.
//! 3. **Depth binding:** any `leaf_count` with a different `expected_merkle_depth` fails.
//! 4. **Padding:** for non-power-of-two `n`, no leaf (real or attacker-chosen bytes)
//!    verifies at a padding index `n..2^d`, even with `leaf_count = 2^d`.
//! 5. **No duplicate-leaf collision:** for non-power-of-two `n`, the root of `leaves`
//!    differs from the root of `leaves` with the last leaf duplicated to a power of two.
//!
//! Randomness comes from a deterministic seeded PRNG (splitmix64) with no new
//! dependencies, so failures reproduce exactly from the fixed seed.

use core_types::merkle::{
    domain_merkle_proof, domain_merkle_root, expected_merkle_depth, hash_internal_node,
    padding_digest, verify_domain_merkle_proof, LEAF_DOMAIN_TAG,
};

/// Deterministic, non-cryptographic `H(tag || data)` stand-in for tests only
/// (4 lanes of std SipHash over `lane || tag || data`, same construction as the
/// `h32` in `redteam_t4_core_types.rs`). The tag is absorbed as input prefix,
/// so leaf/node/padding digests are domain-separated; no tag cancellation.
fn h32(tag: u8, data: &[u8]) -> [u8; 32] {
    use std::hash::{DefaultHasher, Hasher};
    let mut out = [0u8; 32];
    for lane in 0..4u8 {
        let mut s = DefaultHasher::new();
        s.write_u8(lane);
        s.write_u8(tag);
        s.write(data);
        out[lane as usize * 8..(lane as usize + 1) * 8].copy_from_slice(&s.finish().to_le_bytes());
    }
    out
}

/// splitmix64: tiny deterministic PRNG, seeded per test for reproducibility.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish value in `0..bound` (bound > 0).
    fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    /// Random leaf of random length 0..=64 bytes.
    fn leaf(&mut self) -> Vec<u8> {
        let len = self.below(65) as usize;
        self.bytes(len)
    }
}

fn random_leaves(rng: &mut Rng, n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|_| rng.leaf()).collect()
}

fn flip_bit(data: &mut [u8], bit: usize) {
    data[bit / 8] ^= 1 << (bit % 8);
}

/// Inclusion proofs for every leaf of a power-of-two-sized tree, extracted from a
/// single bottom-up level computation. Equivalent to calling `domain_merkle_proof`
/// per index (asserted in the padding test), but O(width) total instead of
/// O(width) per proof.
fn all_proofs_from_levels(leaves: &[Vec<u8>]) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two());
    let mut levels: Vec<Vec<[u8; 32]>> = vec![leaves
        .iter()
        .map(|leaf| h32(LEAF_DOMAIN_TAG, leaf))
        .collect()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<[u8; 32]> = prev
            .chunks_exact(2)
            .map(|pair| hash_internal_node(&h32, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    (0..leaves.len())
        .map(|i| {
            let mut proof = Vec::with_capacity(levels.len() - 1);
            let mut idx = i;
            for level in &levels[..levels.len() - 1] {
                proof.push(level[idx ^ 1]);
                idx >>= 1;
            }
            proof
        })
        .collect()
}

/// Levels of the real padded tree (leaf digests for `0..n`, `padding_digest` for
/// `n..width`), built once per tree so every padding slot's true sibling path can
/// be read off without rebuilding. Folding `padding_digest` along a slot's path
/// reproduces the tree root; the padding test asserts that so each path is
/// known-good before attacker bytes are tried on it.
fn padded_tree_levels(leaves: &[Vec<u8>]) -> Vec<Vec<[u8; 32]>> {
    let depth = expected_merkle_depth(leaves.len() as u64).unwrap();
    let width = 1usize << depth;
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|leaf| h32(LEAF_DOMAIN_TAG, leaf))
        .collect();
    level.resize(width, padding_digest(&h32));
    let mut levels = vec![level];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<[u8; 32]> = prev
            .chunks_exact(2)
            .map(|pair| hash_internal_node(&h32, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    levels
}

fn slot_proof_from_levels(levels: &[Vec<[u8; 32]>], idx: usize) -> Vec<[u8; 32]> {
    let mut proof = Vec::with_capacity(levels.len() - 1);
    let mut idx = idx;
    for level in &levels[..levels.len() - 1] {
        proof.push(level[idx ^ 1]);
        idx >>= 1;
    }
    proof
}

/// Property 1 (completeness) + exhaustive index sweep on random leaves for small trees.
#[test]
fn completeness_random_leaves_every_index_small_trees() {
    let mut rng = Rng::new(0x55_0001);
    for n in 1..=64usize {
        let leaves = random_leaves(&mut rng, n);
        let root = domain_merkle_root(h32, &leaves).unwrap();
        let depth = expected_merkle_depth(n as u64).unwrap();
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = domain_merkle_proof(h32, &leaves, i).unwrap();
            assert_eq!(proof.len(), depth, "n={n} i={i}");
            assert!(
                verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &proof, &root),
                "valid proof rejected: n={n} i={i}"
            );
        }
    }
}

/// Properties 1–3 on random trees of size 1..=1024 with random mutations.
#[test]
fn completeness_mutation_and_depth_binding_random_trees() {
    let mut rng = Rng::new(0x55_0002);
    for round in 0..240 {
        let n = 1 + rng.below(1024) as usize;
        let leaves = random_leaves(&mut rng, n);
        let root = domain_merkle_root(h32, &leaves).unwrap();
        let depth = expected_merkle_depth(n as u64).unwrap();
        let i = rng.below(n as u64) as usize;
        let leaf = &leaves[i];
        let proof = domain_merkle_proof(h32, &leaves, i).unwrap();

        // 1. Completeness.
        assert!(
            verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &proof, &root),
            "round={round} n={n} i={i}: valid proof rejected"
        );

        // 2a. Flipping any random bit of any sibling fails (sampled: every sibling,
        // several random bits each, plus one fully random sibling/bit pair per round).
        for k in 0..proof.len() {
            for _ in 0..4 {
                let bit = rng.below(256) as usize;
                let mut bad = proof.clone();
                flip_bit(&mut bad[k], bit);
                assert!(
                    !verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &bad, &root),
                    "round={round} n={n} i={i} k={k} bit={bit}: tampered sibling accepted"
                );
            }
        }

        // 2b. Flipping any bit of leaf_bytes fails. Empty leaves have no bit to flip;
        // appending a byte is the analogous mutation there.
        if leaf.is_empty() {
            let mut bad_leaf = leaf.clone();
            bad_leaf.push(rng.next_u64() as u8);
            assert!(
                !verify_domain_merkle_proof(h32, &bad_leaf, i as u64, n as u64, &proof, &root),
                "round={round} n={n} i={i}: extended empty leaf accepted"
            );
        } else {
            for _ in 0..4 {
                let bit = rng.below((leaf.len() * 8) as u64) as usize;
                let mut bad_leaf = leaf.clone();
                flip_bit(&mut bad_leaf, bit);
                assert!(
                    !verify_domain_merkle_proof(h32, &bad_leaf, i as u64, n as u64, &proof, &root),
                    "round={round} n={n} i={i} bit={bit}: tampered leaf accepted"
                );
            }
        }

        // 2c. Changing leaf_index to a different real index fails (same leaf, same proof),
        // and so does presenting another real leaf at this index with this proof.
        if n > 1 {
            let mut j = rng.below(n as u64) as usize;
            if j == i {
                j = (j + 1) % n;
            }
            assert!(
                !verify_domain_merkle_proof(h32, leaf, j as u64, n as u64, &proof, &root),
                "round={round} n={n} i={i} j={j}: wrong index accepted"
            );
            // Only meaningful when the two leaves actually differ: identical bytes
            // at j would verify at i by definition (same leaf digest, same proof).
            if leaves[j] != *leaf {
                assert!(
                    !verify_domain_merkle_proof(h32, &leaves[j], i as u64, n as u64, &proof, &root),
                    "round={round} n={n} i={i} j={j}: other leaf accepted at index i"
                );
            }
        }

        // 2d. Truncating, extending, or reordering the proof fails.
        if depth > 0 {
            let cut = rng.below(depth as u64) as usize;
            assert!(
                !verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &proof[..cut], &root),
                "round={round} n={n} i={i} cut={cut}: truncated proof accepted"
            );
            let mut extended = proof.clone();
            extended.push(rng.bytes(32).try_into().unwrap());
            assert!(
                !verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &extended, &root),
                "round={round} n={n} i={i}: extended proof accepted"
            );
        }
        if depth >= 2 {
            // Reverse the proof. If reversal is a no-op (all steps equal, only possible
            // under a hash collision in these random trees) there is nothing to check.
            let mut reordered = proof.clone();
            reordered.reverse();
            if reordered != proof {
                assert!(
                    !verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &reordered, &root),
                    "round={round} n={n} i={i}: reordered proof accepted"
                );
            }
            // Swap two distinct adjacent steps.
            let k = rng.below((depth - 1) as u64) as usize;
            if proof[k] != proof[k + 1] {
                let mut swapped = proof.clone();
                swapped.swap(k, k + 1);
                assert!(
                    !verify_domain_merkle_proof(h32, leaf, i as u64, n as u64, &swapped, &root),
                    "round={round} n={n} i={i} k={k}: swapped proof accepted"
                );
            }
        }

        // 2e. Second-preimage resistance: an internal node presented as a leaf must
        // fail. Take the node above leaves (2k, 2k+1) for a random pair k, present
        // its 64-byte preimage (left || right) as leaf_bytes at index k with the
        // proof shortened by one level and leaf_count halved (depth - 1). Without
        // leaf/node domain separation this forgery verifies; with it, it must not.
        if depth >= 1 {
            let pair = rng.below((n as u64).div_ceil(2)) as usize;
            let left_idx = 2 * pair;
            let left = h32(LEAF_DOMAIN_TAG, &leaves[left_idx]);
            let right = if left_idx + 1 < n {
                h32(LEAF_DOMAIN_TAG, &leaves[left_idx + 1])
            } else {
                padding_digest(&h32)
            };
            let mut forged_leaf = [0u8; 64];
            forged_leaf[..32].copy_from_slice(&left);
            forged_leaf[32..].copy_from_slice(&right);
            // Proof for the internal node: the real proof of leaf left_idx minus
            // its first (bottom) step.
            let node_proof = &domain_merkle_proof(h32, &leaves, left_idx).unwrap()[1..];
            let halved_count = (n as u64).div_ceil(2);
            assert!(
                !verify_domain_merkle_proof(
                    h32,
                    &forged_leaf,
                    pair as u64,
                    halved_count,
                    node_proof,
                    &root
                ),
                "round={round} n={n} pair={pair}: internal node accepted as leaf"
            );
            // The node digest itself as leaf_bytes must fail too.
            let node_digest = hash_internal_node(&h32, &left, &right);
            assert!(
                !verify_domain_merkle_proof(
                    h32,
                    &node_digest,
                    pair as u64,
                    halved_count,
                    node_proof,
                    &root
                ),
                "round={round} n={n} pair={pair}: node digest accepted as leaf"
            );
        }

        // 3. Depth binding: every leaf_count whose depth differs from `depth` fails,
        // including counts above the index (so the failure is the depth check, not
        // the index bound).
        let width = 1u64 << depth;
        let mut wrong_depth_counts = vec![width + 1, 2 * width, 2 * width + 1];
        if depth >= 1 {
            // Largest count with depth-1 that is still above the index, when it exists.
            if (i as u64) < width / 2 {
                wrong_depth_counts.push(width / 2);
            }
        } else {
            wrong_depth_counts.push(2);
        }
        for count in wrong_depth_counts {
            assert_ne!(expected_merkle_depth(count), Some(depth));
            assert!(
                !verify_domain_merkle_proof(h32, leaf, i as u64, count, &proof, &root),
                "round={round} n={n} i={i} count={count}: wrong-depth leaf_count accepted"
            );
        }
    }
}

/// Properties 4–5 on random non-power-of-two trees.
#[test]
fn padding_and_no_duplicate_leaf_collision_random_trees() {
    let mut rng = Rng::new(0x55_0003);
    let mut checked = 0;
    while checked < 160 {
        let n = 2 + rng.below(1023) as usize;
        if n.is_power_of_two() {
            continue;
        }
        checked += 1;
        let leaves = random_leaves(&mut rng, n);
        let root = domain_merkle_root(h32, &leaves).unwrap();
        let depth = expected_merkle_depth(n as u64).unwrap();
        let width = 1usize << depth;

        // 5. Duplicating the last leaf up to a power of two changes the root.
        let mut dup = leaves.clone();
        while !dup.len().is_power_of_two() {
            dup.push(dup.last().unwrap().clone());
        }
        assert_eq!(dup.len(), width);
        let dup_root = domain_merkle_root(h32, &dup).unwrap();
        assert_ne!(
            root, dup_root,
            "n={n}: padded root collides with duplicated-leaf root"
        );

        // 4. Nothing verifies at a padding index, even with leaf_count overstated to
        // the full width. Attacker material: proofs from the duplicated tree, the real
        // last leaf with its own proof, fresh random bytes, and (below) a random real
        // leaf with a random proof.
        let last = leaves.last().unwrap();
        let last_proof = domain_merkle_proof(h32, &leaves, n - 1).unwrap();
        // Extract every duplicated-tree proof from one level computation instead of
        // rebuilding the tree per index (`domain_merkle_proof` is O(width) per call).
        let dup_proofs = all_proofs_from_levels(&dup);
        // The level-cached extraction must agree with the reference builder.
        assert_eq!(
            dup_proofs[n - 1],
            domain_merkle_proof(h32, &dup, n - 1).unwrap()
        );
        // Real padded-tree levels, built once, for the true-path forgery below.
        let padded_levels = padded_tree_levels(&leaves);
        assert_eq!(padded_levels.last().unwrap()[0], root);
        for pad_idx in n..width {
            let forged = &dup_proofs[pad_idx];
            assert!(
                !verify_domain_merkle_proof(h32, last, pad_idx as u64, width as u64, forged, &root),
                "n={n}: last leaf proven at padding index {pad_idx} with duplicated-tree proof"
            );
            assert!(
                !verify_domain_merkle_proof(
                    h32,
                    last,
                    pad_idx as u64,
                    width as u64,
                    &last_proof,
                    &root
                ),
                "n={n}: last leaf proven at padding index {pad_idx} with its own proof"
            );
            assert!(
                !verify_domain_merkle_proof(h32, last, pad_idx as u64, n as u64, forged, &root),
                "n={n}: last leaf proven at padding index {pad_idx} with honest leaf_count"
            );
            for _ in 0..3 {
                let attacker_leaf = rng.leaf();
                assert!(
                    !verify_domain_merkle_proof(
                        h32,
                        &attacker_leaf,
                        pad_idx as u64,
                        width as u64,
                        forged,
                        &root
                    ),
                    "n={n}: attacker-chosen leaf proven at padding index {pad_idx}"
                );
            }

            // Strongest padding forgery: the TRUE sibling path of this padding
            // slot in the real padded tree, with leaf_count overstated to the
            // full width. First prove the path is genuine by folding the
            // padding sentinel along it back to the root; then show that no
            // attacker-chosen leaf bytes verify on it (a real leaf digest can
            // never equal the padding sentinel under domain separation).
            let true_path = slot_proof_from_levels(&padded_levels, pad_idx);
            let mut folded = padding_digest(&h32);
            let mut idx = pad_idx;
            for sibling in &true_path {
                folded = if idx & 1 == 0 {
                    hash_internal_node(&h32, &folded, sibling)
                } else {
                    hash_internal_node(&h32, sibling, &folded)
                };
                idx >>= 1;
            }
            assert_eq!(
                folded, root,
                "n={n}: padded-slot path does not fold to root"
            );
            assert!(
                !verify_domain_merkle_proof(
                    h32,
                    last,
                    pad_idx as u64,
                    width as u64,
                    &true_path,
                    &root
                ),
                "n={n}: last leaf proven at padding index {pad_idx} with true padded path"
            );
            assert!(
                !verify_domain_merkle_proof(
                    h32,
                    &[],
                    pad_idx as u64,
                    width as u64,
                    &true_path,
                    &root
                ),
                "n={n}: empty leaf proven at padding index {pad_idx} with true padded path"
            );
            for _ in 0..3 {
                let attacker_leaf = rng.leaf();
                assert!(
                    !verify_domain_merkle_proof(
                        h32,
                        &attacker_leaf,
                        pad_idx as u64,
                        width as u64,
                        &true_path,
                        &root
                    ),
                    "n={n}: attacker leaf proven at padding index {pad_idx} with true padded path"
                );
            }
        }

        // A random real leaf at a random padding index with a random proof of the
        // correct length also fails.
        let pad_idx = n + rng.below((width - n) as u64) as usize;
        let real_idx = rng.below(n as u64) as usize;
        let random_proof: Vec<[u8; 32]> = (0..depth)
            .map(|_| rng.bytes(32).try_into().unwrap())
            .collect();
        assert!(
            !verify_domain_merkle_proof(
                h32,
                &leaves[real_idx],
                pad_idx as u64,
                width as u64,
                &random_proof,
                &root
            ),
            "n={n}: real leaf proven at padding index {pad_idx} with random proof"
        );
    }
}

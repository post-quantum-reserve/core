//! Trial: a verifier for `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s` (FIPS 205), written so that
//! Charon and Aeneas can translate it to Lean. **No other crate uses it.** The node checks
//! signatures with the `slh-dsa` crate.
//!
//! `verification/slh-verify-aeneas` holds the translation, the FIPS 205 text it is compared with
//! and the proof. The hash functions of FIPS 205 are an argument, [`Hashes`]. [`hashes`] builds them
//! from SHA-256 and SHAKE256, which stay arguments too.
//!
//! The code follows the standard's algorithms step by step, for the one shape that both 128s
//! parameter sets share: `n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30`.
#![forbid(unsafe_code)]
// Plain index loops and `%`, a form that the translator is known to handle.
#![allow(clippy::needless_range_loop, clippy::manual_is_multiple_of)]

pub mod hashes;

/// `n`: a hash value.
pub type Node = [u8; 16];

pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 7856;

/// `len`: the hash chains of one WOTS+ signature, 32 for the message and 3 for its checksum.
pub const WOTS_CHAINS: usize = 35;
/// `k`: the trees of a FORS signature.
pub const FORS_TREES: usize = 14;
/// `a`: the height of a FORS tree.
const FORS_HEIGHT: usize = 12;
/// `h'`: the height of an XMSS tree.
const XMSS_HEIGHT: usize = 9;
/// `d`: the layers of XMSS trees.
const LAYERS: usize = 7;

/// The nodes before the hypertree signature: the randomizer and the FORS signature.
const HYPERTREE_START: usize = 1 + FORS_TREES * (1 + FORS_HEIGHT);
/// The nodes of one XMSS signature.
const XMSS_NODES: usize = WOTS_CHAINS + XMSS_HEIGHT;

/// The hash functions of FIPS 205 §11 for one parameter set and one `PK.seed`.
pub trait Hashes: Sized {
    fn new(pk_seed: &Node) -> Self;
    /// `H_msg(R, PK.seed, PK.root, M)`, where `M` is the message after §10.2.
    fn h_msg(&self, r: &Node, pk_root: &Node, m: &[u8]) -> [u8; 30];
    /// `F(PK.seed, ADRS, M)`.
    fn f(&self, adrs: &[u8; 32], m: &Node) -> Node;
    /// `H(PK.seed, ADRS, left || right)`.
    fn h(&self, adrs: &[u8; 32], left: &Node, right: &Node) -> Node;
    /// `T_len(PK.seed, ADRS, M)`.
    fn t_len(&self, adrs: &[u8; 32], m: &[Node; WOTS_CHAINS]) -> Node;
    /// `T_k(PK.seed, ADRS, M)`.
    fn t_k(&self, adrs: &[u8; 32], m: &[Node; FORS_TREES]) -> Node;
}

/// An address (FIPS 205 §4.2). No 128s tree index needs the upper 4 bytes of the 12-byte field.
#[derive(Clone, Copy)]
struct Address {
    layer: u32,
    tree: u64,
    kind: u32,
    word1: u32,
    word2: u32,
    word3: u32,
}

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

impl Address {
    fn bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.layer.to_be_bytes());
        out[8..16].copy_from_slice(&self.tree.to_be_bytes());
        out[16..20].copy_from_slice(&self.kind.to_be_bytes());
        out[20..24].copy_from_slice(&self.word1.to_be_bytes());
        out[24..28].copy_from_slice(&self.word2.to_be_bytes());
        out[28..32].copy_from_slice(&self.word3.to_be_bytes());
        out
    }
}

/// Bytes `16 * index` to `16 * index + 16`.
fn node_at(bytes: &[u8], index: usize) -> Node {
    let start = 16 * index;
    let mut node = [0u8; 16];
    node.copy_from_slice(&bytes[start..start + 16]);
    node
}

/// `toInt` (Algorithm 2) of `bytes[start..end]`, at most 8 bytes.
fn to_int(bytes: &[u8], start: usize, end: usize) -> u64 {
    let mut total = 0u64;
    for i in start..end {
        total = (total << 8) | bytes[i] as u64;
    }
    total
}

/// The `i`-th value of `base_2b(m, 4, 32)` (Algorithm 4).
fn digit4(m: &Node, i: usize) -> u32 {
    let byte = m[i / 2] as u32;
    if i % 2 == 0 {
        byte >> 4
    } else {
        byte & 15
    }
}

/// The `i`-th value of `base_2b(md, 12, 14)` (Algorithm 4), where `md` starts the digest.
fn digit12(digest: &[u8; 30], i: usize) -> u32 {
    let start = 3 * (i / 2);
    let middle = digest[start + 1] as u32;
    if i % 2 == 0 {
        ((digest[start] as u32) << 4) | (middle >> 4)
    } else {
        ((middle & 15) << 8) | (digest[start + 2] as u32)
    }
}

/// `chain` (Algorithm 5) from step `start` to the last step, 15.
fn chain_to_end<H: Hashes>(hashes: &H, x: Node, start: u32, adrs: Address) -> Node {
    let mut adrs = adrs;
    let mut tmp = x;
    for j in start..15 {
        adrs.word3 = j;
        tmp = hashes.f(&adrs.bytes(), &tmp);
    }
    tmp
}

/// Steps 1 to 7 of Algorithm 8: the 32 digits of the message and the 3 of its checksum.
fn wots_digits(m: &Node) -> [u32; WOTS_CHAINS] {
    let mut digits = [0u32; WOTS_CHAINS];
    let mut csum = 0u32;
    for i in 0..32 {
        let digit = digit4(m, i);
        csum += 15 - digit;
        digits[i] = digit;
    }
    // At most 32 * 15 = 480, so 3 digits hold it.
    digits[32] = csum >> 8;
    digits[33] = (csum >> 4) & 15;
    digits[34] = csum & 15;
    digits
}

/// `wots_pkFromSig` (Algorithm 8). The signature is the 35 nodes of `sig` from node `at`.
fn wots_pk_from_sig<H: Hashes>(hashes: &H, sig: &[u8], at: usize, m: &Node, adrs: Address) -> Node {
    let digits = wots_digits(m);
    let mut adrs = adrs;
    let mut tmp = [[0u8; 16]; WOTS_CHAINS];
    for i in 0..WOTS_CHAINS {
        adrs.word2 = i as u32;
        tmp[i] = chain_to_end(hashes, node_at(sig, at + i), digits[i], adrs);
    }
    let pk_adrs = Address {
        kind: WOTS_PK,
        word2: 0,
        word3: 0,
        ..adrs
    };
    hashes.t_len(&pk_adrs.bytes(), &tmp)
}

/// The climb in Algorithms 11 and 17: from the node at `index` to the root `height` levels up, with
/// the authentication path at node `at` of `sig`.
fn climb<H: Hashes>(
    hashes: &H,
    sig: &[u8],
    at: usize,
    height: usize,
    leaf: Node,
    index: u32,
    adrs: Address,
) -> Node {
    let mut adrs = adrs;
    let mut node = leaf;
    let mut index = index;
    for j in 0..height {
        let sibling = node_at(sig, at + j);
        let right = index % 2 == 1;
        index /= 2;
        adrs.word2 = j as u32 + 1;
        adrs.word3 = index;
        node = if right {
            hashes.h(&adrs.bytes(), &sibling, &node)
        } else {
            hashes.h(&adrs.bytes(), &node, &sibling)
        };
    }
    node
}

/// `xmss_pkFromSig` (Algorithm 11), for tree `tree` of layer `layer`.
fn xmss_pk_from_sig<H: Hashes>(
    hashes: &H,
    sig: &[u8],
    at: usize,
    m: &Node,
    layer: u32,
    tree: u64,
    leaf: u32,
) -> Node {
    let adrs = Address {
        layer,
        tree,
        kind: WOTS_HASH,
        word1: leaf,
        word2: 0,
        word3: 0,
    };
    let node = wots_pk_from_sig(hashes, sig, at, m, adrs);
    let adrs = Address {
        kind: TREE,
        word1: 0,
        ..adrs
    };
    climb(hashes, sig, at + WOTS_CHAINS, XMSS_HEIGHT, node, leaf, adrs)
}

/// `ht_verify` (Algorithm 13) up to the comparison: the root of the top tree.
fn hypertree_root<H: Hashes>(hashes: &H, sig: &[u8], m: Node, tree: u64, leaf: u32) -> Node {
    let mut node = m;
    let mut tree = tree;
    let mut leaf = leaf;
    for j in 0..LAYERS {
        let at = HYPERTREE_START + j * XMSS_NODES;
        node = xmss_pk_from_sig(hashes, sig, at, &node, j as u32, tree, leaf);
        leaf = (tree % 512) as u32;
        tree /= 512;
    }
    node
}

/// `fors_pkFromSig` (Algorithm 17).
fn fors_pk_from_sig<H: Hashes>(
    hashes: &H,
    sig: &[u8],
    digest: &[u8; 30],
    tree: u64,
    leaf: u32,
) -> Node {
    let adrs = Address {
        layer: 0,
        tree,
        kind: FORS_TREE,
        word1: leaf,
        word2: 0,
        word3: 0,
    };
    let mut roots = [[0u8; 16]; FORS_TREES];
    for i in 0..FORS_TREES {
        let at = 1 + i * (1 + FORS_HEIGHT);
        let index = i as u32 * 4096 + digit12(digest, i);
        let leaf_adrs = Address {
            word3: index,
            ..adrs
        };
        let node = hashes.f(&leaf_adrs.bytes(), &node_at(sig, at));
        roots[i] = climb(hashes, sig, at + 1, FORS_HEIGHT, node, index, adrs);
    }
    let roots_adrs = Address {
        kind: FORS_ROOTS,
        ..adrs
    };
    hashes.t_k(&roots_adrs.bytes(), &roots)
}

/// `slh_verify_internal` (Algorithm 20). `m` is the message after §10.2, called `M'` there.
pub fn verify_internal<H: Hashes>(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    m: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    let pk_root = node_at(public_key, 1);
    let hashes = H::new(&node_at(public_key, 0));
    let digest = hashes.h_msg(&node_at(signature, 0), &pk_root, m);
    let tree = to_int(&digest, 21, 28) % (1 << 54);
    let leaf = (to_int(&digest, 28, 30) % 512) as u32;
    let pk_fors = fors_pk_from_sig(&hashes, signature, &digest, tree, leaf);
    hypertree_root(&hashes, signature, pk_fors, tree, leaf) == pk_root
}

/// `slh_verify` (Algorithm 24) of a 32-byte message with an empty context.
pub fn verify<H: Hashes>(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8; 32],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    // toByte(0, 1) || toByte(|ctx|, 1) || ctx || M
    let mut m = [0u8; 34];
    m[2..34].copy_from_slice(message);
    verify_internal::<H>(public_key, &m, signature)
}

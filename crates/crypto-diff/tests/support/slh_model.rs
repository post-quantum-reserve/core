//! A small FIPS 205 model of `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`,
//! written from the standard for building test vectors only.
//!
//! Neither crate under test exposes its FORS or hypertree signers, and a
//! vector that breaks exactly one rule needs them: a signature that is right
//! in every way except one. So this module signs from the components, with
//! the hash functions of FIPS 205 section 11 computed by `libcrux` (neither
//! `slh-dsa` nor `fips205` uses it). It is never a reference for the crates:
//! `tests/slh_dsa_one_check.rs` first requires its honest signatures to equal
//! those of both crates byte for byte, and every vector it builds must get the
//! same verdict from both crates and from the model's own verifier.
//!
//! The verifier takes a `Fault`, so a test can show which faulty port each
//! vector catches. Algorithm and step numbers below are those of FIPS 205.

// Each includer uses a different part: one-check vectors, work counts, slow
// signatures for the benchmark.
#![allow(dead_code)]

pub const N: usize = 16;
pub const H: usize = 63;
pub const D: usize = 7;
pub const HP: usize = 9;
pub const A: usize = 12;
pub const K: usize = 14;
pub const LGW: usize = 4;
pub const W: usize = 16;
pub const LEN1: usize = 32;
pub const LEN2: usize = 3;
pub const LEN: usize = 35;
pub const M: usize = 30;
pub const MD_LEN: usize = (K * A).div_ceil(8); // 21
pub const TREE_LEN: usize = (H - HP).div_ceil(8); // 7
pub const LEAF_LEN: usize = HP.div_ceil(8); // 2
pub const SIG_LEN: usize = N * (1 + K * (1 + A) + H + D * LEN); // 7856

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// The two genesis parameter sets (`scheme_id` 0x01 and 0x02).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Set {
    Sha2,
    Shake,
}

impl Set {
    pub fn scheme_id(self) -> u8 {
        match self {
            Set::Sha2 => 0x01,
            Set::Shake => 0x02,
        }
    }
    /// The parameter set's name in the Lean runner's operation names.
    pub fn lean_name(self) -> &'static str {
        match self {
            Set::Sha2 => "SLH-DSA-SHA2-128s",
            Set::Shake => "SLH-DSA-SHAKE-128s",
        }
    }
}

/// Table 1: a 32-byte address.
#[derive(Clone, Copy, Default)]
pub struct Adrs([u8; 32]);

impl Adrs {
    fn set_layer(&mut self, l: u32) {
        self.0[0..4].copy_from_slice(&l.to_be_bytes());
    }
    /// `toByte(t, 12)`. Bits above 64 stay zero: no 128s tree index reaches them.
    fn set_tree(&mut self, t: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&t.to_be_bytes());
    }
    fn set_type_and_clear(&mut self, y: u32) {
        self.0[16..20].copy_from_slice(&y.to_be_bytes());
        self.0[20..32].fill(0);
    }
    fn set_key_pair(&mut self, i: u32) {
        self.0[20..24].copy_from_slice(&i.to_be_bytes());
    }
    fn key_pair(&self) -> u32 {
        u32::from_be_bytes(self.0[20..24].try_into().unwrap())
    }
    fn set_chain(&mut self, i: u32) {
        self.0[24..28].copy_from_slice(&i.to_be_bytes());
    }
    fn set_tree_height(&mut self, z: u32) {
        self.0[24..28].copy_from_slice(&z.to_be_bytes());
    }
    fn set_hash(&mut self, i: u32) {
        self.0[28..32].copy_from_slice(&i.to_be_bytes());
    }
    fn set_tree_index(&mut self, i: u32) {
        self.0[28..32].copy_from_slice(&i.to_be_bytes());
    }
    fn tree_index(&self) -> u32 {
        u32::from_be_bytes(self.0[28..32].try_into().unwrap())
    }
    /// Section 11.2: the 22-byte compressed address of the SHA2 sets.
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}

/// Section 11.1 (SHAKE) and 11.2.1 (SHA2, security category 1).
#[derive(Clone, Copy)]
pub struct Hashes {
    pub set: Set,
    pub pk_seed: [u8; N],
}

thread_local! {
    /// SHA-256 compressions or Keccak-f permutations of the hash calls made
    /// on this thread, from the lengths of their inputs (see `hash_work`).
    static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn add_work(n: usize) {
    WORK.with(|w| w.set(w.get() + n as u64));
}

/// SHA-256 compressions for an input of `len` bytes (FIPS 180-4 padding: a
/// 1 bit and a 64-bit length, so at least 9 more bytes).
fn sha256_blocks(len: usize) -> usize {
    (len + 9).div_ceil(64)
}

/// Keccak-f permutations to absorb `len` bytes at SHAKE256's rate of 136
/// (at least one padding byte); outputs here never need another.
fn shake_blocks(len: usize) -> usize {
    (len + 1).div_ceil(136)
}

/// Runs `f` and counts the hash work its hash calls take: SHA-256
/// compressions with the `PK.seed` block of `F`, `H` and `T_l` precomputed
/// once per key (as slh-dsa 0.2.0 does; fips205 0.5.0 does not), or
/// Keccak-f permutations.
pub fn hash_work<T>(f: impl FnOnce() -> T) -> (T, u64) {
    WORK.with(|w| w.set(0));
    let out = f();
    (out, WORK.with(|w| w.get()))
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    libcrux_sha2::sha256(&parts.concat())
}

fn shake<const L: usize>(parts: &[&[u8]]) -> [u8; L] {
    libcrux_sha3::shake256::<L>(&parts.concat())
}

impl Hashes {
    /// `F`, `H` and `T_l` share one form; `PRF` too, with SK.seed as the input.
    fn tweak(&self, adrs: &Adrs, input: &[u8]) -> [u8; N] {
        match self.set {
            Set::Shake => {
                add_work(shake_blocks(N + 32 + input.len()));
                shake::<N>(&[&self.pk_seed, &adrs.0, input])
            }
            Set::Sha2 => {
                add_work(sha256_blocks(64 + 22 + input.len()) - 1);
                let full = sha256(&[&self.pk_seed, &[0u8; 64 - N], &adrs.compressed(), input]);
                full[..N].try_into().unwrap()
            }
        }
    }

    pub fn h_msg(&self, r: &[u8; N], pk_root: &[u8; N], msg: &[u8]) -> [u8; M] {
        match self.set {
            Set::Shake => {
                add_work(shake_blocks(3 * N + msg.len()));
                shake::<M>(&[r, &self.pk_seed, pk_root, msg])
            }
            Set::Sha2 => {
                add_work(sha256_blocks(3 * N + msg.len()) + sha256_blocks(2 * N + 32 + 4));
                // MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
                let inner = sha256(&[r, &self.pk_seed, pk_root, msg]);
                let seed = [&r[..], &self.pk_seed, &inner].concat();
                let block = sha256(&[&seed, &0u32.to_be_bytes()]);
                block[..M].try_into().unwrap()
            }
        }
    }
}

/// Algorithm 4: `base_2b`.
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let (mut inp, mut bits, mut total) = (0usize, 0usize, 0u64);
    let mut out = Vec::with_capacity(out_len);
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | u64::from(x[inp]);
            inp += 1;
            bits += 8;
        }
        bits -= b;
        out.push(((total >> bits) & ((1 << b) - 1)) as u32);
        total &= (1 << bits) - 1;
    }
    out
}

/// Algorithm 7, steps 1 to 7: the chain lengths of a WOTS+ message.
fn wots_digits(msg: &[u8; N]) -> Vec<u32> {
    let mut digits = base_2b(msg, LGW, LEN1);
    let mut csum: u32 = digits.iter().map(|d| W as u32 - 1 - d).sum();
    csum <<= (8 - (LEN2 * LGW) % 8) % 8;
    let bytes = csum.to_be_bytes();
    digits.extend(base_2b(&bytes[4 - (LEN2 * LGW).div_ceil(8)..], LGW, LEN2));
    digits
}

/// A key and the means to sign with it from the components.
pub struct Signer {
    pub hashes: Hashes,
    pub sk_seed: [u8; N],
    pub pk_root: [u8; N],
}

impl Signer {
    /// Algorithm 18: the root is the top layer's XMSS root.
    pub fn new(set: Set, sk_seed: [u8; N], pk_seed: [u8; N]) -> Self {
        let mut s = Signer {
            hashes: Hashes { set, pk_seed },
            sk_seed,
            pk_root: [0; N],
        };
        let mut adrs = Adrs::default();
        adrs.set_layer(D as u32 - 1);
        s.pk_root = s.xmss_node(0, HP as u32, adrs);
        s
    }

    pub fn pk(&self) -> Vec<u8> {
        [&self.hashes.pk_seed[..], &self.pk_root].concat()
    }

    /// Algorithm 5.
    fn chain(&self, mut x: [u8; N], i: u32, s: u32, mut adrs: Adrs) -> [u8; N] {
        for j in i..i + s {
            adrs.set_hash(j);
            x = self.hashes.tweak(&adrs, &x);
        }
        x
    }

    fn wots_sk(&self, adrs: &Adrs, i: u32) -> [u8; N] {
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_and_clear(WOTS_PRF);
        sk_adrs.set_key_pair(adrs.key_pair());
        sk_adrs.set_chain(i);
        self.hashes.tweak(&sk_adrs, &self.sk_seed)
    }

    fn wots_compress(&self, adrs: &Adrs, tops: &[[u8; N]]) -> [u8; N] {
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(WOTS_PK);
        pk_adrs.set_key_pair(adrs.key_pair());
        self.hashes.tweak(&pk_adrs, &tops.concat())
    }

    /// Algorithm 6.
    fn wots_pk_gen(&self, mut adrs: Adrs) -> [u8; N] {
        let tops: Vec<_> = (0..LEN as u32)
            .map(|i| {
                let sk = self.wots_sk(&adrs, i);
                adrs.set_chain(i);
                self.chain(sk, 0, W as u32 - 1, adrs)
            })
            .collect();
        self.wots_compress(&adrs, &tops)
    }

    /// Algorithm 7.
    fn wots_sign(&self, msg: &[u8; N], mut adrs: Adrs) -> Vec<[u8; N]> {
        let digits = wots_digits(msg);
        (0..LEN as u32)
            .map(|i| {
                let sk = self.wots_sk(&adrs, i);
                adrs.set_chain(i);
                self.chain(sk, 0, digits[i as usize], adrs)
            })
            .collect()
    }

    /// Algorithm 9.
    fn xmss_node(&self, i: u32, z: u32, mut adrs: Adrs) -> [u8; N] {
        if z == 0 {
            adrs.set_type_and_clear(WOTS_HASH);
            adrs.set_key_pair(i);
            self.wots_pk_gen(adrs)
        } else {
            let l = self.xmss_node(2 * i, z - 1, adrs);
            let r = self.xmss_node(2 * i + 1, z - 1, adrs);
            adrs.set_type_and_clear(TREE);
            adrs.set_tree_height(z);
            adrs.set_tree_index(i);
            self.hashes.tweak(&adrs, &[l, r].concat())
        }
    }

    /// Algorithm 10, with the WOTS+ key pair `idx` and the authentication path
    /// of leaf `idx mod 2^h'`; they differ only when a test asks for an index
    /// that is out of range.
    fn xmss_sign(&self, msg: &[u8; N], idx: u32, mut adrs: Adrs) -> Vec<u8> {
        let mut auth = Vec::with_capacity(HP * N);
        for j in 0..HP as u32 {
            let k = (idx >> j) ^ 1;
            auth.extend(self.xmss_node(k, j, adrs));
        }
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair(idx);
        let mut sig = self.wots_sign(msg, adrs).concat();
        sig.extend(auth);
        sig
    }

    /// Algorithm 14: the FORS secret value of leaf `idx`.
    fn fors_sk(&self, adrs: &Adrs, idx: u32) -> [u8; N] {
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_and_clear(FORS_PRF);
        sk_adrs.set_key_pair(adrs.key_pair());
        sk_adrs.set_tree_index(idx);
        self.hashes.tweak(&sk_adrs, &self.sk_seed)
    }

    /// Algorithm 15.
    fn fors_node(&self, i: u32, z: u32, mut adrs: Adrs) -> [u8; N] {
        if z == 0 {
            let sk = self.fors_sk(&adrs, i);
            adrs.set_tree_height(0);
            adrs.set_tree_index(i);
            self.hashes.tweak(&adrs, &sk)
        } else {
            let l = self.fors_node(2 * i, z - 1, adrs);
            let r = self.fors_node(2 * i + 1, z - 1, adrs);
            adrs.set_tree_height(z);
            adrs.set_tree_index(i);
            self.hashes.tweak(&adrs, &[l, r].concat())
        }
    }

    /// Algorithm 16.
    fn fors_sign(&self, md: &[u8], adrs: Adrs) -> Vec<u8> {
        let indices = base_2b(md, A, K);
        let mut sig = Vec::with_capacity(K * (A + 1) * N);
        for (i, &idx) in indices.iter().enumerate() {
            let i = i as u32;
            sig.extend(self.fors_sk(&adrs, (i << A) + idx));
            for j in 0..A as u32 {
                let s = (idx >> j) ^ 1;
                sig.extend(self.fors_node((i << (A as u32 - j)) + s, j, adrs));
            }
        }
        sig
    }

    /// Algorithm 19 with a chosen randomizer and a chosen layer-0 leaf
    /// `leaf0` in place of the one the digest gives (`None` for honest
    /// signing). The layers above follow the digest's `idx_tree` as usual.
    pub fn sign_with(&self, msg: &[u8], r: &[u8; N], leaf0: Option<u32>) -> Vec<u8> {
        let digest = self.hashes.h_msg(r, &self.pk_root, msg);
        let (md, idx_tree, idx_leaf) = split(&digest, Fault::None);
        let idx_leaf = leaf0.unwrap_or(idx_leaf as u32);
        let mut adrs = Adrs::default();
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair(idx_leaf);
        let sig_fors = self.fors_sign(md, adrs);
        let pk_fors = fors_pk_from_sig(&self.hashes, &sig_fors, md, adrs);

        // Algorithm 12.
        let mut sig = [&r[..], &sig_fors].concat();
        let mut adrs = Adrs::default();
        adrs.set_tree(idx_tree);
        let mut root = pk_fors;
        let (mut tree, mut leaf) = (idx_tree, idx_leaf);
        for j in 0..D as u32 {
            if j > 0 {
                leaf = (tree & ((1 << HP) - 1)) as u32;
                tree >>= HP;
                adrs.set_layer(j);
                adrs.set_tree(tree);
            }
            let sig_xmss = self.xmss_sign(&root, leaf, adrs);
            root = xmss_pk_from_sig(
                &self.hashes,
                leaf,
                &sig_xmss,
                &root,
                adrs,
                &mut Steps::default(),
            );
            sig.extend(sig_xmss);
        }
        assert_eq!(sig.len(), SIG_LEN);
        sig
    }
}

/// The WOTS+ chain steps a verifier takes for a message: `w - 1 - digit`
/// summed over the 35 chains.
fn message_steps(msg: &[u8; N]) -> u32 {
    wots_digits(msg).iter().map(|d| W as u32 - 1 - d).sum()
}

/// Of `tries` candidate siblings for the top of a tree path, the one whose
/// top node, after `finish`, has the most WOTS+ chain steps; with that node.
/// `adrs` is set for the top hash; `node_right` says which side `node` is on.
fn grind_top(
    hashes: &Hashes,
    adrs: &Adrs,
    node: &[u8; N],
    node_right: bool,
    tries: u32,
    finish: impl Fn(&[u8; N]) -> [u8; N],
) -> ([u8; N], [u8; N]) {
    let mut best = ([0u8; N], [0u8; N], 0u32);
    for t in 0..tries {
        let mut sib = [0u8; N];
        sib[N - 4..].copy_from_slice(&t.to_be_bytes());
        let pair = if node_right {
            [&sib[..], node].concat()
        } else {
            [&node[..], &sib].concat()
        };
        let msg = finish(&hashes.tweak(adrs, &pair));
        let steps = message_steps(&msg);
        if t == 0 || steps > best.2 {
            best = (sib, msg, steps);
        }
    }
    (best.0, best.1)
}

/// The layer `d - 1` XMSS tree, kept to sign many slow signatures under one
/// key: `levels[z][i]` is node `i` at height `z`.
pub struct TopTree {
    levels: Vec<Vec<[u8; N]>>,
}

impl Signer {
    /// Algorithm 9 for every node of the top tree at once.
    pub fn top_tree(&self) -> TopTree {
        let mut adrs = Adrs::default();
        adrs.set_layer(D as u32 - 1);
        let leaves = (0..1u32 << HP)
            .map(|i| {
                let mut a = adrs;
                a.set_type_and_clear(WOTS_HASH);
                a.set_key_pair(i);
                self.wots_pk_gen(a)
            })
            .collect::<Vec<_>>();
        let mut levels = vec![leaves];
        for z in 1..=HP as u32 {
            let below = &levels[z as usize - 1];
            let level = (0..below.len() / 2)
                .map(|i| {
                    let mut a = adrs;
                    a.set_type_and_clear(TREE);
                    a.set_tree_height(z);
                    a.set_tree_index(i as u32);
                    self.hashes
                        .tweak(&a, &[below[2 * i], below[2 * i + 1]].concat())
                })
                .collect();
            levels.push(level);
        }
        assert_eq!(levels[HP][0], self.pk_root);
        TopTree { levels }
    }

    /// A signature that every FIPS 205 verifier accepts but that takes far
    /// more WOTS+ chain steps than a random one. Verification never checks
    /// the roots of the trees below the top layer: each layer's WOTS+ key
    /// signs whatever root the layer below climbs to. So a key holder can put
    /// any bytes in the FORS part and in the authentication paths of layers 0
    /// to `d - 2`, and choose, from `tries` values of the top sibling of each,
    /// the one whose root gives the next layer the most chain steps. Only the
    /// top layer's path must be honest, to reach `PK.root`. Grinding is
    /// additive: about `d * tries` hashes, not `tries^d`.
    ///
    /// The faked lower trees make each layer's WOTS+ key sign a root it never
    /// signs in an honest signature, so a key that has made a slow signature
    /// has spent one-time keys and must never sign again: a second signature
    /// on the same leaf would reveal more of their chains. Use it only on
    /// throwaway test keys.
    pub fn sign_slow(&self, msg: &[u8], r: &[u8; N], tries: u32, top: &TopTree) -> Vec<u8> {
        let digest = self.hashes.h_msg(r, &self.pk_root, msg);
        let (md, idx_tree, idx_leaf) = split(&digest, Fault::None);
        let indices = base_2b(md, A, K);

        // FORS: zero secret values and siblings, except the top sibling of
        // the last tree, which is ground for layer 0's message.
        let mut adrs = Adrs::default();
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair(idx_leaf as u32);
        let mut sig_fors = vec![0u8; K * (A + 1) * N];
        let last = (K - 1) * (A + 1) * N;
        let roots_with = |sig_fors: &[u8]| -> Vec<u8> {
            // The K roots of Algorithm 17, recomputed from the stored part.
            let mut roots = Vec::with_capacity(K * N);
            let mut a = adrs;
            for (i, &idx) in indices.iter().enumerate() {
                let part = &sig_fors[i * (A + 1) * N..(i + 1) * (A + 1) * N];
                a.set_tree_height(0);
                a.set_tree_index(((i as u32) << A) + idx);
                let mut node = self.hashes.tweak(&a, &part[..N]);
                for j in 0..A {
                    let auth = &part[(j + 1) * N..(j + 2) * N];
                    a.set_tree_height(j as u32 + 1);
                    a.set_tree_index(a.tree_index() / 2);
                    node = if (idx >> j) & 1 == 0 {
                        self.hashes.tweak(&a, &[&node[..], auth].concat())
                    } else {
                        self.hashes.tweak(&a, &[auth, &node[..]].concat())
                    };
                }
                roots.extend(node);
            }
            roots
        };
        // The last tree's node one below its top, by the same climb.
        let roots = roots_with(&sig_fors);
        let idx = indices[K - 1];
        let mut a = adrs;
        a.set_tree_height(0);
        a.set_tree_index((((K - 1) as u32) << A) + idx);
        let mut node = self.hashes.tweak(&a, &sig_fors[last..last + N]);
        for j in 0..A - 1 {
            a.set_tree_height(j as u32 + 1);
            a.set_tree_index(a.tree_index() / 2);
            let zero = [0u8; N];
            node = if (idx >> j) & 1 == 0 {
                self.hashes.tweak(&a, &[&node[..], &zero].concat())
            } else {
                self.hashes.tweak(&a, &[&zero[..], &node].concat())
            };
        }
        a.set_tree_height(A as u32);
        a.set_tree_index(a.tree_index() / 2);
        let mut pk_adrs = adrs;
        pk_adrs.set_type_and_clear(FORS_ROOTS);
        pk_adrs.set_key_pair(adrs.key_pair());
        let (sib, mut msg_j) = grind_top(
            &self.hashes,
            &a,
            &node,
            (idx >> (A - 1)) & 1 == 1,
            tries,
            |root| {
                let mut all = roots.clone();
                all[(K - 1) * N..].copy_from_slice(root);
                self.hashes.tweak(&pk_adrs, &all)
            },
        );
        sig_fors[last + A * N..last + (A + 1) * N].copy_from_slice(&sib);
        debug_assert_eq!(fors_pk_from_sig(&self.hashes, &sig_fors, md, adrs), msg_j);

        let mut sig = [&r[..], &sig_fors].concat();
        let (mut tree, mut leaf) = (idx_tree, idx_leaf as u32);
        for j in 0..D as u32 {
            if j > 0 {
                leaf = (tree & ((1 << HP) - 1)) as u32;
                tree >>= HP;
            }
            let mut adrs = Adrs::default();
            adrs.set_layer(j);
            adrs.set_tree(tree);
            let mut w = adrs;
            w.set_type_and_clear(WOTS_HASH);
            w.set_key_pair(leaf);
            let wots = self.wots_sign(&msg_j, w).concat();
            if j == D as u32 - 1 {
                sig.extend(wots);
                for z in 0..HP {
                    sig.extend(top.levels[z][((leaf >> z) ^ 1) as usize]);
                }
                break;
            }
            let mut node = wots_pk_from_sig(&self.hashes, &wots, &msg_j, w, &mut Steps::default());
            let mut t = adrs;
            t.set_type_and_clear(TREE);
            t.set_tree_index(leaf);
            let zero = [0u8; N];
            for k in 0..HP - 1 {
                t.set_tree_height(k as u32 + 1);
                t.set_tree_index(t.tree_index() / 2);
                node = if (leaf >> k) & 1 == 0 {
                    self.hashes.tweak(&t, &[&node[..], &zero].concat())
                } else {
                    self.hashes.tweak(&t, &[&zero[..], &node].concat())
                };
            }
            t.set_tree_height(HP as u32);
            t.set_tree_index(t.tree_index() / 2);
            let (sib, root) = grind_top(
                &self.hashes,
                &t,
                &node,
                (leaf >> (HP - 1)) & 1 == 1,
                tries,
                |root| *root,
            );
            sig.extend(wots);
            sig.extend(vec![0u8; (HP - 1) * N]);
            sig.extend(sib);
            msg_j = root;
        }
        assert_eq!(sig.len(), SIG_LEN);
        sig
    }
}

/// Faults that a port of the verifier could have. Each test vector is aimed
/// at one of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    None,
    /// Algorithm 19 step 10 without `mod 2^h'`: the leaf keeps all 16 bits.
    NoLeafMask,
    /// Algorithm 19 step 9 without `mod 2^(h - h/d)`: the tree keeps all 56 bits.
    NoTreeMask,
    /// The tree index kept in 32 bits.
    Tree32,
    /// The signature's length not checked: only its first 7,856 bytes are read.
    NoLengthCheck,
    /// The context's length taken as `len mod 256` instead of refused above 255.
    CtxLengthWraps,
    /// The recomputed root compared with `PK.root` on all but its last byte.
    RootPrefix,
}

/// Algorithm 19 steps 6 to 10 (and Algorithm 20 steps 9 to 13).
pub fn split(digest: &[u8; M], fault: Fault) -> (&[u8], u64, u64) {
    let md = &digest[..MD_LEN];
    let mut tree_bytes = [0u8; 8];
    tree_bytes[8 - TREE_LEN..].copy_from_slice(&digest[MD_LEN..MD_LEN + TREE_LEN]);
    let mut tree = u64::from_be_bytes(tree_bytes);
    let leaf_bytes: [u8; LEAF_LEN] = digest[MD_LEN + TREE_LEN..].try_into().unwrap();
    let mut leaf = u64::from(u16::from_be_bytes(leaf_bytes));
    if fault != Fault::NoTreeMask {
        tree &= (1 << (H - HP)) - 1;
    }
    if fault == Fault::Tree32 {
        tree &= u64::from(u32::MAX);
    }
    if fault != Fault::NoLeafMask {
        leaf &= (1 << HP) - 1;
    }
    (md, tree, leaf)
}

/// WOTS+ chain steps taken in verification, counted as they run.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Steps {
    /// All chain steps.
    pub chain: u32,
    /// The steps of the 32 message chains, without the 3 checksum chains.
    pub message: u32,
}

/// Algorithm 8. Adds the chain steps it takes to `steps`.
fn wots_pk_from_sig(
    hashes: &Hashes,
    sig: &[u8],
    msg: &[u8; N],
    mut adrs: Adrs,
    steps: &mut Steps,
) -> [u8; N] {
    let digits = wots_digits(msg);
    let tops: Vec<[u8; N]> = (0..LEN)
        .map(|i| {
            adrs.set_chain(i as u32);
            let mut x: [u8; N] = sig[i * N..(i + 1) * N].try_into().unwrap();
            for j in digits[i]..W as u32 - 1 {
                adrs.set_hash(j);
                x = hashes.tweak(&adrs, &x);
                steps.chain += 1;
                if i < LEN1 {
                    steps.message += 1;
                }
            }
            x
        })
        .collect();
    let mut pk_adrs = adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair(adrs.key_pair());
    hashes.tweak(&pk_adrs, &tops.concat())
}

/// Algorithm 11. The climb uses all bits of `idx`, as a port would that
/// forgot to reduce it.
fn xmss_pk_from_sig(
    hashes: &Hashes,
    idx: u32,
    sig: &[u8],
    msg: &[u8; N],
    mut adrs: Adrs,
    steps: &mut Steps,
) -> [u8; N] {
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair(idx);
    let mut node = wots_pk_from_sig(hashes, &sig[..LEN * N], msg, adrs, steps);
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    for k in 0..HP {
        let auth = &sig[(LEN + k) * N..(LEN + k + 1) * N];
        adrs.set_tree_height(k as u32 + 1);
        node = if (idx >> k) & 1 == 0 {
            adrs.set_tree_index(adrs.tree_index() / 2);
            hashes.tweak(&adrs, &[&node[..], auth].concat())
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) / 2);
            hashes.tweak(&adrs, &[auth, &node[..]].concat())
        };
    }
    node
}

/// Algorithm 17.
fn fors_pk_from_sig(hashes: &Hashes, sig: &[u8], md: &[u8], mut adrs: Adrs) -> [u8; N] {
    let indices = base_2b(md, A, K);
    let mut roots = Vec::with_capacity(K * N);
    for (i, &idx) in indices.iter().enumerate() {
        let part = &sig[i * (A + 1) * N..(i + 1) * (A + 1) * N];
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << A) + idx);
        let mut node = hashes.tweak(&adrs, &part[..N]);
        for j in 0..A {
            let auth = &part[(j + 1) * N..(j + 2) * N];
            adrs.set_tree_height(j as u32 + 1);
            node = if (idx >> j) & 1 == 0 {
                adrs.set_tree_index(adrs.tree_index() / 2);
                hashes.tweak(&adrs, &[&node[..], auth].concat())
            } else {
                adrs.set_tree_index((adrs.tree_index() - 1) / 2);
                hashes.tweak(&adrs, &[auth, &node[..]].concat())
            };
        }
        roots.extend(node);
    }
    let mut pk_adrs = adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair(adrs.key_pair());
    hashes.tweak(&pk_adrs, &roots)
}

/// Algorithm 24 (`slh_verify`, pure mode), with a fault.
pub fn verify(set: Set, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8], fault: Fault) -> bool {
    if ctx.len() > 255 && fault != Fault::CtxLengthWraps {
        return false;
    }
    let mprime = [&[0u8, ctx.len() as u8][..], ctx, msg].concat();
    verify_internal(set, pk, &mprime, sig, fault)
}

/// Algorithm 20 (`slh_verify_internal`), with a fault.
pub fn verify_internal(set: Set, pk: &[u8], mprime: &[u8], sig: &[u8], fault: Fault) -> bool {
    verify_counting(set, pk, mprime, sig, fault).0
}

/// The verdict, and the WOTS+ chain steps that verifying a signature takes
/// over all `d` layers (Algorithm 5 runs `w - 1 - digit` steps per chain).
pub fn wots_steps(set: Set, pk: &[u8], mprime: &[u8], sig: &[u8]) -> (bool, u32) {
    verify_counting(set, pk, mprime, sig, Fault::None)
}

/// The WOTS+ chain steps of each of the `d` layers of a signature that
/// verifies (empty if it does not).
pub fn layer_steps(set: Set, pk: &[u8], mprime: &[u8], sig: &[u8]) -> Vec<Steps> {
    let mut out = Vec::new();
    let mut before = Steps::default();
    let (ok, _) = verify_counting_with(set, pk, mprime, sig, Fault::None, &mut |total| {
        out.push(Steps {
            chain: total.chain - before.chain,
            message: total.message - before.message,
        });
        before = total;
    });
    if ok {
        out
    } else {
        Vec::new()
    }
}

fn verify_counting(set: Set, pk: &[u8], mprime: &[u8], sig: &[u8], fault: Fault) -> (bool, u32) {
    verify_counting_with(set, pk, mprime, sig, fault, &mut |_| {})
}

/// Algorithm 20, counting chain steps; `layer_done` gets the running total
/// after each layer.
fn verify_counting_with(
    set: Set,
    pk: &[u8],
    mprime: &[u8],
    sig: &[u8],
    fault: Fault,
    layer_done: &mut dyn FnMut(Steps),
) -> (bool, u32) {
    let length_ok = if fault == Fault::NoLengthCheck {
        sig.len() >= SIG_LEN
    } else {
        sig.len() == SIG_LEN
    };
    if pk.len() != 2 * N || !length_ok {
        return (false, 0);
    }
    let hashes = Hashes {
        set,
        pk_seed: pk[..N].try_into().unwrap(),
    };
    let pk_root: [u8; N] = pk[N..].try_into().unwrap();
    let r: [u8; N] = sig[..N].try_into().unwrap();
    let digest = hashes.h_msg(&r, &pk_root, mprime);
    let (md, idx_tree, idx_leaf) = split(&digest, fault);
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair(idx_leaf as u32);
    let fors_len = K * (A + 1) * N;
    let mut node = fors_pk_from_sig(&hashes, &sig[N..N + fors_len], md, adrs);

    // Algorithm 13.
    let xmss_len = (LEN + HP) * N;
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    let (mut tree, mut leaf) = (idx_tree, idx_leaf as u32);
    let mut steps = Steps::default();
    for j in 0..D {
        if j > 0 {
            leaf = (tree & ((1 << HP) - 1)) as u32;
            tree >>= HP;
            adrs.set_layer(j as u32);
            adrs.set_tree(tree);
        }
        let start = N + fors_len + j * xmss_len;
        node = xmss_pk_from_sig(
            &hashes,
            leaf,
            &sig[start..start + xmss_len],
            &node,
            adrs,
            &mut steps,
        );
        layer_done(steps);
    }
    let compared = if fault == Fault::RootPrefix { N - 1 } else { N };
    (node[..compared] == pk_root[..compared], steps.chain)
}

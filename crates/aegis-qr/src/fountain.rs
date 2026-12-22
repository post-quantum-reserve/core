//! Multipart UR fountain codes (BCR-2024-001).
//!
//! A message is cut into `seq_len` equal fragments (the last zero-padded).
//! Parts `1..=seq_len` carry one fragment each, in order. Later parts carry a
//! pseudo-random XOR of several fragments, chosen by a PRNG seeded from the
//! part's sequence number and the message CRC-32, so a receiver that missed
//! some frames still converges. The degree sampler, shuffle and seeding below
//! follow the reference arithmetic exactly, because sender and receiver must
//! pick the same fragments for every part.
//!
//! The decoder bounds what a hostile sender can make it hold: the message
//! length ([`crate::MAX_MESSAGE_LEN`]), the fragment count ([`MAX_SEQ_LEN`])
//! and the bytes kept in unsolved mixed parts ([`MAX_MIXED_BYTES`]).

use crate::cbor::{self, CborError};
use crate::crc32::crc32;
use crate::xoshiro::Xoshiro256;
use crate::MAX_MESSAGE_LEN;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

/// Most fragments a message may be cut into.
///
/// 2,048 fragments of 200 bytes is about 400 KB, several minutes of animated
/// QR at normal frame rates: far beyond any PSBT a person signs this way. The
/// bound keeps per-frame work and the mixed-part keys small.
pub const MAX_SEQ_LEN: usize = 2_048;

/// Most bytes the decoder keeps in mixed parts it has not yet reduced,
/// counting each part's data and its fragment-index key (8 bytes per index).
pub const MAX_MIXED_BYTES: usize = 16 * 1024 * 1024;

/// Most mixed parts the decoder keeps at once. Each new part is compared with
/// every kept part, so this bounds the work per frame.
pub const MAX_MIXED_ENTRIES: usize = 2_048;

fn mixed_cost(idx: &[usize], data: &[u8]) -> usize {
    data.len() + 8 * idx.len()
}

/// One encoded part: `[seqNum, seqLen, messageLen, checksum, data]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// 1-based sequence number; parts after `seq_len` are mixed.
    pub seq_num: u32,
    /// Number of fragments in the message.
    pub seq_len: usize,
    /// Message length in bytes, without padding.
    pub message_len: usize,
    /// CRC-32 of the whole message.
    pub checksum: u32,
    /// Fragment data, or the XOR of several fragments.
    pub data: Vec<u8>,
}

impl Part {
    /// CBOR serialization.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() + 24);
        cbor::write_array_head(&mut out, 5);
        cbor::write_uint(&mut out, self.seq_num as u64);
        cbor::write_uint(&mut out, self.seq_len as u64);
        cbor::write_uint(&mut out, self.message_len as u64);
        cbor::write_uint(&mut out, self.checksum as u64);
        cbor::write_bytes(&mut out, &self.data);
        out
    }

    /// Parse the CBOR serialization (deterministic form only).
    pub fn from_cbor(data: &[u8]) -> Result<Part, CborError> {
        let mut r = cbor::Reader::new(data);
        if r.array_head()? != 5 {
            return Err(CborError::UnexpectedType);
        }
        let seq_num = r.uint32()?;
        let seq_len = usize::try_from(r.uint()?).map_err(|_| CborError::Overflow)?;
        let message_len = usize::try_from(r.uint()?).map_err(|_| CborError::Overflow)?;
        let checksum = r.uint32()?;
        let data = r.bytes()?.to_vec();
        r.finish()?;
        Ok(Part {
            seq_num,
            seq_len,
            message_len,
            checksum,
            data,
        })
    }
}

/// Fragment length the reference encoder picks: the shortest fragment that
/// gives the fewest fragments no longer than `max_fragment_len`.
pub fn find_nominal_fragment_length(
    message_len: usize,
    min_fragment_len: usize,
    max_fragment_len: usize,
) -> usize {
    assert!(message_len > 0 && min_fragment_len > 0 && max_fragment_len >= min_fragment_len);
    let max_fragment_count = core::cmp::max(1, message_len / min_fragment_len);
    let mut fragment_len = message_len;
    for fragment_count in 1..=max_fragment_count {
        fragment_len = message_len.div_ceil(fragment_count);
        if fragment_len <= max_fragment_len {
            break;
        }
    }
    fragment_len
}

/// Cut `message` into fragments of `fragment_len`, zero-padding the last.
pub fn partition_message(message: &[u8], fragment_len: usize) -> Vec<Vec<u8>> {
    message
        .chunks(fragment_len)
        .map(|c| {
            let mut f = c.to_vec();
            f.resize(fragment_len, 0);
            f
        })
        .collect()
}

/// Walker–Vose alias sampler, as in the reference (indexes reversed).
pub struct RandomSampler {
    probs: Vec<f64>,
    aliases: Vec<usize>,
}

impl RandomSampler {
    /// Build a sampler over non-negative weights with a positive sum.
    pub fn new(weights: &[f64]) -> Self {
        let n = weights.len();
        let sum: f64 = weights.iter().sum();
        assert!(n > 0 && sum > 0.0);
        let mut p: Vec<f64> = weights.iter().map(|w| w * n as f64 / sum).collect();
        let mut small = Vec::new();
        let mut large = Vec::new();
        for i in (0..n).rev() {
            if p[i] < 1.0 {
                small.push(i);
            } else {
                large.push(i);
            }
        }
        let mut probs = alloc::vec![0.0f64; n];
        let mut aliases = alloc::vec![0usize; n];
        while !small.is_empty() && !large.is_empty() {
            let a = small.pop().unwrap_or_default();
            let g = large.pop().unwrap_or_default();
            probs[a] = p[a];
            aliases[a] = g;
            p[g] += p[a] - 1.0;
            if p[g] < 1.0 {
                small.push(g);
            } else {
                large.push(g);
            }
        }
        while let Some(i) = large.pop() {
            probs[i] = 1.0;
        }
        while let Some(i) = small.pop() {
            probs[i] = 1.0;
        }
        RandomSampler { probs, aliases }
    }

    /// Draw one index, using two doubles from `rng`.
    pub fn next(&self, rng: &mut Xoshiro256) -> usize {
        let r1 = rng.next_double();
        let r2 = rng.next_double();
        self.sample(r1, r2)
    }

    /// The index for draws `r1` (column) and `r2` (coin), each in [0, 1].
    pub fn sample(&self, r1: f64, r2: f64) -> usize {
        let n = self.probs.len();
        // Clamped like `int_from_double`: r1 can be exactly 1.0.
        let i = crate::xoshiro::int_from_double(r1, 0, n as u64) as usize;
        if r2 < self.probs[i] {
            i
        } else {
            self.aliases[i]
        }
    }
}

/// Partial Fisher–Yates shuffle of `items`, stopping after `count` picks (or
/// once every item is picked).
pub fn shuffled(items: &[usize], rng: &mut Xoshiro256, count: usize) -> Vec<usize> {
    let count = count.min(items.len());
    let mut remaining = items.to_vec();
    let mut result = Vec::with_capacity(count);
    while result.len() != count {
        let index = rng.next_int(0, remaining.len() as u64) as usize;
        result.push(remaining.remove(index));
    }
    result
}

/// Chooses which fragments each part carries; shared by encoder and decoder.
pub struct FragmentChooser {
    seq_len: usize,
    checksum: u32,
    sampler: RandomSampler,
}

impl FragmentChooser {
    /// Chooser for a message of `seq_len` fragments with CRC-32 `checksum`.
    pub fn new(seq_len: usize, checksum: u32) -> Self {
        let weights: Vec<f64> = (1..=seq_len).map(|d| 1.0 / d as f64).collect();
        FragmentChooser {
            seq_len,
            checksum,
            sampler: RandomSampler::new(&weights),
        }
    }

    /// Sorted fragment indexes carried by part `seq_num` (1-based). Part 0
    /// does not exist and carries nothing.
    pub fn choose(&self, seq_num: u32) -> Vec<usize> {
        if seq_num == 0 {
            return Vec::new();
        }
        if (seq_num as usize) <= self.seq_len {
            return alloc::vec![seq_num as usize - 1];
        }
        let mut seed = [0u8; 8];
        seed[..4].copy_from_slice(&seq_num.to_be_bytes());
        seed[4..].copy_from_slice(&self.checksum.to_be_bytes());
        let mut rng = Xoshiro256::from_seed(&seed);
        let degree = self.sampler.next(&mut rng) + 1;
        let indexes: Vec<usize> = (0..self.seq_len).collect();
        let mut chosen = shuffled(&indexes, &mut rng, degree);
        chosen.sort_unstable();
        chosen
    }
}

fn xor_into(acc: &mut [u8], other: &[u8]) {
    for (a, b) in acc.iter_mut().zip(other) {
        *a ^= b;
    }
}

/// Produces an endless stream of parts for one message.
pub struct FountainEncoder {
    message_len: usize,
    checksum: u32,
    fragment_len: usize,
    fragments: Vec<Vec<u8>>,
    chooser: FragmentChooser,
    seq_num: u32,
    wrapped: bool,
}

impl FountainEncoder {
    /// Encoder with fragments of at most `max_fragment_len` bytes (and at
    /// least `min_fragment_len`, unless the message is shorter).
    pub fn new(
        message: &[u8],
        max_fragment_len: usize,
        min_fragment_len: usize,
        first_seq_num: u32,
    ) -> Self {
        assert!(!message.is_empty() && message.len() <= u32::MAX as usize);
        let fragment_len =
            find_nominal_fragment_length(message.len(), min_fragment_len, max_fragment_len);
        let fragments = partition_message(message, fragment_len);
        let checksum = crc32(message);
        FountainEncoder {
            message_len: message.len(),
            checksum,
            fragment_len,
            chooser: FragmentChooser::new(fragments.len(), checksum),
            fragments,
            seq_num: first_seq_num,
            wrapped: false,
        }
    }

    /// Number of fragments.
    pub fn seq_len(&self) -> usize {
        self.fragments.len()
    }

    /// True once every fixed-rate part has been produced at least once.
    pub fn is_complete(&self) -> bool {
        self.wrapped || self.seq_num as usize >= self.seq_len()
    }

    /// The next part. After part `u32::MAX` the sequence starts again at 1
    /// (part 0 does not exist), which a decoder takes as repeats.
    pub fn next_part(&mut self) -> Part {
        self.seq_num = match self.seq_num.checked_add(1) {
            Some(n) => n,
            None => {
                self.wrapped = true;
                1
            }
        };
        let indexes = self.chooser.choose(self.seq_num);
        let mut data = alloc::vec![0u8; self.fragment_len];
        for i in indexes {
            xor_into(&mut data, &self.fragments[i]);
        }
        Part {
            seq_num: self.seq_num,
            seq_len: self.seq_len(),
            message_len: self.message_len,
            checksum: self.checksum,
            data,
        }
    }
}

/// Why the decoder refused a part or a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FountainError {
    /// Header fields out of range or inconsistent with each other.
    InvalidPart,
    /// Header fields differ from the first part's.
    Mismatch,
    /// Every fragment arrived, but the message CRC-32 is wrong.
    Checksum,
}

/// Reassembles a message from parts received in any order, with losses.
#[derive(Default)]
pub struct FountainDecoder {
    expected: Option<(usize, usize, u32, usize)>,
    chooser: Option<FragmentChooser>,
    simple: BTreeMap<usize, Vec<u8>>,
    mixed: BTreeMap<Vec<usize>, Vec<u8>>,
    queue: VecDeque<(Vec<usize>, Vec<u8>)>,
    result: Option<Result<Vec<u8>, FountainError>>,
}

fn is_subset(small: &[usize], big: &[usize]) -> bool {
    small.len() <= big.len() && small.iter().all(|i| big.binary_search(i).is_ok())
}

fn is_strict_subset(small: &[usize], big: &[usize]) -> bool {
    small.len() < big.len() && small.iter().all(|i| big.binary_search(i).is_ok())
}

fn difference(big: &[usize], small: &[usize]) -> Vec<usize> {
    big.iter()
        .copied()
        .filter(|i| small.binary_search(i).is_err())
        .collect()
}

impl FountainDecoder {
    /// Empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// The finished message or error, once all fragments are in.
    pub fn result(&self) -> Option<&Result<Vec<u8>, FountainError>> {
        self.result.as_ref()
    }

    /// (fragments received, fragments expected), once the first part is in.
    pub fn progress(&self) -> Option<(usize, usize)> {
        self.expected
            .map(|(seq_len, ..)| (self.simple.len(), seq_len))
    }

    /// (mixed parts held, their cost in bytes as counted against
    /// [`MAX_MIXED_BYTES`]).
    pub fn mixed_held(&self) -> (usize, usize) {
        (
            self.mixed.len(),
            self.mixed.iter().map(|(k, v)| mixed_cost(k, v)).sum(),
        )
    }

    fn validate(&mut self, p: &Part) -> Result<(), FountainError> {
        let ok = p.seq_num >= 1
            && p.seq_len >= 1
            && p.seq_len <= MAX_SEQ_LEN
            && p.message_len >= 1
            && p.message_len <= MAX_MESSAGE_LEN
            && !p.data.is_empty()
            && p.data
                .len()
                .checked_mul(p.seq_len)
                .is_some_and(|t| t >= p.message_len)
            && p.data
                .len()
                .checked_mul(p.seq_len - 1)
                .is_some_and(|t| t < p.message_len)
            // A fragment is never longer than the message; for seq_len 1 this
            // is the only check that bounds the data.
            && p.data.len() <= p.message_len;
        if !ok {
            return Err(FountainError::InvalidPart);
        }
        let header = (p.seq_len, p.message_len, p.checksum, p.data.len());
        match self.expected {
            None => {
                self.expected = Some(header);
                self.chooser = Some(FragmentChooser::new(p.seq_len, p.checksum));
                Ok(())
            }
            Some(e) if e == header => Ok(()),
            Some(_) => Err(FountainError::Mismatch),
        }
    }

    /// Feed one part. Returns an error for a refused part; the decoder keeps
    /// its state, so the caller may continue with other parts.
    pub fn receive(&mut self, part: &Part) -> Result<(), FountainError> {
        if self.result.is_some() {
            return Ok(());
        }
        self.validate(part)?;
        let indexes = match &self.chooser {
            Some(c) => c.choose(part.seq_num),
            None => return Err(FountainError::InvalidPart),
        };
        self.queue.push_back((indexes, part.data.clone()));
        while self.result.is_none() {
            let Some((idx, data)) = self.queue.pop_front() else {
                break;
            };
            if idx.len() == 1 {
                self.process_simple(idx[0], data);
            } else {
                self.process_mixed(idx, data);
            }
        }
        Ok(())
    }

    fn reduce_mixed_by(&mut self, idx: &[usize], data: &[u8]) {
        let old = core::mem::take(&mut self.mixed);
        for (k, mut v) in old {
            if is_strict_subset(idx, &k) {
                let nk = difference(&k, idx);
                xor_into(&mut v, data);
                if nk.len() == 1 {
                    self.queue.push_back((nk, v));
                } else {
                    self.mixed.insert(nk, v);
                }
            } else {
                self.mixed.insert(k, v);
            }
        }
    }

    fn process_simple(&mut self, index: usize, data: Vec<u8>) {
        if self.simple.contains_key(&index) {
            return;
        }
        let Some((seq_len, message_len, checksum, _)) = self.expected else {
            return;
        };
        self.simple.insert(index, data.clone());
        if self.simple.len() == seq_len {
            let mut message = Vec::with_capacity(seq_len * data.len());
            for f in self.simple.values() {
                message.extend_from_slice(f);
            }
            message.truncate(message_len);
            self.result = Some(if crc32(&message) == checksum {
                Ok(message)
            } else {
                Err(FountainError::Checksum)
            });
            self.mixed.clear();
            self.queue.clear();
        } else {
            self.reduce_mixed_by(&[index], &data);
        }
    }

    fn process_mixed(&mut self, idx: Vec<usize>, data: Vec<u8>) {
        if self.mixed.contains_key(&idx) {
            return;
        }
        let mut idx = idx;
        let mut data = data;
        for (&i, f) in &self.simple {
            if idx.len() > 1 && idx.binary_search(&i).is_ok() {
                idx = difference(&idx, &[i]);
                xor_into(&mut data, f);
            }
        }
        // Reduce by any held key inside idx, equal ones included: a part that
        // is a combination of held parts then reduces to nothing and is
        // dropped, instead of replacing a held entry with the same key.
        for (k, v) in &self.mixed {
            if is_subset(k, &idx) {
                idx = difference(&idx, k);
                xor_into(&mut data, v);
            }
        }
        if idx.len() == 1 {
            self.queue.push_back((idx, data));
            return;
        }
        if idx.is_empty() {
            return;
        }
        self.reduce_mixed_by(&idx, &data);
        // Keep the part only within both bounds; otherwise drop it (a real
        // sender keeps producing parts, so dropping one only costs time).
        let held: usize = self.mixed.iter().map(|(k, v)| mixed_cost(k, v)).sum();
        if self.mixed.len() < MAX_MIXED_ENTRIES && held + mixed_cost(&idx, &data) <= MAX_MIXED_BYTES
        {
            self.mixed.insert(idx, data);
        }
    }
}

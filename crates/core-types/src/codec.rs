//! Canonical bijective wire codecs for the Wave 2 Tier-1 consensus
//! payloads (RFC-006, #87), mirroring the Lean specification in
//! `lean/wire-codec/WireCodec/CodecSpec.lean` and its Law1/Law2 proofs
//! in `CodecProofs.lean`.
//!
//! Byte-level target: `rfcs/specs/wave2-tier1-consensus.md` v5.3 on (wire rules unchanged from v5.2; v5.3 is the §5 emission update) on
//! `main` (merged #115), including the §3.3
//! `expand(n_bits) <= 2^252` cap inside `canonicalNBits` and the
//! §4.4.1 sighash sub-digest element encodings, re-checked against
//! the merged text. Where this module and the spec differ, the spec
//! wins.
//!
//! Payloads (§2.1, §4.1, §4.2, §4.4):
//!
//! * `BlockHeader` — 144-byte nonce-first header. Decode enforces the
//!   wire refines: `version == 1`, `timestamp <= 2^40`, and §3.3
//!   canonical `n_bits`. The 176-byte UTXO-root candidate is rejected
//!   by the spec (gate W2-A) and is not part of this codec.
//! * `TxOut` — tagged sum: `0x00` Spendable (41 B; amount
//!   `1..=MAX_SUPPLY_ATOMS`, locking digest 32 B) or `0x01` BurnData
//!   (10..90 B; burn amount `0..=MAX_SUPPLY_ATOMS`, payload
//!   `VecBounded<80, u8>`). A zero Spendable amount rejects.
//! * `TxIn` — `prev_txid[32] || prev_vout_u32le ||
//!   min_input_age_blocks_u32le` (40 B).
//! * `BaseTx` — tagged sum: `0x00` Coinbase (`block_height_u64le`,
//!   miner tag `VecBounded<100, u8>`, outputs `VecBounded<1024,
//!   TxOut>` refined so every output is Spendable and height 0 has no
//!   outputs) or `0x01` Spend (`tx_version == 1`, `min_spend_height`,
//!   non-empty bounded inputs and outputs). No `scheme_id`,
//!   public-key or signature bytes appear in `BaseTx`, so `txid`
//!   never commits to witness bytes.
//! * `InputWitness` — `template_tag` prefix; Testnet v0 admits only
//!   `0x00` SingleSig (7,890 B: scheme, 32-byte public key, 7,856-byte
//!   SLH-DSA signature). Unknown template tags reject.
//! * `TxWitness` — `VecBounded<1024, InputWitness>`; the empty
//!   witness encodes as `[0x00]` (there is no special coinbase tag).
//! * `Transaction` — `encode(BaseTx) || encode(TxWitness)` refined
//!   by witness consistency: a coinbase carries no witness, and a
//!   spend's witness count equals its input count.
//! * `Block` — header, then a canonical `compactSize` transaction
//!   count (`1..=4096`) and the transactions. That `txs[0]` is the
//!   coinbase at the candidate height is a contextual check (#114),
//!   exposed as [`Block::contextual_valid`] and deliberately not
//!   enforced by this codec.
//! * `SighashPreimage` — fixed 227 bytes: `0x20 || genesis_id ||
//!   tx_version || min_spend_height || prevouts_digest ||
//!   amounts_digest || locking_digests_digest || input_ages_digest
//!   || outputs_digest || total_input_atoms || fee_atoms ||
//!   input_index || scheme_id || spend_branch_tag`.
//!
//! Identifiers are domain-separated (§2.3 registry): `txid =
//! SHA3-256(0x10 || encode(BaseTx))`, `witness_hash = SHA3-256(0x11
//! || encode(TxWitness))`, `wtxid = SHA3-256(0x12 || txid ||
//! witness_hash)`, `block_id = SHA3-256(0x06 || header)`, root
//! wrappers `SHA3-256(0x03/0x04 || tx_count_u64le ||
//! domain_merkle_root)`, SingleSig locking digest `SHA3-256(0x30 ||
//! 0x00 || scheme_id || pubkey)`, and the §4.4.1 sub-digests
//! `0x21..0x25`. This module builds the preimages and takes the hash
//! as a parameter (no SHA3 dependency), mirroring the Lean spec
//! layer; the Merkle root itself comes from
//! `crate::merkle::domain_merkle_root` until the Lean
//! `DomainMerkleSpec` import (#91/#101) lands.
//!
//! Every decoder is total and rejecting: truncated input, trailing
//! bytes (whole-object decode), non-minimal compactSize tiers,
//! Mersenne31 values `>= 2^31 - 1`, non-canonical `n_bits` (including
//! targets above the `2^252` cap), unknown `scheme_id`s, header
//! version/timestamp refines, out-of-range amounts, over-bound or
//! empty non-empty vectors, unknown tags, coinbase output refines,
//! witness/base mismatches, wrong domain bytes and a non-zero spend
//! branch tag are all errors. Vector bounds are checked at the
//! length prefix, before elements are read, so an over-bound count
//! reports [`CodecError::VecTooLong`] even when the elements are
//! absent. Decoding uses an explicit slice cursor with checked
//! arithmetic only, structured for Charon+Aeneas extraction (#80):
//! no `unsafe`, no panics on adversarial input, no external
//! dependencies.

/// Errors returned by the wire decoders. Each variant corresponds to
/// an adversarial vector class in `vectors/codec_vectors.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// Input ended before the value was complete.
    Truncated,
    /// Whole-object decode found bytes after the value.
    TrailingBytes,
    /// compactSize used a wider tier than the value requires.
    NonMinimalCompactSize,
    /// Mersenne31 value `>= 2^31 - 1` (#57).
    Mersenne31OutOfRange,
    /// `n_bits` failed §3.3 canonicity (exponent range, zero
    /// mantissa, sign bit, round-trip, or the `2^252` cap).
    NonCanonicalNBits,
    /// `scheme_id` outside the closed genesis set {0x01, 0x02} (§4.1).
    UnknownSchemeId,
    /// Header `version` was not 1 (§2.1 refine).
    InvalidHeaderVersion,
    /// Header `timestamp` exceeded `2^40` (§2.1 refine).
    TimestampOutOfRange,
    /// Output amount outside its §4.1 range (Spendable
    /// `1..=MAX_SUPPLY_ATOMS`, BurnData `0..=MAX_SUPPLY_ATOMS`).
    AmountOutOfRange,
    /// Vector length prefix exceeded the codec bound.
    VecTooLong,
    /// A `VecBoundedNonEmpty` length prefix was zero.
    EmptyVector,
    /// A tag byte outside its closed tag set (TxOut, BaseTx, or
    /// witness `template_tag`).
    InvalidTag,
    /// A coinbase at height 0 carried outputs (§4.2 refine).
    CoinbaseHeight0Outputs,
    /// A coinbase carried a `BurnData` output (§4.2 refine).
    CoinbaseBurnOutput,
    /// `tx_version` was not 1 (§4.2/§4.4 refine).
    InvalidTxVersion,
    /// Witness count/shape did not match the base transaction.
    WitnessLengthMismatch,
    /// A preimage domain byte was not its §2.3 registry tag.
    InvalidDomainByte,
    /// Sighash `spend_branch_tag` was not `0x00` (§4.4).
    InvalidSpendBranchTag,
    /// Prevout metadata (amounts or locking digests) length did not
    /// match the `Spend` input count (§4.4.1 shared digests).
    PrevoutMetadataLengthMismatch,
}

/// The Mersenne31 prime `2^31 - 1`.
pub const MERSENNE31_P: u32 = 2_147_483_647;

/// Maximum total supply in atoms (`MAX_SUPPLY_ATOMS`, §4.1/§5):
/// 2.1 × 10^15.
pub const MAX_SUPPLY_ATOMS: u64 = 2_100_000_000_000_000;

/// Maximum consensus timestamp, `2^40` (§3.1/§3.2).
pub const MAX_CONSENSUS_TIMESTAMP: u64 = 1_099_511_627_776;

/// `MIN_NBITS = 0x0101_0000`, expanding to target 1 (§3.3).
pub const MIN_NBITS: u32 = 0x0101_0000;
/// `MAX_NBITS = 0x2010_0000`, expanding to `2^252` (§3.3).
pub const MAX_NBITS: u32 = 0x2010_0000;

/// Genesis signature schemes (ARCHITECTURE §4.1). The set is closed:
/// every other `scheme_id` byte is invalid forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeId {
    /// `0x01` — SLH-DSA-SHA2-128s.
    SlhDsaSha2,
    /// `0x02` — SLH-DSA-SHAKE-128s.
    SlhDsaShake,
}

impl SchemeId {
    /// The wire byte of this scheme.
    pub fn to_byte(self) -> u8 {
        match self {
            SchemeId::SlhDsaSha2 => 0x01,
            SchemeId::SlhDsaShake => 0x02,
        }
    }

    /// Decode a wire byte; unknown bytes are rejected.
    pub fn from_byte(b: u8) -> Result<SchemeId, CodecError> {
        match b {
            0x01 => Ok(SchemeId::SlhDsaSha2),
            0x02 => Ok(SchemeId::SlhDsaShake),
            _ => Err(CodecError::UnknownSchemeId),
        }
    }
}

/// Explicit slice cursor over an input buffer. All reads are checked;
/// the cursor never advances past the end of the buffer.
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `buf`.
    pub fn new(buf: &'a [u8]) -> Cursor<'a> {
        Cursor { buf, pos: 0 }
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// True when every byte has been consumed.
    pub fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Read one byte.
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        if self.pos >= self.buf.len() {
            return Err(CodecError::Truncated);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Read exactly `out.len()` bytes into `out`.
    pub fn read_exact(&mut self, out: &mut [u8]) -> Result<(), CodecError> {
        if self.remaining() < out.len() {
            return Err(CodecError::Truncated);
        }
        let mut i = 0usize;
        while i < out.len() {
            out[i] = self.buf[self.pos + i];
            i += 1;
        }
        self.pos += out.len();
        Ok(())
    }

    /// Read a 32-byte hash.
    pub fn read_hash32(&mut self) -> Result<[u8; 32], CodecError> {
        let mut out = [0u8; 32];
        self.read_exact(&mut out)?;
        Ok(out)
    }

    /// Read a little-endian `u16`.
    pub fn read_u16le(&mut self) -> Result<u16, CodecError> {
        let mut b = [0u8; 2];
        self.read_exact(&mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32le(&mut self) -> Result<u32, CodecError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64le(&mut self) -> Result<u64, CodecError> {
        let mut b = [0u8; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    /// Read a canonical (strictly minimal) compactSize integer.
    pub fn read_compact_size(&mut self) -> Result<u64, CodecError> {
        let first = self.read_u8()?;
        if first < 0xFD {
            return Ok(first as u64);
        }
        if first == 0xFD {
            let v = self.read_u16le()? as u64;
            if v < 253 {
                return Err(CodecError::NonMinimalCompactSize);
            }
            return Ok(v);
        }
        if first == 0xFE {
            let v = self.read_u32le()? as u64;
            if v < 65_536 {
                return Err(CodecError::NonMinimalCompactSize);
            }
            return Ok(v);
        }
        let v = self.read_u64le()?;
        if v < 4_294_967_296 {
            return Err(CodecError::NonMinimalCompactSize);
        }
        Ok(v)
    }

    /// Read a bounded byte vector (`VecBounded<max, u8>`): the bound
    /// is checked at the length prefix, before the bytes are read.
    pub fn read_bounded_bytes(&mut self, max: u64) -> Result<Vec<u8>, CodecError> {
        let n = self.read_compact_size()?;
        if n > max {
            return Err(CodecError::VecTooLong);
        }
        let mut out = vec![0u8; n as usize];
        self.read_exact(&mut out)?;
        Ok(out)
    }

    /// Read a canonical Mersenne31 element (`< 2^31 - 1`).
    pub fn read_mersenne31(&mut self) -> Result<u32, CodecError> {
        let v = self.read_u32le()?;
        if v >= MERSENNE31_P {
            return Err(CodecError::Mersenne31OutOfRange);
        }
        Ok(v)
    }

    /// Read a §3.3 canonical `n_bits`.
    pub fn read_n_bits(&mut self) -> Result<u32, CodecError> {
        let v = self.read_u32le()?;
        if !is_canonical_n_bits(v) {
            return Err(CodecError::NonCanonicalNBits);
        }
        Ok(v)
    }

    /// Read a genesis `scheme_id`.
    pub fn read_scheme_id(&mut self) -> Result<SchemeId, CodecError> {
        SchemeId::from_byte(self.read_u8()?)
    }

    /// Finish a whole-object decode: trailing bytes are rejected.
    pub fn finish(self) -> Result<(), CodecError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

/// Append the canonical compactSize encoding of `v` to `out`.
pub fn write_compact_size(v: u64, out: &mut Vec<u8>) {
    if v < 253 {
        out.push(v as u8);
    } else if v < 65_536 {
        out.push(0xFD);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v < 4_294_967_296 {
        out.push(0xFE);
        out.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        out.push(0xFF);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Expand a compact `n_bits` to its target as big-endian bytes with
/// leading zeros stripped (empty for zero). The expansion itself is
/// unbounded; §3.3 canonicity (including the `2^252` cap) is checked
/// by [`is_canonical_n_bits`] at decode.
pub fn n_bits_expand(x: u32) -> Vec<u8> {
    let e = (x >> 24) as usize;
    let m = x & 0x00FF_FFFF;
    if e <= 3 {
        let t = m >> (8 * (3 - e));
        return strip_leading_zeros(&t.to_be_bytes());
    }
    // Mantissa (3 bytes) followed by e-3 zero bytes, leading zeros of
    // the mantissa stripped.
    let mb = m.to_be_bytes();
    let mut out = strip_leading_zeros(&mb[1..4]);
    let mut i = 0usize;
    while i + 3 < e {
        out.push(0);
        i += 1;
    }
    out
}

/// Compress a big-endian target (leading zeros allowed) to compact
/// `n_bits` form, including the sign-bit adjustment.
pub fn n_bits_compress(target_be: &[u8]) -> u32 {
    let t = strip_leading_zeros(target_be);
    let e = t.len();
    let mut m: u32 = 0;
    if e <= 3 {
        let mut i = 0usize;
        while i < e {
            m = (m << 8) | (t[i] as u32);
            i += 1;
        }
        m <<= 8 * (3 - e);
    } else {
        m = ((t[0] as u32) << 16) | ((t[1] as u32) << 8) | (t[2] as u32);
    }
    if m >= 0x0080_0000 {
        m >>= 8;
        ((e as u32 + 1) << 24) | m
    } else {
        ((e as u32) << 24) | m
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    let mut out = Vec::new();
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// True when the big-endian target `t` (leading zeros stripped) is
/// `<= 2^252`: at most 32 bytes, and a 32-byte target is at most
/// `0x10` followed by 31 zero bytes.
fn target_within_cap(t: &[u8]) -> bool {
    if t.len() < 32 {
        return true;
    }
    if t.len() > 32 {
        return false;
    }
    if t[0] < 0x10 {
        return true;
    }
    if t[0] > 0x10 {
        return false;
    }
    let mut i = 1usize;
    while i < 32 {
        if t[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// §3.3 `canonicalNBits` (v5.2): `1 <= exp <= 32`, mantissa non-zero
/// with the sign bit clear, `compress(expand(x)) == x`, and
/// `expand(x) <= 2^252`. The cap is checked for every header,
/// including height 0.
pub fn is_canonical_n_bits(x: u32) -> bool {
    let e = x >> 24;
    let m = x & 0x00FF_FFFF;
    if e < 1 || e > 32 {
        return false;
    }
    if m == 0 || m >= 0x0080_0000 {
        return false;
    }
    let target = n_bits_expand(x);
    if n_bits_compress(&target) != x {
        return false;
    }
    target_within_cap(&target)
}

/// The 144-byte nonce-first block header (§2.1). Values built in
/// memory should pass [`BlockHeader::validate`]; decode enforces the
/// same refines in wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    /// `nonce[0..32]`.
    nonce: [u8; 32],
    /// `prev_hash[32..64]`.
    prev_hash: [u8; 32],
    /// `tx_merkle_root[64..96]`.
    tx_merkle_root: [u8; 32],
    /// `witness_commitment_root[96..128]`.
    witness_commitment_root: [u8; 32],
    /// `timestamp_u64le[128..136]`, at most `2^40`.
    timestamp: u64,
    /// `n_bits_u32le[136..140]`, §3.3 canonical.
    n_bits: u32,
    /// `version_u32le[140..144]`, exactly 1.
    version: u32,
}

/// Serialised length of a `BlockHeader`.
pub const BLOCK_HEADER_LEN: usize = 144;

impl BlockHeader {
    /// Build a header, enforcing the §2.1/§3.3 refines. Fields are
    /// private so invalid headers are unrepresentable.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nonce: [u8; 32],
        prev_hash: [u8; 32],
        tx_merkle_root: [u8; 32],
        witness_commitment_root: [u8; 32],
        timestamp: u64,
        n_bits: u32,
        version: u32,
    ) -> Result<BlockHeader, CodecError> {
        let h = BlockHeader {
            nonce,
            prev_hash,
            tx_merkle_root,
            witness_commitment_root,
            timestamp,
            n_bits,
            version,
        };
        h.validate()?;
        Ok(h)
    }
    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }
    pub fn prev_hash(&self) -> [u8; 32] {
        self.prev_hash
    }
    pub fn tx_merkle_root(&self) -> [u8; 32] {
        self.tx_merkle_root
    }
    pub fn witness_commitment_root(&self) -> [u8; 32] {
        self.witness_commitment_root
    }
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }
    pub fn n_bits(&self) -> u32 {
        self.n_bits
    }
    pub fn version(&self) -> u32 {
        self.version
    }
    /// Check the §2.1/§3.3 refines on a value built in memory.
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.timestamp > MAX_CONSENSUS_TIMESTAMP {
            return Err(CodecError::TimestampOutOfRange);
        }
        if !is_canonical_n_bits(self.n_bits) {
            return Err(CodecError::NonCanonicalNBits);
        }
        if self.version != 1 {
            return Err(CodecError::InvalidHeaderVersion);
        }
        Ok(())
    }

    /// Encode to exactly 144 bytes.
    pub fn encode(&self) -> [u8; BLOCK_HEADER_LEN] {
        let mut out = [0u8; BLOCK_HEADER_LEN];
        out[0..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.prev_hash);
        out[64..96].copy_from_slice(&self.tx_merkle_root);
        out[96..128].copy_from_slice(&self.witness_commitment_root);
        out[128..136].copy_from_slice(&self.timestamp.to_le_bytes());
        out[136..140].copy_from_slice(&self.n_bits.to_le_bytes());
        out[140..144].copy_from_slice(&self.version.to_le_bytes());
        out
    }

    /// Decode from a cursor, validating the timestamp bound, `n_bits`
    /// canonicity and `version == 1` in wire order.
    pub fn decode(cur: &mut Cursor) -> Result<BlockHeader, CodecError> {
        let nonce = cur.read_hash32()?;
        let prev_hash = cur.read_hash32()?;
        let tx_merkle_root = cur.read_hash32()?;
        let witness_commitment_root = cur.read_hash32()?;
        let timestamp = cur.read_u64le()?;
        if timestamp > MAX_CONSENSUS_TIMESTAMP {
            return Err(CodecError::TimestampOutOfRange);
        }
        let n_bits = cur.read_n_bits()?;
        let version = cur.read_u32le()?;
        if version != 1 {
            return Err(CodecError::InvalidHeaderVersion);
        }
        Ok(BlockHeader {
            nonce,
            prev_hash,
            tx_merkle_root,
            witness_commitment_root,
            timestamp,
            n_bits,
            version,
        })
    }

    /// Whole-object decode: exactly 144 bytes, nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<BlockHeader, CodecError> {
        let mut cur = Cursor::new(bytes);
        let h = BlockHeader::decode(&mut cur)?;
        cur.finish()?;
        Ok(h)
    }
}

/// Codec bound on `BurnData` payloads (§4.1).
pub const MAX_BURN_PAYLOAD: u64 = 80;
/// Codec bound on coinbase miner tags (§4.2).
pub const MAX_MINER_TAG: u64 = 100;
/// Codec bound on transaction inputs (§4.2).
pub const MAX_TX_INPUTS: u64 = 1024;
/// Codec bound on transaction outputs (§4.2).
pub const MAX_TX_OUTPUTS: u64 = 1024;
/// Codec bound on witnesses (§4.2).
pub const MAX_WITNESSES: u64 = 1024;
/// Codec bound on block transactions (§4.2 framing).
pub const MAX_BLOCK_TXS: u64 = 4096;

/// A transaction output (§4.1): tag `0x00` Spendable (41 B) or tag
/// `0x01` BurnData (10..90 B). One tagged codec serves coinbase and
/// spends; the coinbase Spendable-only rule is a `BaseTx` refine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    inner: TxOutInner,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum TxOutInner {
    /// A spendable output: amount `1..=MAX_SUPPLY_ATOMS` plus the
    /// locking digest committing to the spending template.
    Spendable {
        /// The output amount in atoms (never zero).
        amount: u64,
        /// The 32-byte locking digest.
        locking_digest: [u8; 32],
    },
    /// A burn output: burn amount `0..=MAX_SUPPLY_ATOMS` plus a
    /// bounded payload.
    BurnData {
        /// The burned amount in atoms.
        burn_amount: u64,
        /// The payload, at most 80 bytes.
        payload: Vec<u8>,
    },
}

impl TxOut {
    /// Build a Spendable output, rejecting out-of-range amounts.
    pub fn spendable(amount: u64, locking_digest: [u8; 32]) -> Result<TxOut, CodecError> {
        if amount < 1 || amount > MAX_SUPPLY_ATOMS {
            return Err(CodecError::AmountOutOfRange);
        }
        Ok(TxOut {
            inner: TxOutInner::Spendable {
                amount,
                locking_digest,
            },
        })
    }

    /// Build a BurnData output, rejecting out-of-range amounts and
    /// over-bound payloads.
    pub fn burn_data(burn_amount: u64, payload: Vec<u8>) -> Result<TxOut, CodecError> {
        if burn_amount > MAX_SUPPLY_ATOMS {
            return Err(CodecError::AmountOutOfRange);
        }
        if payload.len() as u64 > MAX_BURN_PAYLOAD {
            return Err(CodecError::VecTooLong);
        }
        Ok(TxOut {
            inner: TxOutInner::BurnData {
                burn_amount,
                payload,
            },
        })
    }

    /// True when this output is Spendable.
    pub fn is_spendable(&self) -> bool {
        matches!(self.inner, TxOutInner::Spendable { .. })
    }

    pub fn validate(&self) -> Result<(), CodecError> {
        match &self.inner {
            TxOutInner::Spendable { amount, .. } => {
                if *amount < 1 || *amount > MAX_SUPPLY_ATOMS {
                    return Err(CodecError::AmountOutOfRange);
                }
            }
            TxOutInner::BurnData {
                burn_amount,
                payload,
            } => {
                if *burn_amount > MAX_SUPPLY_ATOMS {
                    return Err(CodecError::AmountOutOfRange);
                }
                if payload.len() as u64 > MAX_BURN_PAYLOAD {
                    return Err(CodecError::VecTooLong);
                }
            }
        }
        Ok(())
    }
    pub fn amount(&self) -> Option<u64> {
        match self.inner {
            TxOutInner::Spendable { amount, .. } => Some(amount),
            _ => None,
        }
    }
    pub fn burn_amount(&self) -> Option<u64> {
        match self.inner {
            TxOutInner::BurnData { burn_amount, .. } => Some(burn_amount),
            _ => None,
        }
    }
    pub fn locking_digest(&self) -> Option<[u8; 32]> {
        match self.inner {
            TxOutInner::Spendable { locking_digest, .. } => Some(locking_digest),
            _ => None,
        }
    }
    pub fn payload(&self) -> Option<&[u8]> {
        match &self.inner {
            TxOutInner::BurnData { payload, .. } => Some(payload),
            _ => None,
        }
    }
    /// The §4.1 tag byte (`0x00` Spendable, `0x01` BurnData).
    pub fn tag(&self) -> u8 {
        match self.inner {
            TxOutInner::Spendable { .. } => 0x00,
            TxOutInner::BurnData { .. } => 0x01,
        }
    }

    /// Encode the output (41 B Spendable, `10 + payload.len()` B
    /// BurnData).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match &self.inner {
            TxOutInner::Spendable {
                amount,
                locking_digest,
            } => {
                out.push(0x00);
                out.extend_from_slice(&amount.to_le_bytes());
                out.extend_from_slice(locking_digest);
            }
            TxOutInner::BurnData {
                burn_amount,
                payload,
            } => {
                out.push(0x01);
                out.extend_from_slice(&burn_amount.to_le_bytes());
                write_compact_size(payload.len() as u64, out);
                out.extend_from_slice(payload);
            }
        }
    }

    /// Decode from a cursor. The amount refine is checked as soon as
    /// the amount is read, mirroring the Lean `seq` order.
    pub fn decode(cur: &mut Cursor) -> Result<TxOut, CodecError> {
        let tag = cur.read_u8()?;
        if tag == 0x00 {
            let amount = cur.read_u64le()?;
            if amount < 1 || amount > MAX_SUPPLY_ATOMS {
                return Err(CodecError::AmountOutOfRange);
            }
            let locking_digest = cur.read_hash32()?;
            return Ok(TxOut {
                inner: TxOutInner::Spendable {
                    amount,
                    locking_digest,
                },
            });
        }
        if tag == 0x01 {
            let burn_amount = cur.read_u64le()?;
            if burn_amount > MAX_SUPPLY_ATOMS {
                return Err(CodecError::AmountOutOfRange);
            }
            let payload = cur.read_bounded_bytes(MAX_BURN_PAYLOAD)?;
            return Ok(TxOut {
                inner: TxOutInner::BurnData {
                    burn_amount,
                    payload,
                },
            });
        }
        Err(CodecError::InvalidTag)
    }

    /// Whole-object decode: nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<TxOut, CodecError> {
        let mut cur = Cursor::new(bytes);
        let out = TxOut::decode(&mut cur)?;
        cur.finish()?;
        Ok(out)
    }
}

/// A spend input (§4.2): previous outpoint plus the minimum input
/// age in blocks. Exactly 40 bytes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    /// The spent transaction's id.
    pub prev_txid: [u8; 32],
    /// The output index within that transaction.
    pub prev_vout: u32,
    /// The minimum age of the spent output, in blocks.
    pub min_input_age_blocks: u32,
}

/// Serialised length of a `TxIn`.
pub const TX_IN_LEN: usize = 40;

impl TxIn {
    /// Encode to exactly 40 bytes.
    pub fn encode(&self) -> [u8; TX_IN_LEN] {
        let mut out = [0u8; TX_IN_LEN];
        out[0..32].copy_from_slice(&self.prev_txid);
        out[32..36].copy_from_slice(&self.prev_vout.to_le_bytes());
        out[36..40].copy_from_slice(&self.min_input_age_blocks.to_le_bytes());
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    /// Decode from a cursor.
    pub fn decode(cur: &mut Cursor) -> Result<TxIn, CodecError> {
        let prev_txid = cur.read_hash32()?;
        let prev_vout = cur.read_u32le()?;
        let min_input_age_blocks = cur.read_u32le()?;
        Ok(TxIn {
            prev_txid,
            prev_vout,
            min_input_age_blocks,
        })
    }

    /// Whole-object decode: exactly 40 bytes, nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<TxIn, CodecError> {
        let mut cur = Cursor::new(bytes);
        let input = TxIn::decode(&mut cur)?;
        cur.finish()?;
        Ok(input)
    }
}

/// The base transaction (§4.2), a tagged sum: tag `0x00` Coinbase or
/// tag `0x01` Spend. Everything `txid` commits to; no `scheme_id`,
/// public-key or signature bytes appear here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseTx {
    inner: BaseTxInner,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum BaseTxInner {
    /// The coinbase at a block height. The height rides in the
    /// encoding, so coinbases at distinct heights have distinct
    /// encodings and distinct `txid` preimages.
    Coinbase {
        /// The block height (`u64le` on the wire).
        block_height: u64,
        /// The miner tag, at most 100 bytes.
        miner_tag: Vec<u8>,
        /// Outputs, at most 1024, all Spendable, and empty at
        /// height 0.
        outputs: Vec<TxOut>,
    },
    /// A spend of previous outputs.
    Spend {
        /// Transaction version, exactly 1.
        tx_version: u32,
        /// The minimum height at which this spend is valid.
        min_spend_height: u64,
        /// Inputs, `1..=1024`.
        inputs: Vec<TxIn>,
        /// Outputs, `1..=1024`.
        outputs: Vec<TxOut>,
    },
}

impl BaseTx {
    /// Build a coinbase, enforcing the §4.2 output refines: every
    /// output Spendable, and no outputs at height 0.
    pub fn coinbase(
        block_height: u64,
        miner_tag: Vec<u8>,
        outputs: Vec<TxOut>,
    ) -> Result<BaseTx, CodecError> {
        if miner_tag.len() as u64 > MAX_MINER_TAG {
            return Err(CodecError::VecTooLong);
        }
        if outputs.len() as u64 > MAX_TX_OUTPUTS {
            return Err(CodecError::VecTooLong);
        }
        for o in &outputs {
            o.validate()?;
        }
        check_coinbase_outputs(block_height, &outputs)?;
        Ok(BaseTx {
            inner: BaseTxInner::Coinbase {
                block_height,
                miner_tag,
                outputs,
            },
        })
    }

    /// Build a spend, enforcing `tx_version == 1` and the non-empty
    /// bounded input/output vectors.
    pub fn spend(
        tx_version: u32,
        min_spend_height: u64,
        inputs: Vec<TxIn>,
        outputs: Vec<TxOut>,
    ) -> Result<BaseTx, CodecError> {
        if tx_version != 1 {
            return Err(CodecError::InvalidTxVersion);
        }
        if inputs.is_empty() || outputs.is_empty() {
            return Err(CodecError::EmptyVector);
        }
        if inputs.len() as u64 > MAX_TX_INPUTS || outputs.len() as u64 > MAX_TX_OUTPUTS {
            return Err(CodecError::VecTooLong);
        }
        for o in &outputs {
            o.validate()?;
        }
        Ok(BaseTx {
            inner: BaseTxInner::Spend {
                tx_version,
                min_spend_height,
                inputs,
                outputs,
            },
        })
    }

    pub fn validate(&self) -> Result<(), CodecError> {
        match &self.inner {
            BaseTxInner::Coinbase {
                block_height,
                miner_tag,
                outputs,
            } => {
                if miner_tag.len() as u64 > MAX_MINER_TAG || outputs.len() as u64 > MAX_TX_OUTPUTS {
                    return Err(CodecError::VecTooLong);
                }
                for o in outputs {
                    o.validate()?;
                }
                check_coinbase_outputs(*block_height, outputs)
            }
            BaseTxInner::Spend {
                tx_version,
                inputs,
                outputs,
                ..
            } => {
                if *tx_version != 1 {
                    return Err(CodecError::InvalidTxVersion);
                }
                if inputs.is_empty() || outputs.is_empty() {
                    return Err(CodecError::EmptyVector);
                }
                if inputs.len() as u64 > MAX_TX_INPUTS || outputs.len() as u64 > MAX_TX_OUTPUTS {
                    return Err(CodecError::VecTooLong);
                }
                for o in outputs {
                    o.validate()?;
                }
                Ok(())
            }
        }
    }
    pub fn inputs(&self) -> Option<&[TxIn]> {
        match &self.inner {
            BaseTxInner::Spend { inputs, .. } => Some(inputs),
            _ => None,
        }
    }
    pub fn outputs(&self) -> &[TxOut] {
        match &self.inner {
            BaseTxInner::Coinbase { outputs, .. } | BaseTxInner::Spend { outputs, .. } => outputs,
        }
    }
    pub fn miner_tag(&self) -> Option<&[u8]> {
        match &self.inner {
            BaseTxInner::Coinbase { miner_tag, .. } => Some(miner_tag),
            _ => None,
        }
    }
    pub fn tx_version(&self) -> Option<u32> {
        match self.inner {
            BaseTxInner::Spend { tx_version, .. } => Some(tx_version),
            _ => None,
        }
    }
    pub fn min_spend_height(&self) -> Option<u64> {
        match self.inner {
            BaseTxInner::Spend {
                min_spend_height, ..
            } => Some(min_spend_height),
            _ => None,
        }
    }
    /// True when this base is a coinbase.
    pub fn is_coinbase(&self) -> bool {
        matches!(self.inner, BaseTxInner::Coinbase { .. })
    }

    /// The block height of a coinbase base, if it is one.
    pub fn coinbase_height(&self) -> Option<u64> {
        match self.inner {
            BaseTxInner::Coinbase { block_height, .. } => Some(block_height),
            BaseTxInner::Spend { .. } => None,
        }
    }

    /// The §4.2 tag byte (`0x00` Coinbase, `0x01` Spend).
    pub fn tag(&self) -> u8 {
        match self.inner {
            BaseTxInner::Coinbase { .. } => 0x00,
            BaseTxInner::Spend { .. } => 0x01,
        }
    }

    /// Encode the base transaction.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.inner {
            BaseTxInner::Coinbase {
                block_height,
                miner_tag,
                outputs,
            } => {
                out.push(0x00);
                out.extend_from_slice(&block_height.to_le_bytes());
                write_compact_size(miner_tag.len() as u64, &mut out);
                out.extend_from_slice(miner_tag);
                write_compact_size(outputs.len() as u64, &mut out);
                let mut i = 0usize;
                while i < outputs.len() {
                    outputs[i].encode_into(&mut out);
                    i += 1;
                }
            }
            BaseTxInner::Spend {
                tx_version,
                min_spend_height,
                inputs,
                outputs,
            } => {
                out.push(0x01);
                out.extend_from_slice(&tx_version.to_le_bytes());
                out.extend_from_slice(&min_spend_height.to_le_bytes());
                write_compact_size(inputs.len() as u64, &mut out);
                let mut i = 0usize;
                while i < inputs.len() {
                    inputs[i].encode_into(&mut out);
                    i += 1;
                }
                write_compact_size(outputs.len() as u64, &mut out);
                let mut j = 0usize;
                while j < outputs.len() {
                    outputs[j].encode_into(&mut out);
                    j += 1;
                }
            }
        }
        out
    }

    /// Decode from a cursor, enforcing the tag set, the vector
    /// bounds, `tx_version == 1`, and the coinbase output refines.
    pub fn decode(cur: &mut Cursor) -> Result<BaseTx, CodecError> {
        let tag = cur.read_u8()?;
        if tag == 0x00 {
            let block_height = cur.read_u64le()?;
            let miner_tag = cur.read_bounded_bytes(MAX_MINER_TAG)?;
            let outputs = read_tx_out_vec(cur, MAX_TX_OUTPUTS, false)?;
            for o in &outputs {
                o.validate()?;
            }
            check_coinbase_outputs(block_height, &outputs)?;
            return Ok(BaseTx {
                inner: BaseTxInner::Coinbase {
                    block_height,
                    miner_tag,
                    outputs,
                },
            });
        }
        if tag == 0x01 {
            let tx_version = cur.read_u32le()?;
            if tx_version != 1 {
                return Err(CodecError::InvalidTxVersion);
            }
            let min_spend_height = cur.read_u64le()?;
            let inputs = read_tx_in_vec(cur)?;
            let outputs = read_tx_out_vec(cur, MAX_TX_OUTPUTS, true)?;
            return Ok(BaseTx {
                inner: BaseTxInner::Spend {
                    tx_version,
                    min_spend_height,
                    inputs,
                    outputs,
                },
            });
        }
        Err(CodecError::InvalidTag)
    }

    /// Whole-object decode: nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<BaseTx, CodecError> {
        let mut cur = Cursor::new(bytes);
        let base = BaseTx::decode(&mut cur)?;
        cur.finish()?;
        Ok(base)
    }
}

/// The §4.2 coinbase output refines. Height 0 forbids outputs
/// outright (the genesis rule), so it is reported before the
/// Spendable-only rule when both would fail.
fn check_coinbase_outputs(block_height: u64, outputs: &[TxOut]) -> Result<(), CodecError> {
    if block_height == 0 && !outputs.is_empty() {
        return Err(CodecError::CoinbaseHeight0Outputs);
    }
    let mut i = 0usize;
    while i < outputs.len() {
        if !outputs[i].is_spendable() {
            return Err(CodecError::CoinbaseBurnOutput);
        }
        i += 1;
    }
    Ok(())
}

/// Read a bounded `TxOut` vector; `non_empty` selects the
/// `VecBoundedNonEmpty` refine. The bound is checked at the length
/// prefix, before elements are read.
fn read_tx_out_vec(cur: &mut Cursor, max: u64, non_empty: bool) -> Result<Vec<TxOut>, CodecError> {
    let n = cur.read_compact_size()?;
    if n > max {
        return Err(CodecError::VecTooLong);
    }
    if non_empty && n == 0 {
        return Err(CodecError::EmptyVector);
    }
    let mut outputs = Vec::new();
    let mut i = 0u64;
    while i < n {
        outputs.push(TxOut::decode(cur)?);
        i += 1;
    }
    Ok(outputs)
}

/// Read the non-empty bounded `TxIn` vector of a spend.
fn read_tx_in_vec(cur: &mut Cursor) -> Result<Vec<TxIn>, CodecError> {
    let n = cur.read_compact_size()?;
    if n > MAX_TX_INPUTS {
        return Err(CodecError::VecTooLong);
    }
    if n == 0 {
        return Err(CodecError::EmptyVector);
    }
    let mut inputs = Vec::new();
    let mut i = 0u64;
    while i < n {
        inputs.push(TxIn::decode(cur)?);
        i += 1;
    }
    Ok(inputs)
}

/// SLH-DSA signature length for both genesis schemes (§4.1).
pub const SIGNATURE_LEN: usize = 7856;
/// Serialised length of an `InputWitness` (SingleSig).
pub const INPUT_WITNESS_LEN: usize = 7890;
/// The SingleSig `template_tag` (§4.2).
pub const SINGLE_SIG_TEMPLATE_TAG: u8 = 0x00;

/// A per-input witness (§4.2): `template_tag` prefix, Testnet v0
/// admits only `0x00` SingleSig (7,890 B). Unknown template tags
/// reject at decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputWitness {
    /// A single-signature witness: scheme, revealed public key, and
    /// the 7,856-byte SLH-DSA signature.
    SingleSig {
        /// The genesis scheme of the spent output.
        scheme: SchemeId,
        /// The 32-byte public key.
        public_key: [u8; 32],
        /// The 7,856-byte SLH-DSA signature.
        signature: [u8; SIGNATURE_LEN],
    },
}

impl InputWitness {
    /// The `template_tag` byte of this witness.
    pub fn template_tag(&self) -> u8 {
        match self {
            InputWitness::SingleSig { .. } => SINGLE_SIG_TEMPLATE_TAG,
        }
    }

    /// Encode to exactly 7,890 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            InputWitness::SingleSig {
                scheme,
                public_key,
                signature,
            } => {
                out.push(SINGLE_SIG_TEMPLATE_TAG);
                out.push(scheme.to_byte());
                out.extend_from_slice(public_key);
                out.extend_from_slice(signature);
            }
        }
    }

    /// Decode from a cursor; unknown template tags reject.
    pub fn decode(cur: &mut Cursor) -> Result<InputWitness, CodecError> {
        let tag = cur.read_u8()?;
        if tag != SINGLE_SIG_TEMPLATE_TAG {
            return Err(CodecError::InvalidTag);
        }
        let scheme = cur.read_scheme_id()?;
        let public_key = cur.read_hash32()?;
        let mut signature = [0u8; SIGNATURE_LEN];
        cur.read_exact(&mut signature)?;
        Ok(InputWitness::SingleSig {
            scheme,
            public_key,
            signature,
        })
    }

    /// Whole-object decode: nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<InputWitness, CodecError> {
        let mut cur = Cursor::new(bytes);
        let wit = InputWitness::decode(&mut cur)?;
        cur.finish()?;
        Ok(wit)
    }
}

/// The transaction witness (§4.2): `VecBounded<1024, InputWitness>`.
/// The empty witness encodes as `[0x00]`; there is no special-case
/// coinbase tag byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxWitness {
    entries: Vec<InputWitness>,
}

impl TxWitness {
    /// The empty witness (the coinbase witness).
    pub fn empty() -> TxWitness {
        TxWitness {
            entries: Vec::new(),
        }
    }

    /// Build a witness, rejecting over-bound entry counts.
    pub fn new(entries: Vec<InputWitness>) -> Result<TxWitness, CodecError> {
        if entries.len() as u64 > MAX_WITNESSES {
            return Err(CodecError::VecTooLong);
        }
        Ok(TxWitness { entries })
    }

    pub fn entries(&self) -> &[InputWitness] {
        &self.entries
    }
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.entries.len() as u64 > MAX_WITNESSES {
            return Err(CodecError::VecTooLong);
        }
        Ok(())
    }
    /// Number of witness entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when there are no witness entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Encode the witness half.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_compact_size(self.entries.len() as u64, &mut out);
        let mut i = 0usize;
        while i < self.entries.len() {
            self.entries[i].encode_into(&mut out);
            i += 1;
        }
        out
    }

    /// Decode from a cursor, enforcing the vector bound.
    pub fn decode(cur: &mut Cursor) -> Result<TxWitness, CodecError> {
        let n = cur.read_compact_size()?;
        if n > MAX_WITNESSES {
            return Err(CodecError::VecTooLong);
        }
        let mut entries = Vec::new();
        let mut i = 0u64;
        while i < n {
            entries.push(InputWitness::decode(cur)?);
            i += 1;
        }
        Ok(TxWitness { entries })
    }

    /// Whole-object decode: nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<TxWitness, CodecError> {
        let mut cur = Cursor::new(bytes);
        let wit = TxWitness::decode(&mut cur)?;
        cur.finish()?;
        Ok(wit)
    }
}

/// Witness/base consistency (§4.2 dependent refine): a coinbase
/// carries no witness; a spend's witness count equals its input
/// count. Mirrors `witnessConsistentB` in the Lean spec.
pub fn witness_consistent(base: &BaseTx, witness: &TxWitness) -> bool {
    match &base.inner {
        BaseTxInner::Coinbase { .. } => witness.is_empty(),
        BaseTxInner::Spend { inputs, .. } => witness.len() == inputs.len(),
    }
}

/// The full wire transaction: a `BaseTx` together with a consistent
/// `TxWitness`. Wire form: `encode(BaseTx) || encode(TxWitness)`.
/// Decode rejects every inconsistent pair
/// (`WitnessLengthMismatch`); `Transaction::new` enforces the same
/// invariant for values built in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    base: BaseTx,
    witness: TxWitness,
}

impl Transaction {
    /// Build a wire transaction, rejecting inconsistent pairs.
    pub fn base(&self) -> &BaseTx {
        &self.base
    }
    pub fn witness(&self) -> &TxWitness {
        &self.witness
    }
    pub fn validate(&self) -> Result<(), CodecError> {
        self.base.validate()?;
        self.witness.validate()?;
        if !witness_consistent(&self.base, &self.witness) {
            return Err(CodecError::WitnessLengthMismatch);
        }
        Ok(())
    }
    pub fn new(base: BaseTx, witness: TxWitness) -> Result<Transaction, CodecError> {
        base.validate()?;
        witness.validate()?;
        if !witness_consistent(&base, &witness) {
            return Err(CodecError::WitnessLengthMismatch);
        }
        Ok(Transaction { base, witness })
    }

    /// The `G-0` genesis coinbase transaction (§8): height 0, empty
    /// miner tag, no outputs, empty witness — 12 zero bytes on the
    /// wire.
    pub fn genesis_coinbase() -> Transaction {
        Transaction {
            base: BaseTx {
                inner: BaseTxInner::Coinbase {
                    block_height: 0,
                    miner_tag: Vec::new(),
                    outputs: Vec::new(),
                },
            },
            witness: TxWitness::empty(),
        }
    }

    /// Encode the wire transaction.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.base.encode();
        out.extend_from_slice(&self.witness.encode());
        out
    }

    /// Decode from a cursor, enforcing the vector bounds and
    /// witness/base consistency.
    pub fn decode(cur: &mut Cursor) -> Result<Transaction, CodecError> {
        let base = BaseTx::decode(cur)?;
        let witness = TxWitness::decode(cur)?;
        Transaction::new(base, witness)
    }

    /// Whole-object decode: nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<Transaction, CodecError> {
        let mut cur = Cursor::new(bytes);
        let tx = Transaction::decode(&mut cur)?;
        cur.finish()?;
        Ok(tx)
    }
}

/// A block (§4.2 framing): the 144-byte header, a canonical
/// `compactSize` transaction count with `1 <= tx_count <= 4096`,
/// then the transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    header: BlockHeader,
    txs: Vec<Transaction>,
}

impl Block {
    /// Build a block, enforcing the non-empty bounded transaction
    /// vector.
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }
    pub fn txs(&self) -> &[Transaction] {
        &self.txs
    }
    pub fn validate(&self) -> Result<(), CodecError> {
        self.header.validate()?;
        if self.txs.is_empty() {
            return Err(CodecError::EmptyVector);
        }
        if self.txs.len() as u64 > MAX_BLOCK_TXS {
            return Err(CodecError::VecTooLong);
        }
        for t in &self.txs {
            t.validate()?;
        }
        Ok(())
    }
    pub fn new(header: BlockHeader, txs: Vec<Transaction>) -> Result<Block, CodecError> {
        header.validate()?;
        for t in &txs {
            t.validate()?;
        }
        if txs.is_empty() {
            return Err(CodecError::EmptyVector);
        }
        if txs.len() as u64 > MAX_BLOCK_TXS {
            return Err(CodecError::VecTooLong);
        }
        Ok(Block { header, txs })
    }

    /// Contextual block validity (§4.2), out of codec scope: the
    /// first transaction is a coinbase whose `block_height` equals
    /// the candidate height. Owned by #114; recorded here so the
    /// boundary is explicit, mirroring `BlockContextualValid` in
    /// the Lean spec.
    pub fn contextual_valid(&self, candidate_height: u64) -> bool {
        if self.txs.is_empty() {
            return false;
        }
        self.txs[0].base.coinbase_height() == Some(candidate_height)
    }

    /// Encode the block.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.encode().to_vec();
        write_compact_size(self.txs.len() as u64, &mut out);
        let mut i = 0usize;
        while i < self.txs.len() {
            out.extend_from_slice(&self.txs[i].encode());
            i += 1;
        }
        out
    }

    /// Decode from a cursor, enforcing the header refines and the
    /// non-empty bounded transaction count.
    pub fn decode(cur: &mut Cursor) -> Result<Block, CodecError> {
        let header = BlockHeader::decode(cur)?;
        let n = cur.read_compact_size()?;
        if n > MAX_BLOCK_TXS {
            return Err(CodecError::VecTooLong);
        }
        if n == 0 {
            return Err(CodecError::EmptyVector);
        }
        let mut txs = Vec::new();
        let mut i = 0u64;
        while i < n {
            txs.push(Transaction::decode(cur)?);
            i += 1;
        }
        Ok(Block { header, txs })
    }

    /// Whole-object decode: nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<Block, CodecError> {
        let mut cur = Cursor::new(bytes);
        let block = Block::decode(&mut cur)?;
        cur.finish()?;
        Ok(block)
    }
}

/// The §2.3 domain-tag registry in use: Merkle `0x00..0x04`,
/// identity `0x06`/`0x07`, transaction ids `0x10..0x12`, sighash
/// `0x20` and sub-digests `0x21..0x25`, locking digest `0x30`.
/// Reserved tags `0x05` (#72 MMR root, pre-Mainnet only) and
/// `0x40..0x4F` (off-consensus proof transcripts) are excluded.
pub const REGISTRY_TAGS: [u8; 17] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x06, 0x07, 0x10, 0x11, 0x12, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
    0x30,
];

/// Domain byte of the `tx_merkle_root` wrapper preimage.
pub const TX_MERKLE_ROOT_DOMAIN: u8 = 0x03;
/// Domain byte of the `witness_commitment_root` wrapper preimage.
pub const WITNESS_COMMITMENT_ROOT_DOMAIN: u8 = 0x04;
/// Domain byte of the `block_id` preimage.
pub const BLOCK_ID_DOMAIN: u8 = 0x06;
/// Domain byte of the `txid` preimage.
pub const TXID_DOMAIN: u8 = 0x10;
/// Domain byte of the `witness_hash` preimage.
pub const WITNESS_HASH_DOMAIN: u8 = 0x11;
/// Domain byte of the `wtxid` preimage.
pub const WTXID_DOMAIN: u8 = 0x12;
/// Domain byte of the sighash preimage.
pub const SIGHASH_DOMAIN: u8 = 0x20;
/// Domain byte of the `prevouts_digest` preimage (§4.4.1).
pub const PREVOUTS_DIGEST_DOMAIN: u8 = 0x21;
/// Domain byte of the `amounts_digest` preimage (§4.4.1).
pub const AMOUNTS_DIGEST_DOMAIN: u8 = 0x22;
/// Domain byte of the `locking_digests_digest` preimage (§4.4.1).
pub const LOCKING_DIGESTS_DOMAIN: u8 = 0x23;
/// Domain byte of the `input_ages_digest` preimage (§4.4.1).
pub const INPUT_AGES_DIGEST_DOMAIN: u8 = 0x24;
/// Domain byte of the `outputs_digest` preimage (§4.4.1).
pub const OUTPUTS_DIGEST_DOMAIN: u8 = 0x25;
/// Domain byte of the `locking_digest` preimage.
pub const LOCKING_DIGEST_DOMAIN: u8 = 0x30;

/// A domain-tagged preimage: tag byte followed by the payload.
pub fn tag_preimage(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(tag);
    out.extend_from_slice(payload);
    out
}

/// Build the `txid` preimage: `0x10 || encode(BaseTx)`. The `txid`
/// itself is `SHA3-256` of this preimage (see [`txid`]).
pub fn txid_preimage(base: &BaseTx) -> Vec<u8> {
    tag_preimage(TXID_DOMAIN, &base.encode())
}

/// Build the `witness_hash` preimage: `0x11 || encode(TxWitness)`.
pub fn witness_hash_preimage(witness: &TxWitness) -> Vec<u8> {
    tag_preimage(WITNESS_HASH_DOMAIN, &witness.encode())
}

/// Build the `wtxid` preimage: `0x12 || txid || witness_hash`
/// (exactly 65 bytes).
pub fn wtxid_preimage(txid: &[u8; 32], witness_hash: &[u8; 32]) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = WTXID_DOMAIN;
    out[1..33].copy_from_slice(txid);
    out[33..65].copy_from_slice(witness_hash);
    out
}

/// Build the `block_id` preimage: `0x06 || header_144B` (145 bytes).
pub fn block_id_preimage(header: &BlockHeader) -> [u8; 145] {
    let mut out = [0u8; 145];
    out[0] = BLOCK_ID_DOMAIN;
    out[1..145].copy_from_slice(&header.encode());
    out
}

/// Build the `tx_merkle_root` wrapper preimage:
/// `0x03 || tx_count_u64le || domain_merkle_root` (41 bytes).
pub fn tx_merkle_root_preimage(tx_count: u64, root: &[u8; 32]) -> [u8; 41] {
    let mut out = [0u8; 41];
    out[0] = TX_MERKLE_ROOT_DOMAIN;
    out[1..9].copy_from_slice(&tx_count.to_le_bytes());
    out[9..41].copy_from_slice(root);
    out
}

/// Build the `witness_commitment_root` wrapper preimage:
/// `0x04 || tx_count_u64le || domain_merkle_root` (41 bytes).
pub fn witness_commitment_root_preimage(tx_count: u64, root: &[u8; 32]) -> [u8; 41] {
    let mut out = [0u8; 41];
    out[0] = WITNESS_COMMITMENT_ROOT_DOMAIN;
    out[1..9].copy_from_slice(&tx_count.to_le_bytes());
    out[9..41].copy_from_slice(root);
    out
}

/// Build a `locking_digest` preimage:
/// `0x30 || template_tag || template_commitment_bytes`.
pub fn locking_digest_preimage(template_tag: u8, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(LOCKING_DIGEST_DOMAIN);
    out.push(template_tag);
    out.extend_from_slice(params);
    out
}

/// Build the SingleSig `locking_digest` preimage (§4.4):
/// `0x30 || 0x00 || scheme_id || pubkey` (35 bytes).
pub fn single_sig_locking_preimage(scheme: SchemeId, public_key: &[u8; 32]) -> [u8; 35] {
    let mut out = [0u8; 35];
    out[0] = LOCKING_DIGEST_DOMAIN;
    out[1] = SINGLE_SIG_TEMPLATE_TAG;
    out[2] = scheme.to_byte();
    out[3..35].copy_from_slice(public_key);
    out
}

/// Build the `prevouts_digest` preimage (§4.4.1):
/// `0x21 || u32le(count) || (prev_txid || u32le(prev_vout))*` in
/// input order.
pub fn prevouts_digest_preimage(inputs: &[TxIn]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(PREVOUTS_DIGEST_DOMAIN);
    out.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
    let mut i = 0usize;
    while i < inputs.len() {
        out.extend_from_slice(&inputs[i].prev_txid);
        out.extend_from_slice(&inputs[i].prev_vout.to_le_bytes());
        i += 1;
    }
    out
}

/// Build the `amounts_digest` preimage (§4.4.1):
/// `0x22 || u32le(count) || u64le(prevout.amount)*` — the spent
/// prevouts' amounts from the UTXO index, in input order.
pub fn amounts_digest_preimage(amounts: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(AMOUNTS_DIGEST_DOMAIN);
    out.extend_from_slice(&(amounts.len() as u32).to_le_bytes());
    let mut i = 0usize;
    while i < amounts.len() {
        out.extend_from_slice(&amounts[i].to_le_bytes());
        i += 1;
    }
    out
}

/// Build the `locking_digests_digest` preimage (§4.4.1):
/// `0x23 || u32le(count) || prevout.locking_digest*` in input order.
pub fn locking_digests_preimage(digests: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(LOCKING_DIGESTS_DOMAIN);
    out.extend_from_slice(&(digests.len() as u32).to_le_bytes());
    let mut i = 0usize;
    while i < digests.len() {
        out.extend_from_slice(&digests[i]);
        i += 1;
    }
    out
}

/// Build the `input_ages_digest` preimage (§4.4.1):
/// `0x24 || u32le(count) || u32le(min_input_age_blocks)*` in input
/// order.
pub fn input_ages_digest_preimage(inputs: &[TxIn]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(INPUT_AGES_DIGEST_DOMAIN);
    out.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
    let mut i = 0usize;
    while i < inputs.len() {
        out.extend_from_slice(&inputs[i].min_input_age_blocks.to_le_bytes());
        i += 1;
    }
    out
}

/// Build the `outputs_digest` preimage (§4.4.1):
/// `0x25 || u32le(count) || encode(TxOut)*`, covering every output
/// including `BurnData`.
pub fn outputs_digest_preimage(outputs: &[TxOut]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(OUTPUTS_DIGEST_DOMAIN);
    out.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
    let mut i = 0usize;
    while i < outputs.len() {
        outputs[i].encode_into(&mut out);
        i += 1;
    }
    out
}

/// Compute `txid` under a caller-supplied 32-byte hash (SHA3-256 in
/// production): `H(0x10 || encode(BaseTx))`.
pub fn txid<H: Fn(&[u8]) -> [u8; 32]>(hash: &H, base: &BaseTx) -> [u8; 32] {
    hash(&txid_preimage(base))
}

/// Compute `witness_hash` under a caller-supplied hash:
/// `H(0x11 || encode(TxWitness))`.
pub fn witness_hash<H: Fn(&[u8]) -> [u8; 32]>(hash: &H, witness: &TxWitness) -> [u8; 32] {
    hash(&witness_hash_preimage(witness))
}

/// Compute `wtxid` under a caller-supplied hash:
/// `H(0x12 || txid || witness_hash)`.
pub fn wtxid<H: Fn(&[u8]) -> [u8; 32]>(hash: &H, tx: &Transaction) -> [u8; 32] {
    let t = txid(hash, &tx.base);
    let w = witness_hash(hash, &tx.witness);
    hash(&wtxid_preimage(&t, &w))
}

/// Compute `block_id` under a caller-supplied hash:
/// `H(0x06 || header)`.
pub fn block_id<H: Fn(&[u8]) -> [u8; 32]>(hash: &H, header: &BlockHeader) -> [u8; 32] {
    hash(&block_id_preimage(header))
}

/// Compute `tx_merkle_root` under a caller-supplied hash:
/// `H(0x03 || tx_count_u64le || domain_merkle_root(txids))`. The
/// tree is `crate::merkle::domain_merkle_root` (the Rust mirror of
/// the Lean `domainMerkleRootImpl` instantiation; the imported
/// `domain_merkle_root` of #91/#101 replaces it when that spec
/// lands). `None` on an empty leaf list.
pub fn tx_merkle_root<H: Fn(&[u8]) -> [u8; 32]>(hash: &H, txids: &[[u8; 32]]) -> Option<[u8; 32]> {
    let root = crate::merkle::domain_merkle_root(
        |tag: u8, data: &[u8]| hash(&tag_preimage(tag, data)),
        txids,
    )?;
    Some(hash(&tx_merkle_root_preimage(txids.len() as u64, &root)))
}

/// Compute `witness_commitment_root` under a caller-supplied hash:
/// `H(0x04 || tx_count_u64le || domain_merkle_root(wtxids))`.
/// `None` on an empty leaf list.
pub fn witness_commitment_root<H: Fn(&[u8]) -> [u8; 32]>(
    hash: &H,
    wtxids: &[[u8; 32]],
) -> Option<[u8; 32]> {
    let root = crate::merkle::domain_merkle_root(
        |tag: u8, data: &[u8]| hash(&tag_preimage(tag, data)),
        wtxids,
    )?;
    Some(hash(&witness_commitment_root_preimage(
        wtxids.len() as u64,
        &root,
    )))
}

/// Compute the SingleSig `locking_digest` under a caller-supplied
/// hash: `H(0x30 || 0x00 || scheme_id || pubkey)`.
pub fn locking_digest<H: Fn(&[u8]) -> [u8; 32]>(
    hash: &H,
    scheme: SchemeId,
    public_key: &[u8; 32],
) -> [u8; 32] {
    hash(&single_sig_locking_preimage(scheme, public_key))
}

/// Serialised length of a `SighashPreimage`: exactly 227 bytes
/// (`1+32+4+8+5*32+8+8+4+1+1`).
pub const SIGHASH_PREIMAGE_LEN: usize = 227;
/// The only spend branch tag Testnet v0 admits (§4.4).
pub const SPEND_BRANCH_TAG: u8 = 0x00;

/// The fixed-length sighash preimage (§4.4): exactly 227 bytes —
/// domain byte `0x20`, genesis id, transaction version, minimum
/// spend height, the five §4.4.1 sub-digests, total input atoms,
/// fee atoms, the input index, the spending scheme, and the spend
/// branch tag. `total_input_atoms`/`fee_atoms` are
/// value-conservation outputs (#114) carried as fields; the codec
/// fixes their placement and the total length (proved in Lean as
/// `sighash_length`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SighashPreimage {
    /// `genesis_id[1..33]` — replay protection (§3).
    genesis_id: [u8; 32],
    /// `tx_version_u32le[33..37]`, exactly 1.
    tx_version: u32,
    /// `min_spend_height_u64le[37..45]`.
    min_spend_height: u64,
    /// `prevouts_digest[45..77]`.
    prevouts_digest: [u8; 32],
    /// `amounts_digest[77..109]`.
    amounts_digest: [u8; 32],
    /// `locking_digests_digest[109..141]`.
    locking_digests_digest: [u8; 32],
    /// `input_ages_digest[141..173]`.
    input_ages_digest: [u8; 32],
    /// `outputs_digest[173..205]`.
    outputs_digest: [u8; 32],
    /// `total_input_atoms_u64le[205..213]`.
    total_input_atoms: u64,
    /// `fee_atoms_u64le[213..221]`.
    fee_atoms: u64,
    /// `input_index_u32le[221..225]`.
    input_index: u32,
    /// `scheme_id[225]`.
    scheme: SchemeId,
    /// `spend_branch_tag[226]`, exactly `0x00` in Testnet v0.
    spend_branch_tag: u8,
}

impl SighashPreimage {
    pub fn tx_version(&self) -> u32 {
        self.tx_version
    }
    pub fn genesis_id(&self) -> [u8; 32] {
        self.genesis_id
    }
    pub fn min_spend_height(&self) -> u64 {
        self.min_spend_height
    }
    pub fn amounts_digest(&self) -> [u8; 32] {
        self.amounts_digest
    }
    pub fn locking_digests_digest(&self) -> [u8; 32] {
        self.locking_digests_digest
    }
    pub fn outputs_digest(&self) -> [u8; 32] {
        self.outputs_digest
    }
    pub fn prevouts_digest(&self) -> [u8; 32] {
        self.prevouts_digest
    }
    pub fn input_ages_digest(&self) -> [u8; 32] {
        self.input_ages_digest
    }
    pub fn total_input_atoms(&self) -> u64 {
        self.total_input_atoms
    }
    pub fn fee_atoms(&self) -> u64 {
        self.fee_atoms
    }
    pub fn input_index(&self) -> u32 {
        self.input_index
    }
    pub fn scheme(&self) -> SchemeId {
        self.scheme
    }
    pub fn spend_branch_tag(&self) -> u8 {
        self.spend_branch_tag
    }
    /// Check the §4.4 refines on a value built in memory.
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.tx_version != 1 {
            return Err(CodecError::InvalidTxVersion);
        }
        if self.spend_branch_tag != SPEND_BRANCH_TAG {
            return Err(CodecError::InvalidSpendBranchTag);
        }
        Ok(())
    }

    /// Encode to exactly 227 bytes.
    pub fn encode(&self) -> [u8; SIGHASH_PREIMAGE_LEN] {
        let mut out = [0u8; SIGHASH_PREIMAGE_LEN];
        out[0] = SIGHASH_DOMAIN;
        out[1..33].copy_from_slice(&self.genesis_id);
        out[33..37].copy_from_slice(&self.tx_version.to_le_bytes());
        out[37..45].copy_from_slice(&self.min_spend_height.to_le_bytes());
        out[45..77].copy_from_slice(&self.prevouts_digest);
        out[77..109].copy_from_slice(&self.amounts_digest);
        out[109..141].copy_from_slice(&self.locking_digests_digest);
        out[141..173].copy_from_slice(&self.input_ages_digest);
        out[173..205].copy_from_slice(&self.outputs_digest);
        out[205..213].copy_from_slice(&self.total_input_atoms.to_le_bytes());
        out[213..221].copy_from_slice(&self.fee_atoms.to_le_bytes());
        out[221..225].copy_from_slice(&self.input_index.to_le_bytes());
        out[225] = self.scheme.to_byte();
        out[226] = self.spend_branch_tag;
        out
    }

    /// Decode from a cursor, validating the domain byte, `tx_version
    /// == 1`, the scheme id and the spend branch tag.
    pub fn decode(cur: &mut Cursor) -> Result<SighashPreimage, CodecError> {
        let domain = cur.read_u8()?;
        if domain != SIGHASH_DOMAIN {
            return Err(CodecError::InvalidDomainByte);
        }
        let genesis_id = cur.read_hash32()?;
        let tx_version = cur.read_u32le()?;
        if tx_version != 1 {
            return Err(CodecError::InvalidTxVersion);
        }
        let min_spend_height = cur.read_u64le()?;
        let prevouts_digest = cur.read_hash32()?;
        let amounts_digest = cur.read_hash32()?;
        let locking_digests_digest = cur.read_hash32()?;
        let input_ages_digest = cur.read_hash32()?;
        let outputs_digest = cur.read_hash32()?;
        let total_input_atoms = cur.read_u64le()?;
        let fee_atoms = cur.read_u64le()?;
        let input_index = cur.read_u32le()?;
        let scheme = cur.read_scheme_id()?;
        let spend_branch_tag = cur.read_u8()?;
        if spend_branch_tag != SPEND_BRANCH_TAG {
            return Err(CodecError::InvalidSpendBranchTag);
        }
        Ok(SighashPreimage {
            genesis_id,
            tx_version,
            min_spend_height,
            prevouts_digest,
            amounts_digest,
            locking_digests_digest,
            input_ages_digest,
            outputs_digest,
            total_input_atoms,
            fee_atoms,
            input_index,
            scheme,
            spend_branch_tag,
        })
    }

    /// Whole-object decode: exactly 227 bytes, nothing trailing.
    pub fn decode_exact(bytes: &[u8]) -> Result<SighashPreimage, CodecError> {
        let mut cur = Cursor::new(bytes);
        let s = SighashPreimage::decode(&mut cur)?;
        cur.finish()?;
        Ok(s)
    }
}

/// The five §4.4.1 sub-digests shared by every input of a `Spend`,
/// computed once per `Spend` (spec v5.2 §4.4.1: "Each sub-digest is
/// computed once per `Spend` and shared by all of its inputs").
/// Per-input sighash preimages are derived from this record with
/// [`SpendDigests::sighash_preimage`], which performs no hashing.
/// Mirrors `SpendDigests` / `prepareSpendDigests` in the Lean spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendDigests {
    /// `prevouts_digest` (`0x21`).
    pub prevouts_digest: [u8; 32],
    /// `amounts_digest` (`0x22`).
    pub amounts_digest: [u8; 32],
    /// `locking_digests_digest` (`0x23`).
    pub locking_digests_digest: [u8; 32],
    /// `input_ages_digest` (`0x24`).
    pub input_ages_digest: [u8; 32],
    /// `outputs_digest` (`0x25`).
    pub outputs_digest: [u8; 32],
}

impl SpendDigests {
    /// Compute the five shared sub-digests for a `Spend` exactly
    /// once: five hash calls total, however many inputs follow.
    /// `prevout_amounts` and `prevout_locking_digests` are the spent
    /// prevouts' UTXO data in input order (§4.4.1); both lengths
    /// must equal the input count, otherwise the count prefixes of
    /// `0x22`/`0x23` would silently disagree with `0x21`/`0x24` and
    /// this returns [`CodecError::PrevoutMetadataLengthMismatch`]
    /// before hashing anything. UTXO lookup and value conservation
    /// stay with the caller (#114).
    pub fn prepare<H: Fn(&[u8]) -> [u8; 32]>(
        hash: &H,
        inputs: &[TxIn],
        prevout_amounts: &[u64],
        prevout_locking_digests: &[[u8; 32]],
        outputs: &[TxOut],
    ) -> Result<SpendDigests, CodecError> {
        for o in outputs {
            o.validate()?;
        }
        if prevout_amounts.len() != inputs.len() || prevout_locking_digests.len() != inputs.len() {
            return Err(CodecError::PrevoutMetadataLengthMismatch);
        }
        Ok(SpendDigests {
            prevouts_digest: hash(&prevouts_digest_preimage(inputs)),
            amounts_digest: hash(&amounts_digest_preimage(prevout_amounts)),
            locking_digests_digest: hash(&locking_digests_preimage(prevout_locking_digests)),
            input_ages_digest: hash(&input_ages_digest_preimage(inputs)),
            outputs_digest: hash(&outputs_digest_preimage(outputs)),
        })
    }

    /// Derive the §4.4 sighash preimage for one input from the
    /// shared digests: no hashing, only `input_index` and `scheme`
    /// differ per input. `total_input_atoms`/`fee_atoms` are the
    /// §4.3 value-conservation results supplied by the caller (#114
    /// owns those checks).
    pub fn sighash_preimage(
        &self,
        genesis_id: [u8; 32],
        min_spend_height: u64,
        total_input_atoms: u64,
        fee_atoms: u64,
        input_index: u32,
        scheme: SchemeId,
    ) -> SighashPreimage {
        SighashPreimage {
            genesis_id,
            tx_version: 1,
            min_spend_height,
            prevouts_digest: self.prevouts_digest,
            amounts_digest: self.amounts_digest,
            locking_digests_digest: self.locking_digests_digest,
            input_ages_digest: self.input_ages_digest,
            outputs_digest: self.outputs_digest,
            total_input_atoms,
            fee_atoms,
            input_index,
            scheme,
            spend_branch_tag: SPEND_BRANCH_TAG,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::new();
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn sample_header() -> BlockHeader {
        BlockHeader {
            nonce: [0x11; 32],
            prev_hash: [0x22; 32],
            tx_merkle_root: [0x33; 32],
            witness_commitment_root: [0x44; 32],
            timestamp: 1_700_000_000,
            n_bits: 0x1d00_ffff,
            version: 1,
        }
    }

    #[test]
    fn header_round_trip_and_length() {
        let h = sample_header();
        let bytes = h.encode();
        assert_eq!(bytes.len(), 144);
        assert_eq!(BlockHeader::decode_exact(&bytes), Ok(h));
        let mut trailed = bytes.to_vec();
        trailed.push(0);
        assert_eq!(
            BlockHeader::decode_exact(&trailed),
            Err(CodecError::TrailingBytes)
        );
        assert_eq!(
            BlockHeader::decode_exact(&bytes[..143]),
            Err(CodecError::Truncated)
        );
    }

    #[test]
    fn header_refines_reject() {
        let mut h = sample_header();
        h.version = 2;
        assert_eq!(
            BlockHeader::decode_exact(&h.encode()),
            Err(CodecError::InvalidHeaderVersion)
        );
        let mut h = sample_header();
        h.timestamp = MAX_CONSENSUS_TIMESTAMP + 1;
        assert_eq!(
            BlockHeader::decode_exact(&h.encode()),
            Err(CodecError::TimestampOutOfRange)
        );
        let mut h = sample_header();
        h.timestamp = MAX_CONSENSUS_TIMESTAMP;
        assert!(BlockHeader::decode_exact(&h.encode()).is_ok());
        let mut h = sample_header();
        h.n_bits = 0x2010_0001; // above the 2^252 cap
        assert_eq!(
            BlockHeader::decode_exact(&h.encode()),
            Err(CodecError::NonCanonicalNBits)
        );
    }

    #[test]
    fn n_bits_canonicity_cases() {
        // §3.3 accepts.
        assert!(is_canonical_n_bits(MIN_NBITS));
        assert!(is_canonical_n_bits(MAX_NBITS));
        assert!(is_canonical_n_bits(0x1d00_ffff));
        assert!(is_canonical_n_bits(0x017f_0000));
        assert!(is_canonical_n_bits(0x0200_8000));
        assert!(is_canonical_n_bits(0x0300_8000));
        assert!(is_canonical_n_bits(0x0200_ff00));
        assert!(is_canonical_n_bits(0x0300_ffff));
        // §3.3 rejects (spec examples).
        assert!(!is_canonical_n_bits(0x2010_0001)); // above cap
        assert!(!is_canonical_n_bits(0x207f_ffff)); // above cap
        assert!(!is_canonical_n_bits(0x0101_2345)); // round-trip failure
        assert!(!is_canonical_n_bits(0x2000_0000)); // zero mantissa
        assert!(!is_canonical_n_bits(0x2080_0000)); // sign bit
        assert!(!is_canonical_n_bits(0x0010_0000)); // exp = 0
        assert!(!is_canonical_n_bits(0x2101_0000)); // exp = 33
        assert!(!is_canonical_n_bits(0));
        assert!(!is_canonical_n_bits(0x1d80_ffff));
        assert!(!is_canonical_n_bits(0x0200_ffff));
        // MIN/MAX expansions.
        assert_eq!(n_bits_expand(MIN_NBITS), vec![1]);
        let mut max_target = vec![0x10u8];
        max_target.extend_from_slice(&[0u8; 31]);
        assert_eq!(n_bits_expand(MAX_NBITS), max_target);
        assert_eq!(n_bits_compress(&max_target), MAX_NBITS);
    }

    #[test]
    fn compact_size_minimality() {
        let mut out = Vec::new();
        write_compact_size(252, &mut out);
        assert_eq!(out, vec![252]);
        let mut cur = Cursor::new(&[0xFD, 0x01, 0x00]);
        assert_eq!(
            cur.read_compact_size(),
            Err(CodecError::NonMinimalCompactSize)
        );
        let mut cur = Cursor::new(&[0xFE, 0xFF, 0xFF, 0x00, 0x00]);
        assert_eq!(
            cur.read_compact_size(),
            Err(CodecError::NonMinimalCompactSize)
        );
        let mut cur = Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(
            cur.read_compact_size(),
            Err(CodecError::NonMinimalCompactSize)
        );
    }

    #[test]
    fn mersenne31_boundary() {
        let ok = (MERSENNE31_P - 1).to_le_bytes();
        let mut cur = Cursor::new(&ok);
        assert_eq!(cur.read_mersenne31(), Ok(MERSENNE31_P - 1));
        let bad = MERSENNE31_P.to_le_bytes();
        let mut cur = Cursor::new(&bad);
        assert_eq!(cur.read_mersenne31(), Err(CodecError::Mersenne31OutOfRange));
    }

    #[test]
    fn scheme_id_closed_set() {
        assert_eq!(SchemeId::from_byte(0x01), Ok(SchemeId::SlhDsaSha2));
        assert_eq!(SchemeId::from_byte(0x02), Ok(SchemeId::SlhDsaShake));
        assert_eq!(SchemeId::from_byte(0x00), Err(CodecError::UnknownSchemeId));
        assert_eq!(SchemeId::from_byte(0x03), Err(CodecError::UnknownSchemeId));
    }

    fn s1_inputs() -> Vec<TxIn> {
        vec![
            TxIn {
                prev_txid: [0x11; 32],
                prev_vout: 0,
                min_input_age_blocks: 0,
            },
            TxIn {
                prev_txid: [0x22; 32],
                prev_vout: 3,
                min_input_age_blocks: 720,
            },
        ]
    }

    fn s1_outputs() -> Vec<TxOut> {
        vec![
            TxOut::spendable(9000, [0xCC; 32]).unwrap(),
            TxOut::burn_data(1000, vec![0x70, 0x71, 0x72]).unwrap(),
        ]
    }

    fn s1_spend() -> BaseTx {
        BaseTx::spend(1, 0, s1_inputs(), s1_outputs()).unwrap()
    }

    fn sample_witness() -> TxWitness {
        TxWitness::new(vec![InputWitness::SingleSig {
            scheme: SchemeId::SlhDsaSha2,
            public_key: [0xBB; 32],
            signature: [0xCC; SIGNATURE_LEN],
        }])
        .unwrap()
    }

    #[test]
    fn tx_out_round_trips_and_rejects() {
        let spendable = TxOut::spendable(9000, [0xCC; 32]).unwrap();
        assert_eq!(spendable.encode().len(), 41);
        assert_eq!(TxOut::decode_exact(&spendable.encode()), Ok(spendable));
        let burn = TxOut::burn_data(1000, vec![0x70, 0x71, 0x72]).unwrap();
        assert_eq!(hex(&burn.encode()), "01e80300000000000003707172");
        assert_eq!(TxOut::decode_exact(&burn.encode()), Ok(burn));
        let max = TxOut::spendable(MAX_SUPPLY_ATOMS, [0xDD; 32]).unwrap();
        assert_eq!(TxOut::decode_exact(&max.encode()), Ok(max));
        // Amount 0 Spendable rejects.
        let mut zero = vec![0x00];
        zero.extend_from_slice(&[0u8; 40]);
        assert_eq!(
            TxOut::decode_exact(&zero),
            Err(CodecError::AmountOutOfRange)
        );
        // Above-max amounts reject on both tags.
        let mut above = vec![0x00];
        above.extend_from_slice(&(MAX_SUPPLY_ATOMS + 1).to_le_bytes());
        above.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            TxOut::decode_exact(&above),
            Err(CodecError::AmountOutOfRange)
        );
        let mut burn_above = vec![0x01];
        burn_above.extend_from_slice(&(MAX_SUPPLY_ATOMS + 1).to_le_bytes());
        burn_above.push(0x00);
        assert_eq!(
            TxOut::decode_exact(&burn_above),
            Err(CodecError::AmountOutOfRange)
        );
        // Burn payload over bound rejects at the length prefix.
        let mut over = vec![0x01];
        over.extend_from_slice(&5u64.to_le_bytes());
        over.push(0x51);
        over.extend_from_slice(&[0x61u8; 81]);
        assert_eq!(TxOut::decode_exact(&over), Err(CodecError::VecTooLong));
        assert_eq!(TxOut::decode_exact(&[0x02]), Err(CodecError::InvalidTag));
        assert_eq!(TxOut::decode_exact(&[]), Err(CodecError::Truncated));
    }

    #[test]
    fn tx_in_is_40_bytes() {
        let input = TxIn {
            prev_txid: [0xAA; 32],
            prev_vout: 3,
            min_input_age_blocks: 7,
        };
        assert_eq!(input.encode().len(), 40);
        assert_eq!(TxIn::decode_exact(&input.encode()), Ok(input));
    }

    #[test]
    fn genesis_coinbase_is_11_zero_bytes() {
        let tx = Transaction::genesis_coinbase();
        assert_eq!(tx.base.encode(), vec![0u8; 11]);
        assert_eq!(tx.encode(), vec![0u8; 12]);
        assert_eq!(tx.witness.encode(), vec![0x00]);
        assert_eq!(Transaction::decode_exact(&tx.encode()), Ok(tx.clone()));
        assert_eq!(txid_preimage(&tx.base), {
            let mut v = vec![0x10];
            v.extend_from_slice(&[0u8; 11]);
            v
        });
        assert_eq!(witness_hash_preimage(&tx.witness), vec![0x11, 0x00]);
    }

    #[test]
    fn coinbase_refines() {
        // Height 1 with no outputs accepts (underclaim).
        let h1 = BaseTx::coinbase(1, Vec::new(), Vec::new()).unwrap();
        assert_eq!(BaseTx::decode_exact(&h1.encode()), Ok(h1));
        // Height 0 with a 1-atom Spendable rejects.
        let mut h0_out = vec![0x00];
        h0_out.extend_from_slice(&0u64.to_le_bytes());
        h0_out.push(0x00);
        h0_out.push(0x01);
        h0_out.extend_from_slice(&TxOut::spendable(1, [0u8; 32]).unwrap().encode());
        assert_eq!(
            BaseTx::decode_exact(&h0_out),
            Err(CodecError::CoinbaseHeight0Outputs)
        );
        // A BurnData coinbase output rejects.
        let mut burn_cb = vec![0x00];
        burn_cb.extend_from_slice(&1u64.to_le_bytes());
        burn_cb.push(0x00);
        burn_cb.push(0x01);
        burn_cb.extend_from_slice(&TxOut::burn_data(5, vec![0x78]).unwrap().encode());
        assert_eq!(
            BaseTx::decode_exact(&burn_cb),
            Err(CodecError::CoinbaseBurnOutput)
        );
        // Distinct heights give distinct encodings and txid preimages.
        let out = vec![TxOut::spendable(50_000, [0xDD; 32]).unwrap()];
        let cb100 = BaseTx::coinbase(100, vec![0x74], out.clone()).unwrap();
        let cb101 = BaseTx::coinbase(101, vec![0x74], out).unwrap();
        assert!(cb100.is_coinbase());
        assert_eq!(cb100.coinbase_height(), Some(100));
        assert_ne!(cb100.encode(), cb101.encode());
        assert_ne!(txid_preimage(&cb100), txid_preimage(&cb101));
    }

    #[test]
    fn spend_round_trip_and_rejects() {
        let spend = s1_spend();
        assert_eq!(
            hex(&spend.encode()),
            "010100000000000000000000000211111111111111111111111111111111111111111111111111111111111111110000000000000000222222222222222222222222222222222222222222222222222222222222222203000000d002000002002823000000000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc01e80300000000000003707172"
        );
        assert_eq!(BaseTx::decode_exact(&spend.encode()), Ok(spend.clone()));
        assert_eq!(BaseTx::decode_exact(&[0x02]), Err(CodecError::InvalidTag));
        // tx_version 2 rejects.
        let mut v2 = spend.encode();
        v2[1] = 0x02;
        assert_eq!(BaseTx::decode_exact(&v2), Err(CodecError::InvalidTxVersion));
        // Empty inputs / outputs reject (VecBoundedNonEmpty).
        let mut empty_in = vec![0x01];
        empty_in.extend_from_slice(&1u32.to_le_bytes());
        empty_in.extend_from_slice(&0u64.to_le_bytes());
        empty_in.push(0x00);
        empty_in.push(0x01);
        empty_in.extend_from_slice(&s1_outputs()[0].encode());
        assert_eq!(
            BaseTx::decode_exact(&empty_in),
            Err(CodecError::EmptyVector)
        );
        let mut empty_out = vec![0x01];
        empty_out.extend_from_slice(&1u32.to_le_bytes());
        empty_out.extend_from_slice(&0u64.to_le_bytes());
        empty_out.push(0x01);
        empty_out.extend_from_slice(&s1_inputs()[0].encode());
        empty_out.push(0x00);
        assert_eq!(
            BaseTx::decode_exact(&empty_out),
            Err(CodecError::EmptyVector)
        );
        // Over-bound input count rejects at the prefix.
        let mut over = vec![0x01];
        over.extend_from_slice(&1u32.to_le_bytes());
        over.extend_from_slice(&0u64.to_le_bytes());
        over.extend_from_slice(&[0xFD, 0x01, 0x04]);
        assert_eq!(BaseTx::decode_exact(&over), Err(CodecError::VecTooLong));
    }

    #[test]
    fn witness_round_trip_and_rejects() {
        let wit = sample_witness();
        assert_eq!(wit.entries[0].encode().len(), INPUT_WITNESS_LEN);
        assert_eq!(wit.entries[0].template_tag(), 0x00);
        assert_eq!(TxWitness::decode_exact(&wit.encode()), Ok(wit.clone()));
        assert_eq!(TxWitness::empty().encode(), vec![0x00]);
        assert_eq!(
            InputWitness::decode_exact(&[0x01]),
            Err(CodecError::InvalidTag)
        );
        let mut bad_scheme = vec![0x00, 0x03];
        bad_scheme.extend_from_slice(&[0xBB; 32]);
        bad_scheme.extend_from_slice(&[0xCC; SIGNATURE_LEN]);
        assert_eq!(
            InputWitness::decode_exact(&bad_scheme),
            Err(CodecError::UnknownSchemeId)
        );
        assert_eq!(
            TxWitness::decode_exact(&[0xFD, 0x01, 0x04]),
            Err(CodecError::VecTooLong)
        );
        assert_eq!(
            TxWitness::decode_exact(&[0x00, 0x00]),
            Err(CodecError::TrailingBytes)
        );
    }

    #[test]
    fn transaction_consistency() {
        let spend = s1_spend();
        let wit2 = TxWitness::new(vec![
            InputWitness::SingleSig {
                scheme: SchemeId::SlhDsaSha2,
                public_key: [0xBB; 32],
                signature: [0xCC; SIGNATURE_LEN],
            },
            InputWitness::SingleSig {
                scheme: SchemeId::SlhDsaShake,
                public_key: [0x02; 32],
                signature: [0x03; SIGNATURE_LEN],
            },
        ])
        .unwrap();
        let tx = Transaction::new(spend.clone(), wit2).unwrap();
        assert_eq!(Transaction::decode_exact(&tx.encode()), Ok(tx.clone()));
        // Witness bytes never enter the txid preimage.
        let mut other = tx.clone();
        let InputWitness::SingleSig { signature, .. } = &mut other.witness.entries[0];
        *signature = [0xCD; SIGNATURE_LEN];
        assert_eq!(txid_preimage(&tx.base), txid_preimage(&other.base));
        assert_ne!(
            witness_hash_preimage(&tx.witness),
            witness_hash_preimage(&other.witness)
        );
        // Empty witness on a spend rejects.
        let mut bytes = spend.encode();
        bytes.extend_from_slice(&[0x00]);
        assert_eq!(
            Transaction::decode_exact(&bytes),
            Err(CodecError::WitnessLengthMismatch)
        );
        // One witness for two inputs rejects.
        let mut bytes = spend.encode();
        bytes.extend_from_slice(&sample_witness().encode());
        assert_eq!(
            Transaction::decode_exact(&bytes),
            Err(CodecError::WitnessLengthMismatch)
        );
        // A coinbase with a witness rejects.
        let cb = BaseTx::coinbase(100, Vec::new(), Vec::new()).unwrap();
        let mut bytes = cb.encode();
        bytes.extend_from_slice(&sample_witness().encode());
        assert_eq!(
            Transaction::decode_exact(&bytes),
            Err(CodecError::WitnessLengthMismatch)
        );
    }

    #[test]
    fn block_round_trip_and_rejects() {
        let spend_tx = {
            let spend = BaseTx::spend(
                1,
                42,
                vec![TxIn {
                    prev_txid: [0xAA; 32],
                    prev_vout: 3,
                    min_input_age_blocks: 7,
                }],
                vec![TxOut::spendable(9000, [0xCC; 32]).unwrap()],
            )
            .unwrap();
            Transaction::new(spend, sample_witness()).unwrap()
        };
        let block = Block::new(
            sample_header(),
            vec![Transaction::genesis_coinbase(), spend_tx],
        )
        .unwrap();
        assert_eq!(Block::decode_exact(&block.encode()), Ok(block.clone()));
        assert!(block.contextual_valid(0));
        assert!(!block.contextual_valid(1));
        let mut empty = sample_header().encode().to_vec();
        empty.push(0x00);
        assert_eq!(Block::decode_exact(&empty), Err(CodecError::EmptyVector));
        let mut over = sample_header().encode().to_vec();
        over.extend_from_slice(&[0xFD, 0x01, 0x10]);
        assert_eq!(Block::decode_exact(&over), Err(CodecError::VecTooLong));
        let mut nonminimal = sample_header().encode().to_vec();
        nonminimal.extend_from_slice(&[0xFD, 0x01, 0x00]);
        assert_eq!(
            Block::decode_exact(&nonminimal),
            Err(CodecError::NonMinimalCompactSize)
        );
    }

    #[test]
    fn sighash_preimage_is_227_bytes() {
        let s = SighashPreimage {
            genesis_id: [0xEE; 32],
            tx_version: 1,
            min_spend_height: 42,
            prevouts_digest: [0x11; 32],
            amounts_digest: [0x22; 32],
            locking_digests_digest: [0x33; 32],
            input_ages_digest: [0x44; 32],
            outputs_digest: [0x55; 32],
            total_input_atoms: 50_000,
            fee_atoms: 100,
            input_index: 0,
            scheme: SchemeId::SlhDsaShake,
            spend_branch_tag: SPEND_BRANCH_TAG,
        };
        let bytes = s.encode();
        assert_eq!(bytes.len(), 227);
        assert_eq!(bytes[0], 0x20);
        assert_eq!(SighashPreimage::decode_exact(&bytes), Ok(s.clone()));
        let mut bad_domain = bytes;
        bad_domain[0] = 0x21;
        assert_eq!(
            SighashPreimage::decode_exact(&bad_domain),
            Err(CodecError::InvalidDomainByte)
        );
        let mut bad_version = bytes;
        bad_version[33] = 0x02;
        assert_eq!(
            SighashPreimage::decode_exact(&bad_version),
            Err(CodecError::InvalidTxVersion)
        );
        let mut bad_scheme = bytes;
        bad_scheme[225] = 0x03;
        assert_eq!(
            SighashPreimage::decode_exact(&bad_scheme),
            Err(CodecError::UnknownSchemeId)
        );
        let mut bad_branch = bytes;
        bad_branch[226] = 0x01;
        assert_eq!(
            SighashPreimage::decode_exact(&bad_branch),
            Err(CodecError::InvalidSpendBranchTag)
        );
        assert_eq!(
            SighashPreimage::decode_exact(&bytes[..226]),
            Err(CodecError::Truncated)
        );
    }

    #[test]
    fn subdigest_preimages_match_s1() {
        let inputs = s1_inputs();
        assert_eq!(
            hex(&prevouts_digest_preimage(&inputs)),
            "2102000000111111111111111111111111111111111111111111111111111111111111111100000000222222222222222222222222222222222222222222222222222222222222222203000000"
        );
        assert_eq!(
            hex(&amounts_digest_preimage(&[5000, 7000])),
            "22020000008813000000000000581b000000000000"
        );
        assert_eq!(
            hex(&locking_digests_preimage(&[[0xAA; 32], [0xBB; 32]])),
            "2302000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(
            hex(&input_ages_digest_preimage(&inputs)),
            "240200000000000000d0020000"
        );
        assert_eq!(
            hex(&outputs_digest_preimage(&s1_outputs())),
            "2502000000002823000000000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc01e80300000000000003707172"
        );
        // Length formulas (§4.4.1).
        assert_eq!(prevouts_digest_preimage(&inputs).len(), 5 + 36 * 2);
        assert_eq!(amounts_digest_preimage(&[5000, 7000]).len(), 5 + 8 * 2);
        assert_eq!(
            locking_digests_preimage(&[[0xAA; 32], [0xBB; 32]]).len(),
            5 + 32 * 2
        );
        assert_eq!(input_ages_digest_preimage(&inputs).len(), 5 + 4 * 2);
    }

    #[test]
    fn spend_digests_prepared_once_for_s1() {
        // Counting stub hash: records call count, tags output with
        // the domain byte and preimage length.
        let calls = std::cell::Cell::new(0usize);
        let stub = |b: &[u8]| {
            calls.set(calls.get() + 1);
            let mut out = [0u8; 32];
            out[0] = b[0];
            out[1] = (b.len() & 0xFF) as u8;
            out
        };
        let digests = SpendDigests::prepare(
            &stub,
            &s1_inputs(),
            &[5000, 7000],
            &[[0xAA; 32], [0xBB; 32]],
            &s1_outputs(),
        )
        .expect("S-1 metadata lengths match");
        // Five shared hash calls total, not five per input.
        assert_eq!(calls.get(), 5);
        let s0 = digests.sighash_preimage([0x1C; 32], 0, 12_000, 2_000, 0, SchemeId::SlhDsaSha2);
        let s1 = digests.sighash_preimage([0x1C; 32], 0, 12_000, 2_000, 1, SchemeId::SlhDsaSha2);
        // Deriving both inputs hashes nothing more.
        assert_eq!(calls.get(), 5);
        assert_eq!(s1.tx_version, 1);
        assert_eq!(s1.spend_branch_tag, 0x00);
        assert_eq!(
            s1.prevouts_digest,
            stub(&prevouts_digest_preimage(&s1_inputs()))
        );
        assert_eq!(
            s1.amounts_digest,
            stub(&amounts_digest_preimage(&[5000, 7000]))
        );
        assert_eq!(
            s1.locking_digests_digest,
            stub(&locking_digests_preimage(&[[0xAA; 32], [0xBB; 32]]))
        );
        assert_eq!(
            s1.input_ages_digest,
            stub(&input_ages_digest_preimage(&s1_inputs()))
        );
        assert_eq!(
            s1.outputs_digest,
            stub(&outputs_digest_preimage(&s1_outputs()))
        );
        // Shared digests identical across inputs; only index differs.
        assert_eq!(s0.prevouts_digest, s1.prevouts_digest);
        assert_eq!(s0.outputs_digest, s1.outputs_digest);
        assert_eq!(s0.input_index, 0);
        assert_eq!(s1.input_index, 1);
        assert_eq!(s1.encode().len(), 227);
        assert_eq!(SighashPreimage::decode_exact(&s1.encode()), Ok(s1));
    }

    #[test]
    fn spend_digests_reject_mismatched_metadata_lengths() {
        let stub = |b: &[u8]| {
            let mut out = [0u8; 32];
            out[0] = b[0];
            out
        };
        // Two inputs, one amount.
        assert_eq!(
            SpendDigests::prepare(
                &stub,
                &s1_inputs(),
                &[5000],
                &[[0xAA; 32], [0xBB; 32]],
                &s1_outputs(),
            ),
            Err(CodecError::PrevoutMetadataLengthMismatch)
        );
        // Two inputs, one locking digest.
        assert_eq!(
            SpendDigests::prepare(
                &stub,
                &s1_inputs(),
                &[5000, 7000],
                &[[0xAA; 32]],
                &s1_outputs(),
            ),
            Err(CodecError::PrevoutMetadataLengthMismatch)
        );
        // Extra metadata is also a mismatch.
        assert_eq!(
            SpendDigests::prepare(
                &stub,
                &s1_inputs(),
                &[5000, 7000, 9000],
                &[[0xAA; 32], [0xBB; 32]],
                &s1_outputs(),
            ),
            Err(CodecError::PrevoutMetadataLengthMismatch)
        );
    }

    #[test]
    fn domain_registry_is_disjoint_and_reserved_free() {
        let mut i = 0usize;
        while i < REGISTRY_TAGS.len() {
            assert_ne!(REGISTRY_TAGS[i], 0x05);
            assert!(!(0x40..=0x4F).contains(&REGISTRY_TAGS[i]));
            let mut j = i + 1;
            while j < REGISTRY_TAGS.len() {
                assert_ne!(REGISTRY_TAGS[i], REGISTRY_TAGS[j]);
                // Distinct first bytes: preimage ranges are disjoint.
                assert_ne!(
                    tag_preimage(REGISTRY_TAGS[i], &[1, 2, 3])[0],
                    tag_preimage(REGISTRY_TAGS[j], &[1, 2, 3])[0]
                );
                j += 1;
            }
            i += 1;
        }
        assert_eq!(wtxid_preimage(&[1u8; 32], &[2u8; 32]).len(), 65);
        assert_eq!(block_id_preimage(&sample_header()).len(), 145);
        assert_eq!(tx_merkle_root_preimage(1, &[3u8; 32]).len(), 41);
        assert_eq!(witness_commitment_root_preimage(1, &[3u8; 32]).len(), 41);
        assert_eq!(
            hex(&single_sig_locking_preimage(
                SchemeId::SlhDsaSha2,
                &[0x42; 32]
            )),
            format!("300001{}", "42".repeat(32))
        );
    }

    #[test]
    fn sealed_constructors_reject_invalid_refinements() {
        // Review reproducer: invalid values are unrepresentable via
        // public API; constructors reject them.
        assert_eq!(
            TxOut::spendable(0, [0u8; 32]),
            Err(CodecError::AmountOutOfRange)
        );
        assert!(BaseTx::spend(2, 0, vec![], vec![]).is_err());
        let burn = TxOut::burn_data(0, vec![]).unwrap();
        assert_eq!(
            BaseTx::coinbase(1, vec![], vec![burn]),
            Err(CodecError::CoinbaseBurnOutput)
        );
        assert!(BlockHeader::new(
            [0u8; 32],
            [0u8; 32],
            [0u8; 32],
            [0u8; 32],
            0,
            0x1d00_ffff,
            2
        )
        .is_err());
    }
}

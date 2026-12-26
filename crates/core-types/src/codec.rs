//! Testnet v0 wire codec: headers, outputs, transactions, witnesses, blocks and the sighash
//! preimage (`#87`, wave 2 specification §2 and §4).
//!
//! Status: admitted under `ARCHITECTURE.md` §8(a) (`lean/consensus-registry.yaml`). It mirrors
//! `lean/wire-codec/WireCodec/CodecSpec.lean` and replays `vectors/codec_vectors.json` (samples, not
//! a proof about this code).
//!
//! Every object has exactly one encoding. A decoder rejects every other byte string, including
//! one with trailing bytes, and it never reserves memory for a count it has not read data for.
//!
//! A value of a type here always satisfies the wire rules of that type, so [`Wire::encode`]
//! cannot produce bytes that [`Wire::decode`] rejects. The rules that need the chain or the
//! UTXO set (coinbase position, value conservation, maturity, signatures) are not checked here.

use crate::asert::expand;
use crate::merkle::domain_merkle_root;
use crate::Hash32;

/// Largest header timestamp (§3.2).
pub const MAX_CONSENSUS_TIMESTAMP: u64 = 1 << 40;
/// Largest amount of one output (§4.1).
pub const MAX_SUPPLY_ATOMS: u64 = 2_100_000_000_000_000;
pub const MAX_BURN_PAYLOAD: usize = 80;
pub const MAX_MINER_TAG: usize = 100;
pub const MAX_TX_INPUTS: usize = 1024;
pub const MAX_TX_OUTPUTS: usize = 1024;
pub const MAX_BLOCK_TXS: usize = 4096;
pub const HEADER_BYTES: usize = 144;
pub const SIGNATURE_BYTES: usize = 7856;
/// Length of an encoded [`SighashPreimage`], tag included.
pub const SIGHASH_PREIMAGE_BYTES: usize = 228;

/// The only valid header `version` and `tx_version`.
const VERSION_ONE: [u8; 4] = [1, 0, 0, 0];

/// The §2.3 `SHA3-256` domain tags. The Merkle tags `0x00..=0x02` are in [`crate::merkle`].
/// `0x05` and `0x40..=0x4f` are reserved.
pub mod tag {
    pub const TX_ROOT: u8 = 0x03;
    pub const WITNESS_ROOT: u8 = 0x04;
    pub const BLOCK_ID: u8 = 0x06;
    pub const POW_OUTER: u8 = 0x07;
    pub const POW_CONTEXT: u8 = 0x08;
    pub const TXID: u8 = 0x10;
    pub const WITNESS_HASH: u8 = 0x11;
    pub const WTXID: u8 = 0x12;
    pub const SIGHASH: u8 = 0x20;
    pub const PREVOUTS: u8 = 0x21;
    pub const AMOUNTS: u8 = 0x22;
    pub const LOCKING_DIGESTS: u8 = 0x23;
    pub const INPUT_AGES: u8 = 0x24;
    pub const OUTPUTS: u8 = 0x25;
    pub const LOCKING_DIGEST: u8 = 0x30;
}

/// Why bytes or field values are not a valid object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The input ends inside the object.
    UnexpectedEnd,
    /// Bytes follow a complete object.
    TrailingBytes,
    /// A `compactSize` is not in its shortest form.
    NonMinimalCompactSize,
    /// A list has fewer or more elements than its type allows.
    CountOutOfRange,
    /// A tag, version or scheme byte has no meaning in Testnet v0.
    UnknownTag,
    TimestampOutOfRange,
    /// `n_bits` is not the canonical encoding of a target up to `2^252`.
    NonCanonicalNBits,
    AmountOutOfRange,
    /// A coinbase has a burn output, or any output at height 0.
    InvalidCoinbaseOutputs,
    /// A coinbase has a witness, or a spend does not have one witness per input.
    WitnessCountMismatch,
    /// The number of spent outputs differs from the number of inputs.
    SpentCountMismatch,
}

/// The unread part of the input.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { rest: bytes }
    }

    /// Accepts only the end of the input.
    pub fn finish(&self) -> Result<(), CodecError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.rest.len() < n {
            return Err(CodecError::UnexpectedEnd);
        }
        let (head, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, CodecError> {
        self.array::<1>().map(|[b]| b)
    }

    /// Accepts only the given bytes.
    fn literal(&mut self, want: &[u8]) -> Result<(), CodecError> {
        if self.take(want.len())? == want {
            Ok(())
        } else {
            Err(CodecError::UnknownTag)
        }
    }
}

/// An object with exactly one encoding.
pub trait Wire: Sized {
    /// Appends the encoding to `out`.
    fn write(&self, out: &mut Vec<u8>);

    /// Reads one object from the front of the input.
    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError>;

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// Decodes an object that takes up the whole input.
    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let value = Self::read(&mut r)?;
        r.finish()?;
        Ok(value)
    }
}

impl Wire for u8 {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        r.byte()
    }
}

impl Wire for u32 {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(u32::from_le_bytes(r.array()?))
    }
}

impl Wire for u64 {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(u64::from_le_bytes(r.array()?))
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        r.array()
    }
}

/// A Bitcoin `compactSize`, always in its shortest form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactSize(pub u64);

impl Wire for CompactSize {
    fn write(&self, out: &mut Vec<u8>) {
        let le = self.0.to_le_bytes();
        match self.0 {
            0..=0xfc => out.push(le[0]),
            0xfd..=0xffff => {
                out.push(0xfd);
                out.extend_from_slice(&le[..2]);
            }
            0x1_0000..=0xffff_ffff => {
                out.push(0xfe);
                out.extend_from_slice(&le[..4]);
            }
            _ => {
                out.push(0xff);
                out.extend_from_slice(&le);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let (value, least) = match r.byte()? {
            0xfd => (u64::from(u16::from_le_bytes(r.array()?)), 0xfd),
            0xfe => (u64::from(u32::from_le_bytes(r.array()?)), 0x1_0000),
            0xff => (u64::from_le_bytes(r.array()?), 0x1_0000_0000),
            b => (u64::from(b), 0),
        };
        if value < least {
            return Err(CodecError::NonMinimalCompactSize);
        }
        Ok(CompactSize(value))
    }
}

/// A list of `LO` to `HI` elements, encoded as a [`CompactSize`] count and the elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedVec<T, const LO: usize, const HI: usize>(Vec<T>);

impl<T, const LO: usize, const HI: usize> BoundedVec<T, LO, HI> {
    pub fn new(items: Vec<T>) -> Result<Self, CodecError> {
        if (LO..=HI).contains(&items.len()) {
            Ok(BoundedVec(items))
        } else {
            Err(CodecError::CountOutOfRange)
        }
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
}

impl<T: Wire, const LO: usize, const HI: usize> Wire for BoundedVec<T, LO, HI> {
    fn write(&self, out: &mut Vec<u8>) {
        CompactSize(self.0.len() as u64).write(out);
        for item in &self.0 {
            item.write(out);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let CompactSize(count) = CompactSize::read(r)?;
        let count = usize::try_from(count).map_err(|_| CodecError::CountOutOfRange)?;
        if !(LO..=HI).contains(&count) {
            return Err(CodecError::CountOutOfRange);
        }
        // The vector grows only as elements are read, so a false count costs no memory.
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(T::read(r)?);
        }
        Ok(BoundedVec(items))
    }
}

/// A header timestamp of at most [`MAX_CONSENSUS_TIMESTAMP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp(u64);

impl Timestamp {
    pub fn new(seconds: u64) -> Result<Self, CodecError> {
        if seconds <= MAX_CONSENSUS_TIMESTAMP {
            Ok(Timestamp(seconds))
        } else {
            Err(CodecError::TimestampOutOfRange)
        }
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

/// A canonical compact target (§3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NBits(u32);

impl NBits {
    pub fn new(n_bits: u32) -> Result<Self, CodecError> {
        match expand(n_bits) {
            Some(_) => Ok(NBits(n_bits)),
            None => Err(CodecError::NonCanonicalNBits),
        }
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

/// The amount of a spendable output, `1..=MAX_SUPPLY_ATOMS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Amount(u64);

impl Amount {
    pub fn new(atoms: u64) -> Result<Self, CodecError> {
        if (1..=MAX_SUPPLY_ATOMS).contains(&atoms) {
            Ok(Amount(atoms))
        } else {
            Err(CodecError::AmountOutOfRange)
        }
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

/// The amount of a burn, `0..=MAX_SUPPLY_ATOMS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurnAmount(u64);

impl BurnAmount {
    pub fn new(atoms: u64) -> Result<Self, CodecError> {
        if atoms <= MAX_SUPPLY_ATOMS {
            Ok(BurnAmount(atoms))
        } else {
            Err(CodecError::AmountOutOfRange)
        }
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

/// Encodes a checked integer as its integer type, and checks it again when reading.
macro_rules! checked_integer {
    ($($name:ident),*) => {$(
        impl Wire for $name {
            fn write(&self, out: &mut Vec<u8>) {
                self.0.write(out);
            }

            fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
                $name::new(Wire::read(r)?)
            }
        }
    )*};
}

checked_integer!(Timestamp, NBits, Amount, BurnAmount);

/// Encodes a struct as its fields in the listed order.
macro_rules! wire_struct {
    ($name:ident { $($field:ident),* }) => {
        impl Wire for $name {
            fn write(&self, out: &mut Vec<u8>) {
                $(self.$field.write(out);)*
            }

            fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
                // Rust evaluates the fields of a struct expression in the order written.
                Ok($name { $($field: Wire::read(r)?),* })
            }
        }
    };
}

/// A block header, 144 bytes. `version` has no field, because its only valid value is 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub nonce: Hash32,
    pub prev_hash: Hash32,
    pub tx_merkle_root: Hash32,
    pub witness_commitment_root: Hash32,
    pub timestamp: Timestamp,
    pub n_bits: NBits,
}

impl Wire for BlockHeader {
    fn write(&self, out: &mut Vec<u8>) {
        self.nonce.write(out);
        self.prev_hash.write(out);
        self.tx_merkle_root.write(out);
        self.witness_commitment_root.write(out);
        self.timestamp.write(out);
        self.n_bits.write(out);
        out.extend_from_slice(&VERSION_ONE);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let header = BlockHeader {
            nonce: Wire::read(r)?,
            prev_hash: Wire::read(r)?,
            tx_merkle_root: Wire::read(r)?,
            witness_commitment_root: Wire::read(r)?,
            timestamp: Wire::read(r)?,
            n_bits: Wire::read(r)?,
        };
        r.literal(&VERSION_ONE)?;
        Ok(header)
    }
}

/// An output that can be spent. The UTXO set stores the same two fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spendable {
    pub amount: Amount,
    pub locking_digest: Hash32,
}

wire_struct!(Spendable {
    amount,
    locking_digest
});

/// An output that destroys its amount and carries up to 80 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Burn {
    pub amount: BurnAmount,
    pub payload: BoundedVec<u8, 0, MAX_BURN_PAYLOAD>,
}

wire_struct!(Burn { amount, payload });

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxOut {
    Spendable(Spendable),
    BurnData(Burn),
}

impl Wire for TxOut {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            TxOut::Spendable(o) => {
                out.push(0x00);
                o.write(out);
            }
            TxOut::BurnData(b) => {
                out.push(0x01);
                b.write(out);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.byte()? {
            0x00 => Wire::read(r).map(TxOut::Spendable),
            0x01 => Wire::read(r).map(TxOut::BurnData),
            _ => Err(CodecError::UnknownTag),
        }
    }
}

/// The output that an input spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

wire_struct!(OutPoint { txid, vout });

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub min_input_age_blocks: u32,
}

wire_struct!(TxIn {
    prevout,
    min_input_age_blocks
});

/// The first transaction of a block. Every output is spendable, and height 0 has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coinbase {
    block_height: u64,
    miner_tag: BoundedVec<u8, 0, MAX_MINER_TAG>,
    outputs: BoundedVec<TxOut, 0, MAX_TX_OUTPUTS>,
}

impl Coinbase {
    pub fn new(
        block_height: u64,
        miner_tag: BoundedVec<u8, 0, MAX_MINER_TAG>,
        outputs: BoundedVec<TxOut, 0, MAX_TX_OUTPUTS>,
    ) -> Result<Self, CodecError> {
        let outs = outputs.as_slice();
        let spendable = outs.iter().all(|o| matches!(o, TxOut::Spendable(_)));
        if !spendable || (block_height == 0 && !outs.is_empty()) {
            return Err(CodecError::InvalidCoinbaseOutputs);
        }
        Ok(Coinbase {
            block_height,
            miner_tag,
            outputs,
        })
    }

    pub fn block_height(&self) -> u64 {
        self.block_height
    }

    pub fn miner_tag(&self) -> &[u8] {
        self.miner_tag.as_slice()
    }

    pub fn outputs(&self) -> &[TxOut] {
        self.outputs.as_slice()
    }
}

/// A transaction that spends outputs. `tx_version` has no field, because its only valid value
/// is 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spend {
    pub min_spend_height: u64,
    pub inputs: BoundedVec<TxIn, 1, MAX_TX_INPUTS>,
    pub outputs: BoundedVec<TxOut, 1, MAX_TX_OUTPUTS>,
}

/// A transaction without its witness. `txid` covers exactly this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseTx {
    Coinbase(Coinbase),
    Spend(Spend),
}

impl Wire for BaseTx {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            BaseTx::Coinbase(c) => {
                out.push(0x00);
                c.block_height.write(out);
                c.miner_tag.write(out);
                c.outputs.write(out);
            }
            BaseTx::Spend(s) => {
                out.push(0x01);
                out.extend_from_slice(&VERSION_ONE);
                s.min_spend_height.write(out);
                s.inputs.write(out);
                s.outputs.write(out);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.byte()? {
            0x00 => {
                Coinbase::new(Wire::read(r)?, Wire::read(r)?, Wire::read(r)?).map(BaseTx::Coinbase)
            }
            0x01 => {
                r.literal(&VERSION_ONE)?;
                Ok(BaseTx::Spend(Spend {
                    min_spend_height: Wire::read(r)?,
                    inputs: Wire::read(r)?,
                    outputs: Wire::read(r)?,
                }))
            }
            _ => Err(CodecError::UnknownTag),
        }
    }
}

/// The signature parameter set. Every other `scheme_id` is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeId {
    /// `SLH-DSA-SHA2-128s`
    Sha2_128s,
    /// `SLH-DSA-SHAKE-128s`
    Shake128s,
}

impl SchemeId {
    pub fn byte(self) -> u8 {
        match self {
            SchemeId::Sha2_128s => 0x01,
            SchemeId::Shake128s => 0x02,
        }
    }
}

impl Wire for SchemeId {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.byte());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.byte()? {
            0x01 => Ok(SchemeId::Sha2_128s),
            0x02 => Ok(SchemeId::Shake128s),
            _ => Err(CodecError::UnknownTag),
        }
    }
}

/// A `SingleSig` witness, 7,890 bytes. `template_tag` has no field, because its only valid
/// value in Testnet v0 is `0x00`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputWitness {
    pub scheme: SchemeId,
    pub pubkey: [u8; 32],
    pub signature: Box<[u8; SIGNATURE_BYTES]>,
}

impl Wire for InputWitness {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(0x00);
        self.scheme.write(out);
        self.pubkey.write(out);
        out.extend_from_slice(self.signature.as_slice());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        r.literal(&[0x00])?;
        Ok(InputWitness {
            scheme: Wire::read(r)?,
            pubkey: Wire::read(r)?,
            signature: Box::new(r.array()?),
        })
    }
}

pub type TxWitness = BoundedVec<InputWitness, 0, MAX_TX_INPUTS>;

/// A transaction with its witness: none for a coinbase, one per input for a spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    base: BaseTx,
    witness: TxWitness,
}

impl Transaction {
    pub fn new(base: BaseTx, witness: TxWitness) -> Result<Self, CodecError> {
        let want = match &base {
            BaseTx::Coinbase(_) => 0,
            BaseTx::Spend(s) => s.inputs.as_slice().len(),
        };
        if witness.as_slice().len() == want {
            Ok(Transaction { base, witness })
        } else {
            Err(CodecError::WitnessCountMismatch)
        }
    }

    pub fn base(&self) -> &BaseTx {
        &self.base
    }

    pub fn witness(&self) -> &TxWitness {
        &self.witness
    }
}

impl Wire for Transaction {
    fn write(&self, out: &mut Vec<u8>) {
        self.base.write(out);
        self.witness.write(out);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Transaction::new(Wire::read(r)?, Wire::read(r)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: BoundedVec<Transaction, 1, MAX_BLOCK_TXS>,
}

wire_struct!(Block { header, txs });

/// The five §4.4.1 sub-digests. One computation serves every input of a spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendDigests {
    pub prevouts: Hash32,
    pub amounts: Hash32,
    pub locking_digests: Hash32,
    pub input_ages: Hash32,
    pub outputs: Hash32,
}

wire_struct!(SpendDigests {
    prevouts,
    amounts,
    locking_digests,
    input_ages,
    outputs
});

/// The §4.4 sighash preimage, 228 bytes with its `0x20` tag.
///
/// `tx_version`, `spend_branch_tag` and `witness_form` have no field, because Testnet v0 allows
/// only 1, `0x00` and `0x00`. `witness_form`, the last byte, says how the signature reaches the
/// input: `0x00` means that the input's own witness carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SighashPreimage {
    pub genesis_id: Hash32,
    pub min_spend_height: u64,
    pub digests: SpendDigests,
    pub total_input_atoms: u64,
    pub fee_atoms: u64,
    pub input_index: u32,
    pub scheme: SchemeId,
}

impl Wire for SighashPreimage {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(tag::SIGHASH);
        self.genesis_id.write(out);
        out.extend_from_slice(&VERSION_ONE);
        self.min_spend_height.write(out);
        self.digests.write(out);
        self.total_input_atoms.write(out);
        self.fee_atoms.write(out);
        self.input_index.write(out);
        self.scheme.write(out);
        // spend_branch_tag, then witness_form.
        out.extend_from_slice(&[0x00, 0x00]);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        r.literal(&[tag::SIGHASH])?;
        let genesis_id = Wire::read(r)?;
        r.literal(&VERSION_ONE)?;
        let preimage = SighashPreimage {
            genesis_id,
            min_spend_height: Wire::read(r)?,
            digests: Wire::read(r)?,
            total_input_atoms: Wire::read(r)?,
            fee_atoms: Wire::read(r)?,
            input_index: Wire::read(r)?,
            scheme: Wire::read(r)?,
        };
        r.literal(&[0x00, 0x00])?;
        Ok(preimage)
    }
}

// Identifiers and commitments. `hash(tag, data)` must return `SHA3-256(tag ‖ data)`, the same
// convention as `crate::merkle`.

pub fn block_id<H: Fn(u8, &[u8]) -> Hash32>(hash: &H, header: &BlockHeader) -> Hash32 {
    hash(tag::BLOCK_ID, &header.encode())
}

/// The `pow_hash` context, `SHA3-256(0x08 ‖ header[32..144])`: every header field but the
/// nonce. A miner computes it once for each template and timestamp.
pub fn pow_context<H: Fn(u8, &[u8]) -> Hash32>(hash: &H, header: &BlockHeader) -> Hash32 {
    let bytes = header.encode();
    hash(tag::POW_CONTEXT, &bytes[32..])
}

/// The outer stage of `pow_hash`, `SHA3-256(0x07 ‖ inner ‖ nonce ‖ context)`: 97 bytes with the
/// tag, one Keccak-f[1600] permutation. `inner` is `BLAKE3(header)` and `context` comes from
/// [`pow_context`].
pub fn pow_outer<H: Fn(u8, &[u8]) -> Hash32>(
    hash: &H,
    inner: &Hash32,
    nonce: &Hash32,
    context: &Hash32,
) -> Hash32 {
    let mut data = [0u8; 96];
    data[..32].copy_from_slice(inner);
    data[32..64].copy_from_slice(nonce);
    data[64..].copy_from_slice(context);
    hash(tag::POW_OUTER, &data)
}

pub fn txid<H: Fn(u8, &[u8]) -> Hash32>(hash: &H, base: &BaseTx) -> Hash32 {
    hash(tag::TXID, &base.encode())
}

pub fn witness_hash<H: Fn(u8, &[u8]) -> Hash32>(hash: &H, witness: &TxWitness) -> Hash32 {
    hash(tag::WITNESS_HASH, &witness.encode())
}

pub fn wtxid<H: Fn(u8, &[u8]) -> Hash32>(hash: &H, tx: &Transaction) -> Hash32 {
    let mut data = txid(hash, &tx.base).to_vec();
    data.extend_from_slice(&witness_hash(hash, &tx.witness));
    hash(tag::WTXID, &data)
}

/// The `locking_digest` of a `SingleSig` output.
pub fn single_sig_locking_digest<H: Fn(u8, &[u8]) -> Hash32>(
    hash: &H,
    scheme: SchemeId,
    pubkey: &[u8; 32],
) -> Hash32 {
    let mut data = vec![0x00, scheme.byte()];
    data.extend_from_slice(pubkey);
    hash(tag::LOCKING_DIGEST, &data)
}

fn counted_root<H: Fn(u8, &[u8]) -> Hash32>(
    hash: &H,
    root_tag: u8,
    ids: &[Hash32],
) -> Result<Hash32, CodecError> {
    if ids.len() > MAX_BLOCK_TXS {
        return Err(CodecError::CountOutOfRange);
    }
    let root = domain_merkle_root(hash, ids).ok_or(CodecError::CountOutOfRange)?;
    let mut data = (ids.len() as u64).encode();
    data.extend_from_slice(&root);
    Ok(hash(root_tag, &data))
}

/// `tx_merkle_root` over the `txid`s of a block, in order. Rejects an empty list and more than
/// [`MAX_BLOCK_TXS`] identifiers.
pub fn tx_merkle_root<H: Fn(u8, &[u8]) -> Hash32>(
    hash: &H,
    txids: &[Hash32],
) -> Result<Hash32, CodecError> {
    counted_root(hash, tag::TX_ROOT, txids)
}

/// `witness_commitment_root` over the `wtxid`s of a block, in order. Rejects an empty list and
/// more than [`MAX_BLOCK_TXS`] identifiers.
pub fn witness_commitment_root<H: Fn(u8, &[u8]) -> Hash32>(
    hash: &H,
    wtxids: &[Hash32],
) -> Result<Hash32, CodecError> {
    counted_root(hash, tag::WITNESS_ROOT, wtxids)
}

/// `u32le(count)`, then the elements (§4.4.1).
fn counted<T: Wire>(items: impl ExactSizeIterator<Item = T>) -> Vec<u8> {
    // Every caller passes at most 1,024 elements.
    let mut out = (items.len() as u32).encode();
    for item in items {
        item.write(&mut out);
    }
    out
}

impl SpendDigests {
    /// `spent` holds the outputs that `spend` spends, in input order, from the UTXO set.
    pub fn compute<H: Fn(u8, &[u8]) -> Hash32>(
        hash: &H,
        spend: &Spend,
        spent: &[Spendable],
    ) -> Result<Self, CodecError> {
        let inputs = spend.inputs.as_slice();
        if spent.len() != inputs.len() {
            return Err(CodecError::SpentCountMismatch);
        }
        let outputs = spend.outputs.as_slice();
        Ok(SpendDigests {
            prevouts: hash(tag::PREVOUTS, &counted(inputs.iter().map(|i| i.prevout))),
            amounts: hash(tag::AMOUNTS, &counted(spent.iter().map(|o| o.amount))),
            locking_digests: hash(
                tag::LOCKING_DIGESTS,
                &counted(spent.iter().map(|o| o.locking_digest)),
            ),
            input_ages: hash(
                tag::INPUT_AGES,
                &counted(inputs.iter().map(|i| i.min_input_age_blocks)),
            ),
            outputs: hash(tag::OUTPUTS, &counted(outputs.iter().cloned())),
        })
    }
}

impl SighashPreimage {
    /// The 32-byte message that `SLH-DSA` signs, with an empty context.
    pub fn message<H: Fn(u8, &[u8]) -> Hash32>(&self, hash: &H) -> Hash32 {
        let bytes = self.encode();
        hash(tag::SIGHASH, &bytes[1..])
    }
}

/// Kani harnesses (Gate G3b). A second check beside the Lean proof in `verification/rules-aeneas`,
/// which does not depend on the translator.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For every input of up to 145 bytes, one more than a header: `read` accepts exactly the
    /// valid headers, takes each field from its own bytes and leaves the rest unread.
    #[kani::proof]
    #[kani::unwind(36)]
    fn header_read_takes_each_field_from_its_bytes() {
        let bytes: [u8; HEADER_BYTES + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let mut timestamp = [0u8; 8];
        timestamp.copy_from_slice(&bytes[128..136]);
        let timestamp = u64::from_le_bytes(timestamp);
        let n_bits = u32::from_le_bytes([bytes[136], bytes[137], bytes[138], bytes[139]]);
        let valid = len >= HEADER_BYTES
            && timestamp <= MAX_CONSENSUS_TIMESTAMP
            && expand(n_bits).is_some()
            && bytes[140..144] == [1, 0, 0, 0];

        let mut r = Reader::new(&bytes[..len]);
        let header = BlockHeader::read(&mut r);
        assert_eq!(header.is_ok(), valid);
        if let Ok(h) = header {
            let i: usize = kani::any();
            kani::assume(i < 32);
            assert_eq!(h.nonce[i], bytes[i]);
            assert_eq!(h.prev_hash[i], bytes[32 + i]);
            assert_eq!(h.tx_merkle_root[i], bytes[64 + i]);
            assert_eq!(h.witness_commitment_root[i], bytes[96 + i]);
            assert_eq!((h.timestamp.get(), h.n_bits.get()), (timestamp, n_bits));
            assert_eq!(r.rest.len(), len - HEADER_BYTES);
        }
    }
}

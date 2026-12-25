//! The payloads of the version 1 messages (`docs/p2p-wire.md` §5 to §10).
//!
//! [`Message::decode`] and [`Message::encode_payload`] apply the same [`Message::check`], so a
//! payload this node writes is one it would accept. The one rule only the decoder checks is that
//! the headers of one message follow each other, because it needs the hash function.

use crate::archive::MAX_BLOCK_BYTES;
use core_types::codec::{
    block_id, Block, BlockHeader, CodecError, Reader, Transaction, Wire, HEADER_BYTES,
    MAX_BLOCK_TXS,
};
use core_types::Hash32;
use std::net::IpAddr;

/// Highest protocol version this node speaks, and the lowest it accepts.
pub const VERSION: u16 = 1;

pub const MAX_AGENT_BYTES: usize = 64;
pub const MAX_FEATURE_BYTES: usize = 64;
pub const MAX_ADDRESSES: usize = 1_000;
pub const MAX_LOCATOR_IDS: usize = 64;
pub const MAX_HEADERS: usize = 2_000;
pub const MAX_ANNOUNCED_HEADERS: usize = 8;
/// Longest `headers` payload when no `getheaders` is outstanding.
pub const MAX_ANNOUNCEMENT_BYTES: usize = 6 + MAX_ANNOUNCED_HEADERS * HEADER_BYTES;
pub const MAX_GETBLOCK_IDS: usize = 16;
pub const MAX_TXINV_IDS: usize = 1_000;
pub const MAX_GETTX_IDS: usize = 100;
/// Longest relayed transaction. A working default of the document (OPEN-6), not a rule about
/// valid transactions.
pub const MAX_TX_BYTES: usize = 262_144;

/// Bytes of a `u16` count and of an ID.
const COUNT: usize = 2;
const ID: usize = 32;

macro_rules! kinds {
    ($($name:ident = $code:literal, $max:expr;)*) => {
        /// A message type of version 1.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Kind { $($name),* }

        impl Kind {
            pub const ALL: &'static [Kind] = &[$(Kind::$name),*];

            pub fn code(self) -> u16 {
                match self { $(Kind::$name => $code),* }
            }

            pub fn from_code(code: u16) -> Option<Kind> {
                match code { $($code => Some(Kind::$name),)* _ => None }
            }

            /// Longest payload in any state (C1).
            pub fn max_payload(self) -> usize {
                match self { $(Kind::$name => $max),* }
            }
        }
    };
}

kinds! {
    Hello = 0x0001, 1_024;
    Feature = 0x0002, 2 + MAX_FEATURE_BYTES;
    Ready = 0x0003, 0;
    Ping = 0x0004, 8;
    Pong = 0x0005, 8;
    GetAddr = 0x0010, 0;
    Addr = 0x0011, 52_002;
    GetHeaders = 0x0020, 4 + 1 + MAX_LOCATOR_IDS * ID + ID;
    Headers = 0x0021, 4 + COUNT + MAX_HEADERS * HEADER_BYTES;
    GetBlock = 0x0022, 2 + MAX_GETBLOCK_IDS * ID;
    Block = 0x0023, MAX_BLOCK_BYTES;
    CmpctBlock = 0x0024, 262_144;
    GetBlockTxn = 0x0025, ID + COUNT + (MAX_BLOCK_TXS - 1) * 2;
    BlockTxn = 0x0026, 2_097_152;
    SetRelay = 0x0027, 1;
    TxInv = 0x0030, COUNT + MAX_TXINV_IDS * ID;
    GetTx = 0x0031, 1 + MAX_GETTX_IDS * ID;
    Tx = 0x0032, MAX_TX_BYTES;
    FeeFilter = 0x0033, 8;
    NotFound = 0x003f, 2 + MAX_GETTX_IDS * ID;
}

/// An upper bound on the heap memory that [`Message::decode`] holds at once for a payload of
/// this length, result included and payload not. For a block it also covers
/// [`super::storage::check_body`], which takes the most.
///
/// A growing vector holds up to three times its contents while it moves, and the smallest
/// transaction takes 12 bytes on the wire and 88 in memory, so 22 times its length. Its two IDs and
/// the Merkle trees over them make that 36 times. Long payloads do better, because a block has at
/// most 4,096 transactions, and every transaction with many small outputs also carries a signature:
/// about 6 times their length. `tests/p2p_memory.rs` measures the worst payloads.
pub const fn decoded_bytes_bound(payload: usize) -> usize {
    let short = 40 * payload;
    let long = 6 * payload + (1 << 20);
    1_024 + if short < long { short } else { long }
}

/// Why a payload is not a valid message of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// A header, transaction or block does not decode, or a field is cut short or left over.
    Codec(CodecError),
    /// The payload is longer than its type allows.
    TooLong,
    /// A list has fewer or more elements than its type allows.
    Count,
    /// A list of IDs has the same ID twice.
    DuplicateId,
    /// The indexes of a compact block do not increase, start at the wrong place or go past the
    /// last transaction.
    Index,
    /// A field has a value without a meaning.
    Value,
    /// A header does not follow the one before it.
    Unlinked,
}

impl From<CodecError> for Malformed {
    fn from(e: CodecError) -> Self {
        Malformed::Codec(e)
    }
}

/// Bit of [`Hello::services`]: serves every block since genesis.
pub const FULL_HISTORY: u64 = 1;
/// Bit of [`Hello::services`]: serves at least the last 10,080 blocks.
pub const RECENT_BLOCKS: u64 = 1 << 1;
/// Bit of [`Hello::flags`]: send me transactions.
pub const WANTS_TRANSACTIONS: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub max_version: u16,
    pub min_version: u16,
    pub genesis_id: Hash32,
    /// Unknown bits are kept and mean nothing.
    pub services: u64,
    pub nonce: u64,
    /// A hint. Never a reason to trust or prefer a chain.
    pub height: u64,
    /// Unknown bits are kept and mean nothing.
    pub flags: u8,
    pub agent: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feature {
    pub id: u16,
    pub data: Vec<u8>,
}

/// An address somebody claims to have seen. Entries of unknown networks are not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrEntry {
    pub last_seen: u64,
    pub services: u64,
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetHeaders {
    /// Not 0.
    pub request_id: u32,
    pub locator: Vec<Hash32>,
    /// All zeros for no stop.
    pub stop_id: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers {
    /// 0 for an announcement.
    pub request_id: u32,
    pub headers: Vec<BlockHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetBlock {
    /// Form 0: full blocks.
    Full(Vec<Hash32>),
    /// Form 1: one compact block.
    Compact(Hash32),
}

/// The first 6 bytes of a transaction's salted hash.
pub type ShortId = [u8; 6];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmpctBlock {
    pub header: BlockHeader,
    pub nonce: u64,
    /// The transactions sent in full, with their places in the block.
    pub full: Vec<(u16, Transaction)>,
    /// All others, in block order.
    pub short_ids: Vec<ShortId>,
}

impl CmpctBlock {
    /// Transactions in the block.
    pub fn tx_count(&self) -> usize {
        self.full.len() + self.short_ids.len()
    }
}

/// The short ID of a transaction in one compact block. `hash(tag, data)` must return
/// `SHA3-256(tag ‖ data)`, the convention of [`core_types::codec`].
pub fn short_id<H: Fn(u8, &[u8]) -> Hash32>(
    hash: &H,
    block_id: &Hash32,
    nonce: u64,
    wtxid: &Hash32,
) -> ShortId {
    // The hash input is "PQR-P2P-SHORTID" and the fields. Its first byte takes the tag's place.
    let mut data = b"QR-P2P-SHORTID".to_vec();
    data.extend_from_slice(block_id);
    data.extend_from_slice(&nonce.to_le_bytes());
    data.extend_from_slice(wtxid);
    let [a, b, c, d, e, f, ..] = hash(b'P', &data);
    [a, b, c, d, e, f]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetBlockTxn {
    pub block_id: Hash32,
    /// Strictly increasing.
    pub indexes: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTxn {
    pub block_id: Hash32,
    pub txs: Vec<Transaction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotFound {
    Blocks(Vec<Hash32>),
    Transactions(Vec<Hash32>),
    /// The answer to a `getblocktxn` for this block.
    BlockTxn(Hash32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    Feature(Feature),
    Ready,
    Ping(u64),
    Pong(u64),
    GetAddr,
    Addr(Vec<AddrEntry>),
    GetHeaders(GetHeaders),
    Headers(Headers),
    GetBlock(GetBlock),
    Block(Block),
    CmpctBlock(CmpctBlock),
    GetBlockTxn(GetBlockTxn),
    BlockTxn(BlockTxn),
    /// Whether the peer shall push compact blocks.
    SetRelay(bool),
    TxInv(Vec<Hash32>),
    GetTx(Vec<Hash32>),
    Tx(Transaction),
    /// Atoms per 1,000 weight units.
    FeeFilter(u64),
    NotFound(NotFound),
}

impl Message {
    pub fn kind(&self) -> Kind {
        match self {
            Message::Hello(_) => Kind::Hello,
            Message::Feature(_) => Kind::Feature,
            Message::Ready => Kind::Ready,
            Message::Ping(_) => Kind::Ping,
            Message::Pong(_) => Kind::Pong,
            Message::GetAddr => Kind::GetAddr,
            Message::Addr(_) => Kind::Addr,
            Message::GetHeaders(_) => Kind::GetHeaders,
            Message::Headers(_) => Kind::Headers,
            Message::GetBlock(_) => Kind::GetBlock,
            Message::Block(_) => Kind::Block,
            Message::CmpctBlock(_) => Kind::CmpctBlock,
            Message::GetBlockTxn(_) => Kind::GetBlockTxn,
            Message::BlockTxn(_) => Kind::BlockTxn,
            Message::SetRelay(_) => Kind::SetRelay,
            Message::TxInv(_) => Kind::TxInv,
            Message::GetTx(_) => Kind::GetTx,
            Message::Tx(_) => Kind::Tx,
            Message::FeeFilter(_) => Kind::FeeFilter,
            Message::NotFound(_) => Kind::NotFound,
        }
    }

    /// The rules of each type that hold in both directions.
    fn check(&self) -> Result<(), Malformed> {
        match self {
            Message::Hello(h) => {
                let agent = h.agent.as_bytes();
                let printable = agent.iter().all(|b| (0x20..=0x7e).contains(b));
                ensure(
                    1 <= h.min_version
                        && h.min_version <= h.max_version
                        && agent.len() <= MAX_AGENT_BYTES
                        && printable,
                    Malformed::Value,
                )
            }
            Message::Feature(f) => ensure(f.data.len() <= MAX_FEATURE_BYTES, Malformed::TooLong),
            Message::Addr(entries) => ensure(entries.len() <= MAX_ADDRESSES, Malformed::Count),
            Message::GetHeaders(g) => {
                ensure(g.request_id != 0, Malformed::Value)?;
                check_ids(&g.locator, MAX_LOCATOR_IDS)
            }
            Message::Headers(h) => {
                let n = h.headers.len();
                let fits = match h.request_id {
                    0 => (1..=MAX_ANNOUNCED_HEADERS).contains(&n),
                    _ => n <= MAX_HEADERS,
                };
                ensure(fits, Malformed::Count)
            }
            Message::GetBlock(GetBlock::Full(ids)) => check_ids(ids, MAX_GETBLOCK_IDS),
            Message::CmpctBlock(c) => {
                ensure(
                    !c.full.is_empty() && c.tx_count() <= MAX_BLOCK_TXS,
                    Malformed::Count,
                )?;
                let indexes = c.full.iter().map(|(i, _)| *i);
                ensure(indexes.clone().next() == Some(0), Malformed::Index)?;
                check_indexes(indexes, c.tx_count())
            }
            Message::GetBlockTxn(g) => {
                ensure(
                    (1..MAX_BLOCK_TXS).contains(&g.indexes.len()),
                    Malformed::Count,
                )?;
                // The real transaction count is not known here, only its limit.
                check_indexes(g.indexes.iter().copied(), MAX_BLOCK_TXS)
            }
            Message::BlockTxn(b) => {
                ensure((1..MAX_BLOCK_TXS).contains(&b.txs.len()), Malformed::Count)
            }
            Message::TxInv(ids) => check_ids(ids, MAX_TXINV_IDS),
            Message::GetTx(ids)
            | Message::NotFound(NotFound::Blocks(ids) | NotFound::Transactions(ids)) => {
                check_ids(ids, MAX_GETTX_IDS)
            }
            Message::Ready
            | Message::Ping(_)
            | Message::Pong(_)
            | Message::GetAddr
            | Message::GetBlock(GetBlock::Compact(_))
            | Message::Block(_)
            | Message::SetRelay(_)
            | Message::Tx(_)
            | Message::FeeFilter(_)
            | Message::NotFound(NotFound::BlockTxn(_)) => Ok(()),
        }
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, Malformed> {
        // `check` bounds every length and count below, so no cast here can cut a value short.
        self.check()?;
        let mut out = Vec::new();
        match self {
            Message::Hello(h) => {
                put_u16(&mut out, h.max_version);
                put_u16(&mut out, h.min_version);
                h.genesis_id.write(&mut out);
                h.services.write(&mut out);
                h.nonce.write(&mut out);
                h.height.write(&mut out);
                h.flags.write(&mut out);
                out.push(h.agent.len() as u8);
                out.extend_from_slice(h.agent.as_bytes());
            }
            Message::Feature(f) => {
                put_u16(&mut out, f.id);
                out.extend_from_slice(&f.data);
            }
            Message::Ready | Message::GetAddr => {}
            Message::Ping(v) | Message::Pong(v) | Message::FeeFilter(v) => v.write(&mut out),
            Message::Addr(entries) => {
                put_u16(&mut out, entries.len() as u16);
                entries.iter().for_each(|e| put_addr(&mut out, e));
            }
            Message::GetHeaders(g) => {
                g.request_id.write(&mut out);
                out.push(g.locator.len() as u8);
                put_all(&mut out, &g.locator);
                g.stop_id.write(&mut out);
            }
            Message::Headers(h) => {
                h.request_id.write(&mut out);
                put_u16(&mut out, h.headers.len() as u16);
                put_all(&mut out, &h.headers);
            }
            Message::GetBlock(GetBlock::Full(ids)) => {
                out.extend_from_slice(&[0, ids.len() as u8]);
                put_all(&mut out, ids);
            }
            Message::GetBlock(GetBlock::Compact(id)) => {
                out.extend_from_slice(&[1, 1]);
                id.write(&mut out);
            }
            Message::Block(b) => b.write(&mut out),
            Message::CmpctBlock(c) => {
                c.header.write(&mut out);
                c.nonce.write(&mut out);
                put_u16(&mut out, c.tx_count() as u16);
                put_u16(&mut out, c.full.len() as u16);
                for (index, tx) in &c.full {
                    put_u16(&mut out, *index);
                    tx.write(&mut out);
                }
                put_all(&mut out, &c.short_ids);
            }
            Message::GetBlockTxn(g) => {
                g.block_id.write(&mut out);
                put_u16(&mut out, g.indexes.len() as u16);
                g.indexes.iter().for_each(|i| put_u16(&mut out, *i));
            }
            Message::BlockTxn(b) => {
                b.block_id.write(&mut out);
                put_u16(&mut out, b.txs.len() as u16);
                put_all(&mut out, &b.txs);
            }
            Message::SetRelay(on) => out.push(u8::from(*on)),
            Message::TxInv(ids) => {
                put_u16(&mut out, ids.len() as u16);
                put_all(&mut out, ids);
            }
            Message::GetTx(ids) => {
                out.push(ids.len() as u8);
                put_all(&mut out, ids);
            }
            Message::Tx(tx) => tx.write(&mut out),
            Message::NotFound(n) => {
                let (kind, ids) = match n {
                    NotFound::Blocks(ids) => (0, ids.as_slice()),
                    NotFound::Transactions(ids) => (1, ids.as_slice()),
                    NotFound::BlockTxn(id) => (2, std::slice::from_ref(id)),
                };
                out.extend_from_slice(&[kind, ids.len() as u8]);
                put_all(&mut out, ids);
            }
        }
        // Only a block, or a list of transactions, can still be too long here.
        ensure(out.len() <= self.kind().max_payload(), Malformed::TooLong)?;
        Ok(out)
    }

    /// Decodes a payload whose length and checksum have been checked. `hash(tag, data)` must
    /// return `SHA3-256(tag ‖ data)`.
    pub fn decode<H: Fn(u8, &[u8]) -> Hash32>(
        kind: Kind,
        payload: &[u8],
        hash: &H,
    ) -> Result<Message, Malformed> {
        ensure(payload.len() <= kind.max_payload(), Malformed::TooLong)?;
        let r = &mut Reader::new(payload);
        let message = match kind {
            Kind::Hello => {
                let hello = read_hello(r)?;
                hello.check()?;
                // A later version may append fields, so the rest is not looked at.
                return Ok(hello);
            }
            Kind::Feature => {
                let id = get_u16(r)?;
                let mut data = Vec::new();
                while r.finish().is_err() {
                    data.push(u8::read(r)?);
                }
                Message::Feature(Feature { id, data })
            }
            Kind::Ready => Message::Ready,
            Kind::Ping => Message::Ping(Wire::read(r)?),
            Kind::Pong => Message::Pong(Wire::read(r)?),
            Kind::GetAddr => Message::GetAddr,
            Kind::Addr => {
                let count = usize::from(get_u16(r)?);
                ensure(count <= MAX_ADDRESSES, Malformed::Count)?;
                let mut entries = Vec::new();
                for _ in 0..count {
                    entries.extend(get_addr(r)?);
                }
                Message::Addr(entries)
            }
            Kind::GetHeaders => {
                let request_id = Wire::read(r)?;
                let count = usize::from(u8::read(r)?);
                Message::GetHeaders(GetHeaders {
                    request_id,
                    locator: get_all(r, count, ID, payload.len())?,
                    stop_id: Wire::read(r)?,
                })
            }
            Kind::Headers => {
                let request_id = Wire::read(r)?;
                let count = usize::from(get_u16(r)?);
                let headers: Vec<BlockHeader> = get_all(r, count, HEADER_BYTES, payload.len())?;
                let linked = headers
                    .windows(2)
                    .all(|pair| pair[1].prev_hash == block_id(hash, &pair[0]));
                ensure(linked, Malformed::Unlinked)?;
                Message::Headers(Headers {
                    request_id,
                    headers,
                })
            }
            Kind::GetBlock => {
                let form = u8::read(r)?;
                let count = usize::from(u8::read(r)?);
                Message::GetBlock(match (form, count) {
                    (0, _) => GetBlock::Full(get_all(r, count, ID, payload.len())?),
                    (1, 1) => GetBlock::Compact(Wire::read(r)?),
                    (1, _) => return Err(Malformed::Count),
                    _ => return Err(Malformed::Value),
                })
            }
            Kind::Block => Message::Block(Wire::read(r)?),
            Kind::CmpctBlock => Message::CmpctBlock(read_cmpctblock(r)?),
            Kind::GetBlockTxn => {
                let block_id = Wire::read(r)?;
                let count = usize::from(get_u16(r)?);
                let raw: Vec<[u8; 2]> = get_all(r, count, 2, payload.len())?;
                Message::GetBlockTxn(GetBlockTxn {
                    block_id,
                    indexes: raw.into_iter().map(u16::from_le_bytes).collect(),
                })
            }
            Kind::BlockTxn => {
                let block_id = Wire::read(r)?;
                let count = usize::from(get_u16(r)?);
                ensure(count < MAX_BLOCK_TXS, Malformed::Count)?;
                let mut txs = Vec::new();
                for _ in 0..count {
                    txs.push(Wire::read(r)?);
                }
                Message::BlockTxn(BlockTxn { block_id, txs })
            }
            Kind::SetRelay => Message::SetRelay(match u8::read(r)? {
                0 => false,
                1 => true,
                _ => return Err(Malformed::Value),
            }),
            Kind::TxInv => {
                let count = usize::from(get_u16(r)?);
                Message::TxInv(get_all(r, count, ID, payload.len())?)
            }
            Kind::GetTx => {
                let count = usize::from(u8::read(r)?);
                Message::GetTx(get_all(r, count, ID, payload.len())?)
            }
            Kind::Tx => Message::Tx(Wire::read(r)?),
            Kind::FeeFilter => Message::FeeFilter(Wire::read(r)?),
            Kind::NotFound => {
                let kind = u8::read(r)?;
                let count = usize::from(u8::read(r)?);
                Message::NotFound(match (kind, count) {
                    (0, _) => NotFound::Blocks(get_all(r, count, ID, payload.len())?),
                    (1, _) => NotFound::Transactions(get_all(r, count, ID, payload.len())?),
                    (2, 1) => NotFound::BlockTxn(Wire::read(r)?),
                    (2, _) => return Err(Malformed::Count),
                    _ => return Err(Malformed::Value),
                })
            }
        };
        r.finish()?;
        message.check()?;
        Ok(message)
    }
}

fn ensure(ok: bool, error: Malformed) -> Result<(), Malformed> {
    if ok {
        Ok(())
    } else {
        Err(error)
    }
}

/// `1..=max` different IDs.
fn check_ids(ids: &[Hash32], max: usize) -> Result<(), Malformed> {
    ensure((1..=max).contains(&ids.len()), Malformed::Count)?;
    let mut sorted: Vec<&Hash32> = ids.iter().collect();
    sorted.sort_unstable();
    let distinct = sorted.windows(2).all(|pair| pair[0] != pair[1]);
    ensure(distinct, Malformed::DuplicateId)
}

/// Strictly increasing and below `tx_count`.
fn check_indexes(
    indexes: impl Iterator<Item = u16> + Clone,
    tx_count: usize,
) -> Result<(), Malformed> {
    let rising = indexes.clone().zip(indexes.clone().skip(1));
    let last = indexes.last().map_or(0, usize::from);
    ensure(
        rising.into_iter().all(|(a, b)| a < b) && last < tx_count,
        Malformed::Index,
    )
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn get_u16(r: &mut Reader<'_>) -> Result<u16, Malformed> {
    Ok(u16::from_le_bytes(Wire::read(r)?))
}

fn put_all<T: Wire>(out: &mut Vec<u8>, items: &[T]) {
    items.iter().for_each(|item| item.write(out));
}

/// Reads `count` elements of `size` bytes each. It reserves memory only if the whole payload is
/// long enough to hold them, so a false count costs nothing.
fn get_all<T: Wire>(
    r: &mut Reader<'_>,
    count: usize,
    size: usize,
    payload: usize,
) -> Result<Vec<T>, Malformed> {
    if count * size > payload {
        return Err(CodecError::UnexpectedEnd.into());
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(T::read(r)?);
    }
    Ok(items)
}

fn read_hello(r: &mut Reader<'_>) -> Result<Message, Malformed> {
    let max_version = get_u16(r)?;
    let min_version = get_u16(r)?;
    let genesis_id = Wire::read(r)?;
    let services = Wire::read(r)?;
    let nonce = Wire::read(r)?;
    let height = Wire::read(r)?;
    let flags = Wire::read(r)?;
    let length = usize::from(u8::read(r)?);
    ensure(length <= MAX_AGENT_BYTES, Malformed::Value)?;
    let mut agent = Vec::with_capacity(length);
    for _ in 0..length {
        agent.push(u8::read(r)?);
    }
    Ok(Message::Hello(Hello {
        max_version,
        min_version,
        genesis_id,
        services,
        nonce,
        height,
        flags,
        agent: String::from_utf8(agent).map_err(|_| Malformed::Value)?,
    }))
}

fn read_cmpctblock(r: &mut Reader<'_>) -> Result<CmpctBlock, Malformed> {
    let header = Wire::read(r)?;
    let nonce = Wire::read(r)?;
    let tx_count = usize::from(get_u16(r)?);
    let full_count = usize::from(get_u16(r)?);
    let short_count = tx_count.checked_sub(full_count).ok_or(Malformed::Count)?;
    ensure(tx_count <= MAX_BLOCK_TXS, Malformed::Count)?;
    let mut full = Vec::new();
    for _ in 0..full_count {
        full.push((get_u16(r)?, Wire::read(r)?));
    }
    let mut short_ids = Vec::new();
    for _ in 0..short_count {
        short_ids.push(Wire::read(r)?);
    }
    Ok(CmpctBlock {
        header,
        nonce,
        full,
        short_ids,
    })
}

const NET_IPV4: u8 = 1;
const NET_IPV6: u8 = 2;

fn put_addr(out: &mut Vec<u8>, entry: &AddrEntry) {
    entry.last_seen.write(out);
    entry.services.write(out);
    match entry.ip {
        IpAddr::V4(ip) => {
            out.extend_from_slice(&[NET_IPV4, 4]);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.extend_from_slice(&[NET_IPV6, 16]);
            out.extend_from_slice(&ip.octets());
        }
    }
    put_u16(out, entry.port);
}

/// Reads one entry, and returns `None` if its network is unknown.
fn get_addr(r: &mut Reader<'_>) -> Result<Option<AddrEntry>, Malformed> {
    let last_seen = Wire::read(r)?;
    let services = Wire::read(r)?;
    let net = u8::read(r)?;
    let length = u8::read(r)?;
    ensure((1..=32).contains(&length), Malformed::Value)?;
    let ip = match (net, length) {
        (NET_IPV4, 4) => Some(IpAddr::from(<[u8; 4]>::read(r)?)),
        (NET_IPV6, 16) => Some(IpAddr::from(<[u8; 16]>::read(r)?)),
        (NET_IPV4 | NET_IPV6, _) => return Err(Malformed::Value),
        _ => {
            for _ in 0..length {
                u8::read(r)?;
            }
            None
        }
    };
    let port = get_u16(r)?;
    Ok(ip.map(|ip| AddrEntry {
        last_seen,
        services,
        ip,
        port,
    }))
}

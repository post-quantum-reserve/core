//! Block headers and the header rules a light client can check: proof of
//! work, the difficulty each block must carry, median time past and the
//! timestamp limits. Ported from Bitcoin Core's `pow.cpp` and
//! `ContextualCheckBlockHeader`.

use aegis_check::tx::sha256d;

use crate::u256::U256;
use crate::Hash;

pub const HEADER_LEN: usize = 80;
/// Bitcoin Core's `MAX_FUTURE_BLOCK_TIME`.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;
/// Bitcoin Core's `MAX_TIMEWARP` (BIP 94).
pub const MAX_TIMEWARP: i64 = 600;
/// Blocks in the median-time-past window.
pub const MTP_SPAN: u64 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: i32,
    pub prev: Hash,
    pub merkle_root: Hash,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl Header {
    pub fn parse(b: &[u8]) -> Option<Header> {
        let b: &[u8; HEADER_LEN] = b.try_into().ok()?;
        let u = |i: usize| u32::from_le_bytes(core::array::from_fn(|j| b[i + j]));
        Some(Header {
            version: u(0) as i32,
            prev: core::array::from_fn(|j| b[4 + j]),
            merkle_root: core::array::from_fn(|j| b[36 + j]),
            time: u(68),
            bits: u(72),
            nonce: u(76),
        })
    }

    pub fn serialize(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..36].copy_from_slice(&self.prev);
        b[36..68].copy_from_slice(&self.merkle_root);
        b[68..72].copy_from_slice(&self.time.to_le_bytes());
        b[72..76].copy_from_slice(&self.bits.to_le_bytes());
        b[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        b
    }

    /// The block hash in internal byte order (displayed reversed).
    pub fn hash(&self) -> Hash {
        sha256d(&self.serialize())
    }
}

/// The network a chain source, its checkpoint and every header are bound to
/// (§4.1). Testnet3 is not supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet4,
    /// Signet blocks are also signed by the signet challenge, which this crate
    /// does not check, so a signet chain source is protected only by signet's
    /// low proof of work. For testing only.
    Signet,
    Regtest,
}

/// The consensus parameters header checks need (Bitcoin Core `Consensus::Params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub pow_limit: U256,
    pub timespan: i64,
    pub spacing: i64,
    pub allow_min_difficulty: bool,
    pub enforce_bip94: bool,
    pub no_retargeting: bool,
}

impl Params {
    pub fn interval(&self) -> u64 {
        (self.timespan / self.spacing) as u64
    }
}

const MAIN_POW_LIMIT: U256 = U256([
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
]);
const SIGNET_POW_LIMIT: U256 = U256([0, 0, 0, 0x0000_0377_ae00_0000]);
const REGTEST_POW_LIMIT: U256 = U256([
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);

impl Network {
    /// From Bitcoin Core `kernel/chainparams.cpp`. Regtest is taken without
    /// `-test=bip94`.
    pub fn params(self) -> Params {
        const TWO_WEEKS: i64 = 14 * 24 * 60 * 60;
        match self {
            Network::Mainnet => Params {
                pow_limit: MAIN_POW_LIMIT,
                timespan: TWO_WEEKS,
                spacing: 600,
                allow_min_difficulty: false,
                enforce_bip94: false,
                no_retargeting: false,
            },
            Network::Testnet4 => Params {
                pow_limit: MAIN_POW_LIMIT,
                timespan: TWO_WEEKS,
                spacing: 600,
                allow_min_difficulty: true,
                enforce_bip94: true,
                no_retargeting: false,
            },
            Network::Signet => Params {
                pow_limit: SIGNET_POW_LIMIT,
                timespan: TWO_WEEKS,
                spacing: 600,
                allow_min_difficulty: false,
                enforce_bip94: false,
                no_retargeting: false,
            },
            Network::Regtest => Params {
                pow_limit: REGTEST_POW_LIMIT,
                timespan: 24 * 60 * 60,
                spacing: 600,
                allow_min_difficulty: true,
                enforce_bip94: false,
                no_retargeting: true,
            },
        }
    }
}

/// Why a header is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// `prev` is not the hash of the header before it.
    BadLink,
    /// `bits` differs from the difficulty the rules require at this height.
    BadBits,
    /// The target is negative, zero, overflows or exceeds the network limit.
    BadTarget,
    /// The hash is above the target.
    BadPow,
    /// The timestamp is not above the median time past of the previous 11 blocks.
    TimeTooOld,
    /// BIP 94: a retarget block more than 600 s before its parent.
    TimeWarp,
    /// More than two hours ahead of the phone's clock.
    TimeTooNew,
    /// An ancestor the rules need is not in the store.
    MissingAncestor,
}

/// Bitcoin Core's `DeriveTarget` plus `CheckProofOfWorkImpl`.
pub fn check_pow(h: &Header, p: &Params) -> Result<(), HeaderError> {
    let target = U256::from_compact(h.bits).ok_or(HeaderError::BadTarget)?;
    if target.is_zero() || target > p.pow_limit {
        return Err(HeaderError::BadTarget);
    }
    if U256::from_le_bytes(&h.hash()) > target {
        return Err(HeaderError::BadPow);
    }
    Ok(())
}

/// Work of one header, or zero for an invalid target.
pub fn header_work(h: &Header) -> U256 {
    match U256::from_compact(h.bits) {
        Some(t) if !t.is_zero() => U256::work(&t),
        _ => U256::ZERO,
    }
}

/// Bitcoin Core's `CalculateNextWorkRequired`. `first_bits` is read only under
/// BIP 94, which takes the target from the period's first block.
pub fn calculate_next_work(
    last_time: u32,
    last_bits: u32,
    first_time: u32,
    first_bits: u32,
    p: &Params,
) -> u32 {
    if p.no_retargeting {
        return last_bits;
    }
    let actual = (last_time as i64 - first_time as i64).clamp(p.timespan / 4, p.timespan * 4);
    let base = if p.enforce_bip94 {
        first_bits
    } else {
        last_bits
    };
    // A header that got this far had a valid target; an invalid one gives zero,
    // which can match no valid `bits`.
    let target = U256::from_compact(base).unwrap_or(U256::ZERO);
    let (mut new, _) = target
        .wrapping_mul_u64(actual as u64)
        .div_rem(&U256::from_u64(p.timespan as u64));
    if new > p.pow_limit {
        new = p.pow_limit;
    }
    new.to_compact()
}

/// Headers below a height, for the contextual rules.
pub trait Ancestors {
    fn get(&self, height: u64) -> Option<&Header>;
}

/// Bitcoin Core's `GetNextWorkRequired` for the block at `height` with time
/// `time`.
pub fn next_work_required<A: Ancestors + ?Sized>(
    a: &A,
    height: u64,
    time: u32,
    p: &Params,
) -> Result<u32, HeaderError> {
    let last = height
        .checked_sub(1)
        .and_then(|h| a.get(h))
        .ok_or(HeaderError::MissingAncestor)?;
    let interval = p.interval();
    let limit_bits = p.pow_limit.to_compact();
    if !height.is_multiple_of(interval) {
        if p.allow_min_difficulty {
            if time as i64 > last.time as i64 + 2 * p.spacing {
                return Ok(limit_bits);
            }
            let mut h = height - 1;
            let mut cur = last;
            while h > 0 && !h.is_multiple_of(interval) && cur.bits == limit_bits {
                h -= 1;
                cur = a.get(h).ok_or(HeaderError::MissingAncestor)?;
            }
            return Ok(cur.bits);
        }
        return Ok(last.bits);
    }
    let first = a
        .get(height - interval)
        .ok_or(HeaderError::MissingAncestor)?;
    Ok(calculate_next_work(
        last.time, last.bits, first.time, first.bits, p,
    ))
}

/// Median of the timestamps of the 11 blocks ending at `height` (fewer near
/// genesis), as Bitcoin Core's `GetMedianTimePast`.
pub fn median_time_past<A: Ancestors + ?Sized>(a: &A, height: u64) -> Result<u32, HeaderError> {
    let n = core::cmp::min(MTP_SPAN, height.saturating_add(1));
    let mut t = [0u32; MTP_SPAN as usize];
    for i in 0..n {
        t[i as usize] = a.get(height - i).ok_or(HeaderError::MissingAncestor)?.time;
    }
    let s = &mut t[..n as usize];
    s.sort_unstable();
    Ok(s[s.len() / 2])
}

/// Every check Bitcoin Core makes on a header given its ancestors, except the
/// version floor (`bad-version`), which needs deployment heights and protects
/// nothing a phone relies on.
pub fn check_header<A: Ancestors + ?Sized>(
    a: &A,
    height: u64,
    h: &Header,
    now: u64,
    p: &Params,
) -> Result<(), HeaderError> {
    let prev = height
        .checked_sub(1)
        .and_then(|h| a.get(h))
        .ok_or(HeaderError::MissingAncestor)?;
    if h.prev != prev.hash() {
        return Err(HeaderError::BadLink);
    }
    if h.bits != next_work_required(a, height, h.time, p)? {
        return Err(HeaderError::BadBits);
    }
    check_pow(h, p)?;
    if h.time <= median_time_past(a, height - 1)? {
        return Err(HeaderError::TimeTooOld);
    }
    if p.enforce_bip94
        && height.is_multiple_of(p.interval())
        && (h.time as i64) < prev.time as i64 - MAX_TIMEWARP
    {
        return Err(HeaderError::TimeWarp);
    }
    if h.time as u64 > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(HeaderError::TimeTooNew);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_limit_constants_match_bitcoin_core_hex() {
        assert_eq!(
            Some(Network::Mainnet.params().pow_limit),
            U256::from_be_hex("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        );
        assert_eq!(
            Some(Network::Testnet4.params().pow_limit),
            U256::from_be_hex("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        );
        assert_eq!(
            Some(Network::Signet.params().pow_limit),
            U256::from_be_hex("00000377ae000000000000000000000000000000000000000000000000000000"),
        );
        assert_eq!(
            Some(Network::Regtest.params().pow_limit),
            U256::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        );
    }
}

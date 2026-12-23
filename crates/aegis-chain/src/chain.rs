//! The phone's header chain: anchored at a pinned checkpoint, extended only by
//! headers that pass every header rule, and replaced on a reorg only by a
//! chain with more work.

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::header::{
    check_header, header_work, median_time_past, Ancestors, Header, Network, HEADER_LEN, MTP_SPAN,
};
use crate::source::{Error, Invalid, Source};
use crate::u256::U256;
use crate::{hash_from_display_hex, Hash};

/// Headers asked for in one request: one retarget period, the minimum
/// Electrum servers are recommended to serve.
pub const CHUNK: u32 = 2016;
/// Most headers one sync or backfill adds (about two years of blocks: 8.4 MB
/// stored, twice that on the wire as hex). Adding them to a store of up to 2,016
/// headers takes up to about 43 MB in memory, and more on a longer store.
/// A server cannot make the phone buffer more than this, and headers are
/// checked chunk by chunk as they arrive, so junk is refused at its first chunk.
pub const MAX_NEW_HEADERS: u64 = 105_120;

/// A block the owner trusts: its height and hash. Headers below it are
/// accepted by hash link alone; headers above it must pass every rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub hash: Hash,
}

impl Checkpoint {
    /// From a hash in the usual display (reversed) hex.
    /// `None` for a bad hash, or for height `u64::MAX`, which leaves no room
    /// for a header above it.
    pub fn new(height: u64, display_hex: &str) -> Option<Checkpoint> {
        if height == u64::MAX {
            return None;
        }
        Some(Checkpoint {
            height,
            hash: hash_from_display_hex(display_hex)?,
        })
    }

    /// The newest assumeutxo block in Bitcoin Core's `kernel/chainparams.cpp`
    /// (master, December 2026) for each public network, and the regtest
    /// genesis block. An app may pin a newer block the owner checked.
    pub fn default_for(n: Network) -> Checkpoint {
        match n {
            Network::Mainnet => MAINNET_CP,
            Network::Testnet4 => TESTNET4_CP,
            Network::Signet => SIGNET_CP,
            Network::Regtest => REGTEST_CP,
        }
    }
}

const MAINNET_CP: Checkpoint = Checkpoint {
    height: 965_000,
    hash: [
        0xa9, 0x7d, 0xb9, 0x90, 0x0b, 0xc3, 0xcc, 0x31, 0x3e, 0x07, 0xb4, 0xc9, 0xf5, 0x29, 0x61,
        0xe5, 0x0c, 0x00, 0xe6, 0x77, 0x59, 0x59, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
};
const TESTNET4_CP: Checkpoint = Checkpoint {
    height: 150_000,
    hash: [
        0x34, 0x74, 0x8b, 0x3a, 0xe5, 0x5e, 0x46, 0x70, 0xc3, 0x43, 0x34, 0x8e, 0xd3, 0x17, 0x15,
        0x63, 0x24, 0xeb, 0xc1, 0x8e, 0xea, 0x4d, 0x75, 0x42, 0x73, 0x87, 0xd9, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
};
const SIGNET_CP: Checkpoint = Checkpoint {
    height: 320_000,
    hash: [
        0x95, 0x4b, 0x6c, 0xea, 0x70, 0xe7, 0xa4, 0x5b, 0x00, 0x82, 0xd4, 0xba, 0xb0, 0x85, 0x13,
        0x7b, 0x4d, 0xa1, 0xcf, 0x7d, 0x38, 0x84, 0xda, 0x84, 0xb2, 0x66, 0xae, 0x40, 0x07, 0x00,
        0x00, 0x00,
    ],
};
const REGTEST_CP: Checkpoint = Checkpoint {
    height: 0,
    hash: [
        0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b, 0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb, 0x5b,
        0xbf, 0x28, 0xc3, 0x4f, 0x3a, 0x5e, 0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c, 0xf1, 0x88,
        0x91, 0x0f,
    ],
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderChain {
    network: Network,
    checkpoint: Checkpoint,
    /// Height of `headers[0]`.
    base: u64,
    headers: Vec<Header>,
    hashes: Vec<Hash>,
    /// Verified header at `checkpoint.height`, keeping `tip()` total without `.unwrap()`.
    pin_header: Header,
}

impl Ancestors for HeaderChain {
    fn get(&self, height: u64) -> Option<&Header> {
        self.header_at(height)
    }
}

/// The held chain up to `fork`, then candidate headers.
struct Candidate<'a> {
    chain: &'a HeaderChain,
    fork: u64,
    new: &'a [Header],
}

impl Ancestors for Candidate<'_> {
    fn get(&self, h: u64) -> Option<&Header> {
        if h <= self.fork {
            self.chain.header_at(h)
        } else {
            self.new.get((h - self.fork - 1) as usize)
        }
    }
}

/// Headers `start .. end` (end exclusive), in requests of at most `CHUNK`.
fn fetch_range<S: Source>(src: &mut S, start: u64, end: u64) -> Result<Vec<Header>, Error> {
    let mut out = Vec::new();
    let mut h = start;
    while h < end {
        let want = core::cmp::min(CHUNK as u64, end - h) as u32;
        let got = src.headers(h, want)?;
        // Every request is inside the server's chain and at most 2016
        // (Electrum's own cap), so a short reply is a protocol error: one
        // header per round trip would stretch a sync without bound.
        if got.len() != want as usize {
            return Err(Error::Protocol("header count".to_string()));
        }
        h += got.len() as u64;
        out.extend(got);
    }
    Ok(out)
}

fn sum_work<'a>(hs: impl Iterator<Item = &'a Header>) -> U256 {
    hs.fold(U256::ZERO, |acc, h| {
        acc.checked_add(&header_work(h)).unwrap_or(U256::MAX)
    })
}

impl HeaderChain {
    /// Fetch the checkpoint header and enough headers below it for the median
    /// time past and the first retarget, and check that they hash to the pin.
    pub fn init<S: Source>(src: &mut S, network: Network, cp: Checkpoint) -> Result<Self, Error> {
        let interval = network.params().interval();
        let base = core::cmp::min(
            cp.height - cp.height % interval,
            cp.height.saturating_sub(MTP_SPAN - 1),
        );
        let end = cp
            .height
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("checkpoint height".to_string()))?;
        let headers = fetch_range(src, base, end)?;
        if headers.len() as u64 != end - base {
            return Err(Error::Protocol("header count".to_string()));
        }
        let Some(&pin_header) = headers.last() else {
            return Err(Error::Protocol("header count".to_string()));
        };
        let hashes: Vec<Hash> = headers.iter().map(Header::hash).collect();
        if hashes.last() != Some(&cp.hash)
            || headers
                .iter()
                .skip(1)
                .zip(hashes.iter())
                .any(|(h, prev)| h.prev != *prev)
        {
            return Err(Invalid::CheckpointMismatch.into());
        }
        Ok(HeaderChain {
            network,
            checkpoint: cp,
            base,
            headers,
            hashes,
            pin_header,
        })
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    /// Lowest height held.
    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn tip_height(&self) -> u64 {
        self.base + (self.headers.len() as u64 - 1)
    }

    pub fn tip(&self) -> &Header {
        self.headers.last().unwrap_or(&self.pin_header)
    }

    pub fn tip_hash(&self) -> Hash {
        self.hashes.last().copied().unwrap_or(self.checkpoint.hash)
    }

    pub fn header_at(&self, h: u64) -> Option<&Header> {
        h.checked_sub(self.base)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.headers.get(i))
    }

    pub fn hash_at(&self, h: u64) -> Option<Hash> {
        h.checked_sub(self.base)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.hashes.get(i))
            .copied()
    }

    /// Median time past of the tip.
    pub fn tip_mtp(&self) -> u32 {
        // The store always holds MTP_SPAN headers ending at the checkpoint or
        // above; fall back to 0 (fail-closed for min(phone, mtp)) rather than
        // the server's tip timestamp.
        median_time_past(self, self.tip_height()).unwrap_or(0)
    }

    /// Extend the store down to `height`, accepting headers by hash link to
    /// the lowest one held (needed for proofs of transactions older than the
    /// store). Chunks are fetched top down and each must link before the next
    /// is asked for. Adds at most `MAX_NEW_HEADERS`: further down, it keeps
    /// what it linked and returns `TooManyHeaders`; on any other error the
    /// store is unchanged.
    pub fn backfill<S: Source>(&mut self, src: &mut S, height: u64) -> Result<(), Error> {
        if height >= self.base {
            return Ok(());
        }
        self.backfill_at_most(src, height, MAX_NEW_HEADERS)
    }

    /// `backfill` adding at most `max` headers. When `height` is further down
    /// it keeps what it linked and returns `TooManyHeaders`, so a retry continues.
    pub fn backfill_at_most<S: Source>(
        &mut self,
        src: &mut S,
        height: u64,
        max: u64,
    ) -> Result<(), Error> {
        if height >= self.base {
            return Ok(());
        }
        let target = core::cmp::max(height, self.base.saturating_sub(max));
        // Chunks from the top, each linked to the one above it.
        let mut chunks: Vec<(Vec<Header>, Vec<Hash>)> = Vec::new();
        let mut lowest_prev = self.headers[0].prev;
        let mut top = self.base;
        while top > target {
            let start = core::cmp::max(target, top.saturating_sub(CHUNK as u64));
            let got = fetch_range(src, start, top)?;
            if got.len() as u64 != top - start {
                return Err(Error::Protocol("header count".to_string()));
            }
            let hashes: Vec<Hash> = got.iter().map(Header::hash).collect();
            let linked = got
                .iter()
                .skip(1)
                .zip(hashes.iter())
                .all(|(h, prev)| h.prev == *prev)
                && hashes.last() == Some(&lowest_prev);
            if !linked {
                return Err(Invalid::CheckpointMismatch.into());
            }
            lowest_prev = got[0].prev;
            chunks.push((got, hashes));
            top = start;
        }
        // Sized by the capped target, never by the requested height.
        let mut headers = Vec::with_capacity((self.base - target) as usize + self.headers.len());
        let mut hs = Vec::with_capacity(headers.capacity());
        for (h, x) in chunks.into_iter().rev() {
            headers.extend(h);
            hs.extend(x);
        }
        headers.extend_from_slice(&self.headers);
        hs.extend_from_slice(&self.hashes);
        self.headers = headers;
        self.hashes = hs;
        self.base = target;
        if target > height {
            return Err(Error::TooManyHeaders);
        }
        Ok(())
    }

    /// Take the headers `other` holds below this store, if they link to it
    /// (for a caller that backfilled a copy). `ChainSource::sync` does not
    /// use it: a failed sync keeps nothing.
    pub fn adopt_prefix(&mut self, other: &HeaderChain) {
        if other.network != self.network
            || other.checkpoint != self.checkpoint
            || other.base >= self.base
            || other.hash_at(self.base) != Some(self.hashes[0])
        {
            return;
        }
        let n = (self.base - other.base) as usize;
        let mut headers = other.headers[..n].to_vec();
        let mut hashes = other.hashes[..n].to_vec();
        headers.extend_from_slice(&self.headers);
        hashes.extend_from_slice(&self.hashes);
        self.headers = headers;
        self.hashes = hashes;
        self.base = other.base;
    }

    /// Bring the store to the server's tip. Finds the last header the server
    /// agrees with (never below the checkpoint), checks every new header
    /// against the rules, and adopts the server's branch only if it is a pure
    /// extension or has more work than the headers it replaces.
    /// Returns the server's announced tip header, which may be below the
    /// held tip when the server lags on the same chain.
    pub fn sync<S: Source>(&mut self, src: &mut S, now: u64) -> Result<Header, Error> {
        self.sync_at_most(src, now, MAX_NEW_HEADERS)
    }

    /// `sync` adding at most `max` headers above the last common one.
    pub fn sync_at_most<S: Source>(
        &mut self,
        src: &mut S,
        now: u64,
        max: u64,
    ) -> Result<Header, Error> {
        let (srv_height, srv_tip) = src.tip()?;
        let cp = self.checkpoint.height;
        if srv_height < cp {
            return Err(Invalid::NotMoreWork.into());
        }
        if srv_height - self.tip_height().min(srv_height) > max {
            return Err(Error::TooManyHeaders);
        }
        // The highest height where the server's header equals ours: step
        // down exponentially to a match, then binary-search the gap above it
        // so already-common headers are not counted as new.
        let mut same = |chain: &HeaderChain, h: u64| -> Result<bool, Error> {
            if h <= cp {
                return Ok(true);
            }
            let got = src.headers(h, 1)?;
            if got.len() != 1 {
                return Err(Error::Protocol("header count".to_string()));
            }
            Ok(Some(got[0].hash()) == chain.hash_at(h))
        };
        let start = core::cmp::min(self.tip_height(), srv_height);
        let mut fork = start;
        if !same(self, start)? {
            let mut differs = start;
            let mut step = 1u64;
            let mut probe = start;
            loop {
                probe = probe.saturating_sub(step).max(cp);
                step = step.saturating_mul(2);
                if same(self, probe)? {
                    break;
                }
                differs = probe;
            }
            let mut lo = probe;
            while differs - lo > 1 {
                let mid = lo + (differs - lo) / 2;
                if same(self, mid)? {
                    lo = mid;
                } else {
                    differs = mid;
                }
            }
            fork = lo;
        }
        let end = srv_height
            .checked_add(1)
            .filter(|e| e - (fork + 1) <= max)
            .ok_or(Error::TooManyHeaders)?;
        // Fetch and check chunk by chunk, so junk stops at its first chunk.
        let p = self.network.params();
        let mut new: Vec<Header> = Vec::new();
        let mut h = fork + 1;
        while h < end {
            let want = core::cmp::min(CHUNK as u64, end - h) as u32;
            let got = src.headers(h, want)?;
            if got.len() != want as usize {
                return Err(Error::Protocol("header count".to_string()));
            }
            for hdr in got {
                let cand = Candidate {
                    chain: self,
                    fork,
                    new: &new,
                };
                match check_header(&cand, h, &hdr, now, &p) {
                    Ok(()) => {}
                    Err(crate::header::HeaderError::BadLink) if h == cp + 1 => {
                        return Err(Invalid::ReorgBelowCheckpoint.into())
                    }
                    Err(e) => return Err(Invalid::Header(h, e).into()),
                }
                new.push(hdr);
                h += 1;
            }
        }
        let announced = srv_tip.hash();
        match new.last() {
            Some(last) if last.hash() != announced => return Err(Invalid::TipMismatch.into()),
            None if self.hash_at(srv_height) != Some(announced) => {
                return Err(Invalid::TipMismatch.into())
            }
            _ => {}
        }
        // A server on the held chain but behind it (new is empty) is
        // truthful: nothing changes here, and the caller judges its tip's age.
        if new.is_empty() {
            return Ok(srv_tip);
        }
        if fork < self.tip_height() {
            let old = &self.headers[(fork + 1 - self.base) as usize..];
            if sum_work(new.iter()) <= sum_work(old.iter()) {
                return Err(Invalid::NotMoreWork.into());
            }
        }
        let keep = (fork + 1 - self.base) as usize;
        self.headers.truncate(keep);
        self.hashes.truncate(keep);
        for h in new {
            self.hashes.push(h.hash());
            self.headers.push(h);
        }
        Ok(srv_tip)
    }

    /// Serialize for the phone's storage.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64 + self.headers.len() * HEADER_LEN);
        b.extend_from_slice(b"AEGISHC1");
        b.push(network_byte(self.network));
        b.extend_from_slice(&self.checkpoint.height.to_le_bytes());
        b.extend_from_slice(&self.checkpoint.hash);
        b.extend_from_slice(&self.base.to_le_bytes());
        b.extend_from_slice(&(self.headers.len() as u64).to_le_bytes());
        for h in &self.headers {
            b.extend_from_slice(&h.serialize());
        }
        b
    }

    /// Read stored headers back and re-check them: links and the pin below
    /// the checkpoint, and above it every header rule except the two-hour
    /// future limit, which needs the clock at sync time and was checked then.
    /// `network` and `checkpoint` are the app's own pins; a store anchored
    /// anywhere else is refused.
    pub fn decode(
        b: &[u8],
        network: Network,
        checkpoint: Checkpoint,
    ) -> Result<HeaderChain, Error> {
        let bad = |m: &str| Error::Store(m.to_string());
        let Some((hdr_bytes, body)) = b.split_first_chunk::<65>() else {
            return Err(bad("header"));
        };
        if &hdr_bytes[..8] != b"AEGISHC1" {
            return Err(bad("header"));
        }
        if byte_network(hdr_bytes[8]) != Some(network) {
            return Err(bad("network"));
        }
        let u = |i: usize| u64::from_le_bytes(core::array::from_fn(|j| hdr_bytes[i + j]));
        let cp = Checkpoint {
            height: u(9),
            hash: core::array::from_fn(|j| hdr_bytes[17 + j]),
        };
        if cp != checkpoint {
            return Err(bad("checkpoint"));
        }
        let base = u(49);
        let n = u(57);
        if n == 0 || body.len() as u64 != n.saturating_mul(HEADER_LEN as u64) {
            return Err(bad("length"));
        }
        // The tip and the height above it must both fit.
        if base.checked_add(n).is_none() {
            return Err(bad("height"));
        }
        let headers: Vec<Header> = body
            .chunks(HEADER_LEN)
            .map(|c| Header::parse(c).ok_or_else(|| bad("header")))
            .collect::<Result<_, _>>()?;
        let hashes: Vec<Hash> = headers.iter().map(Header::hash).collect();
        let pin_idx = cp
            .height
            .checked_sub(base)
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| bad("checkpoint"))?;
        let pin_header = *headers.get(pin_idx).ok_or_else(|| bad("checkpoint"))?;
        let chain = HeaderChain {
            network,
            checkpoint: cp,
            base,
            headers,
            hashes,
            pin_header,
        };
        let tip = chain.tip_height();
        let interval = network.params().interval();
        let need = core::cmp::min(
            cp.height - cp.height % interval,
            cp.height.saturating_sub(MTP_SPAN - 1),
        );
        if base > need || cp.height > tip || chain.hash_at(cp.height) != Some(cp.hash) {
            return Err(bad("checkpoint"));
        }
        for h in base + 1..=cp.height {
            let hdr = chain.header_at(h).ok_or_else(|| bad("link"))?;
            let prev = chain.hash_at(h - 1).ok_or_else(|| bad("link"))?;
            if hdr.prev != prev {
                return Err(bad("link"));
            }
        }
        let p = network.params();
        for h in cp.height + 1..=tip {
            let hdr = chain.header_at(h).ok_or_else(|| bad("header rule"))?;
            check_header(&chain, h, hdr, u64::MAX, &p).map_err(|_| bad("header rule"))?;
        }
        Ok(chain)
    }
}

fn network_byte(n: Network) -> u8 {
    match n {
        Network::Mainnet => 0,
        Network::Testnet4 => 1,
        Network::Signet => 2,
        Network::Regtest => 3,
    }
}

fn byte_network(b: u8) -> Option<Network> {
    Some(match b {
        0 => Network::Mainnet,
        1 => Network::Testnet4,
        2 => Network::Signet,
        3 => Network::Regtest,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_checkpoints_match_bitcoin_core_display_hex() {
        assert_eq!(
            Some(Checkpoint::default_for(Network::Mainnet)),
            Checkpoint::new(
                965_000,
                "00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9",
            ),
        );
        assert_eq!(
            Some(Checkpoint::default_for(Network::Testnet4)),
            Checkpoint::new(
                150_000,
                "0000000000d9877342754dea8ec1eb24631517d38e3443c370465ee53a8b7434",
            ),
        );
        assert_eq!(
            Some(Checkpoint::default_for(Network::Signet)),
            Checkpoint::new(
                320_000,
                "0000000740ae66b284da84387dcfa14d7b1385b0bad482005ba4e770ea6c4b95",
            ),
        );
        assert_eq!(
            Some(Checkpoint::default_for(Network::Regtest)),
            Checkpoint::new(
                0,
                "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
            ),
        );
    }
}

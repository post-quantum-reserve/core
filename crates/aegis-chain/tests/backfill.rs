//! Backfill below the store links chunk by chunk, top down, and stops at the
//! first chunk that does not link (review of a5f3225).

mod support;

use aegis_chain::chain::{Checkpoint, HeaderChain};
use aegis_chain::header::{check_pow, Header, Network};
use aegis_chain::source::{Error, HistoryItem, Invalid, MerkleProof, Source};
use aegis_chain::Hash;

/// A regtest chain mined here (about two hashes per header).
fn mined(n: usize) -> Vec<Header> {
    let p = Network::Regtest.params();
    let mut hs = vec![Header {
        version: 1,
        prev: [0; 32],
        merkle_root: aegis_chain::hash_from_display_hex(
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
        )
        .unwrap(),
        time: 1296688602,
        bits: 0x207fffff,
        nonce: 2,
    }];
    for i in 1..n {
        let mut h = Header {
            version: 0x2000_0000,
            prev: hs[i - 1].hash(),
            merkle_root: [i as u8; 32],
            time: 1_700_000_000 + 600 * i as u32,
            bits: 0x207fffff,
            nonce: 0,
        };
        while check_pow(&h, &p).is_err() {
            h.nonce += 1;
        }
        hs.push(h);
    }
    hs
}

struct Mem {
    hs: Vec<Header>,
    calls: usize,
}

impl Source for Mem {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        Ok((self.hs.len() as u64 - 1, *self.hs.last().unwrap()))
    }
    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        self.calls += 1;
        Ok(self
            .hs
            .iter()
            .skip(start as usize)
            .take(count as usize)
            .copied()
            .collect())
    }
    fn history(&mut self, _: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        Ok(vec![])
    }
    fn transaction(&mut self, _: &Hash) -> Result<Vec<u8>, Error> {
        Err(Error::Server("none".into()))
    }
    fn merkle(&mut self, _: &Hash, _: u64) -> Result<MerkleProof, Error> {
        Err(Error::Server("none".into()))
    }
}

#[test]
fn backfill_links_top_down() {
    let hs = mined(4401);
    let cp = Checkpoint {
        height: 4400,
        hash: hs[4400].hash(),
    };
    let mut src = Mem {
        hs: hs.clone(),
        calls: 0,
    };
    let mut c = HeaderChain::init(&mut src, Network::Regtest, cp).unwrap();
    assert_eq!(c.base(), 4320);
    src.calls = 0;
    c.backfill(&mut src, 1).unwrap();
    assert_eq!(c.base(), 1);
    assert_eq!(src.calls, 3);
    assert_eq!(c.hash_at(1), Some(hs[1].hash()));

    // Junk below 4000: refused after the first chunk, store unchanged.
    let mut bad = hs.clone();
    for h in bad.iter_mut().take(4000) {
        h.nonce ^= 0xdead;
    }
    let mut src = Mem { hs: bad, calls: 0 };
    let mut c = HeaderChain::init(&mut src, Network::Regtest, cp).unwrap();
    let before = c.clone();
    src.calls = 0;
    assert_eq!(
        c.backfill(&mut src, 1).unwrap_err(),
        Error::Invalid(Invalid::CheckpointMismatch)
    );
    assert_eq!(src.calls, 1);
    assert_eq!(c, before);
}

#[test]
fn deep_backfill_progresses_across_calls() {
    let hs = mined(4401);
    let cp = Checkpoint {
        height: 4400,
        hash: hs[4400].hash(),
    };
    let mut src = Mem {
        hs: hs.clone(),
        calls: 0,
    };
    let mut c = HeaderChain::init(&mut src, Network::Regtest, cp).unwrap();
    // 1,500 at a time: 4320 → 2820 → 1320 → 1.
    for want in [2820, 1320] {
        assert_eq!(
            c.backfill_at_most(&mut src, 1, 1500).unwrap_err(),
            Error::TooManyHeaders
        );
        assert_eq!(c.base(), want);
    }
    c.backfill_at_most(&mut src, 1, 1500).unwrap();
    assert_eq!(c.base(), 1);
    assert_eq!(c.hash_at(1), Some(hs[1].hash()));
    // adopt_prefix takes a deeper copy's headers, and nothing that does not link.
    let mut fresh = HeaderChain::init(
        &mut Mem {
            hs: hs.clone(),
            calls: 0,
        },
        Network::Regtest,
        cp,
    )
    .unwrap();
    let mut other = fresh.clone();
    other
        .backfill(
            &mut Mem {
                hs: hs.clone(),
                calls: 0,
            },
            100,
        )
        .unwrap();
    fresh.adopt_prefix(&other);
    assert_eq!(fresh.base(), 100);
    let mut unrelated = HeaderChain::init(
        &mut Mem {
            hs: mined(10),
            calls: 0,
        },
        Network::Regtest,
        Checkpoint {
            height: 0,
            hash: hs[0].hash(),
        },
    )
    .unwrap();
    let before = unrelated.clone();
    unrelated.adopt_prefix(&other);
    assert_eq!(unrelated, before);
}

#[test]
fn capped_backfill_reserves_only_what_it_adds() {
    let hs = mined(4401);
    let cp = Checkpoint {
        height: 4400,
        hash: hs[4400].hash(),
    };
    let mut src = Mem { hs, calls: 0 };
    let mut c = HeaderChain::init(&mut src, Network::Regtest, cp).unwrap();
    assert_eq!(
        c.backfill_at_most(&mut src, 1, 100).unwrap_err(),
        Error::TooManyHeaders
    );
    assert_eq!(c.base(), 4220);
    // Held: 4220 ..= 4400 (capacity itself is not observable; this pins what is stored).
    assert_eq!(c.encode().len(), 65 + 181 * 80);
}

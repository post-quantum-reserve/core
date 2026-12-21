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

/// A server that claims an old height for a payment to external/0, with a
/// proof that does not check.
struct Liar {
    m: Mem,
    e0: Vec<u8>,
    tx: Vec<u8>,
    txid: Hash,
    err: Option<Error>,
}

impl Source for Liar {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        self.m.tip()
    }
    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        self.m.headers(start, count)
    }
    fn history(&mut self, s: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        Ok(if s == self.e0.as_slice() {
            vec![HistoryItem {
                txid: self.txid,
                height: 3000,
            }]
        } else {
            vec![]
        })
    }
    fn transaction(&mut self, _: &Hash) -> Result<Vec<u8>, Error> {
        Ok(self.tx.clone())
    }
    fn merkle(&mut self, _: &Hash, _: u64) -> Result<MerkleProof, Error> {
        match self.err.clone() {
            Some(e) => Err(e),
            None => Ok(MerkleProof {
                pos: 0,
                branch: vec![[7; 32]],
            }),
        }
    }
}

#[test]
fn a_caught_lie_does_not_grow_the_store() {
    use aegis_chain::wallet::{ChainSource, Config};
    use aegis_check::bip32::{Enrollment, Xpub};
    use aegis_check::rules::{Chain, ScriptKind};
    const H: u32 = 0x8000_0000;
    let f = support::data("regtest_server.json");
    let e = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(f["xpub"].as_str().unwrap()).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    };
    let e0 = e.derive(Chain::External, 0).unwrap().script;
    let mut tx = support::hex("02000000");
    tx.push(1);
    tx.extend([9u8; 32]);
    tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
    tx.extend(5000u64.to_le_bytes());
    tx.push(e0.len() as u8);
    tx.extend(&e0);
    tx.extend([0, 0, 0, 0]);
    let txid = aegis_check::tx::parse_tx(&tx, false).unwrap().txid();
    let hs = mined(4401);
    let cp = Checkpoint {
        height: 4400,
        hash: hs[4400].hash(),
    };
    let liar = |err| Liar {
        m: Mem {
            hs: hs.clone(),
            calls: 0,
        },
        e0: e0.clone(),
        tx: tx.clone(),
        txid,
        err,
    };
    let now = hs[4400].time as u64;
    let mut cs = ChainSource::init(
        &mut liar(None),
        e.clone(),
        Network::Regtest,
        cp,
        Config::default_for(Network::Regtest),
    )
    .unwrap();
    assert_eq!(cs.chain().base(), 4320);
    // The false proof is caught after the backfill to 3000: nothing is kept.
    assert_eq!(
        cs.sync(&mut liar(None), now).unwrap_err(),
        Error::Invalid(Invalid::BadMerkleProof(txid))
    );
    assert_eq!(cs.chain().base(), 4320);
    // Nor when the connection breaks at the same point (DeepSeek review of
    // 6e34df0): the height was never proven, so a server could otherwise
    // grow the store towards genesis one failed sync at a time.
    assert!(matches!(
        cs.sync(&mut liar(Some(Error::Transport("reset".into()))), now),
        Err(Error::Transport(_))
    ));
    assert_eq!(cs.chain().base(), 4320);
    // The owner's own backfill to a birth height keeps its progress.
    cs.backfill(&mut liar(None), 3000).unwrap();
    assert_eq!(cs.chain().base(), 3000);
}

/// Serves at most one header per request.
struct Drip(Mem);

impl Source for Drip {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        self.0.tip()
    }
    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        self.0.headers(start, count.min(1))
    }
    fn history(&mut self, s: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        self.0.history(s)
    }
    fn transaction(&mut self, t: &Hash) -> Result<Vec<u8>, Error> {
        self.0.transaction(t)
    }
    fn merkle(&mut self, t: &Hash, h: u64) -> Result<MerkleProof, Error> {
        self.0.merkle(t, h)
    }
}

#[test]
fn short_header_replies_are_refused() {
    // Muse review of 00685c0: one header per round trip is a protocol error,
    // so a sync or backfill costs at most one request per 2016 headers.
    let hs = mined(4401);
    let cp = Checkpoint {
        height: 4400,
        hash: hs[4400].hash(),
    };
    let mem = |hs: &[Header]| Mem {
        hs: hs.to_vec(),
        calls: 0,
    };
    let mut d = Drip(mem(&hs));
    assert!(matches!(
        HeaderChain::init(&mut d, Network::Regtest, cp),
        Err(Error::Protocol(_))
    ));
    assert_eq!(d.0.calls, 1);
    let mut c = HeaderChain::init(&mut mem(&hs), Network::Regtest, cp).unwrap();
    let held = c.clone();
    let mut d = Drip(mem(&hs));
    assert!(matches!(c.backfill(&mut d, 1), Err(Error::Protocol(_))));
    assert_eq!(d.0.calls, 1);
    assert_eq!(c, held);
}

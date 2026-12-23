//! A hostile server cannot make the phone hold much more memory than the
//! limits say (issue #392, lesson L-261222-xsbe). Each limit here counts
//! bytes a server sends, while the memory they take once parsed can be many
//! times that, so these tests measure memory and not the limit's own count.
//!
//! The bounds are worked by hand in the comments from the sizes of the values
//! held, not from what the code was seen to use.

work_harness::count_allocations!();

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::rc::Rc;

use aegis_chain::chain::MAX_NEW_HEADERS;
use aegis_chain::electrum::{Electrum, HISTORY_REPLY, SMALL_REPLY};
use aegis_chain::header::{check_pow, Header};
use aegis_chain::merkle::merkle_root;
use aegis_chain::source::{Error, HistoryItem, Invalid, MerkleProof, Source};
use aegis_chain::tcp::LineTransport;
use aegis_chain::wallet::{ChainSource, Config, MAX_TX_BYTES};
use aegis_chain::{from_hex, Checkpoint, Hash, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{Chain, OutPoint, PerChain, ScriptKind, TxOut};
use aegis_check::tx::{Tx, TxIn};
use work_harness::peak_memory;

const KIB: u64 = 1024;

// ------------------------------------------------------------------ replies

/// A server that answers `server.version`, then sends `prefix`, `unit` over
/// and over up to `size` bytes in all, and `suffix`. The reply id is 1. It is
/// generated as it is read, so the server's side takes no memory.
struct Flood {
    head: Vec<u8>,
    unit: &'static [u8],
    size: u64,
    suffix: &'static [u8],
    at: u64,
    read: Rc<Cell<u64>>,
}

const VERSION: &[u8] = b"{\"id\":0,\"result\":[\"x\",\"1.4\"]}\n";

impl Read for Flood {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let body = self.size - self.size % self.unit.len() as u64;
        let mut n = 0;
        for b in buf.iter_mut() {
            let i = self.at;
            *b = if let Some(x) = self.head.get(i as usize) {
                *x
            } else if i - (self.head.len() as u64) < body {
                self.unit[((i - self.head.len() as u64) % self.unit.len() as u64) as usize]
            } else if let Some(x) = self
                .suffix
                .get((i - self.head.len() as u64 - body) as usize)
            {
                *x
            } else {
                break;
            };
            self.at += 1;
            n += 1;
        }
        self.read.set(self.at);
        Ok(n)
    }
}

impl Write for Flood {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type Call = fn(&mut Electrum<LineTransport<Flood>>) -> Result<(), Error>;

/// Every request, and the longest reply line it accepts.
const CALLS: [(&str, u64, Call); 5] = [
    ("tip", SMALL_REPLY as u64, |e| e.tip().map(drop)),
    ("headers", 2016 * 170 + 1024, |e| {
        e.headers(1, 2016).map(drop)
    }),
    ("history", HISTORY_REPLY as u64, |e| {
        e.history(&[0x51]).map(drop)
    }),
    ("transaction", 2 * MAX_TX_BYTES as u64 + 256, |e| {
        e.transaction(&[1; 32]).map(drop)
    }),
    ("merkle", SMALL_REPLY as u64, |e| {
        e.merkle(&[1; 32], 5).map(drop)
    }),
];

/// Longest notification skipped, and how many: README.md, "What is checked".
const NOTE: u64 = 4096;

/// Peak memory and bytes read for one call against a flood.
fn flood(
    call: Call,
    prefix: &str,
    unit: &'static str,
    size: u64,
    suffix: &'static str,
) -> (u64, u64, Error) {
    let read = Rc::new(Cell::new(0));
    let f = Flood {
        head: [VERSION, prefix.as_bytes()].concat(),
        unit: unit.as_bytes(),
        size,
        suffix: suffix.as_bytes(),
        at: 0,
        read: read.clone(),
    };
    let mut e = Electrum::connect(LineTransport::new(f)).unwrap();
    let (peak, r) = peak_memory(|| call(&mut e));
    (peak, read.get(), r.unwrap_err())
}

#[test]
fn an_endless_reply_is_dropped_at_the_limit_of_its_own_request() {
    for (name, max, call) in CALLS {
        // No newline for a gigabyte.
        for (prefix, unit) in [("", "x"), ("{\"id\":1,\"result\":\"", "0"), ("", "[")] {
            let (peak, read, e) = flood(call, prefix, unit, 1 << 30, "");
            assert_eq!(e, Error::TooMuchData, "{name}");
            // Reads stop within one 8 KiB read buffer of the limit.
            let line = max.max(NOTE);
            assert!(read <= line + 16 * KIB, "{name}: read {read}");
            // The line buffer doubles as it grows, and holds the old copy
            // while it does: at most 2 + 1 times the line.
            assert!(peak <= 3 * line + 16 * KIB, "{name}: {peak}");
        }
    }
}

#[test]
fn a_dense_reply_cannot_take_many_times_its_size_once_parsed() {
    // Up to the longest line the request accepts, so only the number of JSON
    // values can refuse it. An empty-keyed object is 7 bytes on the wire and
    // over 600 as a map node.
    for (name, max, call) in CALLS {
        for (prefix, unit, suffix) in [
            ("{\"id\":1,\"result\":[", "{\"\":0},", "0]}\n"),
            ("{\"id\":1,\"result\":[", "0,", "0]}\n"),
            ("{\"id\":1,\"result\":[", "[],", "0]}\n"),
            ("{\"id\":1,\"result\":[", "\"\",", "0]}\n"),
            ("{\"id\":1,\"result\":{\"a\":0", ",\"a\":0", "}}\n"),
            ("{\"id\":1,\"error\":[", "{\"\":0},", "0]}\n"),
            ("{\"method\":\"\",\"params\":[", "{\"\":0},", "0]}\n"),
            // Quotes and escapes that try to pass values off as text.
            ("{\"id\":1,\"result\":[\"\\\\\",", "{\"\\\"\":0},", "0]}\n"),
        ] {
            let size = max - (prefix.len() + suffix.len()) as u64;
            let (peak, _, e) = flood(call, prefix, unit, size, suffix);
            assert_eq!(e, Error::TooMuchData, "{name} {prefix}{unit}");
            // Refused before it is parsed: the line buffer alone.
            assert!(
                peak <= 3 * max.max(NOTE) + 16 * KIB,
                "{name} {unit}: {peak}"
            );
        }
        // Nested without end, but short enough to be parsed: an error, not a
        // stack overflow.
        let (peak, _, e) = flood(call, "{\"id\":1,\"result\":", "[", 400, "\n");
        assert_eq!(e, Error::Protocol("JSON".into()), "{name}");
        assert!(peak <= 64 * KIB, "{name}: {peak}");
    }
}

#[test]
fn the_densest_reply_that_is_parsed_stays_small() {
    // Objects inside each other are the densest: each value is a map node of
    // 632 bytes. Side by side, an object and what it holds share one, plus 32
    // bytes in a list that doubles as it grows. So at most 670 bytes a value,
    // plus the line buffer.
    let nested: &'static str = format!("{}0{},", "{\"\":".repeat(100), "}".repeat(100)).leak();
    for (name, max, call) in CALLS {
        // One value for every 16 bytes of a history, one a header, and 512.
        let values = match name {
            "history" => max / 16,
            "headers" => 2016 + 512,
            _ => 512,
        };
        // Units of 2 and of 101 values, and room for the reply's own.
        for (unit, each) in [("{\"\":0},", 2), (nested, 101)] {
            let size = (values - 8) / each * unit.len() as u64;
            let (peak, _, e) = flood(call, "{\"id\":1,\"result\":[", unit, size, "0]}\n");
            assert!(matches!(e, Error::Protocol(_)), "{name}: {e:?}");
            assert!(peak <= values * 670 + 3 * size + 16 * KIB, "{name}: {peak}");
            assert!(
                peak >= values * 200,
                "{name}: {peak}, so the parser did run"
            );
        }
        // The limit to the value: `{`, the comma after the id and `[` begin
        // three, the line itself is one, and each `0,` begins one more.
        let zeros = |n: u64| flood(call, "{\"id\":1,\"result\":[", "0,", 2 * n, "0]}\n").2;
        assert!(matches!(zeros(values - 4), Error::Protocol(_)), "{name}");
        assert_eq!(zeros(values - 3), Error::TooMuchData, "{name}");
    }
}

/// `server.version`, the only request `CALLS` cannot make: it opens a session.
#[test]
fn the_first_reply_has_the_small_limit_too() {
    let open = |pad: usize| {
        let line = |n| format!("{{\"id\":0,\"result\":[\"{}\",\"1.4\"]}}\n", "x".repeat(n));
        // The newline is not part of the line.
        let head = line(pad - (line(0).len() - 1)).into_bytes();
        let read = Rc::new(Cell::new(0));
        let f = Flood {
            head,
            unit: b"x",
            size: 0,
            suffix: b"",
            at: 0,
            read,
        };
        Electrum::connect(LineTransport::new(f)).map(drop)
    };
    assert_eq!(open(SMALL_REPLY), Ok(()));
    assert_eq!(open(SMALL_REPLY + 1), Err(Error::TooMuchData));
}

#[test]
fn notifications_without_end_are_dropped() {
    for (name, _, call) in CALLS {
        let (peak, read, e) = flood(
            call,
            "",
            "{\"method\":\"x\",\"params\":[{}]}\n",
            1 << 30,
            "",
        );
        assert_eq!(
            e,
            Error::Protocol("too many notifications".into()),
            "{name}"
        );
        assert!(
            read <= 100 * 64 + 16 * KIB && peak <= 16 * KIB,
            "{name}: {read} {peak}"
        );
    }
    // One header's reply is shorter than the longest notification, which is
    // skipped all the same.
    let pad = "x".repeat(4096 - 30);
    let note = format!("{{\"method\":\"{pad}\",\"params\":[]}}\n");
    let (_, _, e) = flood(|e| e.headers(1, 1).map(drop), "", note.leak(), 1 << 30, "");
    assert_eq!(e, Error::Protocol("too many notifications".into()));
}

// ------------------------------------------------------------- a whole sync

/// The BIP 84 example wallet, account 0.
fn enrollment() -> Enrollment {
    const H: u32 = 0x8000_0000;
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    }
}

fn receive(i: u32) -> Vec<u8> {
    enrollment().derive(Chain::External, i).unwrap().script
}

const GENESIS: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000";
const NOW: u64 = 1_700_000_000;

/// A server that answers from memory. Every script but receive address 0 has
/// the history `others`. It hands out copies, which the sync then holds.
struct Lists {
    headers: Vec<Header>,
    first: Vec<HistoryItem>,
    others: Vec<HistoryItem>,
    txs: BTreeMap<Hash, Vec<u8>>,
    script: Vec<u8>,
}

impl Source for Lists {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        Ok((self.headers.len() as u64 - 1, *self.headers.last().unwrap()))
    }
    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        Ok(self.headers[start as usize..][..count as usize].to_vec())
    }
    fn history(&mut self, script: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        Ok(if script == self.script {
            &self.first
        } else {
            &self.others
        }
        .clone())
    }
    fn transaction(&mut self, txid: &Hash) -> Result<Vec<u8>, Error> {
        Ok(self.txs[txid].clone())
    }
    fn merkle(&mut self, _: &Hash, _: u64) -> Result<MerkleProof, Error> {
        // Only ever one transaction in the block.
        Ok(MerkleProof {
            pos: 0,
            branch: vec![],
        })
    }
}

/// `txs` listed for receive address 0 as unconfirmed; the last one confirmed
/// in block 1 if `mined`.
fn lists(txs: &[Tx], mined: bool) -> Lists {
    let genesis = Header::parse(&from_hex(GENESIS).unwrap()).unwrap();
    let ids: Vec<Hash> = txs.iter().map(Tx::txid).collect();
    let mut h = Header {
        version: 0x2000_0000,
        prev: genesis.hash(),
        merkle_root: ids
            .last()
            .map_or([0; 32], |t| merkle_root(t, 0, &[]).unwrap()),
        time: NOW as u32 - 600,
        bits: genesis.bits,
        nonce: 0,
    };
    while check_pow(&h, &Network::Regtest.params()).is_err() {
        h.nonce += 1;
    }
    let mut first: Vec<HistoryItem> = ids
        .iter()
        .map(|t| HistoryItem {
            txid: *t,
            height: 0,
        })
        .collect();
    if let (Some(l), true) = (first.last_mut(), mined) {
        l.height = 1;
    }
    Lists {
        headers: vec![genesis, h],
        first,
        others: vec![],
        txs: ids.into_iter().zip(txs.iter().map(Tx::serialize)).collect(),
        script: receive(0),
    }
}

/// How the bytes of a made-up transaction are spent.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// One long unspendable script: memory is the bytes themselves.
    Plain,
    /// 9-byte outputs with no script, each a 32-byte value.
    EmptyOutputs,
    /// 12-byte outputs, each with a script of its own.
    TinyScripts,
    /// 31-byte outputs with a script as long as the owner's, each different.
    OtherAddresses,
    /// 1-byte witness items, each a 24-byte value.
    EmptyWitness,
    /// 41-byte inputs with no signature.
    BareInputs,
}

const SHAPES: [Shape; 6] = [
    Shape::Plain,
    Shape::EmptyOutputs,
    Shape::TinyScripts,
    Shape::OtherAddresses,
    Shape::EmptyWitness,
    Shape::BareInputs,
];

/// About `size` bytes (never more) of one shape, paying receive address 0 if
/// `pays`. `n` makes it unique.
fn made(n: u32, shape: Shape, size: usize, pays: bool) -> Tx {
    let input = |vout| TxIn {
        prevout: OutPoint {
            txid: [9; 32],
            vout,
        },
        script_sig: vec![],
        sequence: 0xffff_ffff,
        witness: vec![],
    };
    let out = |script: Vec<u8>| TxOut { value: 546, script };
    let mut t = Tx {
        version: 2,
        inputs: vec![input(n)],
        outputs: vec![out(if pays { receive(0) } else { vec![0x51; 22] })],
        locktime: 0,
    };
    let room = size - 120;
    let id = |i: usize| (n as usize * 100_000 + i).to_le_bytes();
    match shape {
        Shape::Plain => t.outputs.push(out(vec![0x6a; room])),
        Shape::EmptyOutputs => t.outputs.extend((0..room / 9).map(|_| out(vec![]))),
        Shape::TinyScripts => t
            .outputs
            .extend((0..room / 12).map(|i| out(id(i)[..3].to_vec()))),
        Shape::OtherAddresses => t.outputs.extend((0..room / 31).map(|i| {
            let mut s = vec![0x51; 22];
            s[..8].copy_from_slice(&id(i));
            out(s)
        })),
        Shape::EmptyWitness => t.inputs[0].witness = vec![vec![]; room],
        Shape::BareInputs => t
            .inputs
            .extend((0..room / 41).map(|i| input(1_000_000_000 + i as u32))),
    }
    assert!(t.serialize().len() <= size);
    t
}

/// Sync twice, the second time with the first snapshot held, as the app does.
/// The most memory either took, and whether the last one was refused.
fn sync_peak(cfg: Config, src: &mut Lists) -> (u64, Result<(), Error>) {
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut cs = ChainSource::init(src, enrollment(), Network::Regtest, cp, cfg).unwrap();
    let (peak, r) = peak_memory(|| {
        cs.sync(src, NOW)?;
        cs.sync(src, NOW + 1).map(drop)
    });
    (peak, r)
}

/// Small enough to run quickly, with room for several transactions.
const LIMIT: usize = 512 * 1024;

fn config() -> Config {
    Config {
        window: PerChain {
            external: 5,
            internal: 5,
        },
        max_sync_bytes: LIMIT,
        max_kept_bytes: LIMIT,
        max_examined_bytes: 12 * LIMIT,
        ..Config::default_for(Network::Regtest)
    }
}

/// Everything a sync holds that does not depend on the limits.
const FIXED: u64 = 256 * KIB;

/// Transactions that count for `LIMIT` bytes take at most this many bytes in
/// memory, whatever their shape: README.md, "What is checked".
const PER_BYTE: u64 = 6;

#[test]
fn every_limit_of_a_sync_bounds_its_memory() {
    // Named one by one, so a new limit does not compile until it is given a
    // case below.
    let Config {
        window: _,             // `most_scripts_and_history`
        max_history: _,        // `most_scripts_and_history`
        max_tip_age: _,        // refuses a sync; nothing is held for it
        max_sync_bytes: _,     // downloads that are not kept
        max_kept_bytes: _,     // downloads that are kept
        max_examined_bytes: _, // the same transactions in every history
    } = config();
    let each = LIMIT / 8;
    for shape in SHAPES {
        for pays in [true, false] {
            // Twice as much as the limit allows, an eighth at a time.
            let txs: Vec<Tx> = (0..16).map(|n| made(n, shape, each, pays)).collect();
            for count in [1, 2, 4, 6, 7, 8, 9, 16] {
                let mut l = lists(&txs[..count], false);
                // Unkept ones are listed again for every other script.
                l.others = l.first.clone();
                let (peak, r) = sync_peak(config(), &mut l);
                // The held snapshot and the new one, or the kept and the
                // downloaded, plus the transaction in hand. That one is not
                // counted yet: a witness item can be 1 byte on the wire and 24
                // in a list that doubles as it grows, holding the old copy.
                let in_hand = if shape == Shape::EmptyWitness {
                    72
                } else {
                    2 * PER_BYTE
                };
                let most = 2 * PER_BYTE * LIMIT as u64 + in_hand * each as u64 + FIXED;
                assert!(peak <= most, "{shape:?} {pays} {count}: {peak} > {most}");
                if count == 16 {
                    assert_eq!(r, Err(Error::TooMuchData), "{shape:?} {pays}");
                }
                if shape == Shape::Plain && count < 8 {
                    assert_eq!(r, Ok(()), "{pays} {count}");
                }
            }
        }
    }
}

#[test]
fn most_scripts_and_history() {
    let f = made(0, Shape::Plain, 400, true);
    let mut l = lists(&[f], true);
    let cfg = Config {
        window: PerChain {
            external: 200,
            internal: 200,
        },
        ..config()
    };
    // Every one of the 401 scripts lists the kept transaction 500 times.
    l.others = vec![l.first[0].clone(); cfg.max_history];
    let (peak, r) = sync_peak(cfg, &mut l);
    assert_eq!(r, Ok(()));
    assert!(peak <= FIXED, "{peak}");
    l.others.push(l.first[0].clone());
    assert_eq!(sync_peak(cfg, &mut l).1, Err(Error::HistoryTooLong));
}

/// The old snapshot, the same transactions kept again and as much downloaded:
/// three times the limit at once, for every shape and for many small ones.
#[test]
fn kept_and_downloaded_transactions_together_stay_bounded() {
    let cfg = Config {
        max_history: 20_000,
        ..config()
    };
    let cp = Checkpoint::default_for(Network::Regtest);
    // As many as the limit takes, by trying: `n` from `from`, `size` each.
    let most = |shape, size, from: u32, pays| {
        let all: Vec<Tx> = (0..(LIMIT / size) as u32)
            .map(|n| made(from + n, shape, size, pays))
            .collect();
        let fits = |n: usize| {
            let mut l = lists(&all[..n], false);
            let mut cs =
                ChainSource::init(&mut l, enrollment(), Network::Regtest, cp, cfg).unwrap();
            cs.sync(&mut l, NOW).is_ok()
        };
        let (mut lo, mut hi) = (0, all.len() + 1);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if fits(mid) {
                lo = mid
            } else {
                hi = mid
            }
        }
        assert!(lo > 0, "{shape:?} {size}");
        lists(&all[..lo], false)
    };
    let small = SHAPES.iter().map(|s| (*s, LIMIT / 32));
    for (shape, size) in small.chain([(Shape::BareInputs, 125)]) {
        let mut l = most(shape, size, 0, true);
        let junk = most(shape, size, 10_000, false);
        let mut cs = ChainSource::init(&mut l, enrollment(), Network::Regtest, cp, cfg).unwrap();
        let (peak, r) = peak_memory(|| {
            cs.sync(&mut l, NOW)?;
            l.txs.extend(junk.txs);
            l.first.extend(junk.first);
            cs.sync(&mut l, NOW + 1).map(drop)
        });
        assert_eq!(r, Ok(()), "{shape:?} {size}");
        let bound = 3 * PER_BYTE * LIMIT as u64 + FIXED;
        assert!(peak <= bound, "{shape:?} {size}: {peak} > {bound}");
    }
}

#[test]
fn a_transaction_past_the_download_limit_is_not_parsed() {
    // Not a transaction, so only one that reaches the parser says so.
    let mut l = lists(&[made(0, Shape::Plain, 400, true)], false);
    let id = l.first[0].txid;
    l.txs.insert(id, vec![0xff; 400]);
    let mut run = |max_sync_bytes| {
        sync_peak(
            Config {
                max_sync_bytes,
                ..config()
            },
            &mut l,
        )
        .1
    };
    assert_eq!(run(400), Err(Invalid::BadTransaction(id).into()));
    assert_eq!(run(399), Err(Error::TooMuchData));
}

/// The limits count the bytes of an ordinary transaction, as they always did.
#[test]
fn ordinary_transactions_count_for_their_size() {
    // One signed P2WPKH input and two P2WPKH outputs, one signed P2TR input
    // and one P2TR output, a payment to 200 addresses, 100 inputs swept into
    // one, a P2WSH 2-of-3 multisig spend, and a CPFP child of a 13-byte anchor.
    let tx = |witness: &[usize], n_in: u32, scripts: &[usize]| Tx {
        version: 2,
        inputs: (0..n_in)
            .map(|vout| TxIn {
                prevout: OutPoint {
                    txid: [9; 32],
                    vout,
                },
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: witness.iter().map(|n| vec![0x30; *n]).collect(),
            })
            .collect(),
        outputs: std::iter::once(receive(0))
            .chain(scripts.iter().map(|n| vec![0x51; *n]))
            .map(|script| TxOut {
                value: 1000,
                script,
            })
            .collect(),
        locktime: 0,
    };
    for t in [
        tx(&[71, 33], 1, &[22]),
        tx(&[64], 1, &[34]),
        tx(&[71, 33], 1, &[22; 199]),
        tx(&[71, 33], 100, &[]),
        tx(&[0, 71, 71, 105], 1, &[34]),
        tx(&[71, 33], 1, &[4]),
    ] {
        let size = t.serialize().len();
        let mut l = lists(&[t], true);
        let mut run = |sync, kept| {
            sync_peak(
                Config {
                    max_sync_bytes: sync,
                    max_kept_bytes: kept,
                    ..config()
                },
                &mut l,
            )
            .1
        };
        assert_eq!(run(size, size), Ok(()));
        assert_eq!(run(size - 1, size), Err(Error::TooMuchData));
        assert_eq!(run(size, size - 1), Err(Error::TooMuchData));
    }
}

/// Dense transactions counted by hand against each limit, on 64 bits:
/// a transaction is 160 bytes and 64 in lists by txid, an input 88 and 16 for
/// the allocator, an output 32 and 16 and 32 in a list by script, a witness
/// item 24 and 16, and the raw bytes are held twice.
#[test]
#[cfg(target_pointer_width = "64")]
fn dense_transactions_count_for_a_sixth_of_their_memory() {
    let cp = Checkpoint::default_for(Network::Regtest);
    for (shape, inputs, outputs, items) in [
        (Shape::EmptyOutputs, 1, 1 + 542, 0),
        (Shape::EmptyWitness, 1, 1, 4880),
    ] {
        let t = made(0, shape, 5000, true);
        assert_eq!((t.inputs.len(), t.outputs.len()), (inputs, outputs));
        assert_eq!(t.inputs[0].witness.len(), items);
        let size = t.serialize().len();
        let n = (2 * size + 224 + inputs * 104 + outputs * 80 + items * 40) / 6;
        assert!(n > size, "{shape:?} is dense");
        let mut l = lists(&[t], true);
        let mut run = |max_sync_bytes, max_kept_bytes, max_examined_bytes| {
            let cfg = Config {
                max_sync_bytes,
                max_kept_bytes,
                max_examined_bytes,
                ..config()
            };
            let mut cs =
                ChainSource::init(&mut l, enrollment(), Network::Regtest, cp, cfg).unwrap();
            cs.sync(&mut l, NOW).map(drop).map(|_| cs.encode())
        };
        let store = run(n, n, n).unwrap();
        assert_eq!(run(n - 1, n, n), Err(Error::TooMuchData), "{shape:?}");
        assert_eq!(run(n, n - 1, n), Err(Error::TooMuchData), "{shape:?}");
        assert_eq!(run(n, n, n - 1), Err(Error::TooMuchData), "{shape:?}");
        // The stored state is held to the same limit.
        let read = |max_kept_bytes| {
            let cfg = Config {
                max_kept_bytes,
                ..config()
            };
            ChainSource::decode(&store, Network::Regtest, cp, enrollment(), cfg).map(drop)
        };
        assert_eq!(read(n), Ok(()), "{shape:?}");
        assert_eq!(
            read(n - 1),
            Err(Error::Store("kept bytes".into())),
            "{shape:?}"
        );
    }
}

/// While they are added, new headers are held twice at 80 bytes each, the
/// second time with a 32-byte hash. Each list has room for 2^17 of them, and
/// the longer one's old copy is half of that.
#[test]
fn as_many_new_headers_as_one_sync_accepts() {
    let pow = Network::Regtest.params();
    let sync = |n: u64| {
        let mut l = lists(&[], false);
        l.headers.truncate(1);
        for i in 0..n {
            let mut h = Header {
                prev: l.headers[i as usize].hash(),
                time: (NOW - 600 * (n - i)) as u32,
                ..l.headers[0]
            };
            while check_pow(&h, &pow).is_err() {
                h.nonce += 1;
            }
            l.headers.push(h);
        }
        sync_peak(config(), &mut l)
    };
    let (peak, r) = sync(MAX_NEW_HEADERS);
    assert_eq!(r, Ok(()));
    assert!(peak <= (1 << 17) * (80 + 80 + 40 + 32) + FIXED, "{peak}");
    let (peak, r) = sync(MAX_NEW_HEADERS + 1);
    assert_eq!(r, Err(Error::TooManyHeaders));
    assert!(peak <= FIXED, "{peak}: refused before they are asked for");
}

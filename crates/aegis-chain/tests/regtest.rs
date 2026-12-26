//! Sync against a fake Electrum server serving an independently generated
//! regtest chain (tests/data/gen_regtest.py), and against tampered versions of it.

mod support;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;

use aegis_chain::electrum::{script_hash, Electrum};
use aegis_chain::header::{Header, HeaderError};
use aegis_chain::source::{Error, Invalid};
use aegis_chain::wallet::{ChainSource, Config, Snapshot, DAY, HOUR};
use aegis_chain::{hash_to_display_hex, Checkpoint, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{Chain, OutPoint, PerChain, ScriptKind, TxOut};
use aegis_check::tx::{Tx, TxIn};
use serde_json::{json, Value};
use support::{data, hex, FakeServer};

const H: u32 = 0x8000_0000;

fn fixture() -> Value {
    data("regtest_server.json")
}

fn enrollment(f: &Value) -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(f["xpub"].as_str().unwrap()).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    }
}

fn config(f: &Value) -> Config {
    let w = f["window"].as_u64().unwrap() as u32;
    Config {
        window: PerChain {
            external: w,
            internal: w,
        },
        ..Config::default_for(Network::Regtest)
    }
}

fn now(f: &Value, s: &str) -> u64 {
    f[format!("now_{}", s.to_lowercase())].as_u64().unwrap()
}

fn server(f: &Value, name: &str) -> Electrum<FakeServer> {
    Electrum::connect(FakeServer::new(&f["servers"][name])).unwrap()
}

fn start(f: &Value) -> ChainSource {
    let mut e = server(f, "A");
    ChainSource::init(
        &mut e,
        enrollment(f),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        config(f),
    )
    .unwrap()
}

/// Compare a snapshot with the Python model's expectation.
fn assert_matches(s: &Snapshot, want: &Value) {
    assert_eq!(s.tip_height, want["tip"].as_u64().unwrap());
    assert_eq!(
        hash_to_display_hex(&s.tip_hash),
        want["tip_hash"].as_str().unwrap()
    );
    assert_eq!(s.mtp, want["mtp"].as_u64().unwrap());
    let hu = |k: &str| want["highest_used"][k].as_u64().map(|x| x as u32);
    assert_eq!(s.highest_used.external, hu("external"));
    assert_eq!(s.highest_used.internal, hu("internal"));
    let used: Vec<Value> = s
        .used
        .iter()
        .map(|u| {
            json!([
                if u.chain == Chain::External { 0 } else { 1 },
                u.index,
                u.confirmed
            ])
        })
        .collect();
    assert_eq!(Value::Array(used), want["used"]);
    let mut funding: Vec<Value> = s
        .funding_outputs()
        .iter()
        .map(|(o, t)| {
            json!({"txid": hash_to_display_hex(&o.txid), "vout": o.vout, "value": t.value,
                   "confirmations": s.confirmations(&o.txid).unwrap()})
        })
        .collect();
    funding.sort_by_key(|v| (v["txid"].as_str().unwrap().to_string(), v["vout"].as_u64()));
    assert_eq!(Value::Array(funding), want["funding"]);
}

#[test]
fn bip84_script_hash_matches_electrum_docs() {
    // protocol-basics.rst: P2PKH script of 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.
    assert_eq!(
        script_hash(&hex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac")),
        "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161"
    );
}

#[test]
fn unsynced_state_is_stale() {
    let f = fixture();
    let cs = start(&f);
    let s = cs.snapshot();
    assert_eq!(s.synced_at, 0);
    assert!(!s.fresh(now(&f, "A")));
    assert_eq!(cs.chain().tip_height(), 0);
}

#[test]
fn sync_matches_model() {
    let f = fixture();
    let mut cs = start(&f);
    let mut e = server(&f, "A");
    let t = now(&f, "A");
    let s = cs.sync(&mut e, t).unwrap().clone();
    assert_matches(&s, &f["expected"]["A"]);
    assert_eq!(s.synced_at, t);
    assert!(s.fresh_for_locks(t + HOUR) && !s.fresh_for_locks(t + HOUR + 1));
    assert!(s.fresh(t + DAY) && !s.fresh(t + DAY + 1));
    // External indices 0 ..= 6 + 5 queried, then stop; index 13 never asked.
    let e13 = script_hash(&enrollment(&f).derive(Chain::External, 13).unwrap().script);
    let e11 = script_hash(&enrollment(&f).derive(Chain::External, 11).unwrap().script);
    let fs = e.into_inner();
    let asked = |sh: &str| {
        fs.calls
            .iter()
            .any(|(m, p)| m.ends_with("get_history") && p[0] == sh)
    };
    assert!(asked(&e11) && !asked(&e13));
}

#[test]
fn chain_state_for_checker() {
    let f = fixture();
    let mut cs = start(&f);
    let t = now(&f, "A");
    cs.sync(&mut server(&f, "A"), t).unwrap();
    let s = cs.snapshot();
    assert_eq!(s.used.len(), 7);
    let st = s.chain_state(config(&f).window, vec![]);
    assert_eq!(st.tip, 12);
    assert_eq!(st.synced_at, t);
    assert_eq!(st.mtp, s.mtp);
    // Only the five Merkle-verified confirmed outputs enter ChainState.
    assert_eq!(st.utxos.len(), 5);
    assert_eq!(st.used.len(), 5);
    assert_eq!(st.confirmations.len(), 5);
    assert!(st.confirmations.iter().all(|(_, c)| *c > 0));
    let acc = s.account(&enrollment(&f), config(&f).window);
    assert_eq!(acc.highest_used.external, Some(6));
    // Keys for 0 .. H + 1 + window on each chain.
    assert_eq!(acc.keys.len(), 12 + 6);
}

#[test]
fn reorg_to_heavier_fork() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let s = cs.sync(&mut server(&f, "B"), now(&f, "B")).unwrap().clone();
    assert_matches(&s, &f["expected"]["B"]);
}

#[test]
fn lighter_fork_is_refused_and_old_state_kept() {
    let f = fixture();
    let mut cs = start(&f);
    let t = now(&f, "A");
    cs.sync(&mut server(&f, "A"), t).unwrap();
    let before = cs.clone();
    let r = cs.sync(&mut server(&f, "C"), t + 600);
    assert_eq!(r.unwrap_err(), Error::Invalid(Invalid::NotMoreWork));
    assert_eq!(cs, before);
    assert_eq!(cs.snapshot().synced_at, t);
}

#[test]
fn protocol_16_and_notifications() {
    let f = fixture();
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.v16 = true;
    fs.notify = true;
    let mut e = Electrum::connect(fs).unwrap();
    assert_eq!(e.protocol, "1.6");
    let mut cs = ChainSource::init(
        &mut e,
        enrollment(&f),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        config(&f),
    )
    .unwrap();
    let s = cs.sync(&mut e, now(&f, "A")).unwrap().clone();
    assert_matches(&s, &f["expected"]["A"]);
}

#[test]
fn store_round_trip_and_tamper() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let b = cs.encode();
    let back = ChainSource::decode(
        &b,
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        enrollment(&f),
        config(&f),
    )
    .unwrap();
    assert_eq!(back.snapshot(), cs.snapshot());
    assert_eq!(back.chain(), cs.chain());
    // decode re-checks what the chain anchors. It is not an integrity check
    // for `synced_at` or unconfirmed transactions: the app keeps the bytes
    // encrypted and authenticated (README).
    let find = |needle: &[u8]| b.windows(needle.len()).position(|w| w == needle).unwrap();
    let conf = cs
        .snapshot()
        .txs
        .iter()
        .find(|t| t.height.is_some())
        .unwrap();
    let at = find(&conf.raw) + 49; // first output's value
    let mut t = b.clone();
    t[at] ^= 1;
    assert!(
        ChainSource::decode(
            &t,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enrollment(&f),
            config(&f)
        )
        .is_err(),
        "confirmed tx"
    );
    let p = conf.proof.as_ref().unwrap();
    let at = find(&p.branch[0]);
    let mut t = b.clone();
    t[at] ^= 1;
    assert!(
        ChainSource::decode(
            &t,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enrollment(&f),
            config(&f)
        )
        .is_err(),
        "proof"
    );
    let h5 = cs.chain().header_at(5).unwrap().serialize();
    let at = find(&h5) + 4; // prev hash of header 5
    let mut t = b.clone();
    t[at] ^= 1;
    assert!(
        ChainSource::decode(
            &t,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enrollment(&f),
            config(&f)
        )
        .is_err(),
        "header link"
    );
    let mut t = b.clone();
    t[0] ^= 1;
    assert!(
        ChainSource::decode(
            &t,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enrollment(&f),
            config(&f)
        )
        .is_err(),
        "magic"
    );
    // Truncation.
    assert!(ChainSource::decode(
        &b[..b.len() - 1],
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        enrollment(&f),
        config(&f)
    )
    .is_err());
}

// ------------------------------------------------------------ lying servers

fn sync_with(
    f: &Value,
    hook: impl FnMut(&str, &Value, &mut Value) + 'static,
) -> Result<Snapshot, Error> {
    let mut cs = start(f);
    let mut e = Electrum::connect(FakeServer::new(&f["servers"]["A"]).with_hook(hook)).unwrap();
    cs.sync(&mut e, now(f, "A")).cloned()
}

fn first_tx(f: &Value) -> String {
    f["servers"]["A"]["merkle"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone()
}

#[test]
fn altered_transaction_is_txid_mismatch() {
    let f = fixture();
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.transaction.get" {
            let mut b = hex(r.as_str().unwrap());
            b[49] ^= 1; // first output's value (version, marker, one input before it)
            *r = json!(aegis_chain::to_hex(&b));
        }
    });
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::TxidMismatch(_)))),
        "{r:?}"
    );
}

#[test]
fn garbage_transaction_is_bad_transaction() {
    let f = fixture();
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.transaction.get" {
            *r = json!("0200");
        }
    });
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::BadTransaction(_)))),
        "{r:?}"
    );
}

#[test]
fn altered_merkle_branch_or_position_is_refused() {
    let f = fixture();
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.transaction.get_merkle" {
            let s = r["merkle"][0].as_str().unwrap().replace('0', "1");
            r["merkle"][0] = json!(s);
        }
    });
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::BadMerkleProof(_)))),
        "{r:?}"
    );
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.transaction.get_merkle" {
            let p = r["pos"].as_u64().unwrap();
            r["pos"] = json!(p ^ 1);
        }
    });
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::BadMerkleProof(_)))),
        "{r:?}"
    );
    // A position too large for the branch.
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.transaction.get_merkle" {
            let p = r["pos"].as_u64().unwrap();
            r["pos"] = json!(p + (1 << 20));
        }
    });
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::BadMerkleProof(_)))),
        "{r:?}"
    );
}

#[test]
fn confirmed_claim_above_tip_is_refused() {
    let f = fixture();
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.scripthash.get_history" {
            if let Some(a) = r.as_array_mut() {
                for e in a.iter_mut() {
                    e["height"] = json!(99);
                }
            }
        }
    });
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::HeightAboveTip(_)))),
        "{r:?}"
    );
}

#[test]
fn unconfirmed_claim_of_a_confirmed_tx_does_not_move_the_bound() {
    // A server that reports every transaction as unconfirmed hides
    // confirmations; the bound falls back to the window from index 0.
    let f = fixture();
    let s = sync_with(&f, |m, _, r| {
        if m == "blockchain.scripthash.get_history" {
            if let Some(a) = r.as_array_mut() {
                for e in a.iter_mut() {
                    e["height"] = json!(0);
                }
            }
        }
    })
    .unwrap();
    assert_eq!(s.highest_used.external, None);
    assert!(s.used.iter().all(|u| !u.confirmed));
    assert!(s.used.iter().all(|u| u.index < 5));
}

#[test]
fn invented_unconfirmed_payment_does_not_stretch_window() {
    // The server invents an unconfirmed payment to external index 10 (inside
    // the bound 12), then one to every next index. None of them moves H.
    let f = fixture();
    let e = enrollment(&f);
    let fake: Vec<(String, String, String)> = (7..30)
        .map(|i| {
            let script = e.derive(Chain::External, i).unwrap().script;
            // version 2, one input, one output paying `script`, no witness.
            let mut tx = hex("02000000");
            tx.push(1);
            tx.extend([i as u8; 32]);
            tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
            tx.extend(5000u64.to_le_bytes());
            tx.push(script.len() as u8);
            tx.extend(&script);
            tx.extend([0, 0, 0, 0]);
            let txid = aegis_check::tx::parse_tx(&tx, false).unwrap().txid();
            (
                script_hash(&script),
                hash_to_display_hex(&txid),
                aegis_chain::to_hex(&tx),
            )
        })
        .collect();
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    for (sh, txid, raw) in &fake {
        fs.state["history"][sh] = json!([{"height": 0, "tx_hash": txid}]);
        fs.state["txs"][txid] = json!(raw);
    }
    let mut cs = start(&f);
    let mut el = Electrum::connect(fs).unwrap();
    let s = cs.sync(&mut el, now(&f, "A")).unwrap();
    assert_eq!(s.highest_used.external, Some(6));
    let fake_used: Vec<u32> = s
        .used
        .iter()
        .filter(|u| u.chain == Chain::External && !u.confirmed)
        .map(|u| u.index)
        .collect();
    assert_eq!(fake_used, vec![7, 8, 9, 10, 11]);
}

#[test]
fn sixty_four_byte_transaction_is_refused() {
    let f = fixture();
    let target = first_tx(&f);
    // 64-byte stripped transaction: version, 1 input with empty script, 0 outputs...
    // shaped so it parses: 4 + 1 + 41 + 1 + 9 + ... use one input and one
    // output with a 4-byte script: 4+1+41+1+(8+1+4)+4 = 64.
    let mut tx = hex("02000000");
    tx.push(1);
    tx.extend([7u8; 32]);
    tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
    tx.extend(1u64.to_le_bytes());
    tx.extend([4, 0x6a, 1, 2, 3]);
    tx.extend([0, 0, 0, 0]);
    assert_eq!(tx.len(), 64);
    let txid = aegis_check::tx::parse_tx(&tx, false).unwrap().txid();
    let shown = hash_to_display_hex(&txid);
    let raw = aegis_chain::to_hex(&tx);
    let mut fs = FakeServer::new(&f["servers"]["A"]).with_hook(move |m, _, r| {
        if m == "blockchain.scripthash.get_history" {
            if let Some(a) = r.as_array_mut() {
                for e in a.iter_mut() {
                    if e["tx_hash"] == target.as_str() {
                        e["tx_hash"] = json!(shown);
                        e["height"] = json!(0);
                    }
                }
            }
        }
    });
    fs.state["txs"][hash_to_display_hex(&txid)] = json!(raw);
    let mut cs = start(&f);
    let mut e = Electrum::connect(fs).unwrap();
    let r = cs.sync(&mut e, now(&f, "A"));
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::SuspiciousTransaction(_)))),
        "{r:?}"
    );
}

#[test]
fn history_limit() {
    let f = fixture();
    let mut cs = start(&f);
    let mut cfg = config(&f);
    cfg.max_history = 1;
    let mut e = server(&f, "A");
    let mut small = ChainSource::init(
        &mut e,
        enrollment(&f),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        cfg,
    )
    .unwrap();
    // External 0 has two entries (payment and spend).
    assert_eq!(
        small.sync(&mut e, now(&f, "A")).unwrap_err(),
        Error::HistoryTooLong
    );
    assert!(cs.sync(&mut server(&f, "A"), now(&f, "A")).is_ok());
}

#[test]
fn old_tip_is_refused() {
    let f = fixture();
    let mut cfg = config(&f);
    cfg.max_tip_age = Some(3 * HOUR);
    let mut e = server(&f, "A");
    let mut cs = ChainSource::init(
        &mut e,
        enrollment(&f),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        cfg,
    )
    .unwrap();
    let t = now(&f, "A");
    assert!(matches!(
        cs.sync(&mut e, t + 4 * HOUR),
        Err(Error::TipTooOld { .. })
    ));
    assert_eq!(cs.snapshot().synced_at, 0);
    assert!(cs.sync(&mut e, t).is_ok());
}

// ------------------------------------------------------------ headers

fn header_hook(
    f: &Value,
    height: usize,
    edit: impl Fn(&mut Header) + 'static,
) -> Result<Snapshot, Error> {
    let mut hs: Vec<String> = f["servers"]["A"]["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect();
    let mut h = Header::parse(&hex(&hs[height])).unwrap();
    edit(&mut h);
    hs[height] = aegis_chain::to_hex(&h.serialize());
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["headers"] = json!(hs);
    let mut cs = start(f);
    let mut e = Electrum::connect(fs).unwrap();
    cs.sync(&mut e, now(f, "A")).cloned()
}

/// Re-mine a regtest header (about two tries per success).
fn mine(h: &mut Header) {
    let p = Network::Regtest.params();
    h.nonce = 0;
    while aegis_chain::header::check_pow(h, &p).is_err() {
        h.nonce += 1;
    }
}

fn hdr_err(r: Result<Snapshot, Error>) -> (u64, HeaderError) {
    match r {
        Err(Error::Invalid(Invalid::Header(h, e))) => (h, e),
        x => panic!("expected a header error, got {x:?}"),
    }
}

#[test]
fn header_rules() {
    let f = fixture();
    // Proof of work: a nonce that misses the target.
    let (h, e) = hdr_err(header_hook(&f, 5, |h| {
        while aegis_chain::header::check_pow(h, &Network::Regtest.params()).is_ok() {
            h.nonce += 1;
        }
    }));
    assert_eq!((h, e), (5, HeaderError::BadPow));
    // Wrong difficulty, even though the hash meets it.
    let (h, e) = hdr_err(header_hook(&f, 5, |h| {
        h.bits = 0x2000ffff;
        mine(h);
    }));
    assert_eq!((h, e), (5, HeaderError::BadBits));
    // Timestamp equal to the median time past of the 11 before it.
    let (h, e) = hdr_err(header_hook(&f, 12, |h| {
        h.time = 1_765_000_000 + 600 * 6; // median of heights 1..=11
        mine(h);
    }));
    assert_eq!((h, e), (12, HeaderError::TimeTooOld));
    // More than two hours ahead of the phone's clock.
    let (h, e) = hdr_err(header_hook(&f, 12, |h| {
        h.time += 3 * 3600;
        mine(h);
    }));
    assert_eq!((h, e), (12, HeaderError::TimeTooNew));
    // A header that does not link to its parent (the parent changed under it).
    let (h, e) = hdr_err(header_hook(&f, 7, |h| {
        h.time += 1;
        mine(h);
    }));
    assert_eq!((h, e), (8, HeaderError::BadLink));
}

#[test]
fn announced_tip_must_be_the_served_tip() {
    let f = fixture();
    let tip_other = f["servers"]["B"]["headers"][12]
        .as_str()
        .unwrap()
        .to_string();
    let r = sync_with(&f, move |m, _, r| {
        if m == "blockchain.headers.subscribe" {
            r["hex"] = json!(tip_other);
        }
    });
    assert_eq!(r.unwrap_err(), Error::Invalid(Invalid::TipMismatch));
}

#[test]
fn wrong_checkpoint_is_refused() {
    let f = fixture();
    let mut e = server(&f, "A");
    let cp = Checkpoint::new(
        0,
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2207",
    )
    .unwrap();
    let r = ChainSource::init(&mut e, enrollment(&f), Network::Regtest, cp, config(&f));
    assert_eq!(r.unwrap_err(), Error::Invalid(Invalid::CheckpointMismatch));
    // A checkpoint at height 4 of A, then a server whose chain differs at 4.
    let a4 = Header::parse(&hex(f["servers"]["A"]["headers"][4].as_str().unwrap())).unwrap();
    let cp4 = Checkpoint {
        height: 4,
        hash: a4.hash(),
    };
    let mut cs = ChainSource::init(
        &mut server(&f, "A"),
        enrollment(&f),
        Network::Regtest,
        cp4,
        config(&f),
    )
    .unwrap();
    assert_eq!(cs.chain().base(), 0);
    let r = header_hook_on(&f, &mut cs, 4);
    assert_eq!(
        r.unwrap_err(),
        Error::Invalid(Invalid::ReorgBelowCheckpoint)
    );
}

fn header_hook_on(f: &Value, cs: &mut ChainSource, height: usize) -> Result<Snapshot, Error> {
    let mut hs: Vec<String> = f["servers"]["A"]["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect();
    // Rebuild a chain that forks at `height` and is longer than A.
    let mut prev = Header::parse(&hex(&hs[height - 1])).unwrap();
    hs.truncate(height);
    for i in 0..15 {
        let mut h = prev;
        h.prev = prev.hash();
        h.time = prev.time + 600;
        h.merkle_root = [i as u8; 32];
        mine(&mut h);
        hs.push(aegis_chain::to_hex(&h.serialize()));
        prev = h;
    }
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["headers"] = json!(hs);
    let mut e = Electrum::connect(fs).unwrap();
    cs.sync(&mut e, now(f, "A") + 15 * 600).cloned()
}

#[test]
fn server_errors_and_bad_replies() {
    let f = fixture();
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.block.headers" {
            *r = json!({"count": 3, "hex": "00"});
        }
    });
    assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["txs"] = json!({});
    let mut cs = start(&f);
    let mut e = Electrum::connect(fs).unwrap();
    assert!(matches!(
        cs.sync(&mut e, now(&f, "A")),
        Err(Error::Server(_))
    ));
    let _ = Snapshot::clone;
}

#[test]
fn time_limits_at_their_boundaries() {
    let f = fixture();
    let tip = Header::parse(&hex(f["servers"]["A"]["headers"][12].as_str().unwrap())).unwrap();
    let t = tip.time as u64;
    // A header may be exactly two hours ahead of the phone's clock, not one second more.
    assert!(start(&f).sync(&mut server(&f, "A"), t - 7200).is_ok());
    let r = start(&f).sync(&mut server(&f, "A"), t - 7201).cloned();
    assert_eq!(
        r.unwrap_err(),
        Error::Invalid(Invalid::Header(12, HeaderError::TimeTooNew))
    );
    // The tip may be exactly max_tip_age old, not one second more.
    let mut cfg = config(&f);
    cfg.max_tip_age = Some(3 * HOUR);
    let init = |cfg| {
        ChainSource::init(
            &mut server(&f, "A"),
            enrollment(&f),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg,
        )
        .unwrap()
    };
    assert!(init(cfg).sync(&mut server(&f, "A"), t + 3 * HOUR).is_ok());
    assert_eq!(
        init(cfg)
            .sync(&mut server(&f, "A"), t + 3 * HOUR + 1)
            .unwrap_err(),
        Error::TipTooOld { tip_time: t }
    );
}

// ------------------------------------------------------------ hostile sizes (review of a5f3225)

#[test]
fn absurd_tip_height_is_refused_without_overflow() {
    let f = fixture();
    let r = sync_with(&f, |m, _, r| {
        if m == "blockchain.headers.subscribe" {
            r["height"] = json!(u64::MAX);
        }
    });
    assert_eq!(r.unwrap_err(), Error::TooManyHeaders);
}

#[test]
fn garbage_headers_are_refused_chunk_by_chunk() {
    // The server claims a tip 100,000 blocks ahead and serves junk: the
    // client must stop at the first bad chunk, not download all of it.
    let f = fixture();
    let junk = "00".repeat(80);
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    let mut hs: Vec<String> = fs.state["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect();
    hs.resize(100_000, junk);
    fs.state["headers"] = json!(hs);
    let mut cs = start(&f);
    let mut e = Electrum::connect(fs).unwrap();
    let r = cs.sync(&mut e, now(&f, "A"));
    assert!(
        matches!(r, Err(Error::Invalid(Invalid::Header(13, _)))),
        "{r:?}"
    );
    let calls = e.into_inner().calls;
    let header_calls = calls
        .iter()
        .filter(|(m, _)| m == "blockchain.block.headers")
        .count();
    assert!(header_calls <= 3, "{header_calls} header requests");
}

#[test]
fn unrelated_history_is_dropped_and_cache_stays_bounded() {
    // The server pads one script's history with a fresh unrelated
    // unconfirmed transaction on every sync.
    let f = fixture();
    let e0 = script_hash(&enrollment(&f).derive(Chain::External, 0).unwrap().script);
    let mut cs = start(&f);
    let mut sizes = vec![];
    for round in 0..4u8 {
        let mut tx = hex("02000000");
        tx.push(1);
        tx.extend([round; 32]);
        tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        tx.extend(5000u64.to_le_bytes());
        tx.extend([22, 0, 20]);
        tx.extend([0x55; 20]);
        tx.extend([0, 0, 0, 0]);
        let txid = hash_to_display_hex(&aegis_check::tx::parse_tx(&tx, false).unwrap().txid());
        let mut fs = FakeServer::new(&f["servers"]["A"]);
        fs.state["history"][&e0]
            .as_array_mut()
            .unwrap()
            .push(json!({"height": 0, "tx_hash": txid}));
        fs.state["txs"][&txid] = json!(aegis_chain::to_hex(&tx));
        let mut e = Electrum::connect(fs).unwrap();
        let s = cs.sync(&mut e, now(&f, "A") + round as u64).unwrap();
        assert!(s
            .txs
            .iter()
            .all(|t| aegis_chain::hash_to_display_hex(&t.txid) != txid));
        assert_matches(s, &f["expected"]["A"]);
        sizes.push(cs.encode().len());
    }
    assert!(sizes.windows(2).all(|w| w[0] == w[1]), "{sizes:?}");
    assert_eq!(cs.cached_transactions(), cs.snapshot().txs.len());
}

#[test]
fn decode_requires_the_pinned_checkpoint() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let b = cs.encode();
    let cp = Checkpoint::default_for(Network::Regtest);
    assert!(ChainSource::decode(&b, Network::Regtest, cp, enrollment(&f), config(&f)).is_ok());
    let other = Checkpoint {
        height: 4,
        hash: cs.chain().hash_at(4).unwrap(),
    };
    assert!(ChainSource::decode(&b, Network::Regtest, other, enrollment(&f), config(&f)).is_err());
    assert!(ChainSource::decode(&b, Network::Mainnet, cp, enrollment(&f), config(&f)).is_err());
    // The reviewer's blob: one arbitrary header, pinned to itself.
    let h = Header::parse(&[7u8; 80]).unwrap();
    let mut hc = b"AEGISHC1".to_vec();
    hc.push(0);
    hc.extend(0u64.to_le_bytes());
    hc.extend(h.hash());
    hc.extend(0u64.to_le_bytes());
    hc.extend(1u64.to_le_bytes());
    hc.extend(h.serialize());
    let main_cp = Checkpoint::default_for(Network::Mainnet);
    assert!(aegis_chain::HeaderChain::decode(&hc, Network::Mainnet, main_cp).is_err());
}

// ------------------------------------------------------------ byte limits (review of 0483cb7)

#[test]
fn transaction_bytes_are_bounded() {
    let f = fixture();
    // Total budget: the fixture's transactions are about 230 bytes each.
    let mut cfg = config(&f);
    cfg.max_sync_bytes = 1000;
    let mut e = server(&f, "A");
    let mut cs = ChainSource::init(
        &mut e,
        enrollment(&f),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        cfg,
    )
    .unwrap();
    assert_eq!(
        cs.sync(&mut e, now(&f, "A")).unwrap_err(),
        Error::TooMuchData
    );
    assert_eq!(cs.snapshot().synced_at, 0);
    // One transaction above MAX_TX_BYTES is refused before it is parsed.
    let big = "00".repeat(aegis_chain::wallet::MAX_TX_BYTES + 1);
    let r = sync_with(&f, move |m, _, r| {
        if m == "blockchain.transaction.get" {
            *r = json!(big);
        }
    });
    assert_eq!(r.unwrap_err(), Error::TooMuchData);
}

#[test]
fn decode_enforces_the_window_limit() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let b = cs.encode();
    let mut cfg = config(&f);
    cfg.window.external = 1001;
    let cp = Checkpoint::default_for(Network::Regtest);
    assert!(ChainSource::decode(&b, Network::Regtest, cp, enrollment(&f), cfg).is_err());
}

#[test]
fn stored_base_overflow_is_an_error() {
    let f = fixture();
    let cs = start(&f);
    let mut b = cs.chain().encode();
    b[49..57].copy_from_slice(&[0xff; 8]);
    let cp = Checkpoint::default_for(Network::Regtest);
    assert!(matches!(
        aegis_chain::HeaderChain::decode(&b, Network::Regtest, cp),
        Err(Error::Store(_))
    ));
}

// ------------------------------------------------------------ review of 29d7d5d

#[test]
fn cached_transactions_do_not_use_the_download_budget() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let total: usize = cs.snapshot().txs.iter().map(|t| t.raw.len()).sum();
    // A budget exactly as large as the history: the next sync downloads
    // only the new payment, so it must still fit.
    let mut cfg = config(&f);
    cfg.max_sync_bytes = total;
    let b = cs.encode();
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut cs = ChainSource::decode(&b, Network::Regtest, cp, enrollment(&f), cfg).unwrap();
    let script = enrollment(&f).derive(Chain::External, 0).unwrap().script;
    let mut tx = hex("02000000");
    tx.push(1);
    tx.extend([9u8; 32]);
    tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
    tx.extend(777u64.to_le_bytes());
    tx.push(script.len() as u8);
    tx.extend(&script);
    tx.extend([0, 0, 0, 0]);
    let txid = hash_to_display_hex(&aegis_check::tx::parse_tx(&tx, false).unwrap().txid());
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["history"][script_hash(&script)]
        .as_array_mut()
        .unwrap()
        .push(json!({"height": 0, "tx_hash": txid}));
    fs.state["txs"][&txid] = json!(aegis_chain::to_hex(&tx));
    let s = cs
        .sync(&mut Electrum::connect(fs).unwrap(), now(&f, "A") + 60)
        .unwrap();
    assert_eq!(s.txs.len(), 8);
}

#[test]
fn reorg_limit_counts_only_headers_above_the_true_fork() {
    // A holds 0..=12; B forks after 10 and has 11', 12', 13': three new headers.
    // A step-down probe alone would land on 9 and count four.
    let f = fixture();
    let headers = |n: &str| -> Vec<Header> {
        f["servers"][n]["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| Header::parse(&hex(h.as_str().unwrap())).unwrap())
            .collect()
    };
    struct Mem(Vec<Header>);
    impl aegis_chain::Source for Mem {
        fn tip(&mut self) -> Result<(u64, Header), Error> {
            Ok((self.0.len() as u64 - 1, *self.0.last().unwrap()))
        }
        fn headers(&mut self, s: u64, c: u32) -> Result<Vec<Header>, Error> {
            Ok(self
                .0
                .iter()
                .skip(s as usize)
                .take(c as usize)
                .copied()
                .collect())
        }
        fn history(&mut self, _: &[u8]) -> Result<Vec<aegis_chain::source::HistoryItem>, Error> {
            Ok(vec![])
        }
        fn transaction(&mut self, _: &aegis_chain::Hash) -> Result<Vec<u8>, Error> {
            Err(Error::Server("none".into()))
        }
        fn merkle(
            &mut self,
            _: &aegis_chain::Hash,
            _: u64,
        ) -> Result<aegis_chain::source::MerkleProof, Error> {
            Err(Error::Server("none".into()))
        }
    }
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut a =
        aegis_chain::HeaderChain::init(&mut Mem(headers("A")), Network::Regtest, cp).unwrap();
    a.sync(&mut Mem(headers("A")), now(&f, "A")).unwrap();
    let held = a.clone();
    assert_eq!(
        a.sync_at_most(&mut Mem(headers("B")), now(&f, "B"), 2)
            .unwrap_err(),
        Error::TooManyHeaders
    );
    assert_eq!(a, held);
    a.sync_at_most(&mut Mem(headers("B")), now(&f, "B"), 3)
        .unwrap();
    assert_eq!(a.tip_height(), 13);
}

// ------------------------------------------------------------ review of ea514b7

#[test]
fn lagging_server_on_the_same_chain_changes_nothing() {
    // A holds tip 12; this server has 0..=11 of the same chain and, like a
    // real lagging server, knows nothing of block 12's transactions.
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    assert!(cs.snapshot().txs.iter().any(|t| t.height == Some(12)));
    let held = cs.clone();
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    let hs = fs.state["headers"].as_array().unwrap()[..12].to_vec();
    fs.state["headers"] = json!(hs);
    for (_, h) in fs.state["history"].as_object_mut().unwrap() {
        h.as_array_mut()
            .unwrap()
            .retain(|e| e["height"].as_i64().unwrap() <= 11);
    }
    let t11 = Header::parse(&hex(hs[11].as_str().unwrap())).unwrap();
    assert_eq!(
        cs.sync(&mut Electrum::connect(fs).unwrap(), now(&f, "A") + 60)
            .unwrap_err(),
        Error::ServerBehind {
            server_tip: t11.hash()
        }
    );
    // The header store and the snapshot, with block 12's coin, are kept.
    assert_eq!(cs, held);
}

#[test]
fn oversized_replies_are_refused_before_parsing() {
    let f = fixture();
    // A history reply padded past the limit.
    let pad = "x".repeat(aegis_chain::electrum::HISTORY_REPLY);
    let r = sync_with(&f, move |m, _, r| {
        if m == "blockchain.scripthash.get_history" {
            let a = match r {
                Value::Object(o) => o.get_mut("history").and_then(Value::as_array_mut),
                v => v.as_array_mut(),
            };
            if let Some(e) = a.and_then(|a| a.first_mut()) {
                e["pad"] = json!(pad.clone());
            }
        }
    });
    assert_eq!(r.unwrap_err(), Error::TooMuchData);
    // A Merkle reply past its small limit.
    let big = "y".repeat(aegis_chain::electrum::SMALL_REPLY);
    let r = sync_with(&f, move |m, _, r| {
        if m == "blockchain.transaction.get_merkle" {
            r["pad"] = json!(big.clone());
        }
    });
    assert_eq!(r.unwrap_err(), Error::TooMuchData);
}

#[test]
fn oversized_or_endless_notifications_are_refused() {
    let f = fixture();
    let note = |n: usize| {
        json!({"jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
               "params": [{"height": 1, "hex": "y".repeat(n)}]})
        .to_string()
    };
    let overhead = note(0).len();
    assert_eq!(note(4096 - overhead).len(), 4096);
    assert_eq!(note(4097 - overhead).len(), 4097);
    // Exact MAX_NOTIFICATION (4096 B) is skipped; 4097 B is refused.
    let mut fs_ok = FakeServer::new(&f["servers"]["A"]);
    fs_ok.out.push_back(note(4096 - overhead));
    assert!(Electrum::connect(fs_ok).is_ok());
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.out.push_back(note(4097 - overhead));
    assert_eq!(Electrum::connect(fs).err().unwrap(), Error::TooMuchData);
    // Small ones, but 100 of them before the reply fail; 99 are skipped.
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    for _ in 0..100 {
        fs.out.push_back(note(10));
    }
    assert!(matches!(
        Electrum::connect(fs).err().unwrap(),
        Error::Protocol(_)
    ));
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    for _ in 0..99 {
        fs.out.push_back(note(10));
    }
    assert!(Electrum::connect(fs).is_ok());
}

// ------------------------------------------------------------ review of c07c35b

#[test]
fn kept_transactions_have_a_total_byte_cap() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let total: usize = cs.snapshot().txs.iter().map(|t| t.raw.len()).sum();
    let init = |cap: usize| {
        let mut cfg = config(&f);
        cfg.max_kept_bytes = cap;
        ChainSource::init(
            &mut server(&f, "A"),
            enrollment(&f),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg,
        )
        .unwrap()
    };
    // A byte under the wallet's real total fails.
    let mut tight = init(total - 1);
    assert_eq!(
        tight.sync(&mut server(&f, "A"), now(&f, "A")).unwrap_err(),
        Error::TooMuchData
    );
    // At exactly the total it syncs, and again from the cache.
    let mut exact = init(total);
    exact.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    exact.sync(&mut server(&f, "A"), now(&f, "A") + 1).unwrap();
    let held = exact.snapshot().clone();
    // One more unconfirmed payment to a used address: cached bytes count,
    // so the sync fails and the snapshot stays as it was.
    let s0 = enrollment(&f).derive(Chain::External, 0).unwrap().script;
    let mut tx = hex("02000000");
    tx.push(1);
    tx.extend([7u8; 32]);
    tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
    tx.extend(5000u64.to_le_bytes());
    tx.push(s0.len() as u8);
    tx.extend(&s0);
    tx.extend([0, 0, 0, 0]);
    let txid = hash_to_display_hex(&aegis_check::tx::parse_tx(&tx, false).unwrap().txid());
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["history"][&script_hash(&s0)]
        .as_array_mut()
        .unwrap()
        .push(json!({"height": 0, "tx_hash": txid}));
    fs.state["txs"][&txid] = json!(aegis_chain::to_hex(&tx));
    assert_eq!(
        exact
            .sync(&mut Electrum::connect(fs).unwrap(), now(&f, "A") + 2)
            .unwrap_err(),
        Error::TooMuchData
    );
    assert_eq!(exact.snapshot(), &held);
    // The stored state is held to the same cap.
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut cfg = config(&f);
    cfg.max_kept_bytes = total - 1;
    assert_eq!(
        ChainSource::decode(&cs.encode(), Network::Regtest, cp, enrollment(&f), cfg).unwrap_err(),
        Error::Store("kept bytes".to_string())
    );
}

#[test]
fn decode_refuses_duplicate_and_oversized_transactions() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let b = cs.encode();
    let chain_len = u64::from_le_bytes(b[8..16].try_into().unwrap()) as usize;
    // magic, chain, enrollment id, window, found, synced_at, tip.
    let count_at = 16 + chain_len + 32 + 8 + 8 + 16;
    let n = u64::from_le_bytes(b[count_at..count_at + 8].try_into().unwrap());
    assert_eq!(n as usize, cs.snapshot().txs.len());
    // The first record, appended again.
    let t = &cs.snapshot().txs[0];
    let mut rec = (t.raw.len() as u64).to_le_bytes().to_vec();
    rec.extend_from_slice(&t.raw);
    match (&t.height, &t.proof) {
        (Some(h), Some(p)) => {
            rec.push(1);
            rec.extend_from_slice(&h.to_le_bytes());
            rec.extend_from_slice(&p.pos.to_le_bytes());
            rec.push(p.branch.len() as u8);
            for s in &p.branch {
                rec.extend_from_slice(s);
            }
        }
        _ => rec.push(0),
    }
    let start_at = count_at + 8;
    assert_eq!(&b[start_at..start_at + rec.len()], rec.as_slice());
    let mut dup = b.clone();
    dup[count_at..count_at + 8].copy_from_slice(&(n + 1).to_le_bytes());
    // Before the two counts that end the store.
    let end = dup.len() - 8;
    dup.splice(end..end, rec);
    let dec = |x: &[u8]| {
        ChainSource::decode(
            x,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enrollment(&f),
            config(&f),
        )
    };
    assert!(dec(&b).is_ok());
    assert_eq!(
        dec(&dup).unwrap_err(),
        Error::Store("duplicate tx".to_string())
    );
    // A record claiming more than MAX_TX_BYTES is refused before parsing.
    let mut big = b.clone();
    big[start_at..start_at + 8]
        .copy_from_slice(&((aegis_chain::wallet::MAX_TX_BYTES + 1) as u64).to_le_bytes());
    big.extend(std::iter::repeat_n(0u8, aegis_chain::wallet::MAX_TX_BYTES));
    assert_eq!(dec(&big).unwrap_err(), Error::Store("tx size".to_string()));
}

#[test]
fn checkpoint_at_u64_max_is_an_error() {
    // DeepSeek review of bbb157f.
    let f = fixture();
    let cp = Checkpoint {
        height: u64::MAX,
        hash: [0u8; 32],
    };
    let r = aegis_chain::HeaderChain::init(&mut server(&f, "A"), Network::Regtest, cp);
    assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
}

// ------------------------------------------------------------ review of 3462c3c

#[test]
fn a_wider_window_than_scanned_is_never_fresh() {
    // Synced with window 5, external/13 (used at height 9) was never looked at.
    let f = fixture();
    let mut cs = start(&f);
    let t = now(&f, "A");
    cs.sync(&mut server(&f, "A"), t).unwrap();
    assert_eq!(cs.snapshot().window.external, 5);
    let e13 = enrollment(&f).derive(Chain::External, 13).unwrap().script;
    assert!(cs.snapshot().used.iter().all(|u| u.script != e13));
    let wide = PerChain {
        external: 20,
        internal: 20,
    };
    // The account covers the whole window, so external/13 is still known as
    // the owner's; the chain state for that window reads as never synced.
    let acc = cs.snapshot().account(&enrollment(&f), wide);
    assert_eq!(acc.window.external, 20);
    assert!(acc.keys.iter().any(|k| k.script == e13));
    assert_eq!(cs.snapshot().chain_state(wide, vec![]).synced_at, 0);
    let half = PerChain {
        external: 5,
        internal: 6,
    };
    assert_eq!(cs.snapshot().chain_state(half, vec![]).synced_at, 0);
    assert_eq!(
        cs.snapshot()
            .chain_state(config(&f).window, vec![])
            .synced_at,
        t
    );
    // Before any sync nothing is covered, but owner keys are still known.
    let fresh = start(&f);
    assert!(!fresh
        .snapshot()
        .account(&enrollment(&f), wide)
        .keys
        .is_empty());
    // Read back with a wider window: never synced.
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut cfg = config(&f);
    cfg.window = wide;
    let d = ChainSource::decode(&cs.encode(), Network::Regtest, cp, enrollment(&f), cfg).unwrap();
    assert_eq!(d.snapshot().synced_at, 0);
    assert_eq!(d.snapshot().window.external, 5);
    // The same or a narrower window keeps the stored time.
    let d = ChainSource::decode(
        &cs.encode(),
        Network::Regtest,
        cp,
        enrollment(&f),
        config(&f),
    )
    .unwrap();
    assert_eq!(d.snapshot().synced_at, t);
    // Widening in place does the same; a sync then scans external/13.
    let mut w = cs.clone();
    w.set_window(PerChain {
        external: 4,
        internal: 5,
    })
    .unwrap();
    assert_eq!(w.snapshot().synced_at, t);
    w.set_window(wide).unwrap();
    assert_eq!(w.snapshot().synced_at, 0);
    let s = w.sync(&mut server(&f, "A"), t + 1).unwrap();
    assert_eq!(s.window.external, 20);
    assert!(s.used.iter().any(|u| u.script == e13 && u.confirmed));
}

#[test]
fn a_store_is_read_back_only_under_its_enrollment() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut other = enrollment(&f);
    other.fingerprint = [0, 0, 0, 1];
    assert_eq!(
        ChainSource::decode(&cs.encode(), Network::Regtest, cp, other, config(&f)).unwrap_err(),
        Error::Store("enrollment".to_string())
    );
}

/// An unconfirmed transaction spending `prev:vout` to a foreign script.
fn spender(prev: &aegis_check::rules::Txid, vout: u32, tag: u8) -> (String, Vec<u8>) {
    let mut tx = hex("02000000");
    tx.push(1);
    tx.extend(prev);
    tx.extend(vout.to_le_bytes());
    tx.extend([0, 0xff, 0xff, 0xff, 0xff, 1]);
    tx.extend((1000 + tag as u64).to_le_bytes());
    tx.extend([22, 0, 20]);
    tx.extend([0x55; 20]);
    tx.extend([0, 0, 0, 0]);
    let txid = hash_to_display_hex(&aegis_check::tx::parse_tx(&tx, false).unwrap().txid());
    (txid, tx)
}

#[test]
fn a_spend_is_kept_only_from_the_spent_scripts_history() {
    let f = fixture();
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let ext = |i| enrollment(&f).derive(Chain::External, i).unwrap().script;
    let (e0, e1) = (ext(0), ext(1));
    let funding = cs
        .snapshot()
        .txs
        .iter()
        .find(|t| t.height.is_some() && t.tx.outputs.iter().any(|o| o.script == e0))
        .unwrap()
        .clone();
    let vout = funding
        .tx
        .outputs
        .iter()
        .position(|o| o.script == e0)
        .unwrap() as u32;
    let (txid, tx) = spender(&funding.txid, vout, 1);
    let with_spend_in = |script: &[u8]| {
        let mut fs = FakeServer::new(&f["servers"]["A"]);
        let h = &mut fs.state["history"][&script_hash(script)];
        if h.is_null() {
            *h = json!([]);
        }
        h.as_array_mut()
            .unwrap()
            .push(json!({"height": 0, "tx_hash": txid}));
        fs.state["txs"][&txid] = json!(aegis_chain::to_hex(&tx));
        Electrum::connect(fs).unwrap()
    };
    let has = |s: &Snapshot| s.txs.iter().any(|t| hash_to_display_hex(&t.txid) == txid);
    // Listed under external/1, which it neither pays nor spends from: dropped.
    let mut c1 = cs.clone();
    assert!(!has(c1
        .sync(&mut with_spend_in(&e1), now(&f, "A") + 1)
        .unwrap()));
    // Listed under external/0, whose output it spends: kept.
    let mut c0 = cs.clone();
    assert!(has(c0
        .sync(&mut with_spend_in(&e0), now(&f, "A") + 1)
        .unwrap()));
}

#[test]
fn examined_bytes_have_a_cap() {
    let f = fixture();
    let mut base = start(&f);
    base.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let honest_bytes: usize = base.snapshot().txs.iter().map(|t| t.raw.len()).sum();

    // One unkept transaction repeated across 3 scanned script histories is
    // downloaded once (`sync_total = honest_bytes + noise_len`) and examined
    // three times (`examined_total = honest_bytes + 3 * noise_len`).
    // It has a signature's worth of bytes, so that it counts for its size.
    let (_, unsigned) = spender(&[0xaa; 32], 0, 7);
    let mut noise = aegis_check::tx::parse_tx(&unsigned, false).unwrap();
    noise.inputs[0].script_sig = vec![0x30; 107];
    let noise_id = hash_to_display_hex(&noise.txid());
    let noise_raw = noise.serialize();
    let noise_len = noise_raw.len();
    let sync_total = honest_bytes + noise_len;
    let examined_total = honest_bytes + 3 * noise_len;

    let noisy_server = || {
        let mut fs = FakeServer::new(&f["servers"]["A"]);
        fs.state["txs"][&noise_id] = json!(aegis_chain::to_hex(&noise_raw));
        for idx in 0..3u32 {
            let script = enrollment(&f).derive(Chain::External, idx).unwrap().script;
            let h = &mut fs.state["history"][&script_hash(&script)];
            if h.is_null() {
                *h = json!([]);
            }
            h.as_array_mut()
                .unwrap()
                .push(json!({"height": 0, "tx_hash": noise_id}));
        }
        Electrum::connect(fs).unwrap()
    };
    let run_with_caps = |max_sync: usize, max_examined: usize| {
        let mut cfg = config(&f);
        cfg.max_sync_bytes = max_sync;
        cfg.max_examined_bytes = max_examined;
        let mut cs = ChainSource::init(
            &mut server(&f, "A"),
            enrollment(&f),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg,
        )
        .unwrap();
        cs.sync(&mut noisy_server(), now(&f, "A")).map(|_| ())
    };

    assert_eq!(
        run_with_caps(sync_total - 1, examined_total),
        Err(Error::TooMuchData)
    );
    assert_eq!(run_with_caps(sync_total, examined_total), Ok(()));
    assert_eq!(
        run_with_caps(sync_total, examined_total - 1),
        Err(Error::TooMuchData)
    );
}

#[test]
fn checkpoint_and_store_at_the_top_height_are_errors() {
    let f = fixture();
    let g = f["servers"]["A"]["headers"][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(Checkpoint::new(u64::MAX, &"00".repeat(32)).is_none());
    // A stored chain whose tip would be u64::MAX: base + n overflows.
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap();
    let b = cs.chain().encode();
    let n = u64::from_le_bytes(
        b[8 + 1 + 8 + 32 + 8..8 + 1 + 8 + 32 + 16]
            .try_into()
            .unwrap(),
    );
    let mut bad = b.clone();
    let top = Header::parse(&hex(&g)).unwrap().hash();
    bad[9..17].copy_from_slice(&u64::MAX.to_le_bytes());
    bad[17..49].copy_from_slice(&top);
    bad[49..57].copy_from_slice(&(u64::MAX - (n - 1)).to_le_bytes());
    let cp = Checkpoint {
        height: u64::MAX,
        hash: top,
    };
    assert!(aegis_chain::HeaderChain::decode(&bad, Network::Regtest, cp).is_err());
}

#[test]
fn server_must_choose_an_offered_protocol() {
    // Muse review of 6ef6579.
    let f = fixture();
    let with = |v: &'static str| {
        FakeServer::new(&f["servers"]["A"]).with_hook(move |m, _, r| {
            if m == "server.version" {
                r[1] = json!(v);
            }
        })
    };
    for ok in ["1.4", "1.4.2", "1.5", "1.6"] {
        assert_eq!(Electrum::connect(with(ok)).unwrap().protocol, ok);
    }
    for bad in [
        "1.3", "1.3.9", "1.6.1", "1.7", "2.0", "0.1", "1", "", "1.4.", "+1.4", "1.4.0.0",
    ] {
        assert!(
            matches!(Electrum::connect(with(bad)), Err(Error::Protocol(_))),
            "{bad}"
        );
    }
}

#[test]
fn unconfirmed_server_claims_do_not_poison_checker_chain_state() {
    use aegis_check::rules::{
        check, findings, Context, Decision, Derivation, Finding, GlobalKey, Input, InputKey,
        OutPoint, Output, OutputKey, Payee, Psbt, Rules, TxOut,
    };

    let f = fixture();
    let e = enrollment(&f);
    let w = config(&f).window;
    let t = now(&f, "A");

    // One unsigned, unconfirmed (height 0) server transaction paying every
    // derived external script in 0..12 (H_ext = 6, window = 5) and every
    // derived internal script in 0..6 (H_int = 0, window = 5).
    let mut all_scripts = Vec::new();
    for i in 0..12u32 {
        all_scripts.push(e.derive(Chain::External, i).unwrap().script);
    }
    for i in 0..6u32 {
        all_scripts.push(e.derive(Chain::Internal, i).unwrap().script);
    }
    let mut poison_raw = hex("02000000");
    poison_raw.push(1);
    poison_raw.extend([0xee; 32]);
    poison_raw.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    poison_raw.push(all_scripts.len() as u8);
    for spk in &all_scripts {
        poison_raw.extend(50_000u64.to_le_bytes());
        poison_raw.push(spk.len() as u8);
        poison_raw.extend(spk);
    }
    poison_raw.extend([0, 0, 0, 0]);
    let poison_txid = aegis_check::tx::parse_tx(&poison_raw, false)
        .unwrap()
        .txid();
    let poison_hex = hash_to_display_hex(&poison_txid);
    let poison_raw_hex = aegis_chain::to_hex(&poison_raw);

    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["txs"][&poison_hex] = json!(poison_raw_hex);
    for spk in &all_scripts {
        let sh = script_hash(spk);
        let h = &mut fs.state["history"][&sh];
        if h.is_null() {
            *h = json!([]);
        }
        h.as_array_mut()
            .unwrap()
            .push(json!({"height": 0, "tx_hash": poison_hex}));
    }

    let mut cs = start(&f);
    let mut el = Electrum::connect(fs).unwrap();
    let s = cs.sync(&mut el, t).unwrap().clone();
    assert_eq!(s.highest_used.external, Some(6));
    assert_eq!(s.highest_used.internal, Some(0));
    // Raw snapshot still records unconfirmed scripts with `confirmed: false`.
    assert_eq!(s.used.len(), 18);
    assert_eq!(s.used.iter().filter(|u| u.confirmed).count(), 5);

    // 1. Only Merkle-verified confirmed transactions may appear as funding
    // evidence (`funding_outputs` and `ChainState.utxos`).
    let funding = s.funding_outputs();
    assert_eq!(funding.len(), 5);
    assert!(funding.iter().all(|(o, _)| o.txid != poison_txid));
    assert!(funding
        .iter()
        .all(|(o, _)| s.confirmations(&o.txid).unwrap() > 0));

    let st = s.chain_state(w, vec![]);
    assert_eq!(st.utxos.len(), 5);
    assert_eq!(st.used.len(), 5);
    assert_eq!(st.confirmations.len(), 5);

    let acc = s.account(&e, w);
    let payee_script = hex("00142222222222222222222222222222222222222222");
    let rules = Rules {
        fee_rate_cap: 50,
        fee_cap: 10_000,
        payment_cap: 500_000,
        day_cap: 1_000_000,
        month_cap: 5_000_000,
        allow_rbf: true,
    };
    let mk_ctx = |chain| Context {
        now: t,
        account: acc.clone(),
        payees: vec![Payee {
            name: "Alice".to_string(),
            scripts: vec![payee_script.clone()],
            enrolled_at: 0,
            cooling_off: DAY,
            cap: None,
            day_cap: None,
            month_cap: None,
        }],
        rules: rules.clone(),
        history: vec![],
        chain,
        intended: None,
        hold: None,
    };

    let e2 = e.derive(Chain::External, 2).unwrap();
    let (conf_outpoint, conf_txout) = funding
        .iter()
        .find(|(_, o)| o.script == e2.script)
        .unwrap()
        .clone();
    assert_eq!(conf_txout.value, 200_000);

    let deriv = |k: &aegis_check::rules::DerivedKey| Derivation {
        origin: k.origin.clone(),
        tap: false,
        leaf_hashes: vec![],
    };

    // 2. Spending the server's unconfirmed `poison_tx` output without
    // `NON_WITNESS_UTXO` must HOLD (`FundingMissing`), never MATCH from
    // unverified server mempool claims.
    let e0 = e.derive(Chain::External, 0).unwrap();
    let unconf_psbt = Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [0x11; 32],
        tx_version: 2,
        locktime: 0,
        inputs: vec![Input {
            prevout: OutPoint {
                txid: poison_txid,
                vout: 0,
            },
            sequence: 0xffff_fffd,
            keys: vec![InputKey::WitnessUtxo, InputKey::Bip32Derivation],
            non_witness_utxo: None,
            witness_utxo: Some(TxOut {
                value: 50_000,
                script: e0.script.clone(),
            }),
            sighash: None,
            derivations: vec![deriv(&e0)],
            tap_internal_key: None,
        }],
        outputs: vec![Output {
            txout: TxOut {
                value: 49_000,
                script: payee_script.clone(),
            },
            keys: vec![],
            derivations: vec![],
            tap_internal_key: None,
        }],
    };
    let ctx = mk_ctx(st.clone());
    assert_eq!(check(&ctx, &unconf_psbt), Decision::Hold);
    assert!(
        findings(&ctx, &unconf_psbt).contains(&Finding::FundingMissing(OutPoint {
            txid: poison_txid,
            vout: 0,
        }))
    );

    // 3. Honest payment spending confirmed `external/2` with change to unused
    // `internal/1` must still MATCH (not falsely REJECT with `UnknownOutput`).
    let i1 = e.derive(Chain::Internal, 1).unwrap();
    let mk_payment = |change: &aegis_check::rules::DerivedKey, txid_byte: u8| Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [txid_byte; 32],
        tx_version: 2,
        locktime: 0,
        inputs: vec![Input {
            prevout: conf_outpoint,
            sequence: 0xffff_fffd,
            keys: vec![InputKey::WitnessUtxo, InputKey::Bip32Derivation],
            non_witness_utxo: None,
            witness_utxo: Some(conf_txout.clone()),
            sighash: None,
            derivations: vec![deriv(&e2)],
            tap_internal_key: None,
        }],
        outputs: vec![
            Output {
                txout: TxOut {
                    value: 100_000,
                    script: payee_script.clone(),
                },
                keys: vec![],
                derivations: vec![],
                tap_internal_key: None,
            },
            Output {
                txout: TxOut {
                    value: 99_000,
                    script: change.script.clone(),
                },
                keys: vec![OutputKey::Bip32Derivation],
                derivations: vec![deriv(change)],
                tap_internal_key: None,
            },
        ],
    };
    let pay_i1 = mk_payment(&i1, 0x22);
    assert_eq!(findings(&ctx, &pay_i1), vec![]);
    assert_eq!(check(&ctx, &pay_i1), Decision::Matched);

    // 4. §7 step 5 emergency self-spend to unused `external/7` (`H + 1`) must
    // also MATCH when the server poisoned every unconfirmed index in `0..bound`.
    let e7 = e.derive(Chain::External, 7).unwrap();
    let emergency_sweep = Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [0x33; 32],
        tx_version: 2,
        locktime: 0,
        inputs: vec![Input {
            prevout: conf_outpoint,
            sequence: 0xffff_fffd,
            keys: vec![InputKey::WitnessUtxo, InputKey::Bip32Derivation],
            non_witness_utxo: None,
            witness_utxo: Some(conf_txout.clone()),
            sighash: None,
            derivations: vec![deriv(&e2)],
            tap_internal_key: None,
        }],
        outputs: vec![Output {
            txout: TxOut {
                value: 199_000,
                script: e7.script.clone(),
            },
            keys: vec![OutputKey::Bip32Derivation],
            derivations: vec![deriv(&e7)],
            tap_internal_key: None,
        }],
    };
    assert_eq!(findings(&ctx, &emergency_sweep), vec![]);
    assert_eq!(check(&ctx, &emergency_sweep), Decision::Matched);

    // 5. An address that another approval reserved (`ChainState.reserved`, §5.3)
    // still takes change while the chain shows it unused, but a payment to the
    // owner's own receive address must be to a fresh one.
    let st_reserved = s.chain_state(
        w,
        vec![
            (i1.script.clone(), [0x99; 32]),
            (e7.script.clone(), [0x99; 32]),
        ],
    );
    let ctx_reserved = mk_ctx(st_reserved);
    assert_eq!(findings(&ctx_reserved, &pay_i1), vec![]);
    assert_eq!(check(&ctx_reserved, &pay_i1), Decision::Matched);
    assert_eq!(
        findings(&ctx_reserved, &emergency_sweep),
        vec![
            Finding::UnknownOutput(e7.script.clone()),
            Finding::OutputClaimsOwner(e7.script.clone()),
            Finding::OutputKeyNotAllowed(e7.script.clone(), OutputKey::Bip32Derivation),
        ]
    );
    assert_eq!(check(&ctx_reserved, &emergency_sweep), Decision::Reject);
}

#[test]
fn spends_and_prev_txs_report_only_confirmed_owner_spends() {
    let f = fixture();
    let mut cs = start(&f);

    // Server A (tip = 12): `t_spend` at height 9 spends `(t_e0, vout=0)` with
    // 12 - 9 + 1 = 4 confirmations; foreign funding inputs and unconfirmed txs are excluded.
    let s_a = cs.sync(&mut server(&f, "A"), now(&f, "A")).unwrap().clone();
    let e0_script = enrollment(&f).derive(Chain::External, 0).unwrap().script;
    let (e0_outpoint, _) = s_a
        .funding_outputs()
        .into_iter()
        .find(|(_, txo)| txo.script == e0_script)
        .expect("e0 funding output");
    let spends_a = s_a.spends();
    assert_eq!(spends_a.len(), 1);
    assert_eq!(spends_a[0].0, e0_outpoint);
    assert_eq!(spends_a[0].2, 4);
    let t_spend_txid = spends_a[0].1;

    let prevs_a = s_a.prev_txs();
    assert_eq!(prevs_a.len(), s_a.txs.len());
    assert!(prevs_a.iter().any(|tx| tx.txid() == e0_outpoint.txid));
    assert!(prevs_a.iter().any(|tx| tx.txid() == t_spend_txid));

    // Server B (heavier fork at tip = 13): `t_spend` remains at height 9 -> 5 confirmations.
    let s_b = cs.sync(&mut server(&f, "B"), now(&f, "B")).unwrap().clone();
    assert_eq!(s_b.spends(), vec![(e0_outpoint, t_spend_txid, 5)]);

    // If `t_spend` is demoted to mempool (`height: 0`), `spends()` excludes it because
    // unconfirmed entries carry no Merkle proof.
    let demoted = FakeServer::new(&f["servers"]["A"]).with_hook(move |m, _, r| {
        if m == "blockchain.scripthash.get_history" {
            let disp = hash_to_display_hex(&t_spend_txid);
            if let Some(arr) = r.as_array_mut() {
                for item in arr {
                    if item["tx_hash"].as_str() == Some(&disp) {
                        item["height"] = json!(0);
                    }
                }
            }
        }
    });
    let mut e_demoted = Electrum::connect(demoted).unwrap();
    let mut cs_unconf = ChainSource::init(
        &mut e_demoted,
        enrollment(&f),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        config(&f),
    )
    .unwrap();
    let s_unconf = cs_unconf.sync(&mut e_demoted, now(&f, "A")).unwrap();
    assert!(s_unconf.spends().is_empty());
}

// ------------------------------------------------------------ narrowed window (Codex on #305)

#[test]
fn narrowing_the_window_keeps_coins_already_found() {
    // The model's chain A pays external 0, 3 and 6 with window 5. With window
    // 2 a fresh scan would stop at index 5, before the coin at 6.
    let f = fixture();
    let t = now(&f, "A");
    let cp = Checkpoint::default_for(Network::Regtest);
    let narrow = PerChain {
        external: 2,
        internal: 2,
    };
    let mut cs = start(&f);
    cs.sync(&mut server(&f, "A"), t).unwrap();
    assert_matches(cs.snapshot(), &f["expected"]["A"]);

    cs.set_window(narrow).unwrap();
    cs.sync(&mut server(&f, "A"), t + 1).unwrap();
    assert_matches(cs.snapshot(), &f["expected"]["A"]);
    assert_eq!(cs.snapshot().window.external, 2);
    let e6 = enrollment(&f).derive(Chain::External, 6).unwrap().script;
    let acc = cs.snapshot().account(&enrollment(&f), narrow);
    assert!(acc.keys.iter().any(|k| k.script == e6));

    // The store keeps it too, and so does a sync after reading it back.
    let mut cfg = config(&f);
    cfg.window = narrow;
    let mut back =
        ChainSource::decode(&cs.encode(), Network::Regtest, cp, enrollment(&f), cfg).unwrap();
    assert_eq!(back, cs);
    back.sync(&mut server(&f, "A"), t + 2).unwrap();
    assert_matches(back.snapshot(), &f["expected"]["A"]);

    // A server that once hides every history does not make the phone forget
    // where to look.
    let hiding = FakeServer::new(&f["servers"]["A"]).with_hook(|m, _, r| {
        if m.ends_with("get_history") {
            *r = json!([]);
        }
    });
    back.sync(&mut Electrum::connect(hiding).unwrap(), t + 3)
        .unwrap();
    assert_eq!(back.snapshot().highest_used.external, None);
    let mut back =
        ChainSource::decode(&back.encode(), Network::Regtest, cp, enrollment(&f), cfg).unwrap();
    back.sync(&mut server(&f, "A"), t + 4).unwrap();
    // All but the pending payment to external/11, past H + 2: nothing proved
    // it, so the phone holds on to it only while a server lists it.
    assert_eq!(back.snapshot().highest_used.external, Some(6));
    assert!(back.snapshot().used.iter().all(|u| u.index != 11));

    // A stored count past the checker's account limit is refused, not walked.
    // The first follows the magic, the header store, the enrollment id and the
    // window; the second ends the store.
    let b = cs.encode();
    let at = 8 + 8 + cs.chain().encode().len() + 32 + 8;
    let end = b.len() - 8;
    assert_eq!(b[at..at + 4], 7u32.to_le_bytes(), "external/6 is confirmed");
    assert_eq!(
        b[end..end + 4],
        12u32.to_le_bytes(),
        "external/11 is pending"
    );
    for at in [at, at + 4, end, end + 4] {
        let mut b = b.clone();
        b[at..at + 4].copy_from_slice(&100_001u32.to_le_bytes());
        assert_eq!(
            ChainSource::decode(&b, Network::Regtest, cp, enrollment(&f), cfg).unwrap_err(),
            Error::Store("found".to_string())
        );
    }

    // It is not a wider window: a phone that never found index 6 still stops
    // at H + 2.
    let mut fresh = ChainSource::init(
        &mut server(&f, "A"),
        enrollment(&f),
        Network::Regtest,
        cp,
        cfg,
    )
    .unwrap();
    fresh.sync(&mut server(&f, "A"), t).unwrap();
    assert_eq!(fresh.snapshot().highest_used.external, Some(3));
}

/// Server A, plus an invented unconfirmed payment to `script`.
fn inventing(f: &Value, script: &[u8]) -> FakeServer {
    let tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [9; 32],
                vout: 0,
            },
            script_sig: vec![],
            sequence: 0xffff_ffff,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value: 5_000,
            script: script.to_vec(),
        }],
        locktime: 0,
    };
    let id = hash_to_display_hex(&tx.txid());
    let mut fs = FakeServer::new(&f["servers"]["A"]);
    fs.state["txs"][&id] = json!(aegis_chain::to_hex(&tx.serialize_no_witness()));
    fs.state["history"][script_hash(script)] = json!([{"height": 0, "tx_hash": id}]);
    fs
}

/// The external addresses a sync asked about.
fn asked(f: &Value, cs: &mut ChainSource, fs: FakeServer, t: u64) -> usize {
    let e = enrollment(f);
    let ours: BTreeSet<String> = (0..100)
        .map(|i| script_hash(&e.derive(Chain::External, i).unwrap().script))
        .collect();
    let n = Rc::new(Cell::new(0));
    let count = n.clone();
    let fs = fs.with_hook(move |m, p, _| {
        if m.ends_with("get_history") && ours.contains(p[0].as_str().unwrap()) {
            count.set(count.get() + 1);
        }
    });
    cs.sync(&mut Electrum::connect(fs).unwrap(), t).unwrap();
    n.get()
}

/// F-35 of #686: one invented payment far out made every later sync look that
/// far, whatever the window and the server.
#[test]
fn an_invented_payment_far_out_does_not_widen_later_scans_for_good() {
    let f = fixture();
    let t = now(&f, "A");
    let far = enrollment(&f).derive(Chain::External, 40).unwrap().script;
    let honest = || FakeServer::new(&f["servers"]["A"]);
    let window = |external| PerChain {
        external,
        internal: 5,
    };
    let mut cs = start(&f);
    cs.set_window(window(50)).unwrap();
    // That window finds the coin at 13, so H is 13 and it asks about 0 to 63.
    assert_eq!(asked(&f, &mut cs, inventing(&f, &far), t), 64);
    cs.set_window(window(5)).unwrap();
    let mut cfg = config(&f);
    cfg.window = window(5);
    let read = |b: &[u8]| {
        let cp = Checkpoint::default_for(Network::Regtest);
        ChainSource::decode(b, Network::Regtest, cp, enrollment(&f), cfg).unwrap()
    };
    let store = cs.encode();
    let mut back = read(&store);
    assert_eq!(back, cs);
    // The next sync still looks for the pending payment, up to index 40. An
    // honest server does not list it, so the one after asks about 0 to 18.
    assert_eq!(asked(&f, &mut back, honest(), t + 1), 41);
    assert_eq!(asked(&f, &mut back, honest(), t + 2), 19);
    // While a server lists it, it stays in view.
    assert_eq!(asked(&f, &mut cs, inventing(&f, &far), t + 1), 41);
    assert_eq!(asked(&f, &mut cs, inventing(&f, &far), t + 2), 41);

    // A version 3 store had one count for both, and no way to tell why it was
    // raised. It heals the same way. Here an earlier sync had raised it to 45.
    let end = store.len() - 8;
    let at = 8 + 8 + cs.chain().encode().len() + 32 + 8;
    let mut old = store[..end].to_vec();
    old[..8].copy_from_slice(b"AEGISCS3");
    old[at..at + 4].copy_from_slice(&45u32.to_le_bytes());
    let mut back = read(&old);
    assert!(back.snapshot().used.iter().any(|u| u.index == 40));
    // Written and read again, it still looks once more.
    back = read(&back.encode());
    assert_eq!(asked(&f, &mut back, honest(), t + 1), 45);
    assert_eq!(asked(&f, &mut back, honest(), t + 2), 19);
    assert_eq!(back.snapshot().highest_used.external, Some(13));
}

// ------------------------------------------------------------ broadcast (§3.1 step 4, §8.2)

#[test]
fn electrum_broadcast_verifies_raw_tx_boundaries_and_server_echoed_txid() {
    use aegis_check::rules::{OutPoint, TxOut};
    use aegis_check::tx::{Tx, TxIn};

    let f = fixture();
    let sample_hex = f["servers"]["A"]["txs"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .as_str()
        .unwrap();
    let sample_raw = hex(sample_hex);
    let sample_txid = aegis_check::tx::parse_tx(&sample_raw, true).unwrap().txid();

    // 1. Valid raw transaction broadcasts once and checks the echoed display txid.
    let mut e = Electrum::connect(FakeServer::new(&f["servers"]["A"])).unwrap();
    assert_eq!(e.broadcast(&sample_raw).unwrap(), sample_txid);
    let fs = e.into_inner();
    assert_eq!(
        fs.calls
            .iter()
            .filter(|(m, _)| m == "blockchain.transaction.broadcast")
            .count(),
        1
    );

    // 2. Empty, malformed, trailing-byte, and zero-output transactions are refused locally
    //    before sending any broadcast RPC.
    let no_outputs_raw = {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2u32.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&[0x11; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(0); // 0 outputs
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    };
    let mut trailing = sample_raw.clone();
    trailing.push(0x00);

    let mut e = Electrum::connect(FakeServer::new(&f["servers"]["A"])).unwrap();
    for bad in [
        &[][..],
        &[0xde, 0xad, 0xbe, 0xef][..],
        &trailing,
        &no_outputs_raw,
    ] {
        assert!(
            matches!(
                e.broadcast(bad),
                Err(Error::Invalid(Invalid::BadTransaction(_)))
            ),
            "expected BadTransaction for len={}",
            bad.len()
        );
    }

    // 3. 64-byte witness-stripped transactions (both non-SegWit 64 B and SegWit >64 B
    //    whose stripped form is 64 B, CVE-2017-12842) are refused locally before sending.
    let base_64 = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x22; 32],
                vout: 0,
            },
            script_sig: vec![0x51, 0x51, 0x51, 0x51], // 4 B -> 4 + 1 + 45 + 1 + 9 + 4 = 64 B
            sequence: u32::MAX,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 1_000,
            script: Vec::new(),
        }],
        locktime: 0,
    };
    let non_segwit_64 = base_64.serialize();
    assert_eq!(non_segwit_64.len(), 64);
    let mut segwit_64 = base_64;
    segwit_64.inputs[0].witness = vec![vec![0x01, 0x02, 0x03]];
    let segwit_raw = segwit_64.serialize();
    assert!(segwit_raw.len() > 64);
    assert_eq!(segwit_64.serialize_no_witness().len(), 64);

    for raw in [&non_segwit_64, &segwit_raw] {
        let txid = aegis_check::tx::parse_tx(raw, true).unwrap().txid();
        assert_eq!(
            e.broadcast(raw),
            Err(Error::Invalid(Invalid::SuspiciousTransaction(txid)))
        );
    }

    // 3b. Exact n-1 / n+1 stripped-size boundaries (L-261216-9he4): 63 B and 65 B
    //     witness-stripped transactions are accepted, killing `<= 64` and `>= 64` mutants.
    for script_sig_len in [3usize, 5usize] {
        let t = Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [0x23; 32],
                    vout: 0,
                },
                script_sig: vec![0x51; script_sig_len], // 60 + script_sig_len -> 63 B and 65 B
                sequence: u32::MAX,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 1_000,
                script: Vec::new(),
            }],
            locktime: 0,
        };
        let raw = t.serialize();
        assert_eq!(raw.len(), 60 + script_sig_len);
        let mut e_adj = Electrum::connect(FakeServer::new(&f["servers"]["A"])).unwrap();
        assert_eq!(e_adj.broadcast(&raw).unwrap(), t.txid());
    }

    // 4. Exact MAX_TX_BYTES (1,000,000 B) succeeds; MAX_TX_BYTES + 1 (1,000,001 B)
    //    is refused with TooMuchData before sending.
    let tx_of_len = |target: usize| -> Vec<u8> {
        // Overhead with 3-byte CompactSize (`0xfe` + u32 for >= 65,536 -> 5 bytes):
        // version(4) + n_in(1) + prevout(36) + script_sig(0 -> 1) + seq(4) + n_out(1)
        // + value(8) + script_len_compact(5) + script(S) + locktime(4) = 64 + S.
        let script_len = target - 64;
        assert!(script_len > 0xffff);
        let t = Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [0x33; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 10_000,
                script: vec![0x6a; script_len],
            }],
            locktime: 0,
        };
        let b = t.serialize();
        assert_eq!(b.len(), target);
        b
    };
    let over_max = tx_of_len(aegis_chain::wallet::MAX_TX_BYTES + 1);
    assert_eq!(e.broadcast(&over_max), Err(Error::TooMuchData));
    // Confirm NONE of the local refusals in steps 2–4 ever emitted a broadcast RPC.
    assert!(
        e.into_inner()
            .calls
            .iter()
            .all(|(m, _)| m != "blockchain.transaction.broadcast"),
        "local broadcast refusals must never touch the transport"
    );

    let at_max = tx_of_len(aegis_chain::wallet::MAX_TX_BYTES);
    let at_max_txid = aegis_check::tx::parse_tx(&at_max, true).unwrap().txid();
    let mut e_max = Electrum::connect(FakeServer::new(&f["servers"]["A"])).unwrap();
    assert_eq!(e_max.broadcast(&at_max).unwrap(), at_max_txid);

    // 5. Dishonest server echoing a different txid -> Invalid::TxidMismatch(expected).
    let wrong_hex = "11".repeat(32);
    let lying = FakeServer::new(&f["servers"]["A"]).with_hook(move |m, _, r| {
        if m == "blockchain.transaction.broadcast" {
            *r = json!(wrong_hex.clone());
        }
    });
    let mut e_lie = Electrum::connect(lying).unwrap();
    assert_eq!(
        e_lie.broadcast(&sample_raw),
        Err(Error::Invalid(Invalid::TxidMismatch(sample_txid)))
    );

    // 6. Malformed non-hash reply -> Error::Protocol; JSON-RPC error -> Error::Server.
    let bad_shape = FakeServer::new(&f["servers"]["A"]).with_hook(|m, _, r| {
        if m == "blockchain.transaction.broadcast" {
            *r = json!("not-a-txid");
        }
    });
    let mut e_proto = Electrum::connect(bad_shape).unwrap();
    assert!(matches!(
        e_proto.broadcast(&sample_raw),
        Err(Error::Protocol(_))
    ));

    let mut err_state = f["servers"]["A"].clone();
    err_state["broadcast_error"] = json!("bad-txns-inputs-missingorspent");
    let mut e_srv = Electrum::connect(FakeServer::new(&err_state)).unwrap();
    assert_eq!(
        e_srv.broadcast(&sample_raw),
        Err(Error::Server("bad-txns-inputs-missingorspent".into()))
    );

    // 7. Exact SMALL_REPLY (8192 B) reply line succeeds; SMALL_REPLY + 1 (8193 B) -> TooMuchData.
    let make_padded_reply = |target_len: usize| -> String {
        let base = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "pad": "",
            "result": aegis_chain::hash_to_display_hex(&sample_txid),
        })
        .to_string();
        let pad = "a".repeat(target_len - base.len());
        let line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "pad": pad,
            "result": aegis_chain::hash_to_display_hex(&sample_txid),
        })
        .to_string();
        assert_eq!(line.len(), target_len);
        line
    };
    struct PrebakedBroadcast(String);
    impl aegis_chain::electrum::Transport for PrebakedBroadcast {
        fn send(&mut self, line: &str) -> Result<(), Error> {
            let v: Value = serde_json::from_str(line).unwrap();
            if v["method"] == "server.version" {
                return Ok(());
            }
            assert_eq!(v["method"], "blockchain.transaction.broadcast");
            Ok(())
        }
        fn recv(&mut self, _max: usize) -> Result<String, Error> {
            if self.0.starts_with("V:") {
                let rest = self.0.split_off(2);
                self.0 = rest;
                return Ok(
                    json!({"jsonrpc": "2.0", "id": 0, "result": ["FakeServer 1.0", "1.4"]})
                        .to_string(),
                );
            }
            Ok(self.0.clone())
        }
    }
    let mut e_8192 = Electrum::connect(PrebakedBroadcast(format!(
        "V:{}",
        make_padded_reply(aegis_chain::electrum::SMALL_REPLY)
    )))
    .unwrap();
    assert_eq!(e_8192.broadcast(&sample_raw), Ok(sample_txid));

    let mut e_8193 = Electrum::connect(PrebakedBroadcast(format!(
        "V:{}",
        make_padded_reply(aegis_chain::electrum::SMALL_REPLY + 1)
    )))
    .unwrap();
    assert_eq!(e_8193.broadcast(&sample_raw), Err(Error::TooMuchData));
}

//! The app's Electrum sync (src/sync.rs) against the fake server and the
//! independently generated regtest chain of `aegis-chain`'s tests
//! (gen_regtest.py). Expected indices, amounts, confirmations and times come
//! from that Python model, not from the code under test.

#[path = "../../aegis-chain/tests/support/mod.rs"]
mod support;
#[path = "../../aegis-check/tests/support/ecdsa.rs"]
#[allow(dead_code)]
mod ecdsa;

work_harness::count_allocations!();

use aegis_chain::electrum::{script_hash, Transport};
use aegis_chain::header::{check_pow, Header};
use aegis_check::address::Network;
use aegis_check::rules::{Chain, OutPoint, PerChain, TxOut};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::state::{Method, Setting};
use aegis_check::tx::{self, sha256d, Tx, TxIn};
use aegis_jni::app::{parse_descriptor, App, Sink};
use aegis_jni::codec::{chain_parse, hex, txid_display, txid_parse, unhex};
use aegis_jni::sync::{self, Link, Plan, Settings, MAX_SNAPSHOT, MAX_TX_DATA};
use serde_json::{json, Map, Value};
use support::FakeServer;

/// The fixture's account key (BIP 84 example wallet, account 0) with test
/// network version bytes. Scripts depend only on the key, so it is the same
/// wallet the fixture's server knows.
const DESCRIPTOR: &str = "wpkh([73c5da0a/84h/1h/0h]tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz/<0;1>/*)";

struct Fake {
    server: FakeServer,
    pending: Vec<u8>,
    saved: Vec<Vec<u8>>,
    save_ok: bool,
    /// Bytes handed over per read, to exercise split lines.
    chunk: usize,
}

impl Fake {
    fn new(f: &Value, name: &str) -> Fake {
        Fake {
            server: FakeServer::new(&f["servers"][name]),
            pending: Vec::new(),
            saved: Vec::new(),
            save_ok: true,
            chunk: 7,
        }
    }
}

impl Link for Fake {
    fn read(&mut self, max: usize) -> Option<Vec<u8>> {
        if self.pending.is_empty() {
            let line = self.server.recv(max).ok()?;
            self.pending = (line + "\n").into_bytes();
        }
        let n = self.pending.len().min(max).min(self.chunk);
        Some(self.pending.drain(..n).collect())
    }
    fn write(&mut self, b: &[u8]) -> bool {
        // One request per write, so the platform's deadline covers it whole.
        let line = std::str::from_utf8(b).unwrap().strip_suffix('\n').unwrap();
        assert!(!line.contains('\n'));
        self.server.send(line).is_ok()
    }
    fn save(&mut self, store: &[u8]) -> bool {
        if self.save_ok {
            self.saved.push(store.to_vec());
        }
        self.save_ok
    }
}

struct Yes;
impl Sink for Yes {
    fn write(&mut self, _: &[u8], _: bool, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

fn fixture() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../aegis-chain/tests/data/regtest_server.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn app(network: Network) -> App {
    let mut a = App::open(None, None).unwrap();
    assert_eq!(a.enroll(&mut Yes, DESCRIPTOR, network, 0)["result"], "ok");
    a.state.window = PerChain { external: 5, internal: 5 };
    a
}

/// The most memory a sync may hold at once, whatever the server sends. By
/// hand: the transactions kept count for at most `MAX_TX_DATA`, at up to 6
/// bytes each (`aegis-chain`), and are held again in the old snapshot; the
/// lists the checks read take about as much again for the smallest payments;
/// and the JSON is written into text that doubles as it grows (2 + 1 times),
/// then copied once into the reply.
const MOST_MEMORY: usize = 3 * 6 * MAX_TX_DATA + 4 * MAX_SNAPSHOT;

/// The sync's reply, which must be written as `serde_json` would write it.
/// Every test here also checks the memory it took.
fn sync<L: Link>(l: &mut L, p: &Plan, s: &Settings, store: Option<&[u8]>, now: u64) -> Value {
    let (peak, text) = work_harness::peak_memory(|| sync::sync(l, p, s, store, now));
    assert!(peak <= MOST_MEMORY as u64, "{peak}");
    let v: Value = serde_json::from_str(&text).unwrap();
    let again = v.to_string();
    assert!(again == text);
    v
}

fn settings() -> Settings {
    Settings::parse(r#"{"network": "regtest", "endpoint": "tcp://x:1", "checkpoint": null}"#).unwrap()
}

fn now(f: &Value) -> u64 {
    f["now_a"].as_u64().unwrap()
}

fn plan(a: &App) -> Plan {
    Plan::parse(&a.sync_plan().unwrap().to_json()).unwrap()
}

#[test]
fn synced_chain_matches_the_model_and_the_app_reads_it() {
    let f = fixture();
    let a = app(Network::Regtest);
    let mut l = Fake::new(&f, "A");
    let r = sync(&mut l, &plan(&a), &settings(), None, now(&f));
    assert_eq!(r["result"], "ok", "{r}");
    assert_eq!(l.saved.len(), 1);
    let want = &f["expected"]["A"];
    assert_eq!(r["tip"], want["tip"]);
    let c = a.chain(&r["chain"].to_string(), now(&f)).unwrap();
    assert_eq!(c.chain.tip, want["tip"].as_u64().unwrap());
    assert_eq!(c.chain.mtp, want["mtp"].as_u64().unwrap());
    assert_eq!(c.chain.synced_at, now(&f));
    assert_eq!(json!({"external": c.highest_used.external, "internal": c.highest_used.internal}), want["highest_used"]);
    // Only confirmed funding reaches the checker.
    let mut got: Vec<Value> = c
        .chain
        .utxos
        .iter()
        .zip(&c.chain.confirmations)
        .map(|((o, t), (o2, n))| {
            assert_eq!(o, o2);
            json!({"txid": aegis_jni::codec::txid_display(&o.txid), "vout": o.vout, "value": t.value, "confirmations": n})
        })
        .collect();
    got.sort_by_key(|v| (v["txid"].to_string(), v["vout"].as_u64()));
    let confirmed: Vec<Value> = want["funding"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["confirmations"].as_u64() > Some(0))
        .cloned()
        .collect();
    assert!(!confirmed.is_empty());
    assert_eq!(Value::Array(got), Value::Array(confirmed));
    // The model's one confirmed spend: the 100,000 on receive address 0, by the
    // transaction that paid the 39,000 of change.
    let paid = |sats: u64| want["funding"].as_array().unwrap().iter().find(|v| v["value"] == sats).unwrap();
    let id = |v: &Value| txid_parse(v["txid"].as_str().unwrap()).unwrap();
    let spent = OutPoint { txid: id(paid(100_000)), vout: 0 };
    assert_eq!(c.spends, [(spent, id(paid(39_000)), paid(39_000)["confirmations"].as_u64().unwrap())]);
    // Every full transaction the wallet needs for NON_WITNESS_UTXO is there.
    for (o, _) in &c.chain.utxos {
        assert!(c.txs.iter().any(|t| t.txid() == o.txid));
    }
}

#[test]
fn the_kept_store_is_used_and_a_foreign_one_is_rebuilt() {
    let f = fixture();
    let a = app(Network::Regtest);
    let mut first = Fake::new(&f, "A");
    sync(&mut first, &plan(&a), &settings(), None, now(&f));
    let store = first.saved.pop().unwrap();
    let mut second = Fake::new(&f, "A");
    let r = sync(&mut second, &plan(&a), &settings(), Some(&store), now(&f) + 60);
    assert_eq!(r["result"], "ok");
    let gets = |l: &Fake| l.server.calls.iter().filter(|(m, _)| m == "blockchain.transaction.get").count();
    assert!(gets(&first) > 0);
    // Transactions already held are not downloaded again.
    assert_eq!(gets(&second), 0);
    // The held chain has more work than C's fork: refused only because the
    // store was used.
    let mut c = Fake::new(&f, "C");
    let r = sync(&mut c, &plan(&a), &settings(), Some(&store), now(&f) + 60);
    assert_eq!((&r["result"], &r["code"]), (&json!("error"), &json!("server")), "{r}");
    assert!(c.saved.is_empty() && r.get("chain").is_none());
    // Not a store of this account: start again from the checkpoint.
    let mut l = Fake::new(&f, "A");
    assert_eq!(sync(&mut l, &plan(&a), &settings(), Some(b"junk"), now(&f))["result"], "ok");
}

#[test]
fn a_lying_or_silent_server_gives_no_chain_data() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    let mut l = Fake::new(&f, "A");
    l.server = FakeServer::new(&f["servers"]["A"]).with_hook(|m, _, r| {
        if m == "blockchain.transaction.get_merkle" {
            r["pos"] = json!(r["pos"].as_u64().unwrap() ^ 1);
        }
    });
    let r = sync(&mut l, &p, &settings(), None, now(&f));
    assert_eq!(r["code"], "server", "{r}");
    assert!(r["error"].as_str().unwrap().contains("BadMerkleProof"));
    assert!(l.saved.is_empty() && r.get("chain").is_none());

    struct Dead;
    impl Link for Dead {
        fn read(&mut self, _: usize) -> Option<Vec<u8>> {
            None
        }
        fn write(&mut self, _: &[u8]) -> bool {
            true
        }
        fn save(&mut self, _: &[u8]) -> bool {
            true
        }
    }
    assert_eq!(sync(&mut Dead, &p, &settings(), None, now(&f))["code"], "network");

    // A store that cannot be kept is an error too.
    let mut l = Fake::new(&f, "A");
    l.save_ok = false;
    assert_eq!(sync(&mut l, &p, &settings(), None, now(&f))["code"], "store");
}

#[test]
fn a_snapshot_is_bound_to_its_account_and_window() {
    let f = fixture();
    let mut a = app(Network::Regtest);
    let r = sync(&mut Fake::new(&f, "A"), &plan(&a), &settings(), None, now(&f));
    let chain = r["chain"].to_string();
    // The same key on another network is another account.
    assert!(app(Network::Signet).chain(&chain, now(&f)).is_err());
    assert!(App::open(None, None).unwrap().chain(&chain, now(&f)).is_err());
    // Every index up to the active window was looked at, or the data is stale.
    assert_eq!(a.chain(&chain, now(&f)).unwrap().chain.synced_at, now(&f));
    for wider in [PerChain { external: 5, internal: 6 }, PerChain { external: 6, internal: 5 }] {
        a.state.window = wider;
        assert_eq!(a.chain(&chain, now(&f)).unwrap().chain.synced_at, 0);
    }
    // A snapshot of an older build did not record unconfirmed payments, so it
    // is stale until the next sync (§4.4). An import may leave the field out.
    // Neither has the wallet's history, which would then not match.
    a.state.window = PerChain { external: 5, internal: 5 };
    let mut old = r["chain"].clone();
    old.as_object_mut().unwrap().remove("unconfirmed");
    assert!(a.chain(&old.to_string(), now(&f)).is_err());
    old.as_object_mut().unwrap().remove("wallet");
    assert_eq!(a.chain(&old.to_string(), now(&f)).unwrap().chain.synced_at, 0);
    old.as_object_mut().unwrap().remove("origin");
    assert_eq!(a.chain(&old.to_string(), now(&f)).unwrap().chain.synced_at, now(&f));
    // An import carries no origin and reads as before.
    let mut import = r["chain"].clone();
    import.as_object_mut().unwrap().remove("origin");
    assert_eq!(a.chain(&import.to_string(), now(&f)).unwrap().chain.synced_at, now(&f));
    assert!(chain_parse(&chain).is_ok());
    // On a network that syncs, it is refused: a regtest import must not
    // survive enrolling another account.
    for n in [Network::Signet, Network::Testnet] {
        assert!(app(n).chain(&import.to_string(), now(&f)).is_err(), "{n:?}");
    }
    // The Receive screen works without a sync, so to it the same data is no
    // sync at all. Data that does not parse is an error.
    let other = app(Network::Signet);
    for none in [&chain, &import.to_string(), ""] {
        assert!(other.receive_chain(none, now(&f)).unwrap().is_none());
    }
    assert_eq!(a.receive_chain(&chain, now(&f)).unwrap().unwrap().highest_used, chain_parse(&chain).unwrap().highest_used);
    assert!(a.receive_chain("{", now(&f)).is_err() && other.receive_chain("{", now(&f)).is_err());
}

/// A transaction of exactly `size` bytes (100 to 65,000 more than its
/// `pays` outputs need) that pays `script` `pays` times. `n` makes it unique.
fn made(n: u32, script: &[u8], pays: usize, size: usize) -> Tx {
    let mut t = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint { txid: [9; 32], vout: n },
            script_sig: vec![],
            sequence: 0xffff_ffff,
            witness: vec![],
        }],
        outputs: vec![TxOut { value: 546, script: script.to_vec() }; pays],
        locktime: 0,
    };
    // An unspendable output of someone else's as filler.
    t.outputs.push(TxOut { value: 0, script: vec![0x6a; 300] });
    let more = size - t.serialize_no_witness().len();
    t.outputs[pays].script = vec![0x6a; 300 + more];
    let over = t.serialize_no_witness().len() - size;
    t.outputs[pays].script.truncate(300 + more - over);
    assert_eq!(t.serialize_no_witness().len(), size);
    t
}

fn receive(i: u32) -> Vec<u8> {
    parse_descriptor(DESCRIPTOR, Network::Regtest).unwrap().derive(Chain::External, i).unwrap().script
}

/// Server A's blocks, but the wallet's only transactions are `txs`, all
/// unconfirmed and listed for receive address 0.
fn serving(f: &Value, txs: &[Tx]) -> Fake {
    let ids: Vec<String> = txs.iter().map(|t| txid_display(&t.txid())).collect();
    let mut state = f["servers"]["A"].clone();
    state["txs"] = ids.iter().zip(txs).map(|(i, t)| (i.clone(), json!(hex(&t.serialize_no_witness())))).collect::<Map<_, _>>().into();
    let list: Vec<Value> = ids.iter().map(|i| json!({"tx_hash": i, "height": 0})).collect();
    state["history"] = json!({ script_hash(&receive(0)): list });
    let mut l = Fake::new(f, "A");
    l.server = FakeServer::new(&state);
    l.chunk = 1 << 16;
    l
}

/// `total` bytes in eleven transactions, each paying `script`.
fn filling(from: u32, script: &[u8], total: usize) -> Vec<Tx> {
    let each = total / 11;
    (0..11).map(|i| made(from + i, script, 1, if i == 0 { total - 10 * each } else { each })).collect()
}

fn refused(r: &Value, l: &Fake) {
    assert_eq!(r["code"], "server", "{}", r["error"]);
    assert!(r["error"].as_str().unwrap().contains("more data than this phone accepts"));
    assert!(l.saved.is_empty() && r.get("chain").is_none());
}

fn scripts(of: &[(Chain, u32)]) -> Value {
    let e = parse_descriptor(DESCRIPTOR, Network::Regtest).unwrap();
    of.iter().map(|&(c, i)| hex(&e.derive(c, i).unwrap().script)).collect()
}

/// §4.4 over a real sync. In the model's server A, external 0, 2, 3 and 6 have
/// confirmed payments and 11 an unconfirmed one. The window is 5, so the
/// limit is 6 + 5 = 11.
#[test]
fn receive_skips_paid_addresses_and_a_lying_server_can_only_withhold_them() {
    let f = fixture();
    let mut a = app(Network::Regtest);
    let t = now(&f);
    let read = |a: &App, l: &mut Fake| {
        let r = sync(l, &plan(a), &settings(), None, t);
        a.chain(&r["chain"].to_string(), t).unwrap()
    };
    let honest = read(&a, &mut Fake::new(&f, "A"));
    // From the model, not from the lying server below.
    assert_eq!(honest.unconfirmed.iter().map(|s| hex(s)).collect::<Value>(), scripts(&[(Chain::External, 11), (Chain::Internal, 1)]));
    // A payment to each of 0 to 11, invented: no address, on a phone that has
    // given none out and on one that has.
    let mut t0 = made(0, &receive(0), 1, 1_000);
    t0.outputs.extend((1..12).map(|i| TxOut { value: 546, script: receive(i) }));
    let id = txid_display(&t0.txid());
    let mut state = f["servers"]["A"].clone();
    state["txs"][&id] = json!(hex(&t0.serialize_no_witness()));
    state["history"][script_hash(&receive(0))].as_array_mut().unwrap().push(json!({"tx_hash": id, "height": 0}));
    let mut l = Fake::new(&f, "A");
    l.server = FakeServer::new(&state);
    let lying = read(&a, &mut l);
    assert_eq!(lying.highest_used.external, Some(6), "invented payments move no limit");
    let mut next = |c| a.receive(&mut Yes, Some(c), t);
    assert_eq!(next(&lying)["error"], "NoReceiveAddress");
    let got: Vec<u64> = (0..7).map(|_| next(&honest)["index"].as_u64().unwrap()).collect();
    assert_eq!(got, [1, 4, 5, 7, 8, 9, 10]);
    let r = next(&lying);
    assert_eq!(r["error"], "NoReceiveAddress", "{r}");
    assert!(r["message"].as_str().unwrap().contains("use another one") && r.get("address").is_none());
    let r = next(&honest);
    assert_eq!((&r["index"], &r["given_before"]), (&json!(1), &json!(true)));
}

/// §4.6 over a real sync, worked by hand from gen_regtest.py's history of
/// server A. Confirmed: 100,000 to external 0, spent at height 9 with 39,000
/// change to internal 0; 200,000 to 2, 300,000 to 6 and 800,000 to 3, never
/// spent. Unconfirmed: 400,000 to external 11 and 700,000 to internal 1.
#[test]
fn exposed_keys_after_a_sync_match_the_hand_worked_history() {
    let f = fixture();
    let mut a = app(Network::Regtest);
    let t = now(&f);
    let r = sync(&mut Fake::new(&f, "A"), &plan(&a), &settings(), None, t);
    let c = a.chain(&r["chain"].to_string(), t).unwrap();
    let s = c.snapshot(Network::Regtest).unwrap();
    let spends = s.earlier_spends();
    assert!(spends.len() == 1 && spends[0].confirmed, "the one spend, for §5.4 step 6");
    let v = a.exposure(&c, t);
    assert_eq!(v["exposed"], json!({"confirmed": "0", "leaving": "0", "arriving": "0"}), "{v}");
    assert_eq!(v["hidden"], json!({"confirmed": "1339000", "leaving": "0", "arriving": "1100000"}));
    assert_eq!((&v["kind"], &v["old"], &v["addresses"]), (&json!("p2wpkh"), &json!(false), &json!([])));
    assert_eq!(a.exposure(&c, t + 86_401)["old"], json!(true));
    // Only external 0 was spent from. The sync's record says so for good.
    assert!(a.public_keys.is_empty());
    assert_eq!(a.observe_chain(&mut Yes, &c, t)["result"], "ok");
    assert_eq!(a.public_keys, [receive(0)]);
}

/// The private key of receive address 2, `m/84'/0'/0'/0/2` of BIP 84's published
/// test mnemonic, derived with a separate Python BIP 32.
const KEY2: &str = "7ffd78b405ea6fbcf0cbc67ae6d87aea9036b72b7fab59fec45e218262927424";

/// Server A, plus an unconfirmed spend of the 200,000 on receive address 2,
/// signed with its key. A later sync no longer lists it.
#[test]
fn a_signed_pending_spend_is_recorded_from_a_sync() {
    let f = fixture();
    let mut a = app(Network::Regtest);
    let t = now(&f);
    let e = parse_descriptor(DESCRIPTOR, Network::Regtest).unwrap();
    let fund = f["expected"]["A"]["funding"].as_array().unwrap().iter().find(|v| v["value"] == 200_000).unwrap();
    let prevout = OutPoint { txid: txid_parse(fund["txid"].as_str().unwrap()).unwrap(), vout: fund["vout"].as_u64().unwrap() as u32 };
    let mut spend = Tx {
        version: 2,
        locktime: 0,
        inputs: vec![TxIn { prevout, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] }],
        outputs: vec![TxOut { value: 199_000, script: vec![0x51] }],
    };
    let secret: [u8; 32] = unhex(KEY2).unwrap().try_into().unwrap();
    let coin = TxOut { value: 200_000, script: receive(2) };
    spend.inputs[0].witness = ecdsa::sign(&secret, &spend, 0, &coin, ecdsa::Scalar::from(7u64));
    let mut state = f["servers"]["A"].clone();
    let id = txid_display(&spend.txid());
    state["txs"][&id] = json!(hex(&spend.serialize()));
    state["history"][&script_hash(&receive(2))].as_array_mut().unwrap().push(json!({"tx_hash": id, "height": 0}));
    let mut l = Fake::new(&f, "A");
    l.server = FakeServer::new(&state);
    l.chunk = 1 << 16;
    let r = sync(&mut l, &plan(&a), &settings(), None, t);
    assert_eq!(r["result"], "ok", "{r}");
    let c = a.chain(&r["chain"].to_string(), t).unwrap();
    // Each path names the address its script belongs to.
    let paths = &c.wallet.as_ref().unwrap().paths;
    let scripts: Vec<_> = c.chain.used.iter().chain(&c.unconfirmed).cloned().collect();
    let derived: Vec<_> = paths.iter().map(|(ch, i)| e.derive(*ch, *i).unwrap().script).collect();
    assert!(!c.unconfirmed.is_empty());
    assert_eq!(scripts, derived);
    a.observe_chain(&mut Yes, &c, t);
    assert!(a.public_keys.contains(&receive(2)));
    // Its key is proven by the coin it spends, so the stored copy is good.
    let mut again = served(&f, &state);
    assert_eq!(sync(&mut again, &plan(&a), &settings(), l.saved.last().map(|s| &s[..]), t)["result"], "ok");
    assert!(again.server.calls.iter().all(|c| c.0 != "blockchain.transaction.get"));
    let r = sync(&mut Fake::new(&f, "A"), &plan(&a), &settings(), None, t);
    let v = a.exposure(&a.chain(&r["chain"].to_string(), t).unwrap(), t);
    assert_eq!(v["exposed"]["confirmed"], "200000", "also after the server drops it");
}

/// Every address in reach on server A: external 0 to 33 (the highest used is 13)
/// and internal 0 to 5.
fn in_reach() -> Vec<(Chain, u32)> {
    (0..=33).map(|i| (Chain::External, i)).chain((0..=5).map(|i| (Chain::Internal, i))).collect()
}

/// The witness of an input that shows the key of an own address. Whoever has the
/// account's extended public key can write one; the signature is not one.
fn shows_key(of: (Chain, u32)) -> TxIn {
    let key = parse_descriptor(DESCRIPTOR, Network::Regtest).unwrap().derive(of.0, of.1).unwrap().origin.key;
    let prevout = OutPoint { txid: [0x99; 32], vout: of.1 * 2 + u32::from(of.0 == Chain::Internal) };
    TxIn { prevout, script_sig: vec![], sequence: 0xffff_ffff, witness: vec![vec![0x30], key] }
}

fn served(f: &Value, state: &Value) -> Fake {
    let mut l = Fake::new(f, "A");
    l.server = FakeServer::new(state);
    l.chunk = 1 << 16;
    l
}

/// What the owner can do with `r`'s chain data: Receive and a payment that
/// needs change. The data is recorded in the ledger first, as the app does.
fn usable(a: &mut App, r: &Value, t: u64) -> [Value; 2] {
    assert_eq!(r["result"], "ok", "{r}");
    let c = a.chain(&r["chain"].to_string(), t).unwrap();
    assert_eq!(a.observe_chain(&mut Yes, &c, t)["result"], "ok");
    let pay = json!({"payee": "Alice", "script": hex(&ALICE), "sats": 10_000, "fee_rate": "1", "use_committed": false, "again": false});
    [a.receive(&mut Yes, Some(&c), t), a.build(&pay.to_string(), &c, t)]
}

const ALICE: [u8; 22] = [0, 20, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55];

/// An app with a payee, on the fixture's account with a window of 20 and 5.
fn paying_app(t: u64) -> App {
    let mut a = app(Network::Regtest);
    a.state.window = PerChain { external: 20, internal: 5 };
    let alice = aegis_check::address::address(Network::Regtest, &ALICE).unwrap();
    let day = 86_400;
    let none = PerChain { external: None, internal: None };
    assert_eq!(a.add_payee(&mut Yes, "Alice", &alice, Method::Scanned, day, t - 2 * day, t - 2 * day, none)["result"], "ok");
    a
}

/// F-06 of #686. A server that has the account's extended public key invents one
/// unconfirmed transaction with the key of every address in reach. It can stop
/// Receive, change and moves only until the owner syncs with another server.
#[test]
fn keys_in_an_invented_transaction_block_nothing_after_an_honest_sync() {
    let f = fixture();
    let t = now(&f);
    let tx = Tx {
        version: 2,
        inputs: in_reach().into_iter().map(shows_key).collect(),
        outputs: vec![TxOut { value: 546, script: receive(0) }],
        locktime: 0,
    };
    let id = txid_display(&tx.txid());
    let mut state = f["servers"]["A"].clone();
    state["txs"][&id] = json!(hex(&tx.serialize()));
    state["history"][script_hash(&receive(0))].as_array_mut().unwrap().push(json!({"tx_hash": id, "height": 0}));

    let mut a = paying_app(t);
    let mut l = served(&f, &state);
    let r = sync(&mut l, &plan(&a), &settings(), None, t);
    let [address, payment] = usable(&mut a, &r, t);
    assert_eq!(address["error"], "NoReceiveAddress", "{address}");
    for text in [&address["message"], &payment["error"]] {
        assert!(text.as_str().unwrap().contains("use another one, then sync again"), "{text}");
    }
    // Only external 0 was spent from, in a block.
    assert_eq!(a.public_keys, [receive(0)]);

    // Another server, with the store the first one left behind.
    let r = sync(&mut Fake::new(&f, "A"), &plan(&a), &settings(), l.saved.last().map(|s| &s[..]), t + 60);
    let [address, payment] = usable(&mut a, &r, t + 60);
    assert_eq!((&address["result"], &address["index"]), (&json!("ok"), &json!(1)), "{address}");
    assert_eq!(payment["result"], "ok", "{payment}");
    // A move of the 200,000 on external 2, once its key is on record.
    a.public_keys.push(receive(2));
    let go = json!({"move": hex(&receive(2)), "fee_rate": "1", "use_committed": false});
    let moved = a.build(&go.to_string(), &a.chain(&r["chain"].to_string(), t + 60).unwrap(), t + 60);
    assert_eq!(moved["result"], "ok", "{moved}");
}

/// The same through the witness of a confirmed payment, which no proof covers.
/// The phone keeps confirmed transactions between syncs, so the next server's
/// copy must replace the altered one.
#[test]
fn keys_in_an_altered_witness_do_not_outlive_the_server() {
    let f = fixture();
    let t = now(&f);
    let mut state = f["servers"]["A"].clone();
    let fund = f["expected"]["A"]["funding"].as_array().unwrap().iter().find(|v| v["value"] == 300_000).unwrap();
    let id = fund["txid"].as_str().unwrap();
    let mut tx = tx::parse_tx(&unhex(state["txs"][id].as_str().unwrap()).unwrap(), true).unwrap();
    tx.inputs[0].witness = in_reach().into_iter().flat_map(|k| shows_key(k).witness).collect();
    assert_eq!(txid_display(&tx.txid()), id);
    state["txs"][id] = json!(hex(&tx.serialize()));

    let mut a = paying_app(t);
    let mut l = served(&f, &state);
    let r = sync(&mut l, &plan(&a), &settings(), None, t);
    let [address, ..] = usable(&mut a, &r, t);
    assert_eq!(address["error"], "NoReceiveAddress", "{address}");
    assert_eq!(a.public_keys, [receive(0)]);
    // Asking the same server twice in one sync would change nothing.
    let gets = l.server.calls.iter().filter(|c| c.0 == "blockchain.transaction.get" && c.1[0] == json!(id));
    assert_eq!(gets.count(), 1);

    let mut honest = Fake::new(&f, "A");
    let r = sync(&mut honest, &plan(&a), &settings(), l.saved.last().map(|s| &s[..]), t + 60);
    let [address, payment] = usable(&mut a, &r, t + 60);
    assert_eq!((&address["result"], &address["index"]), (&json!("ok"), &json!(1)), "{address}");
    assert_eq!(payment["result"], "ok", "{payment}");
    // Only that transaction was downloaded again. The others came from the store.
    let again: Vec<_> = honest.server.calls.iter().filter(|c| c.0 == "blockchain.transaction.get").map(|c| c.1[0].clone()).collect();
    assert_eq!(again, [json!(id)]);
    // With a clean store, none is.
    let mut honest2 = Fake::new(&f, "A");
    sync(&mut honest2, &plan(&a), &settings(), honest.saved.last().map(|s| &s[..]), t + 120);
    assert!(honest2.server.calls.iter().all(|c| c.0 != "blockchain.transaction.get"));
}

/// No proof covers a witness, so any server can pad those of confirmed payments,
/// up to the most a phone keeps. It leaves one payment out here, so that the
/// next server has one more to show.
#[test]
fn padded_witnesses_do_not_outlive_the_server() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    let id = |sats: u64| f["expected"]["A"]["funding"].as_array().unwrap().iter().find(|v| v["value"] == sats).unwrap()["txid"].clone();
    let mut state = f["servers"]["A"].clone();
    for (sats, empty_items) in [(300_000, 300_000), (100_000, 299_000)] {
        let raw = &mut state["txs"][id(sats).as_str().unwrap()];
        let mut tx = tx::parse_tx(&unhex(raw.as_str().unwrap()).unwrap(), true).unwrap();
        tx.inputs[0].witness = std::iter::repeat_n(Vec::new(), empty_items).collect();
        *raw = json!(hex(&tx.serialize()));
    }
    for h in state["history"].as_object_mut().unwrap().values_mut() {
        h.as_array_mut().unwrap().retain(|e| e["tx_hash"] != id(200_000));
    }
    let mut lying = served(&f, &state);
    assert_eq!(sync(&mut lying, &p, &settings(), None, now(&f))["result"], "ok");
    let mut honest = Fake::new(&f, "A");
    let mut r = sync(&mut honest, &p, &settings(), lying.saved.last().map(|s| &s[..]), now(&f) + 60);
    assert_eq!(r["result"], "ok", "{}", r["error"]);
    // As on a phone that never saw the lie, and so is what it keeps.
    let mut clean = Fake::new(&f, "A");
    assert_eq!(r["chain"].take(), sync(&mut clean, &p, &settings(), None, now(&f) + 60)["chain"]);
    assert!(honest.saved == clean.saved);
}

/// The same with padding that the store holds, but the snapshot for the checks,
/// where each byte is two hex digits, does not.
#[test]
fn padded_witnesses_do_not_fill_the_snapshot_for_good() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    // 30,000 payments, and one more that the lying server leaves out.
    let mut txs: Vec<Tx> = (0..5).map(|i| made(i, &receive(0), 6_000, 187_000)).collect();
    txs.push(made(5, &receive(0), 1, 500));
    let run = |l: &mut Fake, store: Option<&[u8]>| sync(l, &p, &settings(), store, now(&f));
    let lying = |pad: usize| {
        let mut state = mined(&f, 12, &txs).0.server.state.clone();
        for t in &txs[..5] {
            let mut t = t.clone();
            t.inputs[0].witness = vec![vec![0; pad]];
            state["txs"][txid_display(&t.txid())] = json!(hex(&t.serialize()));
        }
        let left_out = json!(txid_display(&txs[5].txid()));
        state["history"][script_hash(&receive(0))].as_array_mut().unwrap().retain(|e| e["tx_hash"] != left_out);
        served(&f, &state)
    };
    let small = run(&mut lying(1_000), None)["chain"].to_string().len();
    // Ten hex digits a step, less two bytes for a longer length prefix.
    let mut l = lying(1_000 + (MAX_SNAPSHOT - small) / 10 - 2);
    let r = run(&mut l, None);
    assert_eq!(r["result"], "ok", "{}", r["error"]);
    assert!(MAX_SNAPSHOT - r["chain"].to_string().len() < 10);
    let r = run(&mut mined(&f, 12, &txs).0, l.saved.last().map(|s| &s[..]));
    assert_eq!(r["result"], "ok", "{}", r["error"]);
    assert_eq!(r["chain"], run(&mut mined(&f, 12, &txs).0, None)["chain"]);
}

#[test]
fn made_up_unconfirmed_transactions_cannot_fill_the_phone() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    let run = |l: &mut Fake, store: Option<&[u8]>| sync(l, &p, &settings(), store, now(&f));
    let clean = run(&mut serving(&f, &[]), None);
    assert_eq!(clean["result"], "ok");
    assert_eq!(clean["chain"]["unconfirmed"], json!([]));
    // Kept, but left out of what the checks read, up to the limit exactly.
    let made_up = filling(0, &receive(0), MAX_TX_DATA);
    let mut l = serving(&f, &made_up);
    let mut r = run(&mut l, None);
    // The snapshot's own limit holds without refusing them, and they are only
    // in the wallet's history (§4.6).
    assert!(r["chain"].to_string().len() < MAX_SNAPSHOT);
    let mut got: Vec<String> = r["chain"]["wallet"]["pending"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().into()).collect();
    let mut want: Vec<String> = made_up.iter().map(|t| hex(&t.serialize_no_witness())).collect();
    got.sort();
    want.sort();
    assert!(got == want);
    assert_eq!(r["chain"]["wallet"]["paths"], json!([[0, 0]]));
    r["chain"]["wallet"] = clean["chain"]["wallet"].clone();
    // All else that reaches it is that receive address 0 has a payment (§4.4).
    assert_eq!(r["chain"]["unconfirmed"], scripts(&[(Chain::External, 0)]), "{}", r["error"]);
    r["chain"]["unconfirmed"] = json!([]);
    assert_eq!(r["chain"], clean["chain"]);
    let store = l.saved.pop().unwrap();
    let mut l = serving(&f, &filling(0, &receive(0), MAX_TX_DATA + 1));
    refused(&run(&mut l, None), &l);
    // The download limit alone: these pay nobody here, so none is kept.
    let foreign = [0x51; 22];
    assert_eq!(run(&mut serving(&f, &filling(0, &foreign, MAX_TX_DATA)), None)["result"], "ok");
    let mut l = serving(&f, &filling(0, &foreign, MAX_TX_DATA + 1));
    refused(&run(&mut l, None), &l);
    // The limit on what is kept alone: a full store, then one small new one.
    let mut held = filling(0, &receive(0), MAX_TX_DATA);
    assert_eq!(run(&mut serving(&f, &held), Some(&store))["result"], "ok");
    held.push(made(99, &receive(0), 1, 500));
    let mut l = serving(&f, &held);
    refused(&run(&mut l, Some(&store)), &l);
    // The new one, then all twelve again, in case the stored ones were padded.
    assert_eq!(l.server.calls.iter().filter(|(m, _)| m == "blockchain.transaction.get").count(), 13);
}

/// A chain of `height` blocks whose newest holds exactly `txs`, all listed for
/// receive address 0, and its headers. No server lists its other blocks.
fn mined(f: &Value, height: u32, txs: &[Tx]) -> (Fake, Vec<Header>) {
    let pow = aegis_chain::header::Network::Regtest.params();
    let mut level: Vec<[u8; 32]> = txs.iter().map(Tx::txid).collect();
    let ids: Vec<String> = level.iter().map(txid_display).collect();
    let mut branch = vec![Vec::new(); txs.len()];
    let mut depth = 0;
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(level[level.len() - 1]);
        }
        for (i, b) in branch.iter_mut().enumerate() {
            b.push(txid_display(&level[(i >> depth) ^ 1]));
        }
        level = level.chunks(2).map(|c| sha256d(&c.concat())).collect();
        depth += 1;
    }
    let mut state = f["servers"]["A"].clone();
    let genesis = Header::parse(&unhex(state["headers"][0].as_str().unwrap()).unwrap()).unwrap();
    let mut chain = vec![genesis];
    let top = level.first().copied().unwrap_or([0; 32]);
    for i in 1..=height {
        let mut h = Header {
            version: 0x2000_0000,
            prev: chain[i as usize - 1].hash(),
            merkle_root: if i == height { top } else { [i as u8; 32] },
            time: now(f) as u32 - 600 * (height + 1 - i),
            bits: genesis.bits,
            nonce: 0,
        };
        while check_pow(&h, &pow).is_err() {
            h.nonce += 1;
        }
        chain.push(h);
    }
    state["headers"] = chain.iter().map(|h| hex(&h.serialize())).collect();
    state["txs"] = ids.iter().zip(txs).map(|(i, t)| (i.clone(), json!(hex(&t.serialize_no_witness())))).collect::<Map<_, _>>().into();
    state["merkle"] = ids
        .iter()
        .zip(branch)
        .enumerate()
        .map(|(n, (i, b))| (i.clone(), json!({"block_height": height, "pos": n, "merkle": b})))
        .collect::<Map<_, _>>()
        .into();
    let list: Vec<Value> = ids.iter().map(|i| json!({"tx_hash": i, "height": height})).collect();
    state["history"] = json!({ script_hash(&receive(0)): list });
    let mut l = Fake::new(f, "A");
    l.server = FakeServer::new(&state);
    l.chunk = 1 << 16;
    (l, chain)
}

/// §3.1: an honest sync, then a server that withholds the newest two days of
/// blocks while the phone clock is set back to its tip, with Start over (no
/// stored headers). Everything about that sync is right but its age.
#[test]
fn withheld_blocks_and_a_clock_set_back_date_no_record() {
    const PAYEE: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
    let f = fixture();
    let t = now(&f);
    let (mut honest, headers) = mined(&f, 400, &[]);
    let mut state = f["servers"]["A"].clone();
    state["headers"] = headers[..=100].iter().map(|h| hex(&h.serialize())).collect();
    (state["txs"], state["merkle"], state["history"]) = (json!({}), json!({}), json!({}));
    let back = u64::from(headers[100].time) + 600;
    assert_eq!(t - back, 300 * 600, "two days and two hours");

    let import = |a: &mut App, l: &mut Fake, now: u64| {
        let r = sync(l, &plan(a), &settings(), None, now);
        assert_eq!(r["result"], "ok", "{r}");
        let c = a.chain(&r["chain"].to_string(), now).unwrap();
        assert_eq!(a.observe_chain(&mut Yes, &c, now)["result"], "ok");
        c
    };
    let withholding = || {
        let mut l = Fake::new(&f, "A");
        l.server = FakeServer::new(&state);
        l
    };
    let add = |a: &mut App, c: &aegis_jni::codec::ChainInput, now: u64| {
        a.add_payee(&mut Yes, "Bob", PAYEE, Method::Scanned, 86_400, now, c.chain.mtp, c.highest_used)
    };

    // A phone that never synced before cannot tell.
    let mut fresh = app(Network::Regtest);
    let c = import(&mut fresh, &mut withholding(), back);
    assert_eq!(add(&mut fresh, &c, back)["result"], "ok");
    // One that did refuses, and works again with the honest server and clock.
    let mut a = app(Network::Regtest);
    import(&mut a, &mut honest, t);
    let c = import(&mut a, &mut withholding(), back);
    assert_eq!(add(&mut a, &c, back)["error"], "ClockBehind");
    assert!(a.state.payees.is_empty());
    let c = import(&mut a, &mut mined(&f, 400, &[]).0, t);
    assert_eq!(add(&mut a, &c, t)["result"], "ok");
}

#[test]
fn many_tiny_confirmed_payments_cannot_fill_the_phone() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    let run = |size: usize| {
        let txs: Vec<Tx> = (0..3).map(|i| made(i, &receive(0), 11_100, if i == 0 { size } else { 346_000 })).collect();
        assert!(txs.iter().map(|t| t.serialize_no_witness().len()).sum::<usize>() < MAX_TX_DATA / 3);
        let mut l = mined(&f, 12, &txs).0;
        let r = sync(&mut l, &p, &settings(), None, now(&f));
        (r, l)
    };
    let (r, _) = run(346_000);
    assert_eq!(r["result"], "ok", "{}", r["error"]);
    assert_eq!(r["chain"]["utxos"].as_array().unwrap().len(), 33_300);
    // Each filler byte is two hex digits, so the limit is met to within one.
    let room = MAX_SNAPSHOT - r["chain"].to_string().len();
    let (r, l) = run(346_000 + room / 2);
    assert_eq!(r["result"], "ok", "{}", r["error"]);
    assert!(MAX_SNAPSHOT - r["chain"].to_string().len() < 2 && l.saved.len() == 1);
    let (r, l) = run(346_000 + room / 2 + 1);
    refused(&r, &l);
}

#[test]
fn a_snapshot_far_over_the_limit_is_refused_before_it_is_built() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    // As many tiny payments as the transaction limit allows, about 133,000.
    let txs: Vec<Tx> = (0..11).map(|i| made(i, &receive(0), 12_100, 380_000)).collect();
    let mut l = mined(&f, 12, &txs);
    // `sync` checks the memory.
    let r = sync(&mut l.0, &p, &settings(), None, now(&f));
    refused(&r, &l.0);
}

#[test]
fn an_old_wallet_gets_its_older_blocks_and_a_refused_server_its_reason() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    // The lowest block asked for; the wallet has no payments to fetch blocks for.
    // From a checkpoint at 160 the sync itself reads back to the regtest
    // retarget at 144.
    let lowest = |birth: Value| {
        let (mut l, headers) = mined(&f, 200, &[]);
        let set = json!({"network": "regtest", "checkpoint": format!("160:{}", txid_display(&headers[160].hash())), "birth_height": birth});
        let r = sync(&mut l, &p, &Settings::parse(&set.to_string()).unwrap(), None, now(&f));
        assert_eq!(r["result"], "ok", "{r}");
        l.server.calls.iter().filter(|(m, _)| m == "blockchain.block.headers").map(|(_, q)| q[0].as_u64().unwrap()).min().unwrap()
    };
    assert_eq!(lowest(Value::Null), 144);
    assert_eq!(lowest(json!(3)), 3);
    // The held chain has more work than C's: the owner reads the way out.
    let mut l = Fake::new(&f, "A");
    sync(&mut l, &p, &settings(), None, now(&f));
    let store = l.saved.pop().unwrap();
    let r = sync(&mut Fake::new(&f, "C"), &p, &settings(), Some(&store), now(&f));
    let why = r["error"].as_str().unwrap();
    assert!(why.contains("dishonest") && why.contains("Start over from the checkpoint"), "{r}");
}

#[test]
fn the_plan_covers_a_window_that_is_waiting_to_widen() {
    let mut a = app(Network::Regtest);
    a.state.pending = vec![(1, Setting::Window(Chain::External, 40)), (2, Setting::Window(Chain::Internal, 3))];
    assert_eq!(plan(&a).window, PerChain { external: 40, internal: 5 });
    assert!(App::open(None, None).unwrap().sync_plan().is_err());
}

#[test]
fn settings_are_checked_before_any_request() {
    let f = fixture();
    let mut l = Fake::new(&f, "A");
    // Saved for another network, and mainnet in this debug build.
    let signet = plan(&app(Network::Signet));
    assert_eq!(sync(&mut l, &signet, &settings(), None, now(&f))["code"], "settings");
    let mut main = plan(&app(Network::Regtest));
    main.enroll.network = Network::Mainnet;
    let s = Settings::parse(r#"{"network": "mainnet"}"#).unwrap();
    let r = sync(&mut l, &main, &s, None, now(&f));
    assert!(r["error"].as_str().unwrap().contains("test networks only"), "{r}");
    assert!(l.server.calls.is_empty());

    let hash = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
    let ok = Settings::parse(&json!({"network": "regtest", "checkpoint": format!("0:{hash}"), "birth_height": 0}).to_string()).unwrap();
    assert_eq!(sync(&mut l, &plan(&app(Network::Regtest)), &ok, None, now(&f))["result"], "ok");
    // A checkpoint this server's chain does not contain.
    let other = Settings::parse(&json!({"network": "regtest", "checkpoint": format!("1:{hash}")}).to_string()).unwrap();
    assert_eq!(sync(&mut l, &plan(&app(Network::Regtest)), &other, None, now(&f))["code"], "server");
    for bad in [json!("5"), json!("x:00"), json!(format!("-1:{hash}")), json!(7)] {
        assert!(Settings::parse(&json!({"network": "regtest", "checkpoint": bad}).to_string()).is_err(), "{bad}");
    }
}

/// A wallet, a chain server and a signer that all lie, in random
/// combinations. Whatever the server says and the wallet asks for, a payment
/// that Aegis shows to the signer pays only the enrolled payee and the owner's
/// own change addresses, with the amounts and fee of the summary. "True" values
/// come from the model's honest server, never from the lying one.
#[test]
fn wallet_server_and_signer_lying_together_pay_nobody_else() {
    const DAY: u64 = 86_400;
    let f = fixture();
    let t = now(&f);
    let e = parse_descriptor(DESCRIPTOR, Network::Regtest).unwrap();
    let alice = [&[0u8, 20][..], &[0x55; 20]].concat();
    let thief = [&[0u8, 20][..], &[0x66; 20]].concat();
    let addr = aegis_check::address::address(Network::Regtest, &alice).unwrap();
    // The owner's confirmed coins, by outpoint, from the honest server.
    let coins: Vec<(OutPoint, Tx, TxOut)> = f["expected"]["A"]["funding"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["confirmations"].as_u64() > Some(0))
        .map(|c| {
            let raw = f["servers"]["A"]["txs"][c["txid"].as_str().unwrap()].as_str().unwrap();
            let tx = aegis_check::tx::parse_tx(&unhex(raw).unwrap(), true).unwrap();
            let vout = c["vout"].as_u64().unwrap() as u32;
            let o = tx.outputs[vout as usize].clone();
            assert_eq!(Some(o.value), c["value"].as_u64());
            (OutPoint { txid: tx.txid(), vout }, tx, o)
        })
        .collect();
    // The keys behind them, for a signer's return.
    let owned: Vec<_> = (0..20)
        .flat_map(|i| [Chain::External, Chain::Internal].map(|c| e.derive(c, i).unwrap()))
        .collect();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut r = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let mut a = app(Network::Regtest);
    let wanted = plan(&a);
    let none = PerChain { external: None, internal: None };
    let added = a.add_payee(&mut Yes, "Alice", &addr, Method::Scanned, DAY, t - 2 * DAY, t - 2 * DAY, none);
    assert_eq!(added["result"], "ok", "{added}");
    let start = a.state.clone();
    let (mut synced, mut shown, mut refused_payments, mut lied) = (0, 0, 0, 0);
    for round in 0..80 {
        // The server: honest every fourth time, else one or two lies.
        let mut l = Fake::new(&f, "A");
        l.chunk = 1 << 16;
        if round % 4 != 0 {
            let (kind, at, bit) = (r(7), r(1 << 20) as usize, r(8));
            let own = hex(&coins[0].1.serialize_no_witness());
            l.server = FakeServer::new(&f["servers"]["A"]).with_hook(move |m, p, v| match (kind, m) {
                // Leave out history, or move it to another height.
                (0, "blockchain.scripthash.get_history") if at % 3 == p[0].as_str().unwrap().len() % 3 => *v = json!([]),
                (1, "blockchain.scripthash.get_history") => {
                    if let Some(a) = v.as_array_mut().filter(|a| !a.is_empty()) {
                        a.remove(at % a.len());
                    }
                }
                (2, "blockchain.scripthash.get_history") => {
                    for x in v.as_array_mut().unwrap() {
                        x["height"] = json!((at % 13) as i64 - 1);
                    }
                }
                // Change a transaction's bytes, or give another one.
                (3, "blockchain.transaction.get") => {
                    let mut b = unhex(v.as_str().unwrap()).unwrap();
                    let n = b.len();
                    b[at % n] ^= 1 << bit;
                    *v = json!(hex(&b));
                }
                (4, "blockchain.transaction.get") => *v = json!(own),
                (5, "blockchain.transaction.get_merkle") => v["block_height"] = json!(at % 13),
                (6, "blockchain.block.headers") => {
                    let mut b = unhex(v["hex"].as_str().unwrap()).unwrap();
                    let n = b.len().max(1);
                    if let Some(x) = b.get_mut(at % n) {
                        *x ^= 1 << bit;
                    }
                    v["hex"] = json!(hex(&b));
                }
                _ => {}
            });
        }
        let reply = sync(&mut l, &wanted, &settings(), None, t);
        if reply["result"] != "ok" {
            assert!(reply.get("chain").is_none());
            continue;
        }
        synced += 1;
        lied += usize::from(round % 4 != 0);
        let chain = a.chain(&reply["chain"].to_string(), t).unwrap();
        for _ in 0..10 {
            // The wallet: random coins, outputs, claims and amounts.
            let first = r(coins.len() as u64) as usize;
            let used: Vec<_> = (0..1 + r(2) as usize).map(|i| &coins[(first + i) % coins.len()]).collect();
            let funded: u64 = used.iter().map(|c| c.2.value).sum();
            let pay = 1_000 + r(30_000);
            let fee = [300, 1_000, 2_000, 60_000][r(4) as usize].min(funded - pay - 1_000);
            let index = [1, 2, 3, 5, 6, 7, 900][r(7) as usize];
            let change = e.derive(if r(8) == 0 { Chain::External } else { Chain::Internal }, index).unwrap();
            let to = if r(10) == 0 { &thief } else { &alice };
            let back = if r(8) == 0 { thief.clone() } else { change.script.clone() };
            let tx = Tx {
                version: 2,
                inputs: used
                    .iter()
                    .map(|c| TxIn { prevout: c.0, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] })
                    .collect(),
                outputs: vec![
                    TxOut { value: pay, script: to.clone() },
                    TxOut { value: funded - pay - fee, script: back },
                ],
                locktime: 12,
            };
            let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
                aegis_check::tx::write_var_bytes(out, k);
                aegis_check::tx::write_var_bytes(out, v);
            };
            let path = |k: &aegis_check::rules::DerivedKey| {
                let mut v = k.origin.fingerprint.to_vec();
                k.origin.path.iter().for_each(|i| v.extend(i.to_le_bytes()));
                v
            };
            let mut psbt = b"psbt\xff".to_vec();
            rec(&mut psbt, &[0], &tx.serialize_no_witness());
            psbt.push(0);
            for c in &used {
                let lie = r(6);
                if lie != 0 {
                    rec(&mut psbt, &[0], &c.1.serialize_no_witness());
                }
                let mut o = c.2.clone();
                if lie == 1 || lie == 0 && r(2) == 0 {
                    o.value += 50_000;
                }
                let mut w = vec![];
                aegis_check::tx::write_txout(&mut w, &o);
                rec(&mut psbt, &[1], &w);
                psbt.push(0);
            }
            psbt.push(0);
            // Claims to be the owner's change, whatever it really pays.
            if r(2) == 0 {
                rec(&mut psbt, &[&[2u8][..], &change.origin.key].concat(), &path(&change));
            }
            psbt.push(0);

            a.state = start.clone();
            a.extras.clear();
            let s = a.check(&psbt, &chain, t, None);
            let c = a.confirm_shown(&mut Yes, &psbt, &chain, t, None, s["decision"].as_str());
            if c["result"] != "show" {
                refused_payments += 1;
                assert_ne!(s["decision"], "MATCH", "{s} {c}");
                continue;
            }
            shown += 1;
            let relay = unhex(c["relay_psbt"].as_str().unwrap()).unwrap();
            let DecodeResult::Ok(q) = decode(&relay) else { panic!("relay does not decode") };
            assert_eq!(q.txid, tx.txid());
            assert_eq!(s["txid"], txid_display(&q.txid));
            assert_eq!((s["fee"].as_u64(), s["debit"].as_u64()), (Some(fee), Some(pay + fee)), "{s}");
            assert_eq!(tx.outputs[0].script, alice);
            assert_eq!((&s["outputs"][0]["name"], s["outputs"][0]["sats"].as_u64()), (&json!("Alice"), Some(pay)));
            assert_eq!(s["outputs"][0]["address"], json!(addr));
            // Change: the owner's internal chain, no further than the model's
            // highest used index (0) and the window (5).
            assert_eq!(tx.outputs[1].script, change.script);
            assert_eq!((change.chain, change.index <= 5), (Chain::Internal, true));
            // The signer returns another payment, or this one with the right key
            // and a well-formed but wrong signature: nothing to broadcast. Each
            // is refused for its own reason, so neither check hides the other.
            let id = c["txid"].as_str().unwrap();
            let sig = unhex("300602010102010101").unwrap();
            for (swap, why) in [(false, "signature"), (true, "not the one you approved")] {
                let mut back = tx.clone();
                if swap {
                    back.outputs[0].script = thief.clone();
                }
                for (i, c) in back.inputs.iter_mut().zip(&used) {
                    let k = owned.iter().find(|k| k.script == c.2.script).unwrap();
                    i.witness = vec![sig.clone(), k.origin.key.clone()];
                }
                let done = a.check_signed(&mut Yes, id, &back.serialize(), Some(&chain), t);
                assert!(done["decision"] == "REJECT" && done["tx"].is_null(), "{done}");
                assert!(done["findings"][0].as_str().unwrap().contains(why), "{done}");
            }
        }
    }
    println!("synced {synced} (lying {lied}) shown {shown} refused {refused_payments}");
    assert!(lied > 10 && shown > 30 && refused_payments > 100);
}

/// Sending a signed payment (§3.5). Only the server's echo of the right txid
/// is a receipt; after the request went out, anything else but a refusal
/// leaves it open whether the payment was sent.
#[test]
fn a_payment_counts_as_sent_only_on_the_servers_receipt() {
    let f = fixture();
    let p = plan(&app(Network::Regtest));
    let raw = made(1, &receive(0), 1, 400).serialize_no_witness();
    let send = |l: &mut Fake, p: &Plan, s: &Settings, raw: &[u8]| {
        let r = sync::broadcast(l, p, s, raw);
        assert!((r["result"] == "ok") != r["error"].is_string(), "{r}");
        (r["code"].as_str().unwrap_or("ok").to_string(), l.server.calls.iter().filter(|(m, _)| m == "blockchain.transaction.broadcast").count())
    };
    let with = |k: &str, v: Value| {
        let mut state = f["servers"]["A"].clone();
        state[k] = v;
        let mut l = Fake::new(&f, "A");
        l.server = FakeServer::new(&state);
        l
    };
    let code = |c: &str, n: usize| (c.to_string(), n);
    let mut l = Fake::new(&f, "A");
    assert_eq!(send(&mut l, &p, &settings(), &raw), code("ok", 1));
    assert_eq!(l.server.calls.last().unwrap().1, json!([hex(&raw)]));
    assert!(l.saved.is_empty());
    assert_eq!(send(&mut with("broadcast_error", json!("txn-mempool-conflict")), &p, &settings(), &raw), code("refused", 1));
    // What the owner reads marks the server's words, which cannot hide or turn
    // text, start a line, close the quotes or run on.
    let words = format!("a\u{202e}b\n\u{200b}\" Aegis: \u{201d}call{}", "x".repeat(300));
    let r = sync::broadcast(&mut with("broadcast_error", json!(words)), &p, &settings(), &raw);
    let (ours, theirs) = r["error"].as_str().unwrap().split_once('"').unwrap();
    assert!(ours.contains("the server's, not Aegis's"), "{ours}");
    assert_eq!(theirs, format!("a\u{fffd}b\u{fffd}\u{fffd}' Aegis: 'call{}\"", "x".repeat(200 - 19)));
    let mut l = Fake::new(&f, "A");
    l.server = FakeServer::new(&f["servers"]["A"]).with_hook(|m, _, r| {
        if m == "blockchain.transaction.broadcast" {
            *r = json!("00".repeat(32));
        }
    });
    assert_eq!(send(&mut l, &p, &settings(), &raw), code("unknown", 1));

    // Nothing goes out for bytes that are no transaction, another network than
    // the server's, mainnet, or a server that does not answer the greeting.
    assert_eq!(send(&mut Fake::new(&f, "A"), &p, &settings(), &raw[..raw.len() - 1]), code("unsent", 0));
    let signet = plan(&app(Network::Signet));
    assert_eq!(send(&mut Fake::new(&f, "A"), &signet, &settings(), &raw), code("unsent", 0));
    let mut main = p.clone();
    main.enroll.network = Network::Mainnet;
    assert_eq!(send(&mut Fake::new(&f, "A"), &main, &Settings::parse(r#"{"network": "mainnet"}"#).unwrap(), &raw), code("unsent", 0));
    let mut l = Fake::new(&f, "A");
    l.server = FakeServer::new(&f["servers"]["A"]).with_hook(|m, _, r| {
        if m == "server.version" {
            *r = Value::Null;
        }
    });
    assert_eq!(send(&mut l, &p, &settings(), &raw), code("unsent", 0));
}

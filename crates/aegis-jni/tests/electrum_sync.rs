//! The app's Electrum sync (src/sync.rs) against the fake server and the
//! independently generated regtest chain of `aegis-chain`'s tests
//! (gen_regtest.py). Expected indices, amounts, confirmations and times come
//! from that Python model, not from the code under test.

#[path = "../../aegis-chain/tests/support/mod.rs"]
mod support;

use aegis_chain::electrum::Transport;
use aegis_check::address::Network;
use aegis_check::rules::{Chain, OutPoint, PerChain, TxOut};
use aegis_check::state::Setting;
use aegis_check::tx::{Tx, TxIn};
use aegis_jni::app::{parse_descriptor, App, Sink};
use aegis_jni::codec::{chain_parse, hex, txid_display};
use aegis_jni::sync::{sync, Link, Plan, Settings, MAX_TX_DATA};
use serde_json::{json, Value};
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
            let line = self.server.recv().ok()?;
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
    a.state.window.internal = 6;
    assert_eq!(a.chain(&chain, now(&f)).unwrap().chain.synced_at, 0);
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
}

/// Server A, and `n` made-up unconfirmed transactions of `size` bytes and a
/// bit, each paying another of the wallet's receive addresses.
fn padded(f: &Value, n: u32, size: usize) -> (Fake, Vec<String>) {
    let e = parse_descriptor(DESCRIPTOR, Network::Regtest).unwrap();
    let mut state = f["servers"]["A"].clone();
    let mut made = Vec::new();
    for i in 0..n {
        let script = e.derive(Chain::External, i).unwrap().script;
        let t = Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint { txid: [9; 32], vout: i },
                script_sig: vec![],
                sequence: 0xffff_ffff,
                witness: vec![],
            }],
            outputs: vec![TxOut { value: 1000, script: script.clone() }, TxOut { value: 0, script: vec![0x6a; size] }],
            locktime: 0,
        };
        let id = txid_display(&t.txid());
        let h = &mut state["history"][aegis_chain::electrum::script_hash(&script)];
        if h.is_null() {
            *h = json!([]);
        }
        h.as_array_mut().unwrap().push(json!({"tx_hash": id, "height": 0}));
        state["txs"][&id] = json!(hex(&t.serialize_no_witness()));
        made.push(id);
    }
    let mut l = Fake::new(f, "A");
    l.server = FakeServer::new(&state);
    l.chunk = 1 << 16;
    (l, made)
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
    // A payment to each of 0 to 11, invented: no address, on a phone that has
    // given none out and on one that has.
    let lying = read(&a, &mut padded(&f, 12, 1).0);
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

#[test]
fn made_up_unconfirmed_transactions_cannot_fill_the_phone() {
    let f = fixture();
    let a = app(Network::Regtest);
    let clean = sync(&mut Fake::new(&f, "A"), &plan(&a), &settings(), None, now(&f));
    // Under the limit they are fetched, but the snapshot is the same as without them.
    let (mut l, made) = padded(&f, 3, 100_000);
    let mut r = sync(&mut l, &plan(&a), &settings(), None, now(&f));
    assert_eq!(r["result"], "ok", "{r}");
    for id in &made {
        assert!(l.server.calls.iter().any(|(m, p)| m == "blockchain.transaction.get" && p[0] == json!(id)));
    }
    // Only the Receive screen's list differs: of 0/0 to 0/2, the model has
    // confirmed payments to 0/0 and 0/2, so 0/1 is new in it (§4.4).
    let mut clean = clean;
    let take = |v: &mut Value| v["chain"].as_object_mut().unwrap().remove("unconfirmed").unwrap();
    assert_eq!(take(&mut clean), scripts(&[(Chain::External, 11), (Chain::Internal, 1)]));
    assert_eq!(take(&mut r), scripts(&[(Chain::External, 1), (Chain::External, 11), (Chain::Internal, 1)]));
    assert_eq!(r["chain"], clean["chain"]);
    // Over it the sync fails, and neither the store nor a snapshot is kept.
    // Every script stays under aegis-chain's own limits of 400,000 bytes a
    // transaction and 16 MiB a sync.
    let n = 11;
    assert!(n * 390_000 > MAX_TX_DATA && n * 390_000 < 16 << 20);
    let (mut l, _) = padded(&f, n as u32, 390_000);
    let r = sync(&mut l, &plan(&a), &settings(), None, now(&f));
    assert_eq!(r["code"], "server", "{r}");
    assert!(r["error"].as_str().unwrap().contains("more data than this phone accepts"));
    assert!(l.saved.is_empty() && r.get("chain").is_none());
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

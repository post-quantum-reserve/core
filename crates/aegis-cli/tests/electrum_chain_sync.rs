//! End-to-end CLI tests for Electrum TCP header/Merkle sync (`sync-chain`,
//! `--electrum`, `--chain-cache`, `--checkpoint`, `--timeout-ms`), offline
//! `ChainSource` fallback, `State::observe_spends` reconciliation, window
//! coverage, and cache/file hardening (`aegis/phone-verifier.md` §§3.1, 4.2,
//! 5.3–5.6).
//!
//! Uses a local loopback TCP listener (`127.0.0.1:0`) serving real PoW-mined
//! regtest headers and binary Merkle branches — zero external network access.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aegis_chain::electrum::script_hash;
use aegis_chain::hash_to_display_hex;
use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{decode, non_witness_utxos, DecodeResult};
use aegis_check::rules::{Chain, OutPoint, ScriptKind, TxOut};
use aegis_check::state::{Setting, Status, Store};
use aegis_check::tx::{self, Tx, TxIn};
use aegis_cli::codec::{base64_decode, base64_encode, format_display_txid, hex_decode, hex_encode};
use aegis_cli::context::parse_context_json_with_optional_chain;
use aegis_cli::state_store::{seed_state_from_context, JsonStateStore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[allow(dead_code)]
#[path = "../../aegis-check/tests/support/ecdsa.rs"]
mod ecdsa;

fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

const REGTEST_BITS: u32 = 0x207f_ffff;
const H: u32 = 0x8000_0000;
const ONE_FP: [u8; 4] = [0xa5, 0x0e, 0x91, 0x5c];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "aegis_cli_electrum_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, contents).expect("write temp file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_file(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn run_bin(args: &[&str], stdin_data: Option<&[u8]>) -> (i32, Vec<u8>, String) {
    let bin = env!("CARGO_BIN_EXE_aegis-cli");
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn aegis-cli");
    if let Some(bytes) = stdin_data {
        let mut sin = child.stdin.take().expect("stdin pipe");
        sin.write_all(bytes).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait aegis-cli");
    (
        out.status.code().unwrap_or(-1),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_var(out: &mut Vec<u8>, key_type: u8, key_data: &[u8], val: &[u8]) {
    let mut k = vec![key_type];
    k.extend_from_slice(key_data);
    tx::write_var_bytes(out, &k);
    tx::write_var_bytes(out, val);
}

fn origin_bytes(fp: &[u8; 4], path: &[u32]) -> Vec<u8> {
    let mut out = fp.to_vec();
    for p in path {
        out.extend_from_slice(&p.to_le_bytes());
    }
    out
}

/// Real Bitcoin regtest genesis header (`0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206`).
fn regtest_genesis_header() -> [u8; 80] {
    let mut hdr = [0u8; 80];
    hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    let mut merkle_be =
        hex_decode("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
            .expect("genesis merkle");
    merkle_be.reverse();
    hdr[36..68].copy_from_slice(&merkle_be);
    hdr[68..72].copy_from_slice(&1_296_688_602u32.to_le_bytes());
    hdr[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
    hdr[76..80].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        hash_to_display_hex(&sha256d(&hdr)),
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    );
    hdr
}

fn merkle_levels(txids: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    assert!(!txids.is_empty());
    let mut levels = vec![txids.to_vec()];
    while levels.last().expect("non-empty").len() > 1 {
        let mut cur = levels.last().expect("non-empty").clone();
        if cur.len() % 2 == 1 {
            let last = *cur.last().expect("non-empty");
            cur.push(last);
        }
        let mut next = Vec::with_capacity(cur.len() / 2);
        for [left, right] in cur.as_chunks::<2>().0 {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(left);
            buf[32..64].copy_from_slice(right);
            next.push(sha256d(&buf));
        }
        levels.push(next);
    }
    levels
}

fn merkle_branch(levels: &[Vec<[u8; 32]>], mut pos: usize) -> Vec<String> {
    let mut branch = Vec::new();
    for lvl in &levels[..levels.len() - 1] {
        let mut padded = lvl.clone();
        if padded.len() % 2 == 1 {
            let last = *padded.last().expect("non-empty");
            padded.push(last);
        }
        branch.push(hash_to_display_hex(&padded[pos ^ 1]));
        pos >>= 1;
    }
    branch
}

fn coinbase_tx(height: u64) -> Vec<u8> {
    let mut sig = vec![8];
    sig.extend_from_slice(&height.to_le_bytes());
    let cb = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0u8; 32],
                vout: u32::MAX,
            },
            script_sig: sig,
            sequence: u32::MAX,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 5_000_000_000,
            script: hex_decode("00141111111111111111111111111111111111111111").expect("script"),
        }],
        locktime: 0,
    };
    cb.serialize_no_witness()
}

fn mine_regtest_header(prev_hash: [u8; 32], merkle_root: [u8; 32], time: u32) -> [u8; 80] {
    let mut hdr = [0u8; 80];
    hdr[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    hdr[4..36].copy_from_slice(&prev_hash);
    hdr[36..68].copy_from_slice(&merkle_root);
    hdr[68..72].copy_from_slice(&time.to_le_bytes());
    hdr[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
    for nonce in 0..=u32::MAX {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let h = sha256d(&hdr);
        // `0x207fffff` expands to `0x7fffff00..00` (big-endian), so top byte `< 0x7f`
        // strictly satisfies regtest PoW on ~50% of nonces.
        if h[31] < 0x7f {
            return hdr;
        }
    }
    panic!("failed to mine regtest header");
}

struct ElectrumChain {
    headers: Vec<[u8; 80]>,
    /// Display txid -> full raw transaction hex.
    txs: BTreeMap<String, String>,
    /// Internal OutPoint -> output script bytes (for indexing spends in scripthash history).
    outputs_by_outpoint: BTreeMap<OutPoint, Vec<u8>>,
    /// Display txid -> `{ block_height, pos, merkle }`.
    merkle: BTreeMap<String, Value>,
    /// Electrum scripthash hex -> `Vec<(height, tx_hash_display)>`.
    history: BTreeMap<String, Vec<(u64, String)>>,
    /// Raw transaction hex strings received via `blockchain.transaction.broadcast`.
    broadcast_calls: Vec<String>,
    /// Optional server-side JSON-RPC error returned on `blockchain.transaction.broadcast`.
    broadcast_error: Option<String>,
    /// Optional forged display-hex txid returned on `blockchain.transaction.broadcast`.
    broadcast_txid_override: Option<String>,
}

impl ElectrumChain {
    fn new() -> Self {
        Self {
            headers: vec![regtest_genesis_header()],
            txs: BTreeMap::new(),
            outputs_by_outpoint: BTreeMap::new(),
            merkle: BTreeMap::new(),
            history: BTreeMap::new(),
            broadcast_calls: Vec::new(),
            broadcast_error: None,
            broadcast_txid_override: None,
        }
    }

    fn mine_block(&mut self, time: u32, raw_wallet_txs: Vec<Vec<u8>>) -> u64 {
        let height = self.headers.len() as u64;
        let prev_hash = sha256d(self.headers.last().expect("genesis"));

        let mut all_raw = Vec::with_capacity(1 + raw_wallet_txs.len());
        all_raw.push(coinbase_tx(height));
        all_raw.extend(raw_wallet_txs);

        let mut parsed = Vec::with_capacity(all_raw.len());
        let mut txids = Vec::with_capacity(all_raw.len());
        for raw in &all_raw {
            let t = tx::parse_tx(raw, true).expect("valid block tx");
            txids.push(t.txid());
            parsed.push(t);
        }

        let levels = merkle_levels(&txids);
        let root = levels.last().expect("root")[0];
        let hdr = mine_regtest_header(prev_hash, root, time);
        self.headers.push(hdr);

        for (pos, (raw, t)) in all_raw.iter().zip(parsed.iter()).enumerate() {
            let txid = t.txid();
            let disp = format_display_txid(&txid);
            self.txs.insert(disp.clone(), hex_encode(raw));
            self.merkle.insert(
                disp.clone(),
                json!({
                    "block_height": height,
                    "pos": pos,
                    "merkle": merkle_branch(&levels, pos),
                }),
            );

            let mut touched_scripthashes = Vec::new();
            for (vout, o) in t.outputs.iter().enumerate() {
                self.outputs_by_outpoint.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    o.script.clone(),
                );
                let sh = script_hash(&o.script);
                if !touched_scripthashes.contains(&sh) {
                    touched_scripthashes.push(sh);
                }
            }
            for inp in &t.inputs {
                if let Some(prev_script) = self.outputs_by_outpoint.get(&inp.prevout) {
                    let sh = script_hash(prev_script);
                    if !touched_scripthashes.contains(&sh) {
                        touched_scripthashes.push(sh);
                    }
                }
            }
            for sh in touched_scripthashes {
                let list = self.history.entry(sh).or_default();
                if !list.iter().any(|(_, h_tx)| h_tx == &disp) {
                    list.push((height, disp.clone()));
                }
            }
        }
        height
    }

    fn answer(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        Ok(match method {
            "server.version" => json!(["LoopbackElectrum 1.0", "1.4"]),
            "blockchain.headers.subscribe" => json!({
                "height": self.headers.len() - 1,
                "hex": hex_encode(self.headers.last().expect("tip")),
            }),
            "blockchain.block.headers" => {
                let start = params[0].as_u64().ok_or("bad start")? as usize;
                let count = params[1].as_u64().ok_or("bad count")? as usize;
                let mut hex = String::new();
                let mut n = 0usize;
                for hdr in self.headers.iter().skip(start).take(count.min(2016)) {
                    hex.push_str(&hex_encode(hdr));
                    n += 1;
                }
                json!({ "count": n, "hex": hex, "max": 2016 })
            }
            "blockchain.scripthash.get_history" => {
                let sh = params[0].as_str().ok_or("bad scripthash")?;
                let items: Vec<Value> = self
                    .history
                    .get(sh)
                    .map(|entries| {
                        entries
                            .iter()
                            .map(|(h, tx_hash)| json!({ "height": h, "tx_hash": tx_hash }))
                            .collect()
                    })
                    .unwrap_or_default();
                Value::Array(items)
            }
            "blockchain.transaction.get" => {
                let tx_hash = params[0].as_str().ok_or("bad txid")?;
                Value::String(
                    self.txs
                        .get(tx_hash)
                        .cloned()
                        .ok_or_else(|| format!("unknown tx {tx_hash}"))?,
                )
            }
            "blockchain.transaction.get_merkle" => {
                let tx_hash = params[0].as_str().ok_or("bad txid")?;
                self.merkle
                    .get(tx_hash)
                    .cloned()
                    .ok_or_else(|| format!("unconfirmed tx {tx_hash}"))?
            }
            "blockchain.transaction.broadcast" => {
                let raw_hex = params[0].as_str().ok_or("missing raw tx hex")?.to_string();
                self.broadcast_calls.push(raw_hex.clone());
                if let Some(err) = &self.broadcast_error {
                    return Err(err.clone());
                }
                let raw = hex_decode(&raw_hex).map_err(|_| "bad raw tx hex".to_string())?;
                let parsed = tx::parse_tx(&raw, true).map_err(|e| format!("bad tx: {e:?}"))?;
                let disp = self
                    .broadcast_txid_override
                    .clone()
                    .unwrap_or_else(|| format_display_txid(&parsed.txid()));
                Value::String(disp)
            }
            other => return Err(format!("unknown method {other}")),
        })
    }
}

struct LoopbackServer {
    addr: String,
    chain: Arc<Mutex<ElectrumChain>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    fn start(initial: ElectrumChain) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr").to_string();
        let chain = Arc::new(Mutex::new(initial));
        let stop = Arc::new(AtomicBool::new(false));
        let chain_bg = Arc::clone(&chain);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
                let Ok(reader_stream) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(reader_stream);
                let mut writer = stream;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    if stop_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(req) = serde_json::from_str::<Value>(&line) else {
                        break;
                    };
                    let id = req["id"].clone();
                    let method = req["method"].as_str().unwrap_or("");
                    let params = &req["params"];
                    let reply = {
                        let mut guard = chain_bg.lock().expect("chain mutex");
                        match guard.answer(method, params) {
                            Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
                            Err(msg) => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": 1, "message": msg }
                            }),
                        }
                    };
                    if writeln!(writer, "{reply}").is_err() || writer.flush().is_err() {
                        break;
                    }
                }
            }
        });

        Self {
            addr,
            chain,
            stop,
            handle: Some(handle),
        }
    }

    fn mine_block(&self, time: u32, txs: Vec<Vec<u8>>) -> u64 {
        self.chain
            .lock()
            .expect("chain mutex")
            .mine_block(time, txs)
    }

    fn broadcast_calls(&self) -> Vec<String> {
        self.chain
            .lock()
            .expect("chain mutex")
            .broadcast_calls
            .clone()
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct OneFixture {
    doc: Value,
    enrollment: Enrollment,
    funding_raw: Vec<u8>,
    unsigned_tx: Tx,
    /// Host unsigned PSBT v0 deliberately OMITTING `NON_WITNESS_UTXO` (`0x00`),
    /// so P2WPKH Relay rebuild MUST source the full transaction from
    /// `Snapshot::prev_txs()` synced over Electrum.
    psbt_witness_utxo_only: Vec<u8>,
    /// Context JSON deliberately OMITTING `"chain"`.
    ctx_no_chain: Value,
    now: u64,
}

fn load_one_fixture() -> OneFixture {
    const NOW: u64 = 1_800_000_000;
    let doc: Value =
        serde_json::from_str(&repo_file("aegis/payments/experiments/regtest/one.json"))
            .expect("one.json");
    let ins = &doc["instruction"];
    let tpub_str = ins["account"].as_str().expect("tpub");
    let enrollment = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(tpub_str).expect("xpub"),
        fingerprint: ONE_FP,
        account_path: vec![84 + H, 1 + H, H],
    };

    let funding_raw = hex_decode(doc["funding"].as_str().expect("funding")).expect("hex");
    let funding_tx = tx::parse_tx(&funding_raw, true).expect("funding tx");
    let unsigned_raw = hex_decode(doc["approved"].as_str().expect("approved")).expect("hex");
    let unsigned_tx = tx::parse_tx(&unsigned_raw, false).expect("unsigned tx");

    let paths: Vec<(u32, u32)> = ins["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|i| {
            let p = i["path"].as_array().expect("path");
            (
                p[3].as_u64().expect("c") as u32,
                p[4].as_u64().expect("idx") as u32,
            )
        })
        .collect();

    let mut psbt_v0 = b"psbt\xff".to_vec();
    write_var(&mut psbt_v0, 0x00, &[], &unsigned_tx.serialize_no_witness());
    psbt_v0.push(0x00);
    for (txin, &(c, idx)) in unsigned_tx.inputs.iter().zip(&paths) {
        let ch = if c == 0 {
            Chain::External
        } else {
            Chain::Internal
        };
        let dk = enrollment.derive(ch, idx).expect("derive in");
        let mut wu = Vec::new();
        tx::write_txout(&mut wu, &funding_tx.outputs[txin.prevout.vout as usize]);
        // Witness UTXO + BIP32 derivation ONLY (no NON_WITNESS_UTXO!).
        write_var(&mut psbt_v0, 0x01, &[], &wu);
        write_var(
            &mut psbt_v0,
            0x06,
            &dk.origin.key,
            &origin_bytes(&ONE_FP, &dk.origin.path),
        );
        psbt_v0.push(0x00);
    }
    let change_idx = doc["change_index"].as_u64().expect("change_index") as u32;
    let change_dk = enrollment
        .derive(Chain::Internal, change_idx)
        .expect("derive chg");
    for txout in &unsigned_tx.outputs {
        if txout.script == change_dk.script {
            write_var(
                &mut psbt_v0,
                0x02,
                &change_dk.origin.key,
                &origin_bytes(&ONE_FP, &change_dk.origin.path),
            );
        }
        psbt_v0.push(0x00);
    }

    let amount = ins["amount"].as_u64().expect("amount");
    let fee_cap = ins["fee_cap"].as_u64().expect("fee_cap");
    let debit_cap = ins["debit_cap"].as_u64().expect("debit_cap");
    let recip_script = ins["recipient_script"].as_str().expect("recipient_script");

    let ctx_no_chain = json!({
        "network": "regtest",
        "now": NOW,
        "account": {
            "kind": "p2wpkh",
            "xpub": tpub_str,
            "fingerprint": "a50e915c",
            "account_path": "m/84'/1'/0'",
            "window": { "external": 20, "internal": 20 }
        },
        "payees": [{
            "name": "recipient",
            "scripts": [recip_script],
            "enrolled_at": NOW - 30 * 86_400,
            "cooling_off": 86_400,
            "cap": amount
        }],
        "rules": {
            "fee_rate_cap": 10,
            "fee_cap": fee_cap,
            "payment_cap": debit_cap,
            "day_cap": 10 * debit_cap,
            "month_cap": 100 * debit_cap,
            "allow_rbf": true
        },
        "intended": {
            "payee": "recipient",
            "amount": amount
        }
    });

    OneFixture {
        doc,
        enrollment,
        funding_raw,
        unsigned_tx,
        psbt_witness_utxo_only: psbt_v0,
        ctx_no_chain,
        now: NOW,
    }
}

fn seed_chain_with_funding(fx: &OneFixture) -> ElectrumChain {
    let mut chain = ElectrumChain::new();
    let t_base = (fx.now - 7200) as u32;
    chain.mine_block(t_base + 600, vec![fx.funding_raw.clone()]);
    for step in 2..=6u32 {
        chain.mine_block(t_base + step * 600, Vec::new());
    }
    chain
}

#[test]
fn end_to_end_electrum_sync_offline_cache_and_trezor_signed_relay_without_context_chain() {
    let fx = load_one_fixture();
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("e2e_sync");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "payment.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");
    let state_path = tmp.path.join("state.json");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");
    let state_s = state_path.to_str().expect("state");

    // Without `--electrum` or `--chain-cache`, omitting `"chain"` in context.json is refused.
    let (no_chain_code, _, no_chain_err) =
        run_bin(&["check", "--context", ctx_s, "--psbt", psbt_s], None);
    assert_eq!(no_chain_code, 1);
    assert!(
        no_chain_err.contains("missing required field 'chain'"),
        "{no_chain_err}"
    );

    // 1. `sync-chain` verifies PoW headers + Merkle proof over TCP and writes private cache.
    let (sc_code, sc_out, sc_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--json",
        ],
        None,
    );
    assert_eq!(sc_code, 0, "sync-chain failed: {sc_err}");
    assert!(sc_err.is_empty(), "{sc_err}");
    let sc_rep: Value = serde_json::from_slice(&sc_out).expect("sync json");
    assert_eq!(sc_rep["status"].as_str(), Some("SYNCED"));
    assert_eq!(sc_rep["tip"].as_u64(), Some(6));
    assert_eq!(sc_rep["synced_at"].as_u64(), Some(fx.now));
    assert!(sc_rep["utxos"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(sc_rep["spends"].as_u64(), Some(0));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cache_mode = fs::metadata(&cache_path)
            .expect("cache meta")
            .permissions()
            .mode();
        let lock_mode = fs::metadata(format!("{cache_s}.lock"))
            .expect("lock meta")
            .permissions()
            .mode();
        assert_eq!(cache_mode & 0o777, 0o600, "cache must be 0600");
        assert_eq!(lock_mode & 0o777, 0o600, "cache lock must be 0600");
    }

    // Stop the Electrum server completely: every subsequent step runs 100% offline!
    drop(srv);

    // 2. Offline `check --chain-cache` verifies funding + fee + outputs from cached Snapshot.
    let (chk_code, chk_out, chk_err) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--chain-cache",
            cache_s,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(chk_code, 0, "offline check failed: {chk_err}");
    let chk_rep: Value = serde_json::from_slice(&chk_out).expect("check json");
    assert_eq!(chk_rep["decision"].as_str(), Some("MATCH"));
    assert_eq!(chk_rep["txid"].as_str(), fx.doc["txid"].as_str());

    // 3. Offline `confirm --chain-cache` reconstructs witness-stripped `NON_WITNESS_UTXO`
    //    from `Snapshot::prev_txs()` even though the input PSBT carried only `WITNESS_UTXO`.
    assert!(
        non_witness_utxos(&fx.psbt_witness_utxo_only)
            .expect("parse input psbt")
            .iter()
            .all(Option::is_none),
        "input PSBT omitted NON_WITNESS_UTXO"
    );
    let (cf_code, cf_out, cf_err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--psbt",
            psbt_s,
        ],
        None,
    );
    assert_eq!(cf_code, 0, "offline confirm failed: {cf_err}");
    assert!(cf_err.is_empty(), "{cf_err}");
    let relay_psbt_bytes =
        base64_decode(String::from_utf8(cf_out).expect("utf8").trim()).expect("relay b64");
    assert!(matches!(decode(&relay_psbt_bytes), DecodeResult::Ok(_)));
    let rebuilt_nw = non_witness_utxos(&relay_psbt_bytes).expect("rebuilt nwutxos");
    assert!(
        rebuilt_nw.iter().all(Option::is_some),
        "Relay PSBT v0 must include reconstructed NON_WITNESS_UTXO for P2WPKH"
    );
    let relay_path = tmp.write("relay_approved.psbt", &relay_psbt_bytes);

    // 4. Offline `check-signed --chain-cache --state` verifies the Trezor-signed raw tx.
    let signed_hex = fx.doc["signed"].as_str().expect("signed hex");
    let (cs_code, cs_out, cs_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_path.to_str().expect("relay path"),
            "--signed",
            "-",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(cs_code, 0, "offline check-signed failed: {cs_err}");
    assert_eq!(String::from_utf8(cs_out).expect("utf8").trim(), signed_hex);
}

#[test]
fn electrum_unreachable_fallback_and_unsynced_sentinel_preserve_reject_over_hold() {
    let fx = load_one_fixture();
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("offline_fallback");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "honest.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");
    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");

    // Populate a valid cache first.
    let (sc_code, _, sc_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
        ],
        None,
    );
    assert_eq!(sc_code, 0, "{sc_err}");
    drop(srv);

    // Closed loopback port.
    let closed_port = TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let closed_addr = format!("127.0.0.1:{closed_port}");

    // A. Unreachable `--electrum` WITH fresh `--chain-cache` logs warning & succeeds offline (§5.5).
    let (code_a, out_a, err_a) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--electrum",
            &closed_addr,
            "--chain-cache",
            cache_s,
            "--timeout-ms",
            "200",
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(code_a, 0, "{err_a}");
    assert!(
        err_a.contains("warning: electrum sync failed")
            && err_a.contains("working offline from cached snapshot"),
        "expected offline fallback warning on stderr, got: {err_a}"
    );
    let rep_a: Value = serde_json::from_slice(&out_a).expect("json");
    assert_eq!(rep_a["decision"].as_str(), Some("MATCH"));

    // B0. Exact 24h boundary (`synced_at + 86_400`) is still fresh (`MATCH`).
    let exact_day_now = (fx.now + 86_400).to_string();
    let (code_b0, out_b0, err_b0) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--electrum",
            &closed_addr,
            "--chain-cache",
            cache_s,
            "--timeout-ms",
            "200",
            "--now",
            &exact_day_now,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        code_b0, 0,
        "exact 86_400s cache age must still MATCH: {err_b0}"
    );
    let rep_b0: Value = serde_json::from_slice(&out_b0).expect("json");
    assert_eq!(rep_b0["decision"].as_str(), Some("MATCH"));

    // B. Unreachable `--electrum` WITH stale `--chain-cache` (> 24h old, `86_401`s) -> HOLD (`stale_chain_data`).
    let stale_now = (fx.now + 86_401).to_string();
    let (code_b, out_b, err_b) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--electrum",
            &closed_addr,
            "--chain-cache",
            cache_s,
            "--timeout-ms",
            "200",
            "--now",
            &stale_now,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(code_b, 3, "{err_b}");
    let rep_b: Value = serde_json::from_slice(&out_b).expect("json");
    assert_eq!(rep_b["decision"].as_str(), Some("HOLD"));
    assert!(
        rep_b["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["tag"].as_str() == Some("stale_chain_data")),
        "missing stale_chain_data: {rep_b}"
    );

    // C. Unreachable `--electrum` WITHOUT `--chain-cache` AND `--now 500` (`<= 86_400`,
    //    exercising the `synced_at == 0` sentinel!):
    //    - Honest PSBT -> HOLD (exit 3, `stale_chain_data`), zero stdout on `confirm`.
    //    - Tampered PSBT with an unknown attacker output -> REJECT (exit 4, `unknown_output`
    //      wins over `stale_chain_data` per §5.6 `REJECT > HOLD`!).
    let mut low_clock_ctx = fx.ctx_no_chain.clone();
    low_clock_ctx["payees"][0]["enrolled_at"] = json!(0);
    let low_ctx_path = tmp.write(
        "low_ctx.json",
        &serde_json::to_vec_pretty(&low_clock_ctx).expect("ctx"),
    );
    let low_ctx_s = low_ctx_path.to_str().expect("low_ctx");

    let (code_c1, out_c1, err_c1) = run_bin(
        &[
            "check",
            "--context",
            low_ctx_s,
            "--electrum",
            &closed_addr,
            "--timeout-ms",
            "200",
            "--now",
            "500",
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        code_c1, 3,
        "honest unsynced check at now=500 must HOLD: {err_c1}"
    );
    let rep_c1: Value = serde_json::from_slice(&out_c1).expect("json");
    assert_eq!(rep_c1["decision"].as_str(), Some("HOLD"));
    assert!(
        rep_c1["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["tag"].as_str() == Some("stale_chain_data")),
        "missing stale_chain_data at now=500: {rep_c1}"
    );

    let unsynced_state = tmp.path.join("unsynced_state.json");
    let (cf_c1, cf_out_c1, cf_err_c1) = run_bin(
        &[
            "confirm",
            "--context",
            low_ctx_s,
            "--state",
            unsynced_state.to_str().expect("st"),
            "--electrum",
            &closed_addr,
            "--timeout-ms",
            "200",
            "--now",
            "500",
            "--psbt",
            psbt_s,
        ],
        None,
    );
    assert_eq!(cf_c1, 3, "{cf_err_c1}");
    assert!(cf_out_c1.is_empty());
    assert!(
        !unsynced_state.exists(),
        "refused confirm must not create state file"
    );

    // Build a tampered PSBT adding an unknown attacker output (`0x001422..22`).
    let mut tampered_tx = fx.unsigned_tx.clone();
    tampered_tx.outputs.push(TxOut {
        value: 1_000,
        script: hex_decode("00142222222222222222222222222222222222222222").expect("atk"),
    });
    let mut tampered_psbt = b"psbt\xff".to_vec();
    write_var(
        &mut tampered_psbt,
        0x00,
        &[],
        &tampered_tx.serialize_no_witness(),
    );
    tampered_psbt.push(0x00);
    tampered_psbt.extend(std::iter::repeat_n(
        0x00,
        tampered_tx.inputs.len() + tampered_tx.outputs.len(),
    ));
    let tampered_path = tmp.write("tampered.b64", base64_encode(&tampered_psbt).as_bytes());
    let tampered_s = tampered_path.to_str().expect("tampered");

    let (code_c2, out_c2, err_c2) = run_bin(
        &[
            "check",
            "--context",
            low_ctx_s,
            "--electrum",
            &closed_addr,
            "--timeout-ms",
            "200",
            "--now",
            "500",
            "--psbt",
            tampered_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        code_c2, 4,
        "REJECT must beat HOLD on unsynced offline fallback: {err_c2}"
    );
    let rep_c2: Value = serde_json::from_slice(&out_c2).expect("json");
    assert_eq!(rep_c2["decision"].as_str(), Some("REJECT"));

    let (cf_c2, cf_out_c2, cf_err_c2) = run_bin(
        &[
            "confirm",
            "--context",
            low_ctx_s,
            "--state",
            unsynced_state.to_str().expect("st"),
            "--electrum",
            &closed_addr,
            "--timeout-ms",
            "200",
            "--now",
            "500",
            "--psbt",
            tampered_s,
        ],
        None,
    );
    assert_eq!(cf_c2, 4, "{cf_err_c2}");
    assert!(cf_out_c2.is_empty());
    assert!(cf_err_c2.contains("TAMPERING ALERT"), "{cf_err_c2}");
}

#[test]
fn live_observe_spends_reconciles_5_vs_6_confirmations_across_sync_chain_confirm_and_check_signed()
{
    let fx = load_one_fixture();
    let mut initial_chain = seed_chain_with_funding(&fx);

    // Also fund a second owner coin at external index 5 (`200_000` sats) in block 6
    // so Payment 2 can test change-script reservation release after Payment 1 is voided.
    let ext5_dk = fx.enrollment.derive(Chain::External, 5).expect("ext5");
    let second_funding = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x99; 32],
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: vec![vec![0x30; 71], vec![0x02; 33]],
        }],
        outputs: vec![TxOut {
            value: 200_000,
            script: ext5_dk.script.clone(),
        }],
        locktime: 0,
    };
    let t_base = (fx.now - 3000) as u32;
    initial_chain.mine_block(t_base, vec![second_funding.serialize_no_witness()]);

    let srv = LoopbackServer::start(initial_chain);
    let tmp = TempDir::new("observe_spends");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let p1_path = tmp.write(
        "p1.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");
    let state_path = tmp.path.join("state.json");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let p1_s = p1_path.to_str().expect("p1");
    let cache_s = cache_path.to_str().expect("cache");
    let state_s = state_path.to_str().expect("state");

    // Confirm Payment 1 via live `--electrum` -> reserves `change_idx` in `state.json`.
    let (cf1_code, cf1_out, cf1_err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--psbt",
            p1_s,
        ],
        None,
    );
    assert_eq!(cf1_code, 0, "Payment 1 confirm failed: {cf1_err}");
    let p1_relay_bytes =
        base64_decode(String::from_utf8(cf1_out).expect("utf8").trim()).expect("b64");
    let p1_relay_path = tmp.write("p1_relay.psbt", &p1_relay_bytes);

    // Build Payment 2 spending `(second_funding, 0)` and reusing the SAME internal
    // `change_idx` reserved by Payment 1.
    let change_idx = fx.doc["change_index"].as_u64().expect("change_index") as u32;
    let change_dk = fx
        .enrollment
        .derive(Chain::Internal, change_idx)
        .expect("chg");
    let pay_amount = fx.doc["instruction"]["amount"].as_u64().expect("amount");
    let recip_script = hex_decode(
        fx.doc["instruction"]["recipient_script"]
            .as_str()
            .expect("recip"),
    )
    .expect("hex");
    let p2_tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: second_funding.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: pay_amount,
                script: recip_script,
            },
            TxOut {
                value: 200_000 - pay_amount - 500,
                script: change_dk.script.clone(),
            },
        ],
        locktime: 0,
    };
    let mut p2_psbt = b"psbt\xff".to_vec();
    write_var(&mut p2_psbt, 0x00, &[], &p2_tx.serialize_no_witness());
    p2_psbt.push(0x00);
    let mut wu2 = Vec::new();
    tx::write_txout(&mut wu2, &second_funding.outputs[0]);
    write_var(&mut p2_psbt, 0x01, &[], &wu2);
    write_var(
        &mut p2_psbt,
        0x06,
        &ext5_dk.origin.key,
        &origin_bytes(&ONE_FP, &ext5_dk.origin.path),
    );
    p2_psbt.push(0x00);
    p2_psbt.push(0x00); // recipient output map
    write_var(
        &mut p2_psbt,
        0x02,
        &change_dk.origin.key,
        &origin_bytes(&ONE_FP, &change_dk.origin.path),
    );
    p2_psbt.push(0x00);
    let p2_path = tmp.write("p2.b64", base64_encode(&p2_psbt).as_bytes());
    let p2_s = p2_path.to_str().expect("p2");

    // While Payment 1 is active, its reserved change script is still change for
    // Payment 2, because it is unused on chain (§5.3).
    let (p2_code, p2_out, _) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--psbt",
            p2_s,
            "--json",
        ],
        None,
    );
    assert_eq!(p2_code, 0);
    let p2_rep: Value = serde_json::from_slice(&p2_out).expect("json");
    assert_eq!(p2_rep["findings"], json!([]), "{p2_rep}");

    // Mine a conflicting spend of Payment 1's first input with 5 confirmations (< 6).
    let conflict_tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: fx.unsigned_tx.inputs[0].prevout,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: vec![vec![0x30; 71], vec![0x02; 33]],
        }],
        outputs: vec![TxOut {
            value: 10_000,
            script: hex_decode("00143333333333333333333333333333333333333333").expect("foreign"),
        }],
        locktime: 0,
    };
    assert_ne!(conflict_tx.txid(), fx.unsigned_tx.txid());
    srv.mine_block(t_base + 100, vec![conflict_tx.serialize_no_witness()]);
    for step in 2..=5u32 {
        srv.mine_block(t_base + step * 100, Vec::new());
    }

    // Sync at 5 confirmations: Payment 1 MUST NOT be voided yet (`5 < RELEASE_CONFIRMATIONS`).
    let (sc5_code, sc5_out, sc5_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--state",
            state_s,
            "--json",
        ],
        None,
    );
    assert_eq!(sc5_code, 0, "{sc5_err}");
    let sc5_rep: Value = serde_json::from_slice(&sc5_out).expect("json");
    assert_eq!(sc5_rep["spends"].as_u64(), Some(1));

    let st_at_5 = JsonStateStore::new(&state_path, Network::Regtest)
        .load_existing()
        .expect("state at 5 confs");
    assert!(
        st_at_5.approvals[0].status == Status::Released,
        "5 confirmations must not void Payment 1"
    );
    // Another transaction that spends its coin does not put Payment 1 on chain.
    let (_, out, _) = run_bin(&["check", "--context", ctx_s, "--state", state_s, "--chain-cache", cache_s, "--psbt", p1_s], None);
    assert!(!String::from_utf8_lossy(&out).contains("already on chain"));

    // Mine 1 more block -> `conflict_tx` now has 6 confirmations (`RELEASE_CONFIRMATIONS`)!
    srv.mine_block(t_base + 600, Vec::new());

    // Running `check-signed --electrum --state` reconciles the 6th confirmation BEFORE
    // checking broadcast eligibility, voiding Payment 1 and refusing broadcast with HOLD!
    let signed_hex = fx.doc["signed"].as_str().expect("signed hex");
    let (cs6_code, cs6_out, cs6_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            p1_relay_path.to_str().expect("p1 relay"),
            "--signed",
            "-",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(
        cs6_code, 3,
        "voided approval must not pass check-signed: {cs6_err}"
    );
    assert!(cs6_out.is_empty());

    let st_at_6 = JsonStateStore::new(&state_path, Network::Regtest)
        .load_existing()
        .expect("state at 6 confs");
    assert!(
        st_at_6.approvals[0].status == Status::Voided,
        "6 confirmations of conflicting spend must void Payment 1"
    );

    // And Payment 2 (reusing `change_idx`) can now be confirmed immediately (`MATCH`)!
    let (cf2_code, cf2_out, cf2_err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--psbt",
            p2_s,
        ],
        None,
    );
    assert_eq!(
        cf2_code, 0,
        "Payment 2 must MATCH once Payment 1 is voided at 6 confirmations: {cf2_err}"
    );
    assert!(!cf2_out.is_empty());

    // Mine 1 more block -> `conflict_tx` has 7 confirmations (`RELEASE_CONFIRMATIONS + 1`):
    // syncing again keeps Payment 1 voided and Payment 2 unsettled/released.
    srv.mine_block(t_base + 700, Vec::new());
    let (sc7_code, _, sc7_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--state",
            state_s,
        ],
        None,
    );
    assert_eq!(sc7_code, 0, "{sc7_err}");
    let st_at_7 = JsonStateStore::new(&state_path, Network::Regtest)
        .load_existing()
        .expect("state at 7 confs");
    assert_eq!(st_at_7.approvals[0].status, Status::Voided);
    assert_eq!(st_at_7.approvals[1].status, Status::Released);

    // Payment 2 is mined, one confirmation deep. Its own change is now used on
    // chain, which is no sign of a bad computer.
    let mut mined = p2_tx.clone();
    mined.inputs[0].witness = vec![vec![0x30; 71], vec![0x02; 33]];
    srv.mine_block(t_base + 800, vec![mined.serialize_no_witness()]);
    for cmd in ["check", "confirm"] {
        let args = [cmd, "--context", ctx_s, "--state", state_s, "--electrum", &srv.addr, "--chain-cache", cache_s, "--psbt", p2_s];
        let (code, out, err) = run_bin(&args, None);
        let text = format!("{}{err}", String::from_utf8_lossy(&out));
        assert_eq!((code, text.contains("already on chain")), (3, true), "{cmd}: {text}");
        assert!(!text.contains("TAMPERING"), "{cmd}: {text}");
    }
}

/// A payment on hold here that is on chain anyway, seen live and from the cache
/// alone. A wrong amount is still refused.
#[test]
fn a_held_payment_that_is_on_chain_raises_no_alert_live_or_from_the_cache() {
    let mut fx = load_one_fixture();
    fx.ctx_no_chain["rules"]["payment_cap"] = json!(1);
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("mined_while_held");
    let ctx = tmp.write("ctx.json", fx.ctx_no_chain.to_string().as_bytes());
    let psbt = tmp.write("p.b64", base64_encode(&fx.psbt_witness_utxo_only).as_bytes());
    let (state, cache) = (tmp.path.join("state.json"), tmp.path.join("chain.bin"));
    let run = |cmd: &str, more: &[&str]| {
        let mut args = Vec::from([cmd]);
        for (flag, path) in [("--context", &ctx), ("--psbt", &psbt), ("--state", &state), ("--chain-cache", &cache)] {
            args.extend([flag, path.to_str().expect("path")]);
        }
        args.extend(more);
        let (code, out, err) = run_bin(&args, None);
        (code, String::from_utf8_lossy(&out).into_owned() + &err)
    };
    let live = ["--electrum", srv.addr.as_str()];
    assert_eq!(run("confirm", &live).0, 2);
    srv.mine_block(fx.now as u32, Vec::from([fx.unsigned_tx.serialize_no_witness()]));
    for cmd in ["check", "confirm", "release"] {
        for chain in [&live[..], &[]] {
            let (code, text) = run(cmd, chain);
            assert_eq!((code, text.contains("signed another way"), text.contains("TAMPERING")), (3, true, false), "{cmd} {chain:?}: {text}");
        }
        let (code, text) = run(cmd, &["--intended", "recipient:1"]);
        assert_eq!((code, text.contains("already on chain")), (4, false), "{cmd}: {text}");
    }
    // Never approved here, the same payment keeps the alert.
    fs::remove_file(&state).expect("remove");
    let (code, text) = run("check", &live);
    assert_eq!((code, text.contains("TAMPERING")), (4, true), "{text}");
}

#[test]
fn settled_vs_pending_window_coverage_and_post_sync_owner_payee_guard() {
    let fx = load_one_fixture();
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("window_and_guard");

    // 1. Sync `chain.bin` with a narrow window `(13, 6)` covering `one.json`'s external index 12.
    let mut narrow_ctx = fx.ctx_no_chain.clone();
    narrow_ctx["account"]["window"] = json!({ "external": 13, "internal": 6 });
    let ctx_path = tmp.write(
        "narrow_ctx.json",
        &serde_json::to_vec_pretty(&narrow_ctx).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "payment.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");
    let state_path = tmp.path.join("state.json");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");
    let state_s = state_path.to_str().expect("state");

    let (sc_code, _, sc_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
        ],
        None,
    );
    assert_eq!(sc_code, 0, "{sc_err}");

    // Seed `state.json` at window `(13, 6)` with a PENDING widening to `(25, 6)`
    // taking effect at `due = fx.now - 6000` (before tip MTP `fx.now - 5400`).
    let loaded = parse_context_json_with_optional_chain(
        &serde_json::to_string(&narrow_ctx).expect("ctx str"),
    )
    .expect("parse ctx");
    let due: u64 = fx.now - 6000;
    let mut st = seed_state_from_context(&loaded.ctx);
    st.pending.push((due, Setting::Window(Chain::External, 25)));
    let mut store = JsonStateStore::new(&state_path, Network::Regtest);
    store.commit(&st).expect("commit seeded state");

    // Before `due` (`--now (due - 50)`): pending widening has NOT settled yet, so
    // `settled.window` is still `(13, 6)` and offline `--chain-cache` MUST MATCH!
    let before_due = (due - 50).to_string();
    let (pre_code, pre_out, pre_err) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--now",
            &before_due,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        pre_code, 0,
        "unsettled pending window widening must not invalidate cached (13, 6) snapshot: {pre_err}"
    );
    let pre_rep: Value = serde_json::from_slice(&pre_out).expect("json");
    assert_eq!(pre_rep["decision"].as_str(), Some("MATCH"));

    // After `due` on BOTH clocks (`--now fx.now`, `snap.mtp > due`): pending widening
    // settles to `(25, 6)` > cached `(13, 6)` -> offline `--chain-cache` MUST HOLD (`stale_chain_data`)!
    let (post_code, post_out, post_err) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        post_code, 3,
        "settled wider window (25, 6) must HOLD until chain cache rescans: {post_err}"
    );
    let post_rep: Value = serde_json::from_slice(&post_out).expect("json");
    assert_eq!(post_rep["decision"].as_str(), Some("HOLD"));
    assert!(
        post_rep["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["tag"].as_str() == Some("stale_chain_data")),
        "expected stale_chain_data: {post_rep}"
    );

    // Also verify low clock `--now 700` (`<= 86_400`) with a settled wider window `(25, 6)`
    // (`due = 500`, `payees[0].enrolled_at = 0`) STILL HOLDs (`unsynced` sentinel guard!).
    let mut st_low = seed_state_from_context(&loaded.ctx);
    st_low.payees[0].addresses[0].added_at = 0;
    st_low
        .pending
        .push((500, Setting::Window(Chain::External, 25)));
    let low_state_path = tmp.path.join("low_state.json");
    JsonStateStore::new(&low_state_path, Network::Regtest)
        .commit(&st_low)
        .expect("commit low state");
    let (low_code, low_out, _) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--state",
            low_state_path.to_str().expect("low_state"),
            "--chain-cache",
            cache_s,
            "--now",
            "700",
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(low_code, 3, "uncovered window at now=700 must still HOLD");
    let low_rep: Value = serde_json::from_slice(&low_out).expect("json");
    assert_eq!(low_rep["decision"].as_str(), Some("HOLD"));

    // Re-running WITH live `--electrum` rescans `(25, 6)`, updates `chain.bin`, and MATCHes!
    let (rescan_code, rescan_out, rescan_err) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        rescan_code, 0,
        "live rescan of (25, 6) failed: {rescan_err}"
    );
    let rescan_rep: Value = serde_json::from_slice(&rescan_out).expect("json");
    assert_eq!(rescan_rep["decision"].as_str(), Some("MATCH"));

    // 2. Post-sync owner-payee collision guard (§4.2):
    //    With `window = (13, 6)` and pre-sync `highest_used = null`, JSON parsing only
    //    derives `[0, 13)`, so external index 20 is NOT yet visible at parse time —
    //    but once Electrum sync finds `one.json`'s confirmed output at external index 12,
    //    `highest_used.external = Some(12)` stretches the derived range to `[0, 26)`,
    //    uncovering index 20 and causing `verify_payees_not_owner` to exit 1!
    let ext20_dk = fx.enrollment.derive(Chain::External, 20).expect("ext20");
    let mut colliding_ctx = fx.ctx_no_chain.clone();
    colliding_ctx["account"]["window"] = json!({ "external": 13, "internal": 6 });
    colliding_ctx["payees"]
        .as_array_mut()
        .expect("payees")
        .push(json!({
            "name": "sneaky_self",
            "scripts": [hex_encode(&ext20_dk.script)],
            "enrolled_at": fx.now - 30 * 86_400,
            "cooling_off": 86_400
        }));
    let col_ctx_path = tmp.write(
        "colliding_ctx.json",
        &serde_json::to_vec_pretty(&colliding_ctx).expect("ctx"),
    );
    let (col_code, col_out, col_err) = run_bin(
        &[
            "check",
            "--context",
            col_ctx_path.to_str().expect("col_ctx"),
            "--electrum",
            &srv.addr,
            "--psbt",
            psbt_s,
        ],
        None,
    );
    assert_eq!(col_code, 1, "post-sync owner-payee collision must exit 1");
    assert!(col_out.is_empty());
    assert!(
        col_err.contains("derived from the owner's own account (§4.2)"),
        "expected §4.2 own-script refusal, got: {col_err}"
    );
}

#[test]
fn chain_cache_tamper_symlink_network_and_flag_boundaries_fail_closed() {
    let fx = load_one_fixture();
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("boundaries");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "payment.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");

    let (sc_code, _, sc_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
        ],
        None,
    );
    assert_eq!(sc_code, 0, "{sc_err}");

    // 1. Corrupting header bytes or confirmed Merkle/tx bytes in `chain.bin` fails closed with exit 1.
    let raw_cache = fs::read(&cache_path).expect("read cache");
    // The last proof ends before the two u32 scan counts that close the store.
    for (label, offset) in [("header", 24usize), ("merkle_tail", raw_cache.len() - 12)] {
        let mut mutated = raw_cache.clone();
        mutated[offset] ^= 0xff;
        let corrupt_path = tmp.write(&format!("corrupt_{label}.bin"), &mutated);
        let (cor_code, cor_out, cor_err) = run_bin(
            &[
                "check",
                "--context",
                ctx_s,
                "--chain-cache",
                corrupt_path.to_str().expect("corrupt"),
                "--psbt",
                psbt_s,
            ],
            None,
        );
        assert_eq!(
            cor_code,
            1,
            "{label} offset={offset} len={} out={} err={cor_err}",
            raw_cache.len(),
            String::from_utf8_lossy(&cor_out)
        );
        assert!(cor_err.contains("invalid chain cache"), "{cor_err}");
    }

    // 2. Symlinked `--chain-cache` or `<cache>.lock` is refused with exit 1.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_cache = tmp.path.join("sym_cache.bin");
        symlink(&cache_path, &sym_cache).expect("symlink cache");
        let (sym_code, _, sym_err) = run_bin(
            &[
                "check",
                "--context",
                ctx_s,
                "--chain-cache",
                sym_cache.to_str().expect("sym"),
                "--psbt",
                psbt_s,
            ],
            None,
        );
        assert_eq!(sym_code, 1);
        assert!(sym_err.contains("symlink"), "{sym_err}");

        let target_lock = tmp.write("target.lock", b"");
        let real_cache2 = tmp.path.join("cache2.bin");
        fs::copy(&cache_path, &real_cache2).expect("copy cache");
        let sym_lock = tmp.path.join("cache2.bin.lock");
        symlink(&target_lock, &sym_lock).expect("symlink lock");
        let (lock_code, _, lock_err) = run_bin(
            &[
                "check",
                "--context",
                ctx_s,
                "--chain-cache",
                real_cache2.to_str().expect("cache2"),
                "--psbt",
                psbt_s,
            ],
            None,
        );
        assert_eq!(lock_code, 1);
        assert!(lock_err.contains("symlink"), "{lock_err}");
    }

    // 3. Explicit `"testnet3"` context is refused for header sync (`aegis-chain` supports Testnet4).
    let mut tn3_ctx = fx.ctx_no_chain.clone();
    tn3_ctx["network"] = json!("testnet3");
    let tn3_path = tmp.write("tn3.json", &serde_json::to_vec(&tn3_ctx).expect("tn3"));
    let (tn3_code, _, tn3_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            tn3_path.to_str().expect("tn3"),
            "--electrum",
            &srv.addr,
        ],
        None,
    );
    assert_eq!(tn3_code, 1);
    assert!(
        tn3_err.contains("not supported for header sync"),
        "{tn3_err}"
    );

    // 4. `"keys"`-mode account is refused for `aegis-chain` sync.
    let dk0 = fx.enrollment.derive(Chain::External, 0).expect("dk0");
    let mut keys_ctx = fx.ctx_no_chain.clone();
    keys_ctx["account"] = json!({
        "kind": "p2wpkh",
        "fingerprint": "a50e915c",
        "keys": [{
            "chain": "external",
            "index": 0,
            "script": hex_encode(&dk0.script),
            "origin": {
                "key": hex_encode(&dk0.origin.key),
                "fingerprint": "a50e915c",
                "path": "m/84'/1'/0'/0/0"
            }
        }]
    });
    let keys_path = tmp.write("keys.json", &serde_json::to_vec(&keys_ctx).expect("keys"));
    let (keys_code, _, keys_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            keys_path.to_str().expect("keys"),
            "--electrum",
            &srv.addr,
        ],
        None,
    );
    assert_eq!(keys_code, 1);
    assert!(keys_err.contains("not 'keys'"), "{keys_err}");

    // 5. Missing `--state` file on `sync-chain --state`, orphan `--checkpoint` / `--timeout-ms`,
    //    and out-of-range `--timeout-ms` all fail closed with exit 1.
    let missing_st = tmp.path.join("does_not_exist.json");
    let (ms_code, _, _) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--state",
            missing_st.to_str().expect("ms"),
        ],
        None,
    );
    assert_eq!(ms_code, 1);

    for bad_args in [
        &[
            "check",
            "--context",
            ctx_s,
            "--psbt",
            psbt_s,
            "--timeout-ms",
            "500",
        ][..],
        &[
            "check",
            "--context",
            ctx_s,
            "--psbt",
            psbt_s,
            "--checkpoint",
            "0:0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        ][..],
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--timeout-ms",
            "10",
        ][..],
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--checkpoint",
            "bad",
        ][..],
    ] {
        let (b_code, _, _) = run_bin(bad_args, None);
        assert_eq!(b_code, 1, "expected exit 1 for {bad_args:?}");
    }
}

#[test]
fn multi_chunk_backfill_persists_progress_and_loads_caches_above_16_mib() {
    let fx = load_one_fixture();
    let mut chain = ElectrumChain::new();

    // Block 1 holds `one.json`'s real funding transaction (more than `2 * MAX_NEW_HEADERS`
    // below our pinned checkpoint at height `215_000`!).
    let t_start = (fx.now - 300_000) as u32;
    chain.mine_block(t_start + 1, vec![fx.funding_raw.clone()]);

    // Append hash-linked headers `2..=212_000` below/at the pinned checkpoint
    // (`212_000 - (212_000 % 2016) = 211_680 > 2 * MAX_NEW_HEADERS = 210_240`, so
    // `--backfill-to 0` crosses two `TooManyHeaders` chunks AND serializes > 16 MiB!).
    let cp_height = 212_000u64;
    chain.headers.reserve(cp_height as usize);
    let mut prev_hash = sha256d(chain.headers.last().expect("block 1"));
    for h in 2..=cp_height {
        let mut hdr = [0u8; 80];
        hdr[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
        hdr[4..36].copy_from_slice(&prev_hash);
        hdr[68..72].copy_from_slice(&(t_start + h as u32).to_le_bytes());
        hdr[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
        prev_hash = sha256d(&hdr);
        chain.headers.push(hdr);
    }
    let cp_hash_hex = hash_to_display_hex(&prev_hash);
    let cp_arg = format!("{cp_height}:{cp_hash_hex}");

    // Mine 1 real PoW block at `212_001` above the checkpoint so `HeaderChain::sync`
    // also exercises full PoW + MTP rules above the checkpoint.
    chain.mine_block((fx.now - 60) as u32, Vec::new());
    assert_eq!(chain.headers.len() as u64 - 1, cp_height + 1);

    let srv = LoopbackServer::start(chain);
    let tmp = TempDir::new("deep_backfill");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "payment.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("large_chain.bin");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");

    // 1. Verify multi-chunk backfill (`base: 211_680 -> 106_560 -> 1_440 -> 0`) persists
    //    its `> 16 MiB` progress even when forward `cs.sync` subsequently fails on an
    //    invalid tip header at `212_002`.
    srv.chain.lock().expect("mutex").headers.push([0u8; 80]);
    let (fail_code, _, fail_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--checkpoint",
            &cp_arg,
            "--backfill-to",
            "0",
            "--timeout-ms",
            "60000",
        ],
        None,
    );
    assert_eq!(fail_code, 1, "bad tip above checkpoint must fail sync");
    assert!(fail_err.contains("electrum sync failed"), "{fail_err}");
    let partial_len = fs::metadata(&cache_path).expect("partial meta").len();
    assert!(
        partial_len > 16 * 1024 * 1024,
        "expected > 16 MiB persisted backfill cache, got {partial_len} bytes"
    );

    // Because `large_chain.bin` has `synced_at == 0`, offline `check` loads the `> 16 MiB`
    // cache and clamps to HOLD (`stale_chain_data`).
    let (p_chk_code, p_chk_out, p_chk_err) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--chain-cache",
            cache_s,
            "--checkpoint",
            &cp_arg,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(p_chk_code, 3, "{p_chk_err}");
    let p_chk_rep: Value = serde_json::from_slice(&p_chk_out).expect("json");
    assert_eq!(p_chk_rep["decision"].as_str(), Some("HOLD"));

    // 2. Restore the valid tip `212_001` and resume `sync-chain` on `large_chain.bin`
    //    WITHOUT `--backfill-to`: persisted `base_height == 0` is kept, and `funding_raw`'s
    //    Merkle proof at height 1 verifies!
    srv.chain.lock().expect("mutex").headers.pop();
    let (sc_code, sc_out, sc_err) = run_bin(
        &[
            "sync-chain",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--checkpoint",
            &cp_arg,
            "--timeout-ms",
            "60000",
            "--json",
        ],
        None,
    );
    assert_eq!(sc_code, 0, "resume on persisted backfill failed: {sc_err}");
    let sc_rep: Value = serde_json::from_slice(&sc_out).expect("sync json");
    assert_eq!(sc_rep["base_height"].as_u64(), Some(0));
    assert_eq!(sc_rep["tip"].as_u64(), Some(cp_height + 1));
    assert!(sc_rep["utxos"].as_u64().unwrap_or(0) >= 1);

    let cache_len = fs::metadata(&cache_path).expect("cache meta").len();
    assert!(
        cache_len > 16 * 1024 * 1024,
        "expected > 16 MiB cache file, got {cache_len} bytes"
    );

    drop(srv);

    // 3. Offline `check --chain-cache large_chain.bin` loads the `> 16 MiB` synced cache
    //    using `MAX_CHAIN_CACHE_BYTES` (not the 16 MiB PSBT input limit) and MATCHes!
    let (chk_code, chk_out, chk_err) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--chain-cache",
            cache_s,
            "--checkpoint",
            &cp_arg,
            "--psbt",
            psbt_s,
            "--json",
        ],
        None,
    );
    assert_eq!(
        chk_code, 0,
        "offline check on >16 MiB chain cache failed: {chk_err}"
    );
    let chk_rep: Value = serde_json::from_slice(&chk_out).expect("check json");
    assert_eq!(chk_rep["decision"].as_str(), Some("MATCH"));
}

#[test]
fn check_signed_broadcast_relays_verified_tx_only_on_match_and_never_broadcasts_bad_returns() {
    use aegis_qr::ur::UrEncoder;

    let fx = load_one_fixture();
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("broadcast_e2e");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "payment.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");
    let state_path = tmp.path.join("state.json");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");
    let state_s = state_path.to_str().expect("state");

    let signed_hex = fx.doc["signed"].as_str().expect("signed hex");
    let expected_txid = fx.doc["txid"].as_str().expect("txid");

    // 1. Usage checks: `--broadcast` requires BOTH `--electrum` and `--state` (exit 1, 0 RPCs).
    let (u_code, u_out, u_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            psbt_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(u_code, 1);
    assert!(u_out.is_empty());
    assert!(u_err.contains("requires --electrum"), "{u_err}");
    assert!(srv.broadcast_calls().is_empty());

    let (ns_code, ns_out, ns_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--electrum",
            &srv.addr,
            "--approved-psbt",
            psbt_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(ns_code, 1, "missing --state must fail usage: {ns_err}");
    assert!(ns_out.is_empty());
    assert!(ns_err.contains("requires --state"), "{ns_err}");
    assert!(srv.broadcast_calls().is_empty());

    // 2. Confirm payment over live Electrum TCP (`confirm --format ur`) to record Released state.
    let (cf_code, cf_out, cf_err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--psbt",
            psbt_s,
            "--format",
            "ur",
        ],
        None,
    );
    assert_eq!(cf_code, 0, "confirm failed: {cf_err}");
    let relay_ur_path = tmp.write("relay.ur", &cf_out);
    let relay_ur_s = relay_ur_path.to_str().expect("relay ur");

    // 3. Held / voided / mined state gates block broadcast BEFORE touching `blockchain.transaction.broadcast`.
    let base_state_doc: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("state")).expect("json");
    for status_name in ["held", "voided", "mined"] {
        let mut alt = base_state_doc.clone();
        alt["approvals"][0]["status"] = json!(status_name);
        let alt_path = tmp.write(
            &format!("state_{status_name}.json"),
            &serde_json::to_vec(&alt).expect("alt json"),
        );
        let (g_code, g_out, g_err) = run_bin(
            &[
                "check-signed",
                "--context",
                ctx_s,
                "--state",
                alt_path.to_str().expect("alt"),
                "--electrum",
                &srv.addr,
                "--chain-cache",
                cache_s,
                "--approved-psbt",
                relay_ur_s,
                "--signed",
                "-",
                "--broadcast",
            ],
            Some(signed_hex.as_bytes()),
        );
        assert_eq!(g_code, 3, "status={status_name}: {g_err}");
        assert!(g_out.is_empty());
        assert!(
            srv.broadcast_calls().is_empty(),
            "status={status_name} must never broadcast"
        );
    }

    // 4. Post-sign tampering (§8.2: "A bad signed transaction is never broadcast"):
    //    (a) flipped ECDSA signature byte -> REJECT (4), evidence exported, 0 broadcast calls!
    let mut bad_sig_raw = hex_decode(signed_hex).expect("signed raw");
    let flip = bad_sig_raw.len() - 40;
    bad_sig_raw[flip] ^= 0x01;
    let ev_path = tmp.path.join("postsign_ev.json");
    let (bad_code, bad_out, bad_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_ur_s,
            "--signed",
            "-",
            "--export-evidence",
            ev_path.to_str().expect("ev"),
            "--broadcast",
        ],
        Some(hex_encode(&bad_sig_raw).as_bytes()),
    );
    assert_eq!(bad_code, 4, "{bad_err}");
    assert!(bad_out.is_empty());
    assert!(bad_err.contains("TAMPERING ALERT:"), "{bad_err}");
    assert!(bad_err.contains("EMERGENCY ACTION:"), "{bad_err}");
    assert!(ev_path.exists());
    assert!(
        srv.broadcast_calls().is_empty(),
        "tampered signature must NEVER be broadcast"
    );

    //    (b) unapproved transaction (substituted output value) in `--json --broadcast` mode
    //        -> REJECT (4), `"broadcast": false`, 0 broadcast calls!
    let mut wrong_tx = tx::parse_tx(&hex_decode(signed_hex).expect("raw"), true).expect("parse");
    wrong_tx.outputs[0].value -= 1;
    let (w_code, w_out, w_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_ur_s,
            "--signed",
            "-",
            "--json",
            "--broadcast",
        ],
        Some(hex_encode(&wrong_tx.serialize()).as_bytes()),
    );
    assert_eq!(w_code, 4, "{w_err}");
    let w_rep: Value = serde_json::from_slice(&w_out).expect("wrong json");
    assert_eq!(w_rep["decision"].as_str(), Some("REJECT"));
    assert_eq!(w_rep["broadcast"].as_bool(), Some(false));
    assert!(w_rep["tx_hex"].is_null());
    assert!(
        srv.broadcast_calls().is_empty(),
        "unapproved transaction must NEVER be broadcast"
    );

    // 5. Happy path A (text mode) from a multipart BC-UR `ur:crypto-psbt` unfinalized signed PSBT!
    let signed_tx = tx::parse_tx(&hex_decode(signed_hex).expect("raw"), true).expect("signed tx");
    let mut unfinalized_psbt = b"psbt\xff".to_vec();
    write_var(
        &mut unfinalized_psbt,
        0x00,
        &[],
        &fx.unsigned_tx.serialize_no_witness(),
    );
    unfinalized_psbt.push(0x00);
    for inp in &signed_tx.inputs {
        assert_eq!(inp.witness.len(), 2, "P2WPKH witness [sig, pubkey]");
        // PSBT_IN_PARTIAL_SIG (`0x02` || compressed pubkey -> DER sig + sighash byte)
        write_var(
            &mut unfinalized_psbt,
            0x02,
            &inp.witness[1],
            &inp.witness[0],
        );
        unfinalized_psbt.push(0x00);
    }
    unfinalized_psbt.resize(unfinalized_psbt.len() + signed_tx.outputs.len(), 0x00);
    let mut enc = UrEncoder::psbt(&unfinalized_psbt, 80).expect("ur encoder");
    let mut ur_frames = String::new();
    for _ in 0..enc.seq_len() {
        ur_frames.push_str(&enc.next_part_qr());
        ur_frames.push('\n');
    }

    let (ok_code, ok_out, ok_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_ur_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(ur_frames.as_bytes()),
    );
    assert_eq!(ok_code, 0, "broadcast failed: {ok_err}");
    assert_eq!(String::from_utf8(ok_out).expect("utf8").trim(), signed_hex);
    assert!(
        ok_err.contains(&format!("BROADCAST: {expected_txid}")),
        "expected BROADCAST banner in stderr, got: {ok_err}"
    );
    assert_eq!(srv.broadcast_calls(), vec![signed_hex.to_string()]);

    // 6. Happy path B (`--json --broadcast` mode on raw signed tx hex).
    let (j_code, j_out, j_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_ur_s,
            "--signed",
            "-",
            "--json",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(j_code, 0, "json broadcast failed: {j_err}");
    let j_rep: Value = serde_json::from_slice(&j_out).expect("json");
    assert_eq!(j_rep["decision"].as_str(), Some("MATCH"));
    assert_eq!(j_rep["txid"].as_str(), Some(expected_txid));
    assert_eq!(j_rep["tx_hex"].as_str(), Some(signed_hex));
    assert_eq!(j_rep["broadcast"].as_bool(), Some(true));
    assert!(j_rep["broadcast_error"].is_null());
    assert_eq!(srv.broadcast_calls().len(), 2);
}

#[test]
fn check_signed_broadcast_fails_closed_with_hold_on_server_error_txid_lie_or_failed_live_sync() {
    let fx = load_one_fixture();
    let srv = LoopbackServer::start(seed_chain_with_funding(&fx));
    let tmp = TempDir::new("broadcast_fail_closed");

    let ctx_path = tmp.write(
        "ctx.json",
        &serde_json::to_vec_pretty(&fx.ctx_no_chain).expect("ctx"),
    );
    let psbt_path = tmp.write(
        "payment.b64",
        base64_encode(&fx.psbt_witness_utxo_only).as_bytes(),
    );
    let cache_path = tmp.path.join("chain.bin");
    let state_path = tmp.path.join("state.json");

    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");
    let cache_s = cache_path.to_str().expect("cache");
    let state_s = state_path.to_str().expect("state");

    let (cf_code, cf_out, cf_err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--psbt",
            psbt_s,
        ],
        None,
    );
    assert_eq!(cf_code, 0, "{cf_err}");
    let relay_path = tmp.write("relay.b64", &cf_out);
    let relay_s = relay_path.to_str().expect("relay");
    let signed_hex = fx.doc["signed"].as_str().expect("signed hex");

    // 1. Server JSON-RPC error on broadcast -> HOLD (exit 3), empty stdout in text mode,
    //    and `"decision": "HOLD", "broadcast": false, "tx_hex": null` in `--json` mode.
    srv.chain.lock().expect("mutex").broadcast_error =
        Some("bad-txns-inputs-missingorspent".into());
    let (e_code, e_out, e_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(e_code, 3, "server broadcast error must HOLD: {e_err}");
    assert!(e_out.is_empty());
    assert!(e_err.contains("HOLD: broadcast failed"), "{e_err}");

    let (ej_code, ej_out, _) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_s,
            "--signed",
            "-",
            "--json",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(ej_code, 3);
    let ej_rep: Value = serde_json::from_slice(&ej_out).expect("json");
    assert_eq!(ej_rep["decision"].as_str(), Some("HOLD"));
    assert_eq!(ej_rep["broadcast"].as_bool(), Some(false));
    assert!(ej_rep["tx_hex"].is_null());
    assert!(
        ej_rep["broadcast_error"]
            .as_str()
            .unwrap_or("")
            .contains("bad-txns-inputs-missingorspent"),
        "{ej_rep}"
    );

    // 2. Dishonest server echoing a wrong txid -> HOLD (exit 3) with TxidMismatch.
    {
        let mut g = srv.chain.lock().expect("mutex");
        g.broadcast_error = None;
        g.broadcast_txid_override = Some("22".repeat(32));
    }
    let (m_code, m_out, m_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(m_code, 3, "txid lie must HOLD: {m_err}");
    assert!(m_out.is_empty());
    assert!(m_err.contains("TxidMismatch"), "{m_err}");

    // 3. Dishonest server failing live PoW header sync while `--chain-cache` is fresh:
    //    - tampered signed tx STILL returns REJECT (4, §5.6 REJECT > HOLD) and 0 broadcasts;
    //    - honest signed tx returns HOLD (3) and NEVER leaks the signed tx to the unverified server!
    let calls_before = srv.broadcast_calls().len();
    {
        let mut g = srv.chain.lock().expect("mutex");
        g.broadcast_txid_override = None;
        let mut bad_hdr = *g.headers.last().expect("tip");
        bad_hdr[76..80].copy_from_slice(&0xffff_ffffu32.to_le_bytes()); // corrupt PoW/link
        bad_hdr[4..36].copy_from_slice(&[0xee; 32]);
        g.headers.push(bad_hdr);
    }

    let mut tampered = hex_decode(signed_hex).expect("raw");
    let idx = tampered.len() - 35;
    tampered[idx] ^= 0x01;
    let (tr_code, tr_out, _) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(hex_encode(&tampered).as_bytes()),
    );
    assert_eq!(tr_code, 4, "definite REJECT must beat live-sync HOLD");
    assert!(tr_out.is_empty());
    assert_eq!(srv.broadcast_calls().len(), calls_before);

    let (ls_code, ls_out, ls_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--state",
            state_s,
            "--electrum",
            &srv.addr,
            "--chain-cache",
            cache_s,
            "--approved-psbt",
            relay_s,
            "--signed",
            "-",
            "--broadcast",
        ],
        Some(signed_hex.as_bytes()),
    );
    assert_eq!(
        ls_code, 3,
        "must refuse broadcast when live sync failed: {ls_err}"
    );
    assert!(ls_out.is_empty());
    assert!(
        ls_err.contains("live electrum sync failed"),
        "expected live-sync refusal reason, got: {ls_err}"
    );
    assert_eq!(
        srv.broadcast_calls().len(),
        calls_before,
        "must not leak signed transaction to a server that failed PoW sync"
    );
}

/// §5.4 step 6 over a live sync. The account is BIP 84's published example, so
/// the test can sign: an earlier payment from 0/0 is mined, and the signer then
/// repeats its nonce, or does not, for a second payment from the same address.
#[test]
fn check_signed_compares_nonces_with_the_synced_history() {
    use ecdsa::{sign, BIP84_KEY0};
    use k256::Scalar;
    const NOW: u64 = 1_800_000_000;
    const FP: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];
    let tpub = "tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz";
    let account = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(tpub).expect("xpub"),
        fingerprint: FP,
        account_path: vec![84 + H, 1 + H, H],
    };
    let from = account.derive(Chain::External, 0).expect("0/0");
    let payee = hex_decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").expect("script");
    let coin = |value| TxOut {
        value,
        script: from.script.clone(),
    };
    let spend = |txid, vout, value| Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint { txid, vout },
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value,
            script: payee.clone(),
        }],
        locktime: 0,
    };
    let mut funding = spend([7; 32], 0, 0);
    funding.outputs = vec![coin(100_000), coin(60_000)];
    let mut earlier = spend(funding.txid(), 0, 99_000);
    earlier.inputs[0].witness = sign(&BIP84_KEY0, &earlier, 0, &coin(100_000), Scalar::from(5u32));
    let payment = spend(funding.txid(), 1, 59_000);

    let mut chain = ElectrumChain::new();
    let t = (NOW - 7200) as u32;
    chain.mine_block(t + 600, vec![funding.serialize()]);
    chain.mine_block(t + 1200, vec![earlier.serialize()]);
    for step in 3..=6 {
        chain.mine_block(t + step * 600, Vec::new());
    }
    let srv = LoopbackServer::start(chain);

    let mut psbt = b"psbt\xff".to_vec();
    write_var(&mut psbt, 0x00, &[], &payment.serialize_no_witness());
    psbt.push(0x00);
    let mut wu = Vec::new();
    tx::write_txout(&mut wu, &coin(60_000));
    write_var(&mut psbt, 0x01, &[], &wu);
    write_var(
        &mut psbt,
        0x06,
        &from.origin.key,
        &origin_bytes(&FP, &from.origin.path),
    );
    psbt.extend_from_slice(&[0x00, 0x00]);

    let ctx = json!({
        "network": "regtest",
        "now": NOW,
        "account": {
            "kind": "p2wpkh", "xpub": tpub, "fingerprint": "73c5da0a",
            "account_path": "m/84'/1'/0'", "window": { "external": 5, "internal": 5 }
        },
        "payees": [{
            "name": "recipient", "scripts": [hex_encode(&payee)],
            "enrolled_at": NOW - 30 * 86_400, "cooling_off": 86_400, "cap": 1_000_000
        }],
        "rules": {
            "fee_rate_cap": 20, "fee_cap": 5_000, "payment_cap": 1_000_000,
            "day_cap": 1_000_000, "month_cap": 1_000_000, "allow_rbf": true
        }
    });
    let tmp = TempDir::new("nonce_history");
    let ctx_path = tmp.write("ctx.json", &serde_json::to_vec(&ctx).expect("ctx"));
    let psbt_path = tmp.write("payment.b64", base64_encode(&psbt).as_bytes());
    let run = |nonce: u32, json: bool| {
        let mut signed = payment.clone();
        let k = Scalar::from(nonce);
        signed.inputs[0].witness = sign(&BIP84_KEY0, &payment, 0, &coin(60_000), k);
        let mut args = vec![
            "check-signed",
            "--context",
            ctx_path.to_str().expect("ctx"),
            "--electrum",
            &srv.addr,
            "--approved-psbt",
            psbt_path.to_str().expect("psbt"),
            "--signed",
            "-",
        ];
        args.extend(json.then_some("--json"));
        run_bin(&args, Some(hex_encode(&signed.serialize()).as_bytes()))
    };

    let (code, out, err) = run(5, false);
    assert_eq!(code, 4, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("(repeated_nonce)"), "{err}");
    assert!(
        !err.contains("TAMPERING") && !err.contains("EMERGENCY"),
        "{err}"
    );

    let (code, _, err) = run(6, false);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("(1 signatures compared, 0 spends not comparable)"),
        "{err}"
    );

    // A server that alters the earlier witness is not read as a clean history.
    {
        let mut g = srv.chain.lock().expect("mutex");
        let mut altered = earlier.clone();
        altered.inputs[0].witness[0][40] ^= 1;
        let id = format_display_txid(&earlier.txid());
        g.txs.insert(id, hex_encode(&altered.serialize()));
    }
    let (code, out, err) = run(5, true);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("(0 signatures compared, 1 spends not comparable)"),
        "{err}"
    );
    let report: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(
        report["earlier_signatures"],
        json!({ "compared": 0, "unverified": 1 })
    );
}

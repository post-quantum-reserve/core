//! Boundary and hostile-input tests for the Electrum JSON-RPC client
//! (`src/electrum.rs`) and the wallet scan (`src/wallet.rs`).
//!
//! Expected values and behaviour come from:
//! - the JSON-RPC 2.0 specification (request/response `id` matching, notification
//!   objects carrying `"method"` and no `"id"`, error objects vs. `"result"`);
//! - the Electrum protocol 1.4–1.6 documentation (`server.version`,
//!   `blockchain.block.headers`, `blockchain.scripthash.get_history`,
//!   `blockchain.transaction.get`, `blockchain.transaction.get_merkle`);
//! - `crates/aegis-chain/README.md` and `aegis/phone-verifier.md` §5.3 and §5.5
//!   (reply byte budgets before JSON parsing, window bound 1,000, `MAX_ACCOUNT_KEYS`
//!   bound 100,000, transaction size bound 400,000 bytes, history entry cap,
//!   unconfirmed exclusions from `ChainState`, and window-coverage freshness);
//! - published BIP 84 account 0 keys (`zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs`,
//!   fingerprint `73c5da0a`), Bitcoin Core's regtest genesis block
//!   (`0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206`), and
//!   hand arithmetic / independent Python SHA-256 computations documented inline.

use std::collections::VecDeque;

use aegis_chain::electrum::{Electrum, Transport, HISTORY_REPLY, SMALL_REPLY};
use aegis_chain::header::{Header, Network};
use aegis_chain::source::{Error, HistoryItem, Invalid, MerkleProof, Source};
use aegis_chain::wallet::{
    ChainSource, Config, Snapshot, UsedScript, WalletTx, DAY, HOUR, MAX_TX_BYTES, MAX_WINDOW,
};
use aegis_chain::{from_hex, hash_from_display_hex, to_hex, Checkpoint, Hash};
use aegis_check::bip32::{Enrollment, Xpub, MAX_ACCOUNT_KEYS};
use aegis_check::rules::{Chain, OutPoint, PerChain, ScriptKind};
use aegis_check::tx::parse_tx;
use serde_json::{json, Value};

const HARDENED: u32 = 0x8000_0000;

/// Real Bitcoin Core regtest genesis header (80 bytes, `chainparams.cpp`),
/// hash `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206`.
const REGTEST_GENESIS_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000";

/// Regtest height-1 header mined in Python over `REGTEST_GENESIS_HEX`:
/// - `version = 0x20000000`, `prev_block = sha256d(REGTEST_GENESIS_HEX)`
/// - `merkle_root = 76ad76b5ebc6cb9886775ed7c9c4ebeed1c457b8fc2130757eeef9974d7f04e0`
///   (internal byte order of `SYNTH_TXID_DISPLAY`, a 1-tx block Merkle root)
/// - `time = 1296688602 + 600 = 1296689202` (`0x4d49e832`), `bits = 0x207fffff`, `nonce = 0`.
///
/// Display hash: `4c51807788deee6ca19a7a696355374bb0366874c83f53f1f61a70bfc7e1fba1`.
const REGTEST_H1_HEX: &str = "0000002006226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f76ad76b5ebc6cb9886775ed7c9c4ebeed1c457b8fc2130757eeef9974d7f04e032e8494dffff7f2000000000";

/// Published BIP 84 test vector account 0 (`m/84'/0'/0'`), master fingerprint `73c5da0a`.
const BIP84_XPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";

/// Published BIP 84 vector `m/84'/0'/0'/0/0` (`bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`)
/// P2WPKH output script (`OP_0 PUSH20 c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2`).
const EXT0_SCRIPT_HEX: &str = "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2";

/// Witness-stripped txid (display hex, independently computed via Python `hashlib.sha256`
/// twice over the 82-byte non-witness serialization in `build_tx_of_len`):
/// `0200000001` + `aa`*32 + `0000000000ffffffff0150c300000000000016` + `EXT0_SCRIPT_HEX` + `00000000`.
const SYNTH_TXID_DISPLAY: &str = "e0047f4d97f9ee7e753021fcb857c4d1eeebc4c9d75e778698cbc6ebb576ad76";

/// SHA-256 enrollment tag (`wallet::enrollment_id`) computed independently in Python over:
/// `73c5da0a` || `3u64` LE || `[84', 0', 0']` LE || `chain_code` (32 B) || `acc_key` (33 B)
/// || `22u64` LE || `m/84'/0'/0'/0/0` script || `22u64` LE || `m/84'/0'/0'/1/0` script.
const BIP84_ENROLLMENT_ID_HEX: &str =
    "2c650fc0d20ff78d31c27340a7762a1bf40c3cc6a8cb0c1ec6220339fc1e4c27";

fn bip84_enrollment() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(BIP84_XPUB).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + HARDENED, HARDENED, HARDENED],
    }
}

fn regtest_genesis() -> Header {
    Header::parse(&from_hex(REGTEST_GENESIS_HEX).unwrap()).unwrap()
}

fn regtest_h1() -> Header {
    Header::parse(&from_hex(REGTEST_H1_HEX).unwrap()).unwrap()
}

fn synth_txid() -> Hash {
    hash_from_display_hex(SYNTH_TXID_DISPLAY).unwrap()
}

/// Build a canonical 1-input, 1-output BIP 144 SegWit transaction paying `EXT0_SCRIPT_HEX`
/// 50,000 sats whose witness-stripped length is 82 bytes (never 64, avoiding CVE-2017-12842)
/// and whose total serialized byte length equals `target_len` by sizing its single witness
/// stack item. Because the witness is excluded from the txid hash, every `target_len >= 87`
/// yields the exact same txid (`SYNTH_TXID_DISPLAY`).
fn build_tx_of_len(target_len: usize) -> Vec<u8> {
    let out_script = from_hex(EXT0_SCRIPT_HEX).unwrap();
    assert_eq!(out_script.len(), 22);
    // Fixed bytes before the single witness item:
    // version (4) + marker/flag (2) + vin_count (1) + prevout (36) + scriptSig len (1)
    // + sequence (4) + vout_count (1) + value (8) + script len (1) + script (22) = 80 bytes.
    let mut prefix = Vec::with_capacity(80);
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(&[0x00, 0x01]);
    prefix.push(0x01);
    prefix.extend_from_slice(&[0xaa; 32]);
    prefix.extend_from_slice(&0u32.to_le_bytes());
    prefix.push(0x00);
    prefix.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    prefix.push(0x01);
    prefix.extend_from_slice(&50_000u64.to_le_bytes());
    prefix.push(22);
    prefix.extend_from_slice(&out_script);
    assert_eq!(prefix.len(), 80);

    // Remaining bytes after prefix: witness_item_count (1 byte = 0x01) + CompactSize(wlen)
    // + witness_item (wlen bytes) + locktime (4 bytes) = 5 + cs_len + wlen.
    let base = prefix.len() + 1 + 4; // 85
    for (cs_len, min_w, max_w) in [
        (1usize, 1usize, 0xfcusize),
        (3, 0xfd, 0xffff),
        (5, 0x1_0000, 0xffff_ffff),
    ] {
        if let Some(wlen) = target_len.checked_sub(base + cs_len) {
            if (min_w..=max_w).contains(&wlen) {
                let mut raw = Vec::with_capacity(target_len);
                raw.extend_from_slice(&prefix);
                raw.push(0x01); // 1 witness stack item
                match cs_len {
                    1 => raw.push(wlen as u8),
                    3 => {
                        raw.push(0xfd);
                        raw.extend_from_slice(&(wlen as u16).to_le_bytes());
                    }
                    5 => {
                        raw.push(0xfe);
                        raw.extend_from_slice(&(wlen as u32).to_le_bytes());
                    }
                    _ => unreachable!(),
                }
                raw.resize(raw.len() + wlen, 0x42);
                raw.extend_from_slice(&0u32.to_le_bytes()); // locktime
                assert_eq!(raw.len(), target_len);
                return raw;
            }
        }
    }
    panic!("cannot construct canonical SegWit tx of length {target_len}");
}

/// A transaction of 64 bytes without witness data (CVE-2017-12842):
/// version (4) + vin_count=1 (1) + prevout (36) + scriptSig len=0 (1) + seq (4)
/// + vout_count=1 (1) + value (8) + script len=4 (1) + script (4) + locktime (4) = 64 bytes!
fn tx_of_64_bytes() -> Vec<u8> {
    let mut tx64 = Vec::with_capacity(64);
    tx64.extend_from_slice(&2u32.to_le_bytes());
    tx64.push(1);
    tx64.extend_from_slice(&[0xcc; 32]);
    tx64.extend_from_slice(&0u32.to_le_bytes());
    tx64.push(0);
    tx64.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tx64.push(1);
    tx64.extend_from_slice(&1_000u64.to_le_bytes());
    tx64.push(4);
    tx64.extend_from_slice(&[0x6a, 0x02, 0xaa, 0xbb]);
    tx64.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(tx64.len(), 64);
    tx64
}

/// Deterministic scripted transport returning queued raw reply lines with no network I/O.
struct ScriptedTransport {
    sent: Vec<String>,
    replies: VecDeque<String>,
}

impl ScriptedTransport {
    fn new(lines: impl IntoIterator<Item = String>) -> Self {
        Self {
            sent: Vec::new(),
            replies: lines.into_iter().collect(),
        }
    }

    fn connected(after_handshake: impl IntoIterator<Item = String>) -> Electrum<Self> {
        let mut lines = VecDeque::new();
        lines.push_back(
            json!({"jsonrpc": "2.0", "id": 0, "result": ["TestElectrum", "1.4"]}).to_string(),
        );
        for l in after_handshake {
            lines.push_back(l);
        }
        Electrum::connect(Self {
            sent: Vec::new(),
            replies: lines,
        })
        .unwrap()
    }
}

impl Transport for ScriptedTransport {
    fn send(&mut self, line: &str) -> Result<(), Error> {
        self.sent.push(line.to_string());
        Ok(())
    }

    fn recv(&mut self, _max: usize) -> Result<String, Error> {
        self.replies
            .pop_front()
            .ok_or_else(|| Error::Transport("eof".to_string()))
    }
}

/// Pad a valid JSON object string (ending with `}`) to an exact byte length `target_len`
/// by inserting trailing ASCII spaces right before the closing `}`.
/// Spaces outside strings are insignificant JSON whitespace (RFC 8259 §2), so
/// `serde_json` parses the same JSON object while `line.len()` hits `target_len` exactly.
fn pad_json_object(mut s: String, target_len: usize) -> String {
    assert!(s.ends_with('}'));
    assert!(
        s.len() <= target_len,
        "base JSON ({}) exceeds target_len ({target_len})",
        s.len()
    );
    let pad = target_len - s.len();
    s.pop();
    s.extend(std::iter::repeat_n(' ', pad));
    s.push('}');
    assert_eq!(s.len(), target_len);
    s
}

/// Minimal deterministic `Source` mock for driving `ChainSource` directly.
struct MockSource {
    headers: Vec<Header>,
    histories: Vec<(Vec<u8>, Vec<HistoryItem>)>,
    txs: Vec<(Hash, Vec<u8>)>,
    proofs: Vec<((Hash, u64), MerkleProof)>,
    queried_histories: Vec<Vec<u8>>,
}

impl MockSource {
    fn genesis_only() -> Self {
        Self {
            headers: vec![regtest_genesis()],
            histories: Vec::new(),
            txs: Vec::new(),
            proofs: Vec::new(),
            queried_histories: Vec::new(),
        }
    }

    fn two_blocks() -> Self {
        Self {
            headers: vec![regtest_genesis(), regtest_h1()],
            histories: Vec::new(),
            txs: Vec::new(),
            proofs: Vec::new(),
            queried_histories: Vec::new(),
        }
    }
}

impl Source for MockSource {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        let h = (self.headers.len() - 1) as u64;
        Ok((h, *self.headers.last().unwrap()))
    }

    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        Ok(self
            .headers
            .iter()
            .skip(start as usize)
            .take(count as usize)
            .copied()
            .collect())
    }

    fn history(&mut self, script: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        self.queried_histories.push(script.to_vec());
        Ok(self
            .histories
            .iter()
            .find(|(s, _)| s == script)
            .map(|(_, h)| h.clone())
            .unwrap_or_default())
    }

    fn transaction(&mut self, txid: &Hash) -> Result<Vec<u8>, Error> {
        self.txs
            .iter()
            .find(|(id, _)| id == txid)
            .map(|(_, raw)| raw.clone())
            .ok_or_else(|| Error::Server("unknown tx".to_string()))
    }

    fn merkle(&mut self, txid: &Hash, height: u64) -> Result<MerkleProof, Error> {
        self.proofs
            .iter()
            .find(|((id, h), _)| id == txid && *h == height)
            .map(|(_, p)| p.clone())
            .ok_or_else(|| Error::Server("no proof".to_string()))
    }
}

/// Assemble a raw `AEGISCS3` `ChainSource` store by hand from the binary specification in
/// `crates/aegis-chain/src/chain.rs` (`AEGISHC1`) and `crates/aegis-chain/src/wallet.rs`
/// (`AEGISCS3`), without calling `ChainSource::encode`.
type StoredTxSpec<'a> = (&'a [u8], Option<(u64, u32, &'a [Hash])>);

fn hand_encode_store(
    headers: &[Header],
    enrollment_id: &[u8; 32],
    window: PerChain<u32>,
    found: PerChain<u32>,
    synced_at: u64,
    txs: &[StoredTxSpec<'_>],
) -> Vec<u8> {
    // Inner AEGISHC1 header store for Network::Regtest (network byte = 3),
    // checkpoint at height 0 (regtest genesis), base = 0.
    let cp = Checkpoint::default_for(Network::Regtest);
    let mut hc = Vec::new();
    hc.extend_from_slice(b"AEGISHC1");
    hc.push(3u8); // Network::Regtest
    hc.extend_from_slice(&cp.height.to_le_bytes());
    hc.extend_from_slice(&cp.hash);
    hc.extend_from_slice(&0u64.to_le_bytes()); // base = 0
    hc.extend_from_slice(&(headers.len() as u64).to_le_bytes());
    for h in headers {
        hc.extend_from_slice(&h.serialize());
    }

    let tip_height = (headers.len() - 1) as u64;
    let mut out = Vec::new();
    out.extend_from_slice(b"AEGISCS3");
    out.extend_from_slice(&(hc.len() as u64).to_le_bytes());
    out.extend_from_slice(&hc);
    out.extend_from_slice(enrollment_id);
    out.extend_from_slice(&window.external.to_le_bytes());
    out.extend_from_slice(&window.internal.to_le_bytes());
    out.extend_from_slice(&found.external.to_le_bytes());
    out.extend_from_slice(&found.internal.to_le_bytes());
    out.extend_from_slice(&synced_at.to_le_bytes());
    out.extend_from_slice(&tip_height.to_le_bytes());
    out.extend_from_slice(&(txs.len() as u64).to_le_bytes());
    for (raw, proof) in txs {
        out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        out.extend_from_slice(raw);
        match proof {
            None => out.push(0u8),
            Some((h, pos, branch)) => {
                out.push(1u8);
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&pos.to_le_bytes());
                out.push(branch.len() as u8);
                for sib in *branch {
                    out.extend_from_slice(sib);
                }
            }
        }
    }
    out
}

// ============================================================================
// 1. Electrum JSON-RPC 2.0 framing: notifications vs. replies, ID matching,
//    notification length and count caps, and call_limited reply caps.
// ============================================================================

#[test]
fn electrum_constants_match_documented_budgets() {
    // crates/aegis-chain/README.md §What is checked (History):
    // - SMALL_REPLY = 8 KiB = 8 * 1024 = 8,192 bytes
    // - HISTORY_REPLY = 256 KiB = 256 * 1024 = 262,144 bytes (hand arithmetic: 256 * 1024 = 262144)
    assert_eq!(SMALL_REPLY, 8_192);
    assert_eq!(HISTORY_REPLY, 262_144);
    let e = ScriptedTransport::connected([]);
    assert_eq!(e.history_reply_limit, 262_144);
}

#[test]
fn electrum_notifications_require_method_and_null_or_missing_id() {
    // JSON-RPC 2.0 §4.1 & §5:
    // - A Notification is a Request object (`"method"` present) without an `"id"` member
    //   (Electrum servers sometimes send `"id": null` on notifications; only messages with
    //   `"method"` and `None | Some(Null)` id may be skipped).
    // - A Response object with `"id": null` (e.g. a server parse/invalid-request error reply,
    //   or a malformed reply omitting `"id"`) has NO `"method"` key and MUST NOT be skipped
    //   as a notification; it must be rejected immediately with `Error::Protocol("reply id")`.
    for non_notification in [
        json!({"jsonrpc": "2.0", "id": null, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
            .to_string(),
        json!({"jsonrpc": "2.0", "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}}).to_string(),
        json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "bad req"}})
            .to_string(),
    ] {
        // Put a valid reply behind the bad frame: if `call_limited` wrongly treated the
        // frame without `"method"` as a notification and skipped it, `tip()` would succeed!
        let valid_after =
            json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
                .to_string();
        let mut e = ScriptedTransport::connected([non_notification, valid_after]);
        assert_eq!(e.tip(), Err(Error::Protocol("reply id".to_string())));
    }

    // Conversely, valid notifications (missing `"id"` or `"id": null` WITH `"method"`) are skipped
    // before the matching `"id": 1` reply.
    let notif_no_id =
        json!({"jsonrpc": "2.0", "method": "blockchain.headers.subscribe", "params": []})
            .to_string();
    let notif_null_id = json!({"jsonrpc": "2.0", "id": null, "method": "blockchain.headers.subscribe", "params": []})
        .to_string();
    let valid_reply =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
            .to_string();
    let mut e = ScriptedTransport::connected([notif_no_id, notif_null_id, valid_reply]);
    let (height, hdr) = e.tip().unwrap();
    assert_eq!(height, 0);
    assert_eq!(hdr, regtest_genesis());
}

#[test]
fn electrum_reply_id_must_equal_request_id() {
    // JSON-RPC 2.0 §5: Response `"id"` MUST be the exact same value as the Request `"id"`.
    // After `connect` uses id 0, the first query (`tip`) sends `"id": 1`.
    // Test n-1 (id = 0), n (id = 1), n+1 (id = 2), string `"1"`, negative `-1`, and float `1.5`.
    for bad_id in [json!(0), json!(2), json!("1"), json!(-1), json!(1.5)] {
        let line = json!({
            "jsonrpc": "2.0",
            "id": bad_id,
            "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}
        })
        .to_string();
        let mut e = ScriptedTransport::connected([line]);
        assert_eq!(
            e.tip(),
            Err(Error::Protocol("reply id".to_string())),
            "mismatched reply id {bad_id} must be rejected"
        );
    }

    // Exact match id = 1 succeeds, and the next request requires id = 2 (id = 1 is now stale).
    let r1 =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
            .to_string();
    let stale_r1 =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
            .to_string();
    let mut e = ScriptedTransport::connected([r1, stale_r1]);
    assert_eq!(e.tip().unwrap().0, 0);
    assert_eq!(e.tip(), Err(Error::Protocol("reply id".to_string())));
}

#[test]
fn electrum_notification_size_and_count_limits_at_n_minus_1_n_and_n_plus_1() {
    // crates/aegis-chain/README.md §What is checked (History):
    // - Notification byte cap `MAX_NOTIFICATION = 4096` bytes: test 4095 (n-1), 4096 (n), 4097 (n+1).
    // - Up to 99 notifications (`MAX_SKIPPED = 100` recv iterations total) skipped while waiting
    //   for a reply: test 98 notifications + reply (99 frames), 99 notifications + reply (100 frames),
    //   and 100 notifications + reply (101 frames -> Error::Protocol("too many notifications")).
    let base_notif =
        json!({"jsonrpc": "2.0", "method": "blockchain.numblocks.subscribe", "params": [1]})
            .to_string();

    for ok_len in [4095usize, 4096] {
        let notif = pad_json_object(base_notif.clone(), ok_len);
        let reply =
            json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
                .to_string();
        let mut e = ScriptedTransport::connected([notif, reply]);
        assert_eq!(e.tip().unwrap().0, 0, "notification of {ok_len} bytes");
    }

    // 4097 bytes (n+1) is refused with TooMuchData even when `max` for `tip` is 8192 > 4097.
    let notif_4097 = pad_json_object(base_notif.clone(), 4097);
    let reply =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
            .to_string();
    let mut e = ScriptedTransport::connected([notif_4097, reply]);
    assert_eq!(e.tip(), Err(Error::TooMuchData));

    // Count boundary: 98 and 99 notifications succeed; 100 notifications fail.
    for ok_count in [98usize, 99] {
        let mut frames: Vec<String> = (0..ok_count).map(|_| base_notif.clone()).collect();
        frames.push(
            json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
                .to_string(),
        );
        let mut e = ScriptedTransport::connected(frames);
        assert_eq!(e.tip().unwrap().0, 0, "{ok_count} notifications");
    }
    let mut too_many: Vec<String> = (0..100).map(|_| base_notif.clone()).collect();
    too_many.push(
        json!({"jsonrpc": "2.0", "id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}})
            .to_string(),
    );
    let mut e = ScriptedTransport::connected(too_many);
    assert_eq!(
        e.tip(),
        Err(Error::Protocol("too many notifications".to_string()))
    );
}

#[test]
fn electrum_call_limited_enforces_small_max_even_below_notification_cap() {
    // When `max < MAX_NOTIFICATION` (e.g. `max = 200`), a 4096-byte notification is still
    // skipped, whereas a reply for `id = 1` is tested against `max` at 199 (n-1), 200 (n),
    // and 201 (n+1 -> TooMuchData).
    let base_reply = json!({"jsonrpc": "2.0", "id": 1, "result": 7}).to_string();
    let note = pad_json_object(json!({"jsonrpc": "2.0", "method": "x"}).to_string(), 4096);
    let mut e = ScriptedTransport::connected([note, base_reply.clone()]);
    assert_eq!(e.call_limited("custom.ping", json!([]), 200), Ok(json!(7)));
    for ok_len in [199usize, 200] {
        let mut e = ScriptedTransport::connected([pad_json_object(base_reply.clone(), ok_len)]);
        assert_eq!(
            e.call_limited("custom.ping", json!([]), 200).unwrap(),
            json!(7)
        );
    }
    let mut e = ScriptedTransport::connected([pad_json_object(base_reply, 201)]);
    assert_eq!(
        e.call_limited("custom.ping", json!([]), 200),
        Err(Error::TooMuchData)
    );

    // Malformed replies: invalid JSON, non-object JSON array, server error object, missing result.
    let mut bad_json = ScriptedTransport::connected(["{not json".to_string()]);
    assert_eq!(
        bad_json.call_limited("custom.ping", json!([]), 200),
        Err(Error::Protocol("JSON".to_string()))
    );
    let mut non_obj = ScriptedTransport::connected(["[1, 2, 3]".to_string()]);
    assert_eq!(
        non_obj.call_limited("custom.ping", json!([]), 200),
        Err(Error::Protocol("reply is not an object".to_string()))
    );
    let mut srv_err = ScriptedTransport::connected([
        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 2, "message": "denied"}}).to_string(),
    ]);
    assert_eq!(
        srv_err.call_limited("custom.ping", json!([]), 200),
        Err(Error::Server("denied".to_string()))
    );
    // An error without a message still says what the server sent.
    let mut no_msg = ScriptedTransport::connected([
        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000}}).to_string(),
    ]);
    assert!(matches!(
        no_msg.call_limited("custom.ping", json!([]), 200),
        Err(Error::Server(m)) if m.contains("-32000")
    ));
    // JSON-RPC 1.0 servers send `"error": null` with every result.
    let mut null_err =
        ScriptedTransport::connected([json!({"id": 1, "result": 7, "error": null}).to_string()]);
    assert_eq!(
        null_err.call_limited("custom.ping", json!([]), 200),
        Ok(json!(7))
    );
    let mut no_res = ScriptedTransport::connected([json!({"jsonrpc": "2.0", "id": 1}).to_string()]);
    assert_eq!(
        no_res.call_limited("custom.ping", json!([]), 200),
        Err(Error::Protocol("no result".to_string()))
    );
}

// ============================================================================
// 2. Electrum server.version negotiation (`offered` length & range limits)
// ============================================================================

#[test]
fn electrum_server_version_offered_segment_length_and_range_limits() {
    // `offered(v)` accepts 2- or 3-segment dotted ASCII decimal versions in `[1, 4, 0]..=[1, 6, 0]`
    // with each segment length in `1..=4` (`p.len() > 4` refused).
    // Test segment length at n-1 = 3 ("1.5.000"), n = 4 ("1.5.0000"), and n+1 = 5 ("1.5.00000"),
    // plus range boundaries "1.3.9999" (below 1.4.0), "1.4", "1.4.9999", "1.6.0", "1.6.0000" (in range),
    // and "1.6.1" (above 1.6.0), as well as malformed segments (empty, 1 part, 4 parts, non-digit).
    let try_ver = |v: Value| -> Result<String, Error> {
        let line = json!({"jsonrpc": "2.0", "id": 0, "result": v}).to_string();
        Electrum::connect(ScriptedTransport::new([line])).map(|e| e.protocol)
    };

    for accepted in [
        "1.4", "1.4.0", "1.5.000", "1.5.0000", "1.4.9999", "1.6", "1.6.0000",
    ] {
        assert_eq!(
            try_ver(json!(["Srv", accepted])).unwrap(),
            accepted,
            "version {accepted} should be accepted"
        );
    }

    for rejected in [
        "1.5.00000", // 5 digits in segment (n+1 for p.len() <= 4)
        "00001.5.0", // 5 digits in first segment
        "1.00005.0", // 5 digits in second segment
        "1.3.9999",  // below [1, 4, 0]
        "1.6.1",     // above [1, 6, 0]
        "1",         // fewer than 2 segments
        "1.5.0.0",   // 4 segments (n == 3 limit exceeded)
        "1..5",      // empty segment
        "1.5a",      // non-digit
        "",
    ] {
        assert_eq!(
            try_ver(json!(["Srv", rejected])),
            Err(Error::Protocol("server.version".to_string())),
            "version {rejected:?} must be refused"
        );
    }

    // Wrong result shapes for server.version (not a 2-element string array).
    for bad_shape in [
        json!(["only-one"]),
        json!(["a", "1.4", "extra"]),
        json!([123, "1.4"]),
    ] {
        assert_eq!(
            try_ver(bad_shape),
            Err(Error::Protocol("server.version".to_string()))
        );
    }
}

// ============================================================================
// 3. Electrum Source methods: reply byte caps at n-1, n, n+1 and count/branch
//    validation (`headers`, `history`, `transaction`, `merkle`).
// ============================================================================

#[test]
fn electrum_headers_reply_size_and_count_boundaries() {
    // `Electrum::headers(start, count)` sets `max = count as usize * 170 + 1024`.
    // Note `call_limited` first checks `max.max(MAX_NOTIFICATION)` (4096) before JSON parsing,
    // and then checks `line.len() > max` once matched to `id`.
    // Pick `count = 20`: hand arithmetic `20 * 170 + 1024 = 3400 + 1024 = 4424` bytes (> 4096).
    // Test reply byte lengths 4423 (n-1), 4424 (n), and 4425 (n+1 -> TooMuchData).
    // (Also catches `+` -> `*`: `20 * 170 * 1024 = 3,481,600`, which would wrongly accept 4425!)
    let base_headers =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"count": 1, "hex": REGTEST_GENESIS_HEX}})
            .to_string();
    for ok_len in [4423usize, 4424] {
        let mut e = ScriptedTransport::connected([pad_json_object(base_headers.clone(), ok_len)]);
        let got = e.headers(0, 20).unwrap();
        assert_eq!(
            got,
            vec![regtest_genesis()],
            "headers reply of {ok_len} bytes"
        );
    }
    let mut e = ScriptedTransport::connected([pad_json_object(base_headers, 4425)]);
    assert_eq!(e.headers(0, 20), Err(Error::TooMuchData));

    // Count checks on `headers(0, 1)` (`if out.len() as u64 != n || n > count as u64`):
    // 1) `out.len() != n` while `n <= count`: 0 headers in `hex`, `"count": 1` -> refused!
    //    (Catches `||` -> `&&` on line 246.)
    let mismatch_len =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"count": 1, "hex": ""}}).to_string();
    let mut e = ScriptedTransport::connected([mismatch_len]);
    assert_eq!(e.headers(0, 1), Err(Error::Protocol("count".to_string())));

    // 2) `out.len() == n`, `n < count` (e.g. `count = 2`, server at chain tip only has 1 header:
    //    `out.len() = 1, n = 1 < 2`): valid partial reply at chain tip (`Source::headers` returns
    //    "Up to `count` consecutive headers"). (Catches `>` -> `<` on line 246!)
    let short_at_tip =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"count": 1, "hex": REGTEST_GENESIS_HEX}})
            .to_string();
    let mut e = ScriptedTransport::connected([short_at_tip]);
    assert_eq!(e.headers(0, 2).unwrap(), vec![regtest_genesis()]);

    // 3) `out.len() == n`, `n == count` (`n = 2, count = 2`): accepted.
    let two_hex = format!("{REGTEST_GENESIS_HEX}{REGTEST_H1_HEX}");
    let exact_two =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"count": 2, "hex": two_hex}}).to_string();
    let mut e = ScriptedTransport::connected([exact_two]);
    assert_eq!(
        e.headers(0, 2).unwrap(),
        vec![regtest_genesis(), regtest_h1()]
    );

    // 4) `out.len() == n`, `n == count + 1` (`n = 2, count = 1`): server sent more headers than
    //    requested -> refused with `Error::Protocol("count")`! (Catches `||` -> `&&` and `>` -> `<`.)
    let unasked_two = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"count": 2, "headers": [REGTEST_GENESIS_HEX, REGTEST_H1_HEX]}
    })
    .to_string();
    let mut e = ScriptedTransport::connected([unasked_two]);
    assert_eq!(e.headers(0, 1), Err(Error::Protocol("count".to_string())));

    // 5) Malformed hex length not a multiple of 80 bytes (79 bytes = 158 hex chars).
    let odd_header =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"count": 1, "hex": &REGTEST_GENESIS_HEX[..158]}})
            .to_string();
    let mut e = ScriptedTransport::connected([odd_header]);
    assert_eq!(
        e.headers(0, 1),
        Err(Error::Protocol("header length".to_string()))
    );
}

#[test]
fn electrum_history_default_reply_limit_at_n_minus_1_n_and_n_plus_1() {
    // Default `history_reply_limit` is `HISTORY_REPLY = 256 * 1024 = 262,144` bytes.
    // Test 262,143 (n-1), 262,144 (n), and 262,145 (n+1 -> TooMuchData) without overriding
    // `e.history_reply_limit`, so any mutation to `HISTORY_REPLY` (`256 + 1024 = 1280`) is caught.
    let script = from_hex(EXT0_SCRIPT_HEX).unwrap();
    let base = json!({"jsonrpc": "2.0", "id": 1, "result": []}).to_string();
    for ok_len in [262_143usize, 262_144] {
        let mut e = ScriptedTransport::connected([pad_json_object(base.clone(), ok_len)]);
        assert!(
            e.history(&script).unwrap().is_empty(),
            "default history reply of {ok_len} bytes must succeed"
        );
    }
    let mut e = ScriptedTransport::connected([pad_json_object(base.clone(), 262_145)]);
    assert_eq!(e.history(&script), Err(Error::TooMuchData));
    // A caller's own limit replaces the default.
    for (len, want) in [
        (4999, Ok(vec![])),
        (5000, Ok(vec![])),
        (5001, Err(Error::TooMuchData)),
    ] {
        let mut e = ScriptedTransport::connected([pad_json_object(base.clone(), len)]);
        e.history_reply_limit = 5000;
        assert_eq!(e.history(&script), want, "{len} bytes with a limit of 5000");
    }
}

#[test]
fn electrum_transaction_reply_limit_at_n_minus_1_n_and_n_plus_1() {
    // `Electrum::transaction` bounds the JSON-RPC line at `2 * MAX_TX_BYTES + 256`.
    // Hand arithmetic: `MAX_TX_BYTES = 400,000`, so `2 * 400,000 + 256 = 800,256` bytes.
    // - A 400,000-byte tx has 800,000 hex chars; with JSON envelope `{"jsonrpc":"2.0","id":1,"result":"..."}`
    //   (36 bytes) + spaces, test exact line lengths 800,255 (n-1), 800,256 (n), and 800,257 (n+1).
    // - Note: if `+ 256` became `- 256` (799,744), an 800,000-hex-char 400,000-byte tx wouldn't even fit!
    //   If `2 *` became `2 +` (400,258), 800,256 fails; if `+ 256` became `* 256` (204,800,000), 800,257
    //   would wrongly succeed. Testing 800,255, 800,256, and 800,257 catches all three mutations!
    let tx_raw = build_tx_of_len(MAX_TX_BYTES);
    let tx_hex = to_hex(&tx_raw);
    assert_eq!(tx_hex.len(), 800_000);
    let base = json!({"jsonrpc": "2.0", "id": 1, "result": tx_hex}).to_string();
    assert!(base.len() < 800_255);
    let id = synth_txid();

    for ok_len in [800_255usize, 800_256] {
        let mut e = ScriptedTransport::connected([pad_json_object(base.clone(), ok_len)]);
        let got = e.transaction(&id).unwrap();
        assert_eq!(got.len(), MAX_TX_BYTES, "line length {ok_len}");
    }

    let mut e = ScriptedTransport::connected([pad_json_object(base, 800_257)]);
    assert_eq!(e.transaction(&id), Err(Error::TooMuchData));
}

#[test]
fn electrum_merkle_branch_depth_limit_at_31_32_and_33() {
    // `Electrum::merkle` enforces `branch.len() <= 32` (a block with > 2^32 txs cannot fit
    // in Bitcoin's 4,000,000 weight limit, and `pos` is `u32`).
    // Test 31 hashes (n-1), 32 hashes (n), and 33 hashes (n+1 -> Protocol("merkle branch of 33")).
    // Note: 33 * 67 bytes + ~60 bytes ≈ 2,271 bytes < SMALL_REPLY (8,192), so the JSON reply fits easily.
    let sib = "11".repeat(32);
    let id = synth_txid();
    for ok_depth in [0usize, 31, 32] {
        let branch: Vec<&str> = vec![sib.as_str(); ok_depth];
        let line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"block_height": 7, "pos": 0, "merkle": branch}
        })
        .to_string();
        let mut e = ScriptedTransport::connected([line]);
        let proof = e.merkle(&id, 7).unwrap();
        assert_eq!(proof.branch.len(), ok_depth);
    }

    let branch_33: Vec<&str> = vec![sib.as_str(); 33];
    let line_33 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"block_height": 7, "pos": 0, "merkle": branch_33}
    })
    .to_string();
    let mut e = ScriptedTransport::connected([line_33]);
    assert_eq!(
        e.merkle(&id, 7),
        Err(Error::Protocol("merkle branch of 33".to_string()))
    );

    // Also verify malformed merkle replies: mismatched block_height and pos > u32::MAX.
    let bad_ht = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"block_height": 8, "pos": 0, "merkle": []}
    })
    .to_string();
    let mut e = ScriptedTransport::connected([bad_ht]);
    assert_eq!(
        e.merkle(&id, 7),
        Err(Error::Protocol("block_height".to_string()))
    );

    let bad_pos = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"block_height": 7, "pos": (u32::MAX as u64) + 1, "merkle": []}
    })
    .to_string();
    let mut e = ScriptedTransport::connected([bad_pos]);
    assert_eq!(e.merkle(&id, 7), Err(Error::Protocol("pos".to_string())));
}

#[test]
fn small_reply_calls_stop_at_8191_8192_and_8193_bytes() {
    // README, "What is checked": 8 KiB for the version, tip and Merkle replies. `broadcast`
    // reads the same kind of short reply. Every call has its own limit argument.
    type Call = fn(ScriptedTransport) -> Result<(), Error>;
    fn session(t: ScriptedTransport) -> Electrum<ScriptedTransport> {
        let hello = json!({"jsonrpc": "2.0", "id": 0, "result": ["TestElectrum", "1.4"]});
        let replies = std::iter::once(hello.to_string()).chain(t.replies);
        Electrum::connect(ScriptedTransport::new(replies)).unwrap()
    }
    let calls: [(&str, Value, Call); 4] = [
        (
            "version",
            json!({"id": 0, "result": ["TestElectrum", "1.4"]}),
            |t| Electrum::connect(t).map(drop),
        ),
        (
            "tip",
            json!({"id": 1, "result": {"height": 0, "hex": REGTEST_GENESIS_HEX}}),
            |t| session(t).tip().map(drop),
        ),
        (
            "merkle",
            json!({"id": 1, "result": {"block_height": 7, "pos": 0, "merkle": []}}),
            |t| session(t).merkle(&synth_txid(), 7).map(drop),
        ),
        (
            "broadcast",
            json!({"id": 1, "result": SYNTH_TXID_DISPLAY}),
            |t| session(t).broadcast(&build_tx_of_len(120)).map(drop),
        ),
    ];
    for (name, reply, call) in calls {
        for (len, want) in [
            (8191, Ok(())),
            (8192, Ok(())),
            (8193, Err(Error::TooMuchData)),
        ] {
            let line = pad_json_object(reply.to_string(), len);
            assert_eq!(
                call(ScriptedTransport::new([line])),
                want,
                "{name}, {len} bytes"
            );
        }
        // The length is checked before the line is parsed: this is not JSON, and it holds one
        // value, so the limit on values does not refuse it first.
        assert_eq!(
            call(ScriptedTransport::new(["x".repeat(8193)])),
            Err(Error::TooMuchData),
            "{name} must not parse an oversized line"
        );
    }
}

// ============================================================================
// 4. Wallet Config defaults and window validation at n-1, n, n+1
// ============================================================================

#[test]
fn wallet_config_defaults_and_window_limits_at_999_1000_and_1001() {
    // Expected values from `crates/aegis-chain/README.md` §What is checked and
    // `aegis/phone-verifier.md` §5.3:
    // - default window: 20 external, 20 internal; `MAX_WINDOW = 1,000`
    // - `max_history = 500`
    // - `max_tip_age`: `None` on `Network::Regtest`; `Some(3 * 3600) = Some(10_800)` (3 h)
    //   on Mainnet, Testnet4, and Signet
    // - `max_sync_bytes = 16 MiB = 16 * 1024 * 1024 = 16_777_216`
    // - `max_kept_bytes = 32 MiB = 32 * 1024 * 1024 = 33_554_432`
    // - `max_examined_bytes = 192 MiB = 192 * 1024 * 1024 = 201_326_592`
    assert_eq!(HOUR, 3_600);
    assert_eq!(DAY, 86_400);
    assert_eq!(MAX_WINDOW, 1_000);
    assert_eq!(MAX_TX_BYTES, 400_000);

    let reg = Config::default_for(Network::Regtest);
    assert_eq!(
        reg.window,
        PerChain {
            external: 20,
            internal: 20
        }
    );
    assert_eq!(reg.max_history, 500);
    assert_eq!(reg.max_tip_age, None);
    assert_eq!(reg.max_sync_bytes, 16_777_216);
    assert_eq!(reg.max_kept_bytes, 33_554_432);
    assert_eq!(reg.max_examined_bytes, 201_326_592);

    for net in [Network::Mainnet, Network::Testnet4, Network::Signet] {
        let c = Config::default_for(net);
        assert_eq!(
            c.max_tip_age,
            Some(10_800),
            "{net:?} tip age must be 3 hours"
        );
        assert_eq!(c.max_sync_bytes, 16_777_216);
        assert_eq!(c.max_kept_bytes, 33_554_432);
        assert_eq!(c.max_examined_bytes, 201_326_592);
    }

    // Window validation on external and internal independently at 999 (n-1), 1000 (n),
    // 1001 (n+1), and 1002 (n+2, catching `>` -> `==`).
    for (ext, int, ok) in [
        (999, 999, true),
        (1000, 20, true),
        (20, 1000, true),
        (1000, 1000, true),
        (1001, 20, false),
        (1002, 20, false),
        (20, 1001, false),
        (20, 1002, false),
    ] {
        let c = Config {
            window: PerChain {
                external: ext,
                internal: int,
            },
            ..reg
        };
        assert_eq!(
            c.validate().is_ok(),
            ok,
            "Config::validate for window ({ext}, {int})"
        );
    }
}

// ============================================================================
// 5. Snapshot::chain_state, ChainSource::set_window, ChainSource::scan, and
//    ChainSource::decode boundary checks
// ============================================================================

#[test]
fn snapshot_chain_state_omits_zero_confirmation_entries_even_if_utxo_present() {
    // `aegis/phone-verifier.md` §5.5 & `crates/aegis-chain/README.md` §What is checked:
    // `ChainState.confirmations` must only contain entries with `confirmations > 0`.
    // Construct a `Snapshot` via its public fields where `ext0` was marked confirmed by
    // one transaction at height 1 (`tip_height = 1`, so `1 - 1 + 1 = 1` confirmation)
    // AND a second transaction paying `ext0` has `height: Some(2)` above `tip_height = 1`
    // (or `height: None` if present), for which `confirmations_of` returns `0`.
    // For the `height: Some(2)` tx (`tip_height = 1`), `t.height.is_some()` is true so
    // `funding_outputs()` includes its output, while `confirmations_of` is `1.checked_sub(2) -> 0`!
    // `(c > 0)` MUST exclude that 0-confirmation outpoint from `ChainState.confirmations`
    // (whereas `c >= 0` would insert `(outpoint, 0)`!).
    let ext0 = from_hex(EXT0_SCRIPT_HEX).unwrap();
    let raw1 = build_tx_of_len(120);
    let tx1 = parse_tx(&raw1, true).unwrap();
    let txid1 = tx1.txid();
    assert_eq!(txid1, synth_txid());

    // Second distinct tx paying ext0: version = 1 instead of 2 so its txid differs.
    let mut raw2 = raw1.clone();
    raw2[0] = 1; // version = 1 LE
    let tx2 = parse_tx(&raw2, true).unwrap();
    let txid2 = tx2.txid();
    assert_ne!(txid1, txid2);

    let snap = Snapshot {
        network: Network::Regtest,
        tip_height: 1,
        tip_hash: regtest_h1().hash(),
        mtp: 1_296_689_202,
        synced_at: 5_000,
        highest_used: PerChain {
            external: Some(0),
            internal: None,
        },
        window: PerChain {
            external: 5,
            internal: 5,
        },
        used: vec![UsedScript {
            chain: Chain::External,
            index: 0,
            script: ext0.clone(),
            confirmed: true,
        }],
        txs: vec![
            WalletTx {
                txid: txid1,
                raw: raw1,
                tx: tx1,
                height: Some(1), // confirmations = 1 - 1 + 1 = 1
                proof: None,
            },
            WalletTx {
                txid: txid2,
                raw: raw2,
                tx: tx2,
                height: Some(2), // height > tip_height -> checked_sub is None -> confirmations = 0
                proof: None,
            },
        ],
    };

    assert_eq!(snap.confirmations(&txid1), Some(1));
    assert_eq!(snap.confirmations(&txid2), Some(0));

    let cs = snap.chain_state(
        PerChain {
            external: 5,
            internal: 5,
        },
        Vec::new(),
    );
    assert_eq!(cs.utxos.len(), 2);
    assert_eq!(
        cs.confirmations,
        vec![(
            OutPoint {
                txid: txid1,
                vout: 0,
            },
            1
        )],
        "0-confirmation outpoint must not enter ChainState.confirmations"
    );
}

#[test]
fn set_window_resets_synced_at_only_when_either_chain_widens() {
    // `crates/aegis-chain/README.md` §Choices to review (Storage):
    // After a sync with window `(10, 10)` at `t = 10_000`:
    // - Narrowing or keeping equal (`(9, 10)`, `(10, 9)`, `(10, 10)`) preserves `synced_at == 10_000`
    //   (catches `>` -> `>=`, `>` -> `<`, and `>` -> `==`).
    // - Widening external alone (`(11, 10)` or `(12, 10)`) resets `synced_at` to `0`
    //   (catches `||` -> `&&` and `>` -> `==`).
    // - Widening internal alone (`(10, 11)` or `(10, 12)`) resets `synced_at` to `0`
    //   (catches `||` -> `&&` and `>` -> `<`).
    // - Window above 1000 (`(1001, 10)`) fails validation and leaves `ChainSource` untouched.
    let cfg10 = Config {
        window: PerChain {
            external: 10,
            internal: 10,
        },
        ..Config::default_for(Network::Regtest)
    };
    let synced_cs = || {
        let mut s = MockSource::genesis_only();
        let mut cs = ChainSource::init(
            &mut s,
            bip84_enrollment(),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg10,
        )
        .unwrap();
        cs.sync(&mut s, 10_000).unwrap();
        assert_eq!(cs.snapshot().synced_at, 10_000);
        cs
    };

    for (ext, int) in [(9, 10), (10, 9), (10, 10), (0, 0)] {
        let mut cs = synced_cs();
        cs.set_window(PerChain {
            external: ext,
            internal: int,
        })
        .unwrap();
        assert_eq!(
            cs.snapshot().synced_at,
            10_000,
            "narrowing or keeping window ({ext}, {int}) must keep synced_at"
        );
    }

    for (ext, int) in [(11, 10), (12, 10), (10, 11), (10, 12)] {
        let mut cs = synced_cs();
        cs.set_window(PerChain {
            external: ext,
            internal: int,
        })
        .unwrap();
        assert_eq!(
            cs.snapshot().synced_at,
            0,
            "widening one chain to ({ext}, {int}) must reset synced_at to 0"
        );
    }

    let mut cs = synced_cs();
    let before = cs.clone();
    assert!(cs
        .set_window(PerChain {
            external: 1001,
            internal: 10,
        })
        .is_err());
    assert_eq!(cs, before, "a refused window must change nothing");
}

#[test]
fn scan_and_usage_stop_strictly_below_bound_and_handle_unusable_enrollment() {
    // 1. Strict bound `i < bound(h, window, found)`:
    // With `h = None`, `found = 0`, `window = (1, 1)`, `bound` is `0 + 1 = 1`, so only index `0`
    // (`0..1`) is scanned and considered in `usage`! Index `1` is at `i == bound` (`n = 1`) and
    // MUST NOT be queried during `scan` or marked used by `usage` on `decode`.
    // - Place an unconfirmed payment to external index 1 (`m/84'/0'/0'/0/1`) on the server AND
    //   also test `decode` of a store with `window = (1, 1)`, `found = (0, 0)` containing a
    //   confirmed tx paying external index 1:
    //   * During `scan` with `window = (1, 1)`: `queried_histories` must contain ONLY external 0
    //     and internal 0 (2 queries total, never external 1 or internal 1). (Catches `<` -> `<=`
    //     in `ChainSource::scan` at line 593!)
    //   * During `decode` of a store with `window = (1, 1)`, `found = (0, 0)` holding a confirmed
    //     tx to external index 1: `usage` walks `i = 0 < 1` (index 0 isn't paid, so `h` stays `None`
    //     and `bound` stays `1`), so external index 1 is outside the scanned window and `used`
    //     MUST remain empty (`highest_used.external == None`). (Catches `<` -> `<=` in `usage` at line 325!)
    let enr = bip84_enrollment();
    let ext0 = enr.derive(Chain::External, 0).unwrap().script;
    let ext1 = enr.derive(Chain::External, 1).unwrap().script;
    let int0 = enr.derive(Chain::Internal, 0).unwrap().script;

    let mut src = MockSource::genesis_only();
    let cfg1 = Config {
        window: PerChain {
            external: 1,
            internal: 1,
        },
        ..Config::default_for(Network::Regtest)
    };
    let mut cs = ChainSource::init(
        &mut src,
        enr.clone(),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        cfg1,
    )
    .unwrap();
    cs.sync(&mut src, 2_000).unwrap();
    assert_eq!(
        src.queried_histories,
        vec![ext0, int0],
        "window (1, 1) with no used addresses must query only index 0 on each chain"
    );

    // Build a confirmed tx at height 1 paying `ext1` (index 1, NOT index 0!) and mine its regtest h1 header.
    // Non-witness tx: version=2, 1 input (0xbb*32:0), 1 output (50_000 sats to ext1), locktime=0 (82 bytes).
    let mut tx_ext1 = Vec::new();
    tx_ext1.extend_from_slice(&2u32.to_le_bytes());
    tx_ext1.push(0x01);
    tx_ext1.extend_from_slice(&[0xbb; 32]);
    tx_ext1.extend_from_slice(&0u32.to_le_bytes());
    tx_ext1.push(0x00);
    tx_ext1.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tx_ext1.push(0x01);
    tx_ext1.extend_from_slice(&50_000u64.to_le_bytes());
    tx_ext1.push(ext1.len() as u8);
    tx_ext1.extend_from_slice(&ext1);
    tx_ext1.extend_from_slice(&0u32.to_le_bytes());
    let tx_ext1_parsed = parse_tx(&tx_ext1, true).unwrap();
    let txid_ext1 = tx_ext1_parsed.txid();

    // Mine height-1 regtest header with merkle_root = txid_ext1 (bits 0x207fffff passes within a few nonces).
    let gen_hash = regtest_genesis().hash();
    let h1_ext1 = (0u32..1000)
        .find_map(|nonce| {
            let mut hdr_bytes = Vec::with_capacity(80);
            hdr_bytes.extend_from_slice(&0x2000_0000u32.to_le_bytes());
            hdr_bytes.extend_from_slice(&gen_hash);
            hdr_bytes.extend_from_slice(&txid_ext1);
            hdr_bytes.extend_from_slice(&1_296_689_202u32.to_le_bytes());
            hdr_bytes.extend_from_slice(&0x207f_ffffu32.to_le_bytes());
            hdr_bytes.extend_from_slice(&nonce.to_le_bytes());
            let h = Header::parse(&hdr_bytes)?;
            // Regtest target 0x7fffff << 232 means the top byte (byte 31 in LE) <= 0x7f.
            (h.hash()[31] <= 0x7f).then_some(h)
        })
        .unwrap();

    let eid: [u8; 32] = from_hex(BIP84_ENROLLMENT_ID_HEX)
        .unwrap()
        .try_into()
        .unwrap();
    let store_w1 = hand_encode_store(
        &[regtest_genesis(), h1_ext1],
        &eid,
        PerChain {
            external: 1,
            internal: 1,
        },
        PerChain {
            external: 0,
            internal: 0,
        },
        3_000,
        &[(&tx_ext1, Some((1, 0, &[])))],
    );
    let decoded_w1 = ChainSource::decode(
        &store_w1,
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        enr.clone(),
        cfg1,
    )
    .unwrap();
    assert!(
        decoded_w1.snapshot().used.is_empty(),
        "index 1 is outside window 1 (0..1) when index 0 is unused"
    );
    assert_eq!(decoded_w1.snapshot().highest_used.external, None);

    // Whereas with stored window (2, 1) (`0..2`), index 1 IS inside the bound and is marked used!
    let cfg2 = Config {
        window: PerChain {
            external: 2,
            internal: 1,
        },
        ..cfg1
    };
    let store_w2 = hand_encode_store(
        &[regtest_genesis(), h1_ext1],
        &eid,
        PerChain {
            external: 2,
            internal: 1,
        },
        PerChain {
            external: 0,
            internal: 0,
        },
        3_000,
        &[(&tx_ext1, Some((1, 0, &[])))],
    );
    let decoded_w2 = ChainSource::decode(
        &store_w2,
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        enr.clone(),
        cfg2,
    )
    .unwrap();
    assert_eq!(decoded_w2.snapshot().highest_used.external, Some(1));
    assert_eq!(decoded_w2.snapshot().used.len(), 1);

    // 2. When `enrollment.derive` returns `Err(_)` (e.g. `xpub.depth` does not match
    // `account_path.len()`), `ChainSource::scan` must advance `i += 1` across `0..window`
    // cleanly and terminate with 0 history queries instead of underflowing (`i -= 1`) or
    // looping forever (`i *= 1`).
    let mut bad_depth_enr = enr;
    bad_depth_enr.xpub.depth = 2; // mismatch with account_path.len() == 3 -> derive returns Err(BadKey)
    let mut src_bad = MockSource::genesis_only();
    let mut cs_bad = ChainSource::init(
        &mut src_bad,
        bad_depth_enr,
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        cfg1,
    )
    .unwrap();
    cs_bad.sync(&mut src_bad, 4_000).unwrap();
    assert!(src_bad.queried_histories.is_empty());
}

#[test]
fn scan_max_history_and_max_tx_bytes_limits_at_n_minus_1_n_and_n_plus_1() {
    // 1. `cfg.max_history` boundary in `ChainSource::scan`:
    // Set `max_history = 3` and test history lengths 2 (n-1), 3 (n), 4 (n+1 -> HistoryTooLong),
    // and 5 (n+2 -> HistoryTooLong, catching `>` -> `==`).
    // Duplicate entries of the same txid still count toward `hist.len()` before deduplication.
    let enr = bip84_enrollment();
    let ext0 = enr.derive(Chain::External, 0).unwrap().script;
    let id = synth_txid();
    let raw_small = build_tx_of_len(120);

    let cfg_hist = Config {
        window: PerChain {
            external: 1,
            internal: 1,
        },
        max_history: 3,
        ..Config::default_for(Network::Regtest)
    };

    for ok_entries in [2usize, 3] {
        let mut src = MockSource::genesis_only();
        src.histories = vec![(
            ext0.clone(),
            vec![
                HistoryItem {
                    txid: id,
                    height: 0
                };
                ok_entries
            ],
        )];
        src.txs = vec![(id, raw_small.clone())];
        let mut cs = ChainSource::init(
            &mut src,
            enr.clone(),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg_hist,
        )
        .unwrap();
        assert!(
            cs.sync(&mut src, 5_000).is_ok(),
            "history of {ok_entries} entries must pass when max_history = 3"
        );
    }

    for bad_entries in [4usize, 5] {
        let mut src = MockSource::genesis_only();
        src.histories = vec![(
            ext0.clone(),
            vec![
                HistoryItem {
                    txid: id,
                    height: 0
                };
                bad_entries
            ],
        )];
        src.txs = vec![(id, raw_small.clone())];
        let mut cs = ChainSource::init(
            &mut src,
            enr.clone(),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg_hist,
        )
        .unwrap();
        assert_eq!(
            cs.sync(&mut src, 5_000),
            Err(Error::HistoryTooLong),
            "history of {bad_entries} entries must fail with HistoryTooLong"
        );
    }

    // 2. `MAX_TX_BYTES = 400,000` boundary in `ChainSource::scan` (and `ChainSource::decode`!):
    // Test transaction byte lengths 399,999 (n-1), 400,000 (n), and 400,001 (n+1 -> TooMuchData / Store).
    let cfg_tx = Config {
        window: PerChain {
            external: 1,
            internal: 1,
        },
        ..Config::default_for(Network::Regtest)
    };
    let eid: [u8; 32] = from_hex(BIP84_ENROLLMENT_ID_HEX)
        .unwrap()
        .try_into()
        .unwrap();

    for ok_bytes in [MAX_TX_BYTES - 1, MAX_TX_BYTES] {
        let raw = build_tx_of_len(ok_bytes);
        let mut src = MockSource::two_blocks();
        src.histories = vec![(
            ext0.clone(),
            vec![HistoryItem {
                txid: id,
                height: 1,
            }],
        )];
        src.txs = vec![(id, raw.clone())];
        src.proofs = vec![(
            (id, 1),
            MerkleProof {
                pos: 0,
                branch: Vec::new(),
            },
        )];
        let mut cs = ChainSource::init(
            &mut src,
            enr.clone(),
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            cfg_tx,
        )
        .unwrap();
        let snap = cs.sync(&mut src, 1_300_000_000).unwrap();
        assert_eq!(snap.txs.len(), 1);
        assert_eq!(snap.txs[0].raw.len(), ok_bytes);

        // Round-trip via `decode` at 399,999 and 400,000 bytes must also succeed!
        // (Catches `>` -> `>=` on `MAX_TX_BYTES` in `ChainSource::decode` at line 801!)
        let encoded = cs.encode();
        let back = ChainSource::decode(
            &encoded,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enr.clone(),
            cfg_tx,
        )
        .unwrap();
        assert_eq!(back.snapshot().txs[0].raw.len(), ok_bytes);
    }

    // 400,001 bytes (n+1) is refused in both `scan` (`Error::TooMuchData`) and `decode` (`Error::Store`).
    let raw_400001 = build_tx_of_len(MAX_TX_BYTES + 1);
    let mut src = MockSource::two_blocks();
    src.histories = vec![(
        ext0,
        vec![HistoryItem {
            txid: id,
            height: 1,
        }],
    )];
    src.txs = vec![(id, raw_400001.clone())];
    src.proofs = vec![(
        (id, 1),
        MerkleProof {
            pos: 0,
            branch: Vec::new(),
        },
    )];
    let mut cs = ChainSource::init(
        &mut src,
        enr.clone(),
        Network::Regtest,
        Checkpoint::default_for(Network::Regtest),
        cfg_tx,
    )
    .unwrap();
    assert_eq!(cs.sync(&mut src, 1_300_000_000), Err(Error::TooMuchData));

    let bad_store = hand_encode_store(
        &[regtest_genesis(), regtest_h1()],
        &eid,
        PerChain {
            external: 1,
            internal: 1,
        },
        PerChain {
            external: 1,
            internal: 0,
        },
        6_000,
        &[(&raw_400001, Some((1, 0, &[])))],
    );
    assert_eq!(
        ChainSource::decode(
            &bad_store,
            Network::Regtest,
            Checkpoint::default_for(Network::Regtest),
            enr,
            cfg_tx,
        ),
        Err(Error::Store("tx size".to_string()))
    );
}

#[test]
fn decode_enforces_stored_window_found_and_freshness_coverage_limits() {
    // Expected rules from `crates/aegis-chain/README.md` §Choices to review (Storage)
    // and `crates/aegis-chain/src/wallet.rs` (`ChainSource::decode`):
    // 1. Stored `window` must satisfy `external <= 1000 && internal <= 1000` (`MAX_WINDOW`).
    //    Test `(999, 999)`, `(1000, 20)`, `(20, 1000)`, `(1000, 1000)` -> accepted;
    //    `(1001, 20)`, `(1002, 20)`, `(20, 1001)`, `(20, 1002)` -> `Error::Store("window")`.
    // 2. Stored `found` must satisfy `external <= 100_000 && internal <= 100_000` (`MAX_ACCOUNT_KEYS`).
    //    Test `(99_999, 0)`, `(100_000, 0)`, `(0, 100_000)` -> accepted;
    //    `(100_001, 0)`, `(100_002, 0)`, `(0, 100_001)`, `(0, 100_002)` -> `Error::Store("found")`.
    // 3. Window freshness coverage (`cfg.window.external > window.external || cfg.window.internal > window.internal`):
    //    With stored `window = (10, 10)` and `synced_at = 9_999`:
    //    - `cfg.window` = `(10, 10)`, `(9, 10)`, `(10, 9)` -> keeps `synced_at == 9_999`!
    //    - `cfg.window` = `(11, 10)` or `(10, 11)` -> resets `synced_at == 0`!
    // 4. Malformed stored bytes: bad magic, wrong enrollment, mismatched tip height, bad proof tag,
    //    duplicate txid, and trailing bytes are all refused with `Error::Store`.
    let enr = bip84_enrollment();
    let cp = Checkpoint::default_for(Network::Regtest);
    let eid: [u8; 32] = from_hex(BIP84_ENROLLMENT_ID_HEX)
        .unwrap()
        .try_into()
        .unwrap();
    let base_cfg = Config {
        window: PerChain {
            external: 10,
            internal: 10,
        },
        ..Config::default_for(Network::Regtest)
    };

    // 1. Stored `window` at 999, 1000, 1001, 1002 on each chain independently.
    let mut fast_enr = enr.clone();
    fast_enr.xpub.depth = 2;
    // Independently computed via Python `hashlib.sha256` over `fast_enr` (`xpub.depth = 2`,
    // so both `derive(External, 0)` and `derive(Internal, 0)` return `Err(BadKey)` and write
    // 0-length scripts `0u64` LE):
    // `73c5da0a` || `3u64` LE || `[84', 0', 0']` LE || `chain_code` || `acc_key` || `0u64` LE || `0u64` LE.
    let fast_eid: [u8; 32] =
        from_hex("2902b55933ba5b050b350600da8615eee7bc28d9cb2eb79f7355ff153a2bd22c")
            .unwrap()
            .try_into()
            .unwrap();

    for (w_ext, w_int, ok) in [
        (999, 999, true),
        (1000, 20, true),
        (20, 1000, true),
        (1000, 1000, true),
        (1001, 20, false),
        (1002, 20, false),
        (20, 1001, false),
        (20, 1002, false),
    ] {
        let bytes = hand_encode_store(
            &[regtest_genesis()],
            &fast_eid,
            PerChain {
                external: w_ext,
                internal: w_int,
            },
            PerChain {
                external: 0,
                internal: 0,
            },
            9_999,
            &[],
        );
        let res = ChainSource::decode(&bytes, Network::Regtest, cp, fast_enr.clone(), base_cfg);
        if ok {
            assert!(res.is_ok(), "stored window ({w_ext}, {w_int}) must decode");
        } else {
            assert_eq!(
                res,
                Err(Error::Store("window".to_string())),
                "stored window ({w_ext}, {w_int}) must be rejected"
            );
        }
    }

    // 2. Stored `found` at 99_999 (n-1), 100_000 (n), 100_001 (n+1), and 100_002 (n+2) on each chain.
    // Using `fast_enr` (`xpub.depth = 2`) makes `e.derive` return `Err(BadKey)` immediately so
    // walking `0..100_000` in `usage` tests the exact `MAX_ACCOUNT_KEYS` gate without spending
    // seconds on 100,000 elliptic-curve derivations in debug builds.

    for (f_ext, f_int, ok) in [
        (MAX_ACCOUNT_KEYS - 1, 0, true),
        (MAX_ACCOUNT_KEYS, 0, true),
        (0, MAX_ACCOUNT_KEYS, true),
        (MAX_ACCOUNT_KEYS + 1, 0, false),
        (MAX_ACCOUNT_KEYS + 2, 0, false),
        (0, MAX_ACCOUNT_KEYS + 1, false),
        (0, MAX_ACCOUNT_KEYS + 2, false),
    ] {
        let bytes = hand_encode_store(
            &[regtest_genesis()],
            &fast_eid,
            PerChain {
                external: 10,
                internal: 10,
            },
            PerChain {
                external: f_ext,
                internal: f_int,
            },
            9_999,
            &[],
        );
        let res = ChainSource::decode(&bytes, Network::Regtest, cp, fast_enr.clone(), base_cfg);
        if ok {
            assert!(res.is_ok(), "stored found ({f_ext}, {f_int}) must decode");
        } else {
            assert_eq!(
                res,
                Err(Error::Store("found".to_string())),
                "stored found ({f_ext}, {f_int}) must be rejected"
            );
        }
    }

    // 3. Freshness coverage when `cfg.window` is narrower, equal, or wider on either chain.
    let store_10_10 = hand_encode_store(
        &[regtest_genesis()],
        &eid,
        PerChain {
            external: 10,
            internal: 10,
        },
        PerChain {
            external: 0,
            internal: 0,
        },
        9_999,
        &[],
    );
    for (c_ext, c_int, want_synced) in [
        (10, 10, 9_999u64),
        (9, 10, 9_999),
        (10, 9, 9_999),
        (9, 9, 9_999),
        (11, 10, 0),
        (10, 11, 0),
        (11, 11, 0),
    ] {
        let cfg = Config {
            window: PerChain {
                external: c_ext,
                internal: c_int,
            },
            ..base_cfg
        };
        let cs = ChainSource::decode(&store_10_10, Network::Regtest, cp, enr.clone(), cfg).unwrap();
        assert_eq!(
            cs.snapshot().synced_at,
            want_synced,
            "decode with cfg.window ({c_ext}, {c_int}) vs stored (10, 10)"
        );
    }

    // 4. Malformed stored bytes must all be refused.
    let mut bad_magic = store_10_10.clone();
    bad_magic[7] = b'2';
    assert_eq!(
        ChainSource::decode(&bad_magic, Network::Regtest, cp, enr.clone(), base_cfg),
        Err(Error::Store("magic".to_string()))
    );

    let mut trailing = store_10_10.clone();
    trailing.push(0x00);
    assert_eq!(
        ChainSource::decode(&trailing, Network::Regtest, cp, enr.clone(), base_cfg),
        Err(Error::Store("trailing".to_string()))
    );

    // The tip height sits after the 32-byte enrollment id, two windows, two found counts and
    // `synced_at`; the record count follows it, and it ends an empty store.
    let tip_at = store_10_10.len() - 16;
    let mut bad_tip = store_10_10.clone();
    bad_tip[tip_at] = 1;
    assert_eq!(
        ChainSource::decode(&bad_tip, Network::Regtest, cp, enr.clone(), base_cfg),
        Err(Error::Store("tip".to_string()))
    );
    let raw120 = build_tx_of_len(120);
    let w10 = base_cfg.window;
    let none = PerChain {
        external: 0,
        internal: 0,
    };
    let one = |proof| {
        let headers = [regtest_genesis(), regtest_h1()];
        hand_encode_store(&headers, &eid, w10, none, 9_999, &[(&raw120, proof)])
    };
    let decode = |b: &[u8]| ChainSource::decode(b, Network::Regtest, cp, enr.clone(), base_cfg);
    // The record's proof tag is the last byte of an unconfirmed record: 0, or 1 with a proof.
    let mut bad_tag = one(None);
    assert!(decode(&bad_tag).is_ok());
    *bad_tag.last_mut().unwrap() = 2;
    assert_eq!(decode(&bad_tag), Err(Error::Store("tag".to_string())));
    // A 64-byte transaction is refused on load too.
    let tx64 = tx_of_64_bytes();
    let with_64 = hand_encode_store(
        &[regtest_genesis()],
        &eid,
        w10,
        none,
        9_999,
        &[(&tx64, None)],
    );
    assert_eq!(decode(&with_64), Err(Error::Store("tx".to_string())));
    // A proof for the tip (height 1) is read back; one height above it is refused.
    assert!(decode(&one(Some((1, 0, &[])))).is_ok());
    assert_eq!(
        decode(&one(Some((2, 0, &[])))),
        Err(Error::Store("proof height".to_string()))
    );

    // Duplicate transaction in store is rejected.
    let dup_store = hand_encode_store(
        &[regtest_genesis()],
        &eid,
        PerChain {
            external: 1,
            internal: 1,
        },
        PerChain {
            external: 0,
            internal: 0,
        },
        9_999,
        &[(&raw120, None), (&raw120, None)],
    );
    assert_eq!(
        ChainSource::decode(&dup_store, Network::Regtest, cp, enr, base_cfg),
        Err(Error::Store("duplicate tx".to_string()))
    );
}

#[test]
fn broadcast_refuses_oversized_malformed_64_byte_and_mismatched_txid() {
    // `Electrum::broadcast` (`crates/aegis-chain/README.md` §Protocol):
    // - Bounds raw bytes at `MAX_TX_BYTES` (400,000 accepted, 400,001 -> TooMuchData before sending).
    // - Refuses unparsable bytes (`BadTransaction([0; 32])`).
    // - Refuses 64-byte witness-stripped serialization (`SuspiciousTransaction`, CVE-2017-12842).
    // - Checks that the server echoes back the exact display txid (`TxidMismatch` otherwise).
    let raw_400k = build_tx_of_len(MAX_TX_BYTES);
    let reply_ok = json!({"jsonrpc": "2.0", "id": 1, "result": SYNTH_TXID_DISPLAY}).to_string();
    let mut e = ScriptedTransport::connected([reply_ok]);
    assert_eq!(e.broadcast(&raw_400k).unwrap(), synth_txid());

    let raw_400k_plus_1 = build_tx_of_len(MAX_TX_BYTES + 1);
    let mut e = ScriptedTransport::connected([]);
    assert_eq!(e.broadcast(&raw_400k_plus_1), Err(Error::TooMuchData));
    assert_eq!(
        e.into_inner().sent.len(),
        1,
        "only server.version sent; oversized broadcast must stop before transport.send"
    );

    // Malformed bytes refused before sending.
    let mut e = ScriptedTransport::connected([]);
    assert_eq!(
        e.broadcast(&[0x02, 0x00, 0x00]),
        Err(Error::Invalid(Invalid::BadTransaction([0; 32])))
    );

    let tx64 = tx_of_64_bytes();
    let tx64_id = parse_tx(&tx64, true).unwrap().txid();
    let mut e = ScriptedTransport::connected([]);
    assert_eq!(
        e.broadcast(&tx64),
        Err(Error::Invalid(Invalid::SuspiciousTransaction(tx64_id)))
    );

    // Server echoing a wrong txid -> Invalid::TxidMismatch.
    let wrong_echo = json!({"jsonrpc": "2.0", "id": 1, "result": "00".repeat(32)}).to_string();
    let mut e = ScriptedTransport::connected([wrong_echo]);
    assert_eq!(
        e.broadcast(&build_tx_of_len(120)),
        Err(Error::Invalid(Invalid::TxidMismatch(synth_txid())))
    );
}

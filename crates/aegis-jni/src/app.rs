//! The bridge's Rust layer: everything the app does with the checker, with no
//! JNI types, so host tests can drive it.
//!
//! The app holds one [`App`]. Every change goes through [`State`]'s methods,
//! which call [`Store::commit`] before they change anything in memory or
//! return a [`ShowQr`] or a started hold. Here `commit` hands the encoded
//! config and ledger to a [`Sink`], which the Android side implements by
//! sealing them into one file and syncing it. A write that changes the config
//! (enrollment, payee book, rules) is flagged, and the Android sink refuses it
//! unless the owner has just authenticated (§4.2). A write that only changes
//! the ledger (confirm, hold, release, cancel, receive) needs no authentication, so
//! cancelling a held payment never needs an unlock (§5.6).

use std::collections::BTreeSet;

use aegis_chain::exposure::{
    account_exposure, address_exposures, addresses_to_avoid, coins_left_behind, keys_to_record, AccountExposure, CoinAmounts,
};
use aegis_chain::payment::{build_payment, BuildError, Payment};
use aegis_chain::wallet::Snapshot;
use aegis_check::address::{address, decode_segwit, grouped, Network};
use aegis_check::backup::{compare, BackupError, Outcome, RecoveryCard};
use aegis_check::bip32::{p2wpkh_script, Enrollment, Xpub};
use aegis_check::intake::without_account_xpub;
use aegis_check::psbt::{decode, non_witness_utxos, DecodeResult};
use aegis_check::relay::rebuild_bytes;
use aegis_qr::account::{bare_key_script, base58check_encode, AccountProgress, AccountScanner, AccountScript, EnrolledAccount};
use aegis_qr::bbqr::{is_bbqr, BbqrDecoder, BbqrError};
use aegis_qr::bip21::{is_bip21, parse_bip21};
use aegis_qr::ur::UrEncoder;
use aegis_qr::MAX_MESSAGE_LEN;
use aegis_check::rules::{
    input_funding, is_shared_change, script_kind, Account, Bytes, Chain, Decision, Finding, Intended, PerChain, Psbt, Rules, ScriptKind, Txid, DAY,
};
use aegis_check::signed::{check_signed_with_history, unsigned_tx, Approved, SignedFinding, SignedNonce};
use aegis_check::state::{
    ApprovalRecord, Confirmed, Error as StateError, External, Method, Setting, State, Status, Store,
    LOOSEN_DELAY,
};
use aegis_check::summary::{summarize, Role, Summary};
use aegis_check::timer::Timer;
use aegis_check::time::Clocks;
use aegis_check::tx::{parse_tx, sha256d, Tx};
use aegis_report::{build_psbt_report, build_signed_report, ChainTip, ReportError, ReportMeta, ReportScope};
use aegis_trezor::Plan;
use std::borrow::Cow;

use serde_json::{json, Value};

use crate::codec::{
    self, config_decode, config_encode, hex, ledger_backup, ledger_decode, ledger_encode, ledger_latest_seen, ledger_public_keys, ledger_signed_nonces, ledger_timer, network_name,
    txid_display, txid_parse, BackupMethod, BackupRecord, BriefLine, ChainInput, Config, EnrollRecord, Extra, R,
};
use crate::describe;

mod moves;

const H: u32 = 0x8000_0000;

/// Rules for a fresh install of the debug app. The owner changes them on the
/// Rules screen; these are placeholders, not recommendations (§5.2 leaves the
/// caps to the owner).
pub fn default_rules() -> Rules {
    Rules {
        fee_rate_cap: 50,
        fee_cap: 50_000,
        payment_cap: 1_000_000,
        day_cap: 2_000_000,
        month_cap: 10_000_000,
        allow_rbf: true,
    }
}

/// Durable storage on the Android side.
pub trait Sink {
    /// Write both documents as one durable, atomic unit. `config_changed` is
    /// true when `config` differs from what was last written, and then the
    /// write needs the owner's fresh authentication. Return `Err` unless the
    /// data is on disk.
    fn write(&mut self, config: &[u8], config_changed: bool, ledger: &[u8]) -> Result<(), String>;
}

/// The age in seconds from which a signed return's result calls the history out
/// of date: `FRESH` in MainActivity.kt, after which the app syncs before the check.
const HISTORY_FRESH: u64 = 600;

/// The longest report of a refused payment (§7.1). The owner reads all of it
/// before sharing it. The largest transaction Bitcoin relays takes a fifth.
const MAX_REPORT: usize = 1 << 20;

const REPORT_VERSION: &str = concat!("Aegis for Android ", env!("CARGO_PKG_VERSION"));

/// The phone's whole state as the app sees it.
pub struct App {
    pub enroll: Option<EnrollRecord>,
    enrollment: Option<Enrollment>,
    pub state: State,
    pub extras: Vec<Extra>,
    /// The last completed backup check of the enrolled account (§4.5).
    pub backup: Option<BackupRecord>,
    /// Addresses, by script, whose public key is proven to be public (§4.6),
    /// oldest first and kept for good, also when another account is enrolled.
    /// Receive, change and moves avoid them for good too, so nothing may enter
    /// on a server's word alone: see [`keys_to_record`].
    /// Of the checks, only that of a move reads it.
    pub public_keys: Vec<Bytes>,
    /// The nonce of every signature that passed the check (§5.4 step 6),
    /// oldest first and kept for good, also when another account is enrolled.
    pub signed_nonces: Vec<SignedNonce>,
    /// The latest time an imported chain snapshot has proved to this phone
    /// (§3.1), kept for good, also over Start over and another account. No
    /// record may be dated before it. It is the earlier of the snapshot's
    /// median time past and the phone clock of its sync, so that a server's
    /// blocks from the future alone cannot push it past the present.
    pub latest_seen: u64,
    /// Which start of the phone this is ([`App::sync_age`]).
    boot: String,
    /// The account QR being scanned, for enrollment or the backup check, as
    /// far as it has been read.
    backup_scan: AccountScanner,
    backup_text: BbqrDecoder,
    /// The config exactly as last written, and its bytes. A write whose config
    /// equals this one with its due loosenings applied keeps these bytes, so
    /// settling a loosening on time never counts as an owner write.
    saved: Config,
    saved_bytes: Vec<u8>,
}

/// The [`Store`] the state methods commit through.
struct Commit<'a, S: Sink> {
    sink: &'a mut S,
    enroll: &'a Option<EnrollRecord>,
    extras: &'a [Extra],
    backup: Option<BackupRecord>,
    public_keys: &'a [Bytes],
    signed_nonces: &'a [SignedNonce],
    latest_seen: u64,
    /// The state before this change: what is not in it is a new record.
    before: &'a State,
    saved: &'a Config,
    saved_bytes: &'a [u8],
    /// The rules' clock of this write, `min(now, mtp)`; 0 for a write made
    /// without chain data (enroll, cancel, remove payee), which settles
    /// nothing new.
    rule_now: u64,
    /// The config written by the last successful commit, if it changed.
    wrote: Option<(Config, Vec<u8>)>,
    /// A commit succeeded, so the extras passed in are now on disk.
    ok: bool,
}

/// Why a [`Commit`] wrote nothing.
#[derive(Debug)]
enum SaveError {
    /// A new record is dated before [`App::latest_seen`], given here.
    Backdated(u64),
    Sink(String),
}

impl From<String> for SaveError {
    fn from(e: String) -> Self {
        SaveError::Sink(e)
    }
}

/// Whether `next` holds an approval, a payee address or a pending loosening
/// that `before` does not and that is dated before `seen`. It reads the dates
/// about to be stored, so no way of making a record can skip it.
fn backdated(before: &State, next: &State, seen: u64) -> bool {
    let known = |script: &Bytes| before.payees.iter().flat_map(|e| &e.addresses).any(|a| a.script == *script);
    next.approvals.iter().any(|a| a.confirmed_at < seen && before.approval(&a.txid).is_none())
        || next.payees.iter().flat_map(|e| &e.addresses).any(|a| a.added_at < seen && !known(&a.script))
        || next.pending.iter().any(|p| p.0 < seen.saturating_add(LOOSEN_DELAY) && !before.pending.contains(p))
}

impl<S: Sink> Store for Commit<'_, S> {
    type Error = SaveError;
    fn commit(&mut self, s: &State) -> Result<(), SaveError> {
        if backdated(self.before, s, self.latest_seen) {
            return Err(SaveError::Backdated(self.latest_seen));
        }
        let cfg = Config::of(self.enroll, s);
        // Not an owner write: the saved config with some of its pending
        // loosenings settled, in order of their due times. Each was
        // authenticated when it was scheduled, and State decides when one is
        // due (on min(now, mtp)); an earlier ledger write may already have
        // settled some of them, and the clock may since have moved. Anything
        // else (a payee, a rule, a different pending list) is an owner write.
        let unchanged = {
            let mut base = State::new(self.saved.rules.clone());
            base.payees = self.saved.payees.clone();
            base.window = self.saved.window;
            base.pending = self.saved.pending.clone();
            // Each checkpoint is a rules-clock reading at which a prefix of
            // the saved, already authenticated pending list is due. Both
            // clocks are set to it (Clocks::new(t, t)) because only the rules'
            // clock min(phone, mtp) decides what is due; nothing is dated here.
            let mut clocks: Vec<u64> = base.pending.iter().map(|(t, _)| *t).collect();
            clocks.push(self.rule_now);
            self.saved.enroll == *self.enroll
                && (cfg == *self.saved
                    || clocks
                        .iter()
                        .any(|&t| cfg == Config::of(self.enroll, &base.settled(Clocks::new(t, t)))))
        };
        let extras: Vec<Extra> = self
            .extras
            .iter()
            .filter(|e| s.approval(&e.txid).is_some())
            .cloned()
            .collect();
        let ledger = ledger_encode(&s.approvals, &s.spent, &s.given_out, &extras, self.backup.as_ref(), self.public_keys, self.signed_nonces, self.latest_seen, s.timer.as_ref());
        if unchanged {
            self.sink.write(self.saved_bytes, false, &ledger)?;
        } else {
            let bytes = config_encode(&cfg);
            self.sink.write(&bytes, true, &ledger)?;
            self.wrote = Some((cfg, bytes));
        }
        self.ok = true;
        Ok(())
    }
}

fn state_err(e: StateError<SaveError>, n: Network) -> Value {
    match e {
        StateError::NotApprovable(d, fs) => json!({
            "result": "refused",
            "decision": describe::decision_name(d),
            "tampering": fs.iter().any(Finding::is_tampering),
            "findings": fs.iter().map(|f| describe::finding(f, n)).collect::<Vec<_>>(),
        }),
        StateError::Store(SaveError::Backdated(seen)) => json!({
            "result": "error",
            "error": "ClockBehind",
            "message": describe::clock_behind(seen),
            "latest_seen": seen,
        }),
        StateError::Store(SaveError::Sink(e)) => json!({"result": "error", "error": format!("Not saved: {e:?}")}),
        StateError::TooEarly { release_at } => {
            json!({"result": "too_early", "release_at": release_at})
        }
        StateError::ClockAhead => json!({
            "result": "error",
            "error": "ClockAhead",
            "message": "The phone clock is more than two hours ahead of the chain. Check the clock or sync the chain, then try again.",
        }),
        StateError::NonStandardScript => json!({
            "result": "error",
            "error": "NonStandardScript",
            "message": "Bitcoin has not activated this address type (only standard P2WPKH, P2WSH, P2TR, P2PKH and P2SH addresses are accepted), so anyone could take coins sent there and Aegis will not pay it.",
        }),
        StateError::NoReceiveAddress => json!({
            "result": "error",
            "error": "NoReceiveAddress",
            "message": describe::NO_RECEIVE_ADDRESS,
        }),
        other => json!({"result": "error", "error": format!("{other:?}")}),
    }
}

// ---------------------------------------------------------------- Enrollment (§4.1)

/// Parse `wpkh([fp/84'/c'/a']KEY)` or `tr([fp/86'/c'/a']KEY)`, optionally with
/// a `/<0;1>/*` (or `/0/*`) suffix and a `#checksum`. The key must be an
/// account-level extended key whose depth matches the path, on `network`.
pub fn parse_descriptor(d: &str, network: Network) -> R<Enrollment> {
    let e = read_descriptor(d)?;
    let purpose = match e.kind {
        ScriptKind::P2wpkh => 84,
        ScriptKind::P2tr => 86,
        _ => return Err("Only wpkh(...) and tr(...) descriptors are supported.".into()),
    };
    let coin = if network == Network::Mainnet { 0 } else { 1 };
    let path = &e.account_path;
    if path.len() != 3 || path[0] != purpose + H || path[1] != coin + H {
        return Err(format!(
            "Expected the path {purpose}'/{coin}'/account' for this script type and network."
        ));
    }
    if e.xpub.is_mainnet() != Some(network == Network::Mainnet) {
        return Err("The extended key is for another network.".into());
    }
    if e.xpub.depth != 3 || e.xpub.child_number != path[2] {
        return Err("The extended key is not the account key at that path.".into());
    }
    Ok(e)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tail {
    Bare,
    Multipath,
    Receive,
    Change,
}

fn read_descriptor_tail(d: &str) -> R<(Enrollment, Tail)> {
    if d.contains(['\n', '\r']) {
        return Err("A descriptor must be one line.".into());
    }
    // BIP 380: a `#checksum` is optional, but one that is present must match.
    let d = match d.rsplit_once('#') {
        Some((body, sum)) => {
            if aegis_qr::account::bip380_descriptor_checksum(body).as_ref().map(|c| &c[..]) != Some(sum.as_bytes()) {
                return Err("The descriptor checksum does not match; it may be mistyped or corrupted.".into());
            }
            body
        }
        None => d,
    };
    let (kind, inner, close) = if let Some(script) = bare_key_script(d) {
        // A bare key expression, as SeedSigner and Krux show an account.
        (script_kind_of(script), d, "")
    } else if let Some(r) = d.strip_prefix("wpkh(") {
        (ScriptKind::P2wpkh, r, ")")
    } else if let Some(r) = d.strip_prefix("tr(") {
        (ScriptKind::P2tr, r, ")")
    } else if let Some(r) = d.strip_prefix("sh(wpkh(") {
        (ScriptKind::P2sh, r, "))")
    } else if let Some(r) = d.strip_prefix("pkh(") {
        (ScriptKind::P2pkh, r, ")")
    } else {
        return Err("Only wpkh(...) and tr(...) descriptors are supported.".into());
    };
    let inner = inner
        .strip_suffix(close)
        .ok_or("The descriptor is missing its closing bracket.")?;
    let inner = inner
        .strip_prefix('[')
        .ok_or("The descriptor needs its key origin: [fingerprint/path].")?;
    let (origin, key) = inner.split_once(']').ok_or("Unclosed key origin.")?;
    let (key, tail) = if let Some(k) = key.strip_suffix("/<0;1>/*") {
        (k, Tail::Multipath)
    } else if let Some(k) = key.strip_suffix("/0/*") {
        (k, Tail::Receive)
    } else if let Some(k) = key.strip_suffix("/1/*") {
        (k, Tail::Change)
    } else {
        (key, Tail::Bare)
    };
    let mut parts = origin.split('/');
    let fp = codec::unhex(parts.next().unwrap_or(""))?;
    let fingerprint: [u8; 4] = fp
        .try_into()
        .map_err(|_| "The fingerprint must be 4 bytes.".to_string())?;
    let mut path = Vec::new();
    for p in parts {
        let (n, hard) = match p.strip_suffix('\'').or_else(|| p.strip_suffix('h')) {
            Some(n) => (n, true),
            None => (p, false),
        };
        // `parse` alone would also take a plus sign.
        let digits = n.bytes().all(|b| b.is_ascii_digit());
        let n: u32 = n.parse().ok().filter(|_| digits).ok_or_else(|| format!("Bad path step {p}."))?;
        if n >= H || !hard {
            return Err("The account path must be hardened.".into());
        }
        path.push(n + H);
    }
    let xpub = Xpub::parse(key).map_err(|e| format!("Bad extended key: {e:?}"))?;
    if path.len() != usize::from(xpub.depth) || path.last().copied().unwrap_or(0) != xpub.child_number {
        return Err("The extended key is not the account key at that path.".into());
    }
    Ok((
        Enrollment {
            kind,
            xpub,
            fingerprint,
            account_path: path,
        },
        tail,
    ))
}

/// Read a single-key account descriptor of any script type and network, as
/// [`parse_descriptor`] and as a restored signer may show it (§4.5). Its
/// script type, path and network are not judged here.
fn read_descriptor(d: &str) -> R<Enrollment> {
    let (e, tail) = read_descriptor_tail(d.trim())?;
    if tail == Tail::Change {
        return Err("A change-only descriptor does not name the receive branch.".into());
    }
    Ok(e)
}

/// Read descriptor text from a backup check QR or BBQr `U` series: either one
/// line, or separate `/0/*` and `/1/*` lines naming the same account.
fn read_backup_text(text: &str) -> R<Vec<Enrollment>> {
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    // Blank lines around one descriptor don't make it a two-line export.
    let two = stripped.split_once('\n').filter(|_| text.trim().contains('\n'));
    let e = if let Some((first, second)) = two {
        let first = first.strip_suffix('\r').unwrap_or(first);
        let (a, ta) = read_descriptor_tail(first)?;
        let (b, tb) = read_descriptor_tail(second)?;
        if !matches!((ta, tb), (Tail::Receive, Tail::Change) | (Tail::Change, Tail::Receive)) {
            return Err("Two-line export must have one /0/* line and one /1/* line.".into());
        }
        if a != b {
            return Err("Receive and change lines do not name the same account.".into());
        }
        a
    } else {
        read_descriptor(text)?
    };
    // Wallets write a master fingerprint they do not know as zeros. As in a
    // UR, that is a missing one, not a different one.
    if e.fingerprint == [0, 0, 0, 0] {
        return Err("No master fingerprint.".into());
    }
    Ok(vec![e])
}

fn script_kind_of(s: AccountScript) -> ScriptKind {
    match s {
        AccountScript::P2wpkh => ScriptKind::P2wpkh,
        AccountScript::P2tr => ScriptKind::P2tr,
        AccountScript::P2shP2wpkh => ScriptKind::P2sh,
        AccountScript::P2pkh => ScriptKind::P2pkh,
    }
}

/// The account as one descriptor line for the Account screen, or `None` for a
/// script type version 1 does not support. Saving it checks the rest.
fn enrollable(e: &Enrollment) -> Option<String> {
    let wrap = match e.kind {
        ScriptKind::P2wpkh => "wpkh",
        ScriptKind::P2tr => "tr",
        _ => return None,
    };
    let x = &e.xpub;
    let mut raw = x.version.to_vec();
    raw.push(x.depth);
    raw.extend_from_slice(&x.parent_fingerprint);
    raw.extend_from_slice(&x.child_number.to_be_bytes());
    raw.extend_from_slice(&x.chain_code);
    raw.extend_from_slice(&x.key);
    let mut origin = hex(&e.fingerprint);
    for step in &e.account_path {
        // Both readers accept hardened steps only.
        origin.push_str(&format!("/{}h", step & !H));
    }
    Some(format!("{wrap}([{origin}]{})", base58check_encode(&raw)))
}

/// One frame of an account shown by a signer or wallet.
enum AccountFrame {
    Incomplete { received: usize, expected: Option<usize> },
    /// Not an account this app reads, with a reason that repeats nothing scanned.
    Unread(Option<String>),
    Accounts(Vec<Enrollment>),
}

impl AccountFrame {
    /// The scanner's answer to a frame that gave no account yet.
    fn answer(self) -> Value {
        match self {
            AccountFrame::Incomplete { received, expected } => {
                json!({"state": "incomplete", "received": received, "expected": expected})
            }
            AccountFrame::Unread(Some(e)) => json!({"state": "error", "error": format!("{UNREAD} ({e}).")}),
            _ => json!({"state": "error", "error": format!("{UNREAD}.")}),
        }
    }
}

const UNREAD: &str = "Aegis could not read an account from this code";

/// Every account in a signer's export, supported by version 1 or not, so a
/// restore of another script type is named instead of refused (§4.5).
fn restored_accounts(a: &EnrolledAccount) -> R<Vec<Enrollment>> {
    a.descriptors
        .iter()
        .map(|d| {
            Ok(Enrollment {
                kind: script_kind_of(d.script),
                xpub: Xpub::parse(&d.xpub).map_err(|e| format!("Bad extended key: {e:?}"))?,
                fingerprint: d.master_fingerprint,
                account_path: d.account_path.clone(),
            })
        })
        .collect()
}

// ---------------------------------------------------------------- Addresses

fn base58check_decode(s: &str) -> Option<Vec<u8>> {
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = A.iter().position(|&x| x == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut raw = vec![0u8; zeros];
    raw.extend(bytes.iter().rev());
    if raw.len() < 5 {
        return None;
    }
    let (body, check) = raw.split_at(raw.len() - 4);
    (sha256d(body)[..4] == *check).then(|| body.to_vec())
}

/// The output script of an address on `network`, or an error the payee screen
/// shows. The result must encode back to the same address (lower case for
/// Bech32), so one script has one spelling.
pub fn address_script(network: Network, addr: &str) -> R<Bytes> {
    let a = addr.trim();
    let a = a
        .strip_prefix("bitcoin:")
        .or_else(|| a.strip_prefix("BITCOIN:"))
        .map(|r| r.split('?').next().unwrap_or(r))
        .unwrap_or(a);
    let lower = a.to_ascii_lowercase();
    let bech32_like = lower.starts_with(network.hrp()) && lower[network.hrp().len()..].starts_with('1');
    if bech32_like && a != lower && a != a.to_ascii_uppercase() {
        return Err("Mixed-case address.".into());
    }
    let script = if let Some(s) = decode_segwit(network.hrp(), &lower) {
        s
    } else if let Some(body) = base58check_decode(a) {
        let (pkh, sh) = if network == Network::Mainnet {
            (0x00, 0x05)
        } else {
            (0x6f, 0xc4)
        };
        match body.as_slice() {
            [v, h @ ..] if *v == pkh && h.len() == 20 => {
                [&[0x76, 0xa9, 0x14][..], h, &[0x88, 0xac]].concat()
            }
            [v, h @ ..] if *v == sh && h.len() == 20 => [&[0xa9, 0x14][..], h, &[0x87]].concat(),
            _ => return Err("This address is for another network or of an unknown type.".into()),
        }
    } else {
        return Err("Not a valid address for this network.".into());
    };
    match address(network, &script) {
        Some(back) if back == lower || back == a => Ok(script),
        _ => Err("Not a valid address for this network.".into()),
    }
}

// ---------------------------------------------------------------- App

/// One decoded PSBT, or the decision and reason it failed to decode.
fn decoded(bytes: &[u8]) -> Result<Psbt, Value> {
    match decode(bytes) {
        DecodeResult::Ok(p) => Ok(p),
        DecodeResult::Malformed(m) => Err(json!({
            "decision": "REJECT",
            "findings": [describe::malformed(&m)],
        })),
        DecodeResult::Unsupported(v) => Err(json!({
            "decision": "HOLD",
            "findings": [format!("PSBT version {v} is not supported.")],
        })),
    }
}

/// Replace the findings that only say that another payment approved here used
/// this one's change address (§5.3): that is no sign of a bad computer. The
/// rest is shown as it would be with that change still the owner's.
fn explain_shared_change(mut v: Value, ctx: &aegis_check::rules::Context, p: &Psbt, fs: &[Finding], n: Network) -> Value {
    if !fs.iter().any(|f| is_shared_change(ctx, p, f)) {
        return v;
    }
    let taken = |s: &Bytes| is_shared_change(ctx, p, &Finding::UnknownOutput(s.clone()));
    let mut unused = ctx.clone();
    unused.chain.used.retain(|s| !taken(s));
    let own = summarize(&unused, p, n);
    v["shared_change"] = json!(true);
    v["tampering"] = json!(own.findings.iter().any(Finding::is_tampering));
    v["findings"] = core::iter::once(describe::CHANGE_USED_BY_ANOTHER.to_string())
        .chain(own.findings.iter().map(|f| describe::finding(f, n)))
        .collect();
    if let Some(outs) = v["outputs"].as_array_mut() {
        for (o, x) in outs.iter_mut().zip(&p.outputs) {
            if taken(&x.txout.script) {
                o["role"] = json!("used_change");
            }
        }
        v["debit"] = json!(own.debit);
    }
    v
}

fn summary_json(s: &Summary, relay_error: Option<String>) -> Value {
    let n = s.network;
    json!({
        "decision": describe::decision_name(s.decision),
        "tampering": s.findings.iter().any(Finding::is_tampering),
        "findings": s.findings.iter().map(|f| describe::finding(f, n)).collect::<Vec<_>>(),
        "network": network_name(n),
        "txid": txid_display(&s.txid),
        "outputs": s.outputs.iter().map(|o| json!({
            "role": match &o.role {
                Role::Payee(_) => "payee",
                Role::Change(_) => "change",
                Role::SelfOut(_) => "self",
                Role::Unknown => "unknown",
            },
            "name": match &o.role { Role::Payee(n) => Some(n.clone()), _ => None },
            "index": match &o.role { Role::Change(i) | Role::SelfOut(i) => Some(*i), _ => None },
            "sats": o.sats,
            "btc": o.btc,
            "address": o.address,
            "address_grouped": o.address_grouped,
        })).collect::<Vec<_>>(),
        "inputs": s.inputs.iter().map(|i| json!({
            "outpoint": format!("{}:{}", i.txid_display, i.outpoint.vout),
            "sats": i.sats,
        })).collect::<Vec<_>>(),
        "fee": s.fee,
        "vsize": s.vsize,
        "fee_rate": s.fee_rate,
        "debit": s.debit,
        "release_time": s.release_time,
        "relay_error": relay_error,
    })
}

/// The outputs a signer shows as an address, which the owner compares (§6):
/// everything but change.
fn brief(s: &Summary) -> Vec<BriefLine> {
    s.outputs
        .iter()
        .filter_map(|o| {
            let name = match &o.role {
                Role::Payee(n) => n.clone(),
                Role::SelfOut(i) => format!("To yourself, receive address {i}"),
                Role::Change(_) | Role::Unknown => return None,
            };
            Some(BriefLine {
                name,
                sats: o.sats,
                address: o.address_grouped.clone().unwrap_or_default(),
            })
        })
        .collect()
}

/// Add the other approvals to a payee `p` pays that are not settled yet or are
/// less than a day old, counted from the release time for a held one, for the
/// summary (§6). A wallet that asks for the same payment again from other coins
/// gets a second payment, not a replacement, and both can confirm. One that
/// spends a coin of `p` is left out: only one of the two can confirm.
/// Information only: no decision reads it.
fn with_earlier(mut v: Value, st: &State, p: &Psbt, now: u64) -> Value {
    let pays = |name: &str| {
        p.outputs.iter().any(|o| {
            st.payees.iter().any(|e| e.name == name && e.addresses.iter().any(|a| a.script == o.txout.script))
        })
    };
    v["earlier"] = st
        .approvals
        .iter()
        .filter(|a| {
            a.txid != p.txid
                && (!a.status.settled() || a.status == Status::Mined && (now < a.confirmed_at.max(a.release_at).saturating_add(DAY) || !st.waited_a_day(&a.txid)))
                && !a.inputs.iter().any(|i| p.inputs.iter().any(|j| j.prevout == *i))
        })
        .flat_map(|a| a.paid.iter().filter(|(name, _)| pays(name)).map(move |(name, sats)| (a, name, sats)))
        .map(|(a, name, sats)| json!({"name": name, "sats": sats, "confirmed_at": a.confirmed_at}))
        .collect();
    v
}

fn brief_json(b: &[BriefLine]) -> Vec<Value> {
    b.iter().map(|b| json!({"name": b.name, "sats": b.sats, "address": b.address})).collect()
}

fn hold(reason: &str) -> Value {
    json!({"result": "refused", "decision": "HOLD", "findings": [reason], "tampering": false})
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action<'a> {
    /// With the decision the owner was shown, if known, and whether this phone
    /// built the payment (§3.5).
    Confirm { shown: Option<&'a str>, built: bool },
    Release,
    Redisplay,
}

impl App {
    /// Open from the two documents as last written, or a fresh install.
    pub fn open(config: Option<&[u8]>, ledger: Option<&[u8]>) -> R<App> {
        if config.is_some() != ledger.is_some() {
            return Err("config and ledger must be restored together".into());
        }
        let saved = match config {
            Some(b) => config_decode(b)?,
            None => Config {
                enroll: None,
                payees: Vec::new(),
                rules: default_rules(),
                window: State::new(default_rules()).window,
                pending: Vec::new(),
            },
        };
        let saved_bytes = config.map(<[u8]>::to_vec).unwrap_or_else(|| config_encode(&saved));
        let (approvals, spent, given_out, extras) = match ledger {
            Some(b) => ledger_decode(b)?,
            None => Default::default(),
        };
        let backup = ledger.map(ledger_backup).transpose()?.flatten();
        let public_keys = ledger.map(ledger_public_keys).transpose()?.unwrap_or_default();
        let signed_nonces = ledger.map(ledger_signed_nonces).transpose()?.unwrap_or_default();
        let latest_seen = ledger.map(ledger_latest_seen).transpose()?.unwrap_or_default();
        let enrollment = saved
            .enroll
            .as_ref()
            .map(|e| parse_descriptor(&e.descriptor, e.network))
            .transpose()?;
        let mut state = State::new(saved.rules.clone());
        state.payees = saved.payees.clone();
        state.window = saved.window;
        state.pending = saved.pending.clone();
        state.approvals = approvals;
        state.spent = spent;
        state.given_out = given_out;
        state.timer = ledger.map(ledger_timer).transpose()?.flatten();
        Ok(App {
            enroll: saved.enroll.clone(),
            enrollment,
            state,
            extras,
            backup,
            public_keys,
            signed_nonces,
            latest_seen,
            boot: String::new(),
            backup_scan: AccountScanner::new(),
            backup_text: BbqrDecoder::for_text(),
            saved,
            saved_bytes,
        })
    }

    /// [`App::open`] with the phone's running timer: `uptime` is the seconds
    /// since the phone started, sleep included, and `boot` tells this start from
    /// the others; empty if it is not known, and then the age of no sync is. The app always opens this way. Without it, as in tests of the
    /// clocks alone, no wait and no age reads the timer.
    pub fn open_at(config: Option<&[u8]>, ledger: Option<&[u8]>, uptime: u64, boot: &str) -> R<App> {
        let mut app = App::open(config, ledger)?;
        app.boot = boot.into();
        app.state.timer.get_or_insert_with(|| Timer::new(uptime)).advance(uptime);
        Ok(app)
    }

    /// Bring the timer up to date, before anything that reads or writes. While
    /// the app is open the phone has not restarted, so a lower reading than the
    /// last is wrong. It is ignored, and nobody is told: waits only get longer.
    pub fn tick(&mut self, uptime: u64) {
        if let Some(t) = self.state.timer.as_mut().filter(|t| uptime >= t.uptime) {
            t.advance(uptime);
        }
    }

    /// Save the timer's count, so that a restart loses little of a wait. Every
    /// other write saves it too. Writes nothing while nothing needs the count.
    pub fn save_timer<S: Sink>(&mut self, sink: &mut S) -> Value {
        let needed = self.state.timer.is_some() && (self.state.waiting() || self.state.counting());
        if needed {
            if let Err(e) = self.rewrite(sink, self.extras.clone()) {
                return json!({"result": "error", "error": format!("Not saved: {e:?}")});
            }
        }
        json!({"result": "ok", "saved": needed})
    }

    fn network(&self) -> Network {
        self.enroll
            .as_ref()
            .map(|e| e.network)
            .unwrap_or(Network::Regtest)
    }

    /// Run a state transition through a [`Commit`], then remember the config it
    /// wrote. The extras passed are what the commit persists.
    fn with_store<S: Sink, T>(
        &mut self,
        sink: &mut S,
        rule_now: u64,
        extras: Vec<Extra>,
        f: impl FnOnce(&mut State, &mut Commit<'_, S>) -> T,
    ) -> T {
        let mut st = self.state.clone();
        let mut c = Commit {
            sink,
            enroll: &self.enroll,
            extras: &extras,
            backup: self.backup,
            public_keys: &self.public_keys,
            signed_nonces: &self.signed_nonces,
            latest_seen: self.latest_seen,
            before: &self.state,
            saved: &self.saved,
            saved_bytes: &self.saved_bytes,
            rule_now,
            wrote: None,
            ok: false,
        };
        let out = f(&mut st, &mut c);
        let (wrote, ok) = (c.wrote.take(), c.ok);
        // `st` changes only when a commit succeeds; so do the stored extras.
        if ok {
            self.extras = extras
                .into_iter()
                .filter(|e| st.approval(&e.txid).is_some())
                .collect();
        }
        self.state = st;
        if let Some((cfg, bytes)) = wrote {
            self.saved = cfg;
            self.saved_bytes = bytes;
        }
        out
    }

    /// Save without a change to the state, as after the enrollment.
    fn rewrite<S: Sink>(&mut self, sink: &mut S, extras: Vec<Extra>) -> R<()> {
        self.with_store(sink, 0, extras, |st, c| c.commit(st)).map_err(|e| match e {
            SaveError::Sink(e) => e,
            // This write changes no state, so it holds no new record.
            SaveError::Backdated(_) => "ClockBehind".into(),
        })
    }

    /// Record an imported chain snapshot's spends at once, so the ledger
    /// (rollback-protected by the Vault) keeps them even if an older sealed
    /// chain copy is put back later. Also record the time the snapshot proves
    /// ([`App::latest_seen`]). Nothing to record before enrollment.
    pub fn observe_chain<S: Sink>(&mut self, sink: &mut S, chain: &ChainInput, now: u64) -> Value {
        if self.enrollment.is_none() {
            return json!({"result": "ok"});
        }
        let seen = self.latest_seen;
        // The phone clock of the sync counts, not today's: the snapshot may be
        // an older one that was not recorded, with the clock moved since.
        self.latest_seen = seen.max(chain.clock.min(chain.chain.mtp));
        let r = self.observe(sink, chain, now, self.latest_seen > seen);
        if let Err(e) = r {
            self.latest_seen = seen;
            return e;
        }
        json!({"result": "ok"})
    }

    /// Record the chain's spends of approved inputs (§5.5) before acting on
    /// approvals, so a payment replaced or mined on chain cannot be shown again.
    /// Record the keys it proves to be public (§4.6) as well.
    /// `later`: there is a new [`App::latest_seen`] to write as well.
    fn observe<S: Sink>(&mut self, sink: &mut S, chain: &ChainInput, now: u64, later: bool) -> Result<(), Value> {
        let n = self.network();
        let had = self.public_keys.len();
        let known: BTreeSet<Bytes> = self.public_keys.iter().cloned().collect();
        let seen = self.snapshot(chain).iter().flat_map(keys_to_record).filter(|s| !known.contains(s)).collect::<Vec<_>>();
        self.public_keys.extend(seen);
        let keys = self.public_keys.len() > had;
        if chain.spends.is_empty() && !keys && !later {
            return Ok(());
        }
        let extras = self.extras.clone();
        let (clocks, clock) = (Clocks::new(now, chain.chain.mtp), now.min(chain.chain.mtp));
        // One write for all, also when no spend is new to the state.
        let r = self.with_store(sink, clock, extras, |st, c| {
            st.observe_spends(c, &chain.spends, clocks)?;
            if (keys || later) && !c.ok {
                c.commit(st).map_err(StateError::Store)?;
            }
            Ok(())
        });
        if r.is_err() {
            self.public_keys.truncate(had);
        }
        r.map_err(|e| state_err(e, n))
    }

    /// Read chain JSON for this account. A snapshot the app's chain source
    /// made for another account or network is refused, and one that did not
    /// scan the whole active window reads as never synced, so checks HOLD
    /// until the next sync (§5.3, §5.5). An imported file has no origin and
    /// is trusted as it is, so signet and testnet accounts, which sync, refuse it.
    pub fn chain(&self, json: &str, now: u64) -> R<ChainInput> {
        let (mut c, origin) = codec::chain_parse_origin(json)?;
        if let Some(o) = origin {
            if self.enroll.as_ref().map(codec::account_tag) != Some(o.account) {
                return Err("The chain data is for another account. Sync again.".into());
            }
            let w = self.state.settled(Clocks::new(now, c.chain.mtp)).window;
            if w.external > o.window.external || w.internal > o.window.internal {
                c.chain.synced_at = 0;
            }
        } else if self.enroll.as_ref().is_some_and(|e| matches!(e.network, Network::Signet | Network::Testnet)) {
            return Err("The chain data was not synced for this account. Sync again.".into());
        }
        // The phone clock can be set back, or have been ahead at the sync, and
        // an old snapshot then looks new (§5.5). One of unknown age counts as
        // older than a day, so that its history still serves.
        if self.state.timer.is_some() {
            let age = self.sync_age(&c).unwrap_or(DAY + 1);
            c.chain.synced_at = c.chain.synced_at.min(now.saturating_sub(age));
        }
        Ok(c)
    }

    /// The seconds since the sync began, on the phone's running time, which
    /// nobody can set. `None` if the phone has started again since: how long it
    /// was off is not known.
    fn sync_age(&self, chain: &ChainInput) -> Option<u64> {
        let (boot, began) = chain.began.as_ref()?;
        let now = self.state.timer.as_ref()?.uptime;
        (!boot.is_empty() && *boot == self.boot).then(|| now.checked_sub(*began))?
    }

    /// The chain data [`App::receive`] takes, from the app's snapshot or an
    /// empty string. The Receive screen works without a sync and warns, so a
    /// snapshot that is not this account's reads as none. Unreadable data is an
    /// error.
    pub fn receive_chain(&self, json: &str, now: u64) -> R<Option<ChainInput>> {
        if json.is_empty() {
            return Ok(None);
        }
        match self.chain(json, now) {
            Ok(c) => Ok(Some(c)),
            Err(_) => codec::chain_parse(json).map(|_| None),
        }
    }

    /// The account and window a sync must cover: the active window, and any
    /// wider one that is waiting to take effect.
    pub fn sync_plan(&self) -> R<crate::sync::Plan> {
        let e = self.enroll.as_ref().ok_or("Enroll an account first.")?;
        let mut window = self.state.window;
        for (_, s) in &self.state.pending {
            match s {
                Setting::Window(Chain::External, w) => window.external = window.external.max(*w),
                Setting::Window(Chain::Internal, w) => window.internal = window.internal.max(*w),
                _ => {}
            }
        }
        Ok(crate::sync::Plan { enroll: e.clone(), window })
    }

    /// The wallet's history in `chain`, for §4.6; `None` without one.
    fn snapshot(&self, chain: &ChainInput) -> Option<Snapshot> {
        chain.snapshot(self.network())
    }

    fn external(&self, chain: &ChainInput, now: u64, intended: Option<Intended>) -> R<External> {
        let e = self
            .enrollment
            .as_ref()
            .ok_or("Enroll an account first.")?;
        let account: Account = e.account(chain.highest_used, self.state.settled(Clocks::new(now, chain.chain.mtp)).window);
        if let Some(name) = self.state.own_payee(&account) {
            return Err(describe::own_payee(name));
        }
        Ok(External {
            now,
            account,
            chain: chain.chain.clone(),
            intended,
        })
    }

    fn account(&self, highest_used: PerChain<Option<u32>>, clocks: Clocks) -> R<Account> {
        let e = self
            .enrollment
            .as_ref()
            .ok_or("Enroll an account first.")?;
        // Every index from zero up to the chain's highest used index plus the
        // window, as at a check.
        Ok(e.account(highest_used, self.state.settled(clocks).window))
    }

    // ------------------------------------------------------------ Enrollment

    /// `_now` is unused: enrollment dates nothing and settles nothing.
    pub fn enroll<S: Sink>(&mut self, sink: &mut S, descriptor: &str, network: Network, _now: u64) -> Value {
        let e = match parse_descriptor(descriptor, network) {
            Ok(e) => e,
            Err(e) => return json!({"result": "error", "error": e}),
        };
        if !self.state.approvals.is_empty() || !self.state.payees.is_empty() {
            return json!({"result": "error", "error": "Remove every payee and approval before enrolling another account."});
        }
        let before = (self.enroll.clone(), self.enrollment.clone(), self.backup);
        // A bare key is kept as the descriptor it stands for, so that the
        // Account screen names its script type.
        let typed = descriptor.trim();
        let line = enrollable(&e).filter(|_| typed.starts_with('['));
        self.enroll = Some(EnrollRecord {
            descriptor: line.unwrap_or_else(|| typed.to_string()),
            network,
        });
        self.enrollment = Some(e);
        // A backup check, or a scan for one, is about the account it was
        // started for.
        self.backup = None;
        self.backup_reset();
        let extras = self.extras.clone();
        match self.rewrite(sink, extras) {
            Ok(()) => json!({"result": "ok"}),
            Err(err) => {
                (self.enroll, self.enrollment, self.backup) = before;
                json!({"result": "error", "error": format!("Not saved: {err}")})
            }
        }
    }

    // ------------------------------------------------------------ Backup check (§4.5)

    /// Start the backup check's scan again. A scan left unfinished is neither
    /// a pass nor a fail, and records nothing.
    pub fn backup_reset(&mut self) {
        self.backup_scan.reset();
        self.backup_text = BbqrDecoder::for_text();
    }

    /// Read one QR frame of an account: a UR export in one or many frames, or
    /// descriptor text (one line, or separate `/0/*` and `/1/*` lines) from a
    /// plain QR or a BBQr `U` series. After a complete one the next frame
    /// starts a new scan.
    fn account_frame(&mut self, frame: &str) -> AccountFrame {
        let trimmed = frame.trim();
        let is_ur = trimmed.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("ur:"));
        let read = if is_ur {
            self.backup_text = BbqrDecoder::for_text();
            match self.backup_scan.receive(frame) {
                Ok(AccountProgress::Incomplete { received, expected }) => {
                    return AccountFrame::Incomplete { received, expected };
                }
                Ok(AccountProgress::Complete(a)) => restored_accounts(&a),
                Err(e) => return AccountFrame::Unread(Some(format!("{e:?}"))),
            }
        } else if is_bbqr(trimmed) {
            self.backup_scan.reset();
            match self.backup_text.receive(trimmed) {
                Ok(()) => match self.backup_text.result() {
                    None => {
                        let (received, expected) = match self.backup_text.progress() {
                            Some((r, e)) => (r, Some(e)),
                            None => (0, None),
                        };
                        return AccountFrame::Incomplete { received, expected };
                    }
                    Some((_, bytes)) => core::str::from_utf8(bytes)
                        .map_err(|_| "Not UTF-8.".into())
                        .and_then(read_backup_text),
                },
                Err(e) => {
                    if e == BbqrError::Mismatch {
                        self.backup_text = BbqrDecoder::for_text();
                    }
                    return AccountFrame::Unread(Some(format!("{e:?}")));
                }
            }
        } else {
            read_backup_text(frame)
        };
        self.backup_reset();
        match read {
            Ok(a) => AccountFrame::Accounts(a),
            // The readers' own errors can quote the text, so they are dropped.
            Err(_) => AccountFrame::Unread(None),
        }
    }

    /// Feed one QR frame of the account to enroll (§4.1). Answers in the
    /// scanner's shape: `{"state": "incomplete", "received", "expected"}`,
    /// `{"state": "error", "error"}`, or `{"state": "complete",
    /// "descriptors": […], "unsupported": […]}` with one line per account
    /// version 1 supports, and the types of the others so that the screen can
    /// name them. "descriptors" may be empty. Changes nothing: the owner picks
    /// one and saves it with an unlock.
    pub fn enroll_frame(&mut self, frame: &str) -> Value {
        let accounts = match self.account_frame(frame) {
            AccountFrame::Accounts(a) => a,
            other => return other.answer(),
        };
        let descriptors: Vec<String> = accounts.iter().filter_map(enrollable).collect();
        let unsupported: Vec<_> = accounts
            .iter()
            .filter(|e| enrollable(e).is_none())
            .map(|e| describe::account_kind(e.kind))
            .collect();
        json!({"state": "complete", "descriptors": descriptors, "unsupported": unsupported})
    }

    /// Feed one QR frame of the account that the owner's spare signer shows
    /// after restoring the backup on it. Answers in the scanner's shape:
    /// `{"state": "incomplete", "received", "expected"}`, `{"state": "error",
    /// "error"}` (no result, nothing recorded), or `{"state": "complete",
    /// "passed", "differences", "advice", "saved"}`. A result is given even
    /// when its record cannot be saved.
    ///
    /// It reads a UR account export in one or many frames, or descriptor text
    /// (one line, or separate `/0/*` and `/1/*` lines) from a plain QR or a
    /// BBQr `U` series. A seed, a private key or recovery words are refused,
    /// and nothing scanned is repeated in an error.
    pub fn backup_frame<S: Sink>(&mut self, sink: &mut S, frame: &str, now: u64) -> Value {
        let error = |e: String| json!({"state": "error", "error": e});
        let Some(enrolled) = self.enrollment.clone() else {
            return error("Enroll an account first.".into());
        };
        let restored = match self.account_frame(frame) {
            AccountFrame::Accounts(a) => a,
            other => return other.answer(),
        };
        let n = self.network();
        let differences = match compare(n, &enrolled, &restored) {
            Ok(Outcome::Pass) => Vec::new(),
            Ok(Outcome::Fail { closest, differences }) => differences
                .iter()
                .map(|d| describe::backup_difference(*d, n, &enrolled, &restored[closest]))
                .collect(),
            Err(BackupError::Restored) => return error(format!("{UNREAD}.")),
            Err(BackupError::Enrolled) => return error("The enrolled account is damaged. Enroll it again.".into()),
        };
        let passed = differences.is_empty();
        let before = self.backup;
        self.backup = Some(BackupRecord { at: now, method: BackupMethod::SpareSigner, passed });
        let extras = self.extras.clone();
        let saved = self.rewrite(sink, extras).is_ok();
        if !saved {
            self.backup = before;
        }
        json!({
            "state": "complete",
            "passed": passed,
            "differences": differences,
            "advice": describe::backup_advice(passed),
            "saved": saved,
            "at": now,
        })
    }

    /// The recovery card's text, to save or print.
    pub fn recovery_card(&self) -> Value {
        match self.enrollment.as_ref().and_then(|e| RecoveryCard::new(self.network(), e)) {
            Some(c) => json!({"result": "ok", "card": c.to_string()}),
            None => json!({"result": "error", "error": "Enroll an account first."}),
        }
    }

    // ------------------------------------------------------------ Checks

    /// The PSBT as it is checked and stored: without the enrolled account's
    /// own `GLOBAL_XPUB` (§5.1#7).
    fn intake<'a>(&self, psbt: &'a [u8]) -> Cow<'a, [u8]> {
        match &self.enrollment {
            Some(e) => without_account_xpub(e, psbt),
            None => Cow::Borrowed(psbt),
        }
    }

    /// The summary of a scanned PSBT (§6). Changes nothing.
    pub fn check(
        &self,
        psbt: &[u8],
        chain: &ChainInput,
        now: u64,
        intended: Option<Intended>,
    ) -> Value {
        let psbt = &*self.intake(psbt);
        let p = match decoded(psbt) {
            Ok(p) => p,
            Err(v) => return v,
        };
        let left = |ctx: &aegis_check::rules::Context, s: &Summary| {
            let mut v = explain_shared_change(summary_json(s, None), ctx, &p, &s.findings, s.network);
            v["left_behind"] = self.left_behind(chain, ctx, &p);
            v["conflicts"] = json!(self.conflicts(&p));
            v
        };
        let typed = intended.clone();
        let ext = match self.external(chain, now, intended) {
            Ok(e) => e,
            Err(e) => return json!({"decision": "HOLD", "findings": [e]}),
        };
        if self.cancel_only(&p.txid) {
            return hold("Instruction unavailable. Cancel the held payment.");
        }
        // Show the state Confirm will act on: Confirm records the chain's
        // spends first, which can void approvals and free cap headroom.
        let clocks = Clocks::new(now, chain.chain.mtp);
        let mut st = self.state.clone();
        if !chain.spends.is_empty()
            && st.observe_spends(&mut Preview, &chain.spends, clocks).is_err()
        {
            return hold("The chain's spends cannot be applied.");
        }
        let mut ctx = st.context(ext, &p);
        // An existing approval keeps the instruction recorded at Confirm, and
        // Confirm refuses any other. A newly typed one that differs is still
        // checked against the PSBT, so a mismatch shows as REJECT (and as
        // tampering); if the PSBT does match it, the summary holds instead of
        // showing a decision that Confirm would refuse.
        if let (Some(t), Some(a)) = (&typed, st.approval(&p.txid)) {
            if a.intended.as_ref() != Some(t) {
                ctx.intended = typed.clone();
                let s = summarize(&ctx, &p, self.network());
                if matches!(s.decision, Decision::Matched | Decision::Wait) {
                    return hold(
                        "This payment was already confirmed, but not against this payee, amount or request. \
                         Check it without them, or cancel it first.",
                    );
                }
                let mut v = left(&ctx, &s);
                v["report"] = self.refusal(s.decision, chain, now, &ctx, &p);
                return with_earlier(v, &st, &p, now);
            }
        }
        // Confirm refuses a payment its spends already settled (Error::Spent):
        // say so here rather than show a MATCH whose Confirm must fail. After
        // the typed-intent branch above, so a differing instruction still
        // shows as REJECT and tampering.
        if st.spent.contains(&p.txid) || st.approval(&p.txid).is_some_and(|a| a.status.settled()) {
            return hold("This payment is already settled or invalidated on chain. It cannot be confirmed again.");
        }
        if let Some(why) = st.already_on_chain(&chain.spends, &p.txid, typed.as_ref()) {
            return hold(why);
        }
        let mut s = summarize(&ctx, &p, self.network());
        s.release_time = s.release_time.map(|end| {
            u64::try_from(end).map_or(end, |end| st.settled(clocks).wait_end(&p, end, clocks).into())
        });
        let relay_error = (s.decision == Decision::Matched)
            .then(|| signing_qr(&ctx, psbt, &chain.txs).err())
            .flatten();
        let mut v = left(&ctx, &s);
        v["relay_error"] = json!(relay_error);
        v["report"] = self.refusal(s.decision, chain, now, &ctx, &p);
        with_earlier(v, &st, &p, now)
    }

    /// The report of a payment refused before signing (§7.1), or `null` if it
    /// was not refused. A timed hold is no refusal.
    fn refusal(&self, d: Decision, chain: &ChainInput, now: u64, ctx: &aegis_check::rules::Context, p: &Psbt) -> Value {
        if !matches!(d, Decision::Reject | Decision::Hold) {
            return Value::Null;
        }
        self.report(chain, now, &unsigned_tx(p), |meta, scope| build_psbt_report(ctx, p, meta, scope))
    }

    /// The report of a refused signer's return, on the payment as the checks
    /// see it now.
    fn signed_refusal(&self, txid: &Txid, chain: &ChainInput, now: u64, findings: &[SignedFinding]) -> Option<Value> {
        let extra = self.extras.iter().find(|e| e.txid == *txid)?;
        let a = extra.approved.as_ref()?;
        let p = decoded(&extra.psbt).ok()?;
        let intended = self.state.approval(txid)?.intended.clone();
        let ctx = self.state.context(self.external(chain, now, intended).ok()?, &p);
        Some(self.report(chain, now, a.tx(), |meta, scope| build_signed_report(&ctx, a, findings, meta, scope)))
    }

    /// Both forms of a report, as `{"default", "full"}`, or `{"error"}`; no
    /// `full` if only that one is too long. It is
    /// built with the refusal, from the same context: later, the classes of the
    /// outputs and the decision may differ. `full` holds the account details.
    fn report(&self, chain: &ChainInput, now: u64, tx: &Tx, build: impl Fn(&ReportMeta, ReportScope) -> Result<String, ReportError>) -> Value {
        const TOO_LONG: &str = "This payment is too large for a report that can be read before it is shared.";
        let Some((hash, time)) = chain.block else {
            return json!({"error": "The report names the newest block. Sync the chain, then check the payment again."});
        };
        let Some(e) = &self.enroll else {
            return json!({"error": "Enroll an account first."});
        };
        // Before the work of a report that could not be used.
        if tx.serialize_no_witness().len() > MAX_REPORT / 2 {
            return json!({"error": TOO_LONG});
        }
        let meta = ReportMeta {
            app_version: REPORT_VERSION,
            network: self.network(),
            date: now,
            chain_tip: ChainTip { height: chain.chain.tip, hash, time },
        };
        let forms = [ReportScope::Default, ReportScope::WithAccountDetails { account_descriptor: &e.descriptor }].map(|s| build(&meta, s));
        match forms {
            [Ok(d), Ok(f)] if d.len().max(f.len()) <= MAX_REPORT => json!({"default": d, "full": f}),
            // Whoever wrote the file can make `full` long with key entries.
            [Ok(d), Ok(_)] if d.len() <= MAX_REPORT => json!({"default": d}),
            [Ok(_), Ok(_)] => json!({"error": TOO_LONG}),
            [Err(e), _] | [_, Err(e)] => json!({"error": e.to_string()}),
        }
    }

    /// The coins `p` would leave on the addresses it spends from (§4.6), or
    /// `null` when there are none. Information only: no decision reads it.
    fn left_behind(&self, chain: &ChainInput, ctx: &aegis_check::rules::Context, p: &Psbt) -> Value {
        let Some(s) = self.snapshot(chain) else {
            return json!({"note": describe::LEFT_BEHIND_UNKNOWN});
        };
        let funding = input_funding(ctx, p);
        let inputs = p.inputs.iter().zip(&funding).filter_map(|(i, f)| Some((i.prevout, f.as_ref()?.txout.script.as_slice())));
        let left = coins_left_behind(&s, inputs);
        if left.is_empty() {
            return Value::Null;
        }
        let n = self.network();
        json!({
            "sats": left.iter().map(|l| l.amount).fold(0u128, u128::saturating_add).to_string(),
            "addresses": left.iter().map(|l| json!({
                "address": address(n, &l.script).map(|a| grouped(&a)),
                "sats": l.amount.to_string(),
            })).collect::<Vec<_>>(),
            "note": describe::left_behind(self.enrollment.as_ref().map(|e| e.kind)),
        })
    }

    // ------------------------------------------------------------ Payments created on the phone (§3.5)

    /// Approvals in force, other than `p`'s own, that spend a coin `p` spends:
    /// only one of them and `p` can confirm. Information only, as the checker
    /// decides on `p` alone.
    fn conflicts(&self, p: &Psbt) -> Vec<Value> {
        let coins: BTreeSet<_> = p.inputs.iter().map(|i| i.prevout).collect();
        self.in_force(|a| a.txid != p.txid && a.inputs.iter().any(|i| coins.contains(i)))
    }

    /// The held and released approvals that `which` picks, as the app lists them.
    fn in_force(&self, which: impl Fn(&ApprovalRecord) -> bool) -> Vec<Value> {
        let st = &self.state;
        let picked = st.approvals.iter().filter(|a| !a.status.settled() && !st.spent.contains(&a.txid) && which(a));
        picked
            .map(|a| {
                let x = self.extras.iter().find(|e| e.txid == a.txid);
                let paid = a.paid.iter().fold(0u64, |t, (_, sats)| t.saturating_add(*sats));
                json!({
                    "txid": txid_display(&a.txid),
                    "status": codec::status_name(a.status),
                    "confirmed_at": a.confirmed_at,
                    "signable": a.status == Status::Released && x.is_some_and(|x| x.approved.is_some()),
                    "brief": x.map(|x| brief_json(&x.brief)).unwrap_or_default(),
                    // A transfer to yourself records no debit, so its fee is not known here.
                    "fee": (paid > 0).then(|| a.debit.saturating_sub(paid)),
                })
            })
            .collect()
    }

    /// Read a scanned payment request, a BIP 21 URI or a bare address, and find
    /// its payee. Only an enrolled address can be paid. The amount it asks for
    /// is a proposal: the owner still enters or confirms it.
    pub fn pay_request(&self, text: &str) -> Value {
        let read = || -> R<Value> {
            let text = text.trim();
            let (addr, sats) = if is_bip21(text) {
                let r = parse_bip21(text).map_err(describe::request_error)?;
                (r.address, r.amount_sats)
            } else if text.contains(':') {
                return Err("This is not a Bitcoin payment request.".into());
            } else {
                (text.to_string(), None)
            };
            let script = address_script(self.network(), &addr)?;
            let Some(payee) = self.state.payees.iter().find(|e| e.addresses.iter().any(|a| a.script == script)) else {
                return Ok(json!({
                    "result": "not_enrolled",
                    "error": "This address is not in your payee book. Add the payee first. A payment to a new payee waits at least 24 hours.",
                    "address": address(self.network(), &script).map(|a| grouped(&a)),
                }));
            };
            Ok(json!({
                "result": "ok",
                "payee": payee.name,
                "script": hex(&script),
                "address": address(self.network(), &script).map(|a| grouped(&a)),
                "sats": sats,
            }))
        };
        read().unwrap_or_else(|e| json!({"result": "error", "error": e}))
    }

    /// The history, account and state the builder works from.
    fn for_builder(&self, chain: &ChainInput, now: u64) -> R<(Snapshot, Account, State)> {
        let snapshot = self.snapshot(chain).filter(|s| s.synced_at != 0).ok_or(describe::NO_HISTORY)?;
        let clocks = Clocks::new(now, chain.chain.mtp);
        let account = self.account(chain.highest_used, clocks)?;
        // Spends on chain can end an approval, as at a check.
        let mut st = self.state.clone();
        if st.observe_spends(&mut Preview, &chain.spends, clocks).is_err() {
            return Err("The chain's spends cannot be applied.".into());
        }
        Ok((snapshot, account, st))
    }

    /// Build an unsigned payment (§3.5) from `{"payee", "script", "sats",
    /// "fee_rate": "<sat/vB>", "use_committed", "again"}`. Changes nothing.
    ///
    /// The answer is `{"result": "ok", "psbt", "intended"}`, to be checked like
    /// a scanned one with that instruction; or `{"result": "already",
    /// "payments"}` when an approval in force already pays the payee or the
    /// address this amount and `again` is not set, with `same` true only for
    /// one that is this payment; or `{"result": "error", "error",
    /// "held_by"}`, where `held_by` lists the payments whose coins would help
    /// if the owner sets `use_committed`.
    ///
    /// A request with `move` is for a move (§4.6), see [`App::build_move`].
    pub fn build(&self, request: &str, chain: &ChainInput, now: u64) -> Value {
        if moves::is_move(request) {
            return self.build_move(request, chain, now);
        }
        let error = |e: &str| json!({"result": "error", "error": e, "held_by": []});
        let read = || -> R<(Intended, u64, bool, bool)> {
            let v: Value = serde_json::from_str(request).map_err(|e| e.to_string())?;
            let flag = |k: &str| v.get(k).and_then(Value::as_bool).ok_or(format!("{k}: not a boolean"));
            let i = parse_intended(request)?.ok_or("No payment was entered.")?;
            let rate = v.get("fee_rate").and_then(Value::as_str).and_then(|r| decimal(r, 3)).filter(|r| *r > 0);
            Ok((i, rate.ok_or("Enter a fee rate in sat/vB, with at most three decimals.")?, flag("use_committed")?, flag("again")?))
        };
        let (intended, sat_per_kvb, use_committed, again) = match read() {
            Ok(x) => x,
            Err(e) => return error(&e),
        };
        let enrolled = |s: &Bytes| {
            let payee = self.state.payees.iter().find(|e| e.name == intended.payee);
            payee.is_some_and(|e| e.addresses.iter().any(|a| a.script == *s))
        };
        let Some(script) = intended.script.clone().filter(enrolled) else {
            return error("This address is not in your payee book.");
        };
        let same = (intended.payee.clone(), intended.amount);
        let this = [BriefLine {
            name: intended.payee.clone(),
            sats: intended.amount,
            address: address(self.network(), &script).map(|a| grouped(&a)).unwrap_or_default(),
        }];
        // `paid` is a total per name. The address can also have been paid under
        // another name, or together with the payee's other addresses.
        let pays = |b: &BriefLine| (b.sats, &b.address) == (this[0].sats, &this[0].address);
        let mut already = self.in_force(|a| {
            a.paid.contains(&same) || self.extras.iter().any(|x| x.txid == a.txid && x.brief.iter().any(pays))
        });
        if !already.is_empty() && !again {
            // It is this payment only if it pays this address this amount and
            // nobody else: the owner may have given up the payee's other one.
            for p in &mut already {
                p["same"] = json!(p["brief"] == json!(brief_json(&this)));
            }
            return json!({"result": "already", "payments": already});
        }
        let (snapshot, account, st) = match self.for_builder(chain, now) {
            Ok(x) => x,
            Err(e) => return error(&e),
        };
        let payment = Payment {
            script,
            amount: intended.amount,
            sat_per_kvb,
            use_committed,
            max_signer_bytes: MAX_SIGNER_BYTES,
        };
        match build_payment(&snapshot, &account, &st, now, &payment, &self.public_keys) {
            Ok(psbt) => json!({
                "result": "ok",
                "psbt": hex(&psbt),
                "intended": {
                    "payee": intended.payee, "sats": intended.amount, "script": hex(&payment.script), "built": true,
                },
            }),
            Err(e) => {
                let mut v = error(&describe::build_error(&e));
                if matches!(e, BuildError::Insufficient { committed, .. } if committed > 0) {
                    // Not a payment whose coins a known transaction already spends.
                    let gone: BTreeSet<_> = snapshot.txs.iter().flat_map(|t| t.tx.inputs.iter().map(|i| i.prevout)).collect();
                    v["held_by"] = json!(self.in_force(|a| a.inputs.iter().any(|i| !gone.contains(i))));
                }
                v
            }
        }
    }

    // ------------------------------------------------------------ Exposed keys (§4.6)

    /// The coins on addresses whose key is already public and the coins on the
    /// others, from the last sync. Amounts are decimal strings: a server can
    /// invent unconfirmed amounts that no integer type of the app holds.
    pub fn exposure(&self, chain: &ChainInput, now: u64) -> Value {
        let Some(e) = &self.enrollment else {
            return json!({"result": "error", "error": "Enroll an account first."});
        };
        let Some(s) = self.snapshot(chain).filter(|s| s.synced_at != 0) else {
            return json!({"result": "error", "error": describe::NO_HISTORY});
        };
        let Some(total) = account_exposure(&s, e.kind, &self.public_keys) else {
            return json!({"result": "error", "error": "This account type is not supported."});
        };
        let n = self.network();
        let amounts = |a: &CoinAmounts| json!({
            "confirmed": a.confirmed_unspent.to_string(),
            "leaving": a.pending_spend.to_string(),
            "arriving": a.unconfirmed_incoming.to_string(),
        });
        let mut v = match &total {
            AccountExposure::P2wpkh { exposed, unexposed } => json!({
                "kind": "p2wpkh", "exposed": amounts(exposed), "hidden": amounts(unexposed),
            }),
            AccountExposure::P2tr(t) => json!({"kind": "p2tr", "total": amounts(t)}),
        };
        // Which addresses, for a P2WPKH account: the owner can stop using them.
        let list = address_exposures(&s, &self.public_keys);
        v["addresses"] = list
            .iter()
            .filter(|a| e.kind == ScriptKind::P2wpkh && a.key_is_public && a.amounts != CoinAmounts::default())
            .map(|a| {
                let mut x = amounts(&a.amounts);
                x["address"] = json!(address(n, &a.script).map(|a| grouped(&a)));
                x["change"] = json!(a.chain == Chain::Internal);
                x["index"] = json!(a.index);
                x["script"] = json!(hex(&a.script));
                x
            })
            .collect();
        v["result"] = json!("ok");
        v["old"] = json!(now.checked_sub(s.synced_at).is_none_or(|age| age > aegis_check::rules::DAY));
        v["about"] = json!(describe::exposure(e.kind));
        v["single_way"] = json!(describe::SINGLE_WAY);
        v["limits"] = json!(describe::EXPOSURE_LIMITS);
        v
    }

    /// The owner pressed Confirm on the summary of `psbt`.
    pub fn confirm<S: Sink>(
        &mut self,
        sink: &mut S,
        psbt: &[u8],
        chain: &ChainInput,
        now: u64,
        intended: Option<Intended>,
    ) -> Value {
        self.confirm_shown(sink, psbt, chain, now, intended, None)
    }

    /// Confirm as the owner saw it: `shown` is the decision on the summary
    /// ("MATCH" or "WAIT"). If Confirm would now decide otherwise, nothing is
    /// recorded and the owner checks again, so "Confirm and start the hold"
    /// never shows a signing QR, and a MATCH is never silently held.
    pub fn confirm_shown<S: Sink>(
        &mut self,
        sink: &mut S,
        psbt: &[u8],
        chain: &ChainInput,
        now: u64,
        intended: Option<Intended>,
        shown: Option<&str>,
    ) -> Value {
        self.confirm_from(sink, psbt, chain, now, intended, Action::Confirm { shown, built: false })
    }

    fn confirm_from<S: Sink>(
        &mut self,
        sink: &mut S,
        psbt: &[u8],
        chain: &ChainInput,
        now: u64,
        intended: Option<Intended>,
        action: Action<'_>,
    ) -> Value {
        if let Err(v) = self.observe(sink, chain, now, false) {
            return v;
        }
        self.submit(sink, psbt, chain, now, intended, action)
    }

    fn cancel_only(&self, txid: &Txid) -> bool {
        self.extras.iter().any(|e| e.txid == *txid && e.cancel_only)
    }

    /// The summary of the payment on hold `id`, for the owner to read again
    /// before the release (§5.6): [`App::check`] on the stored bytes, with the
    /// instruction and the hold recorded at Confirm. Changes nothing. It is
    /// MATCH only when the release would go through. `built` says that the phone
    /// made the payment (§3.5); a §7 finding on any other brings its bytes as
    /// `proposal`, for the evidence. `release_at` is when a WAIT can be released,
    /// or null if the hold does not cover a limit the payment is over now, such
    /// as a cap tightened since: then the release time alone does not end it.
    pub fn review(&self, id: &str, chain: &ChainInput, now: u64) -> Value {
        let found = txid_parse(id).ok().and_then(|txid| {
            let a = self.state.approval(&txid).filter(|a| a.status == Status::Held && !self.state.spent.contains(&txid))?;
            Some((a, self.extras.iter().find(|e| e.txid == txid)?))
        });
        let Some((a, extra)) = found else {
            return hold("This payment is no longer on hold.");
        };
        let mut v = self.check(&extra.psbt, chain, now, a.intended.clone());
        v["built"] = json!(extra.built);
        if !extra.built && v["tampering"] == true {
            v["proposal"] = json!(hex(&extra.psbt));
        }
        if v["decision"] == "WAIT" {
            if let (Ok(p), Ok(ext)) = (decoded(&extra.psbt), self.external(chain, now, a.intended.clone())) {
                v["release_at"] = match self.state.clone().release(&mut Preview, ext, &p) {
                    Err(StateError::TooEarly { release_at }) => json!(self.wait_end(&p, release_at, Clocks::new(now, chain.chain.mtp))),
                    _ => Value::Null,
                };
            }
        }
        v
    }

    /// [`State::wait_end`] under the rules in force.
    fn wait_end(&self, p: &Psbt, end: u64, clocks: Clocks) -> u64 {
        self.state.settled(clocks).wait_end(p, end, clocks)
    }

    /// Release requires a live hold even if the UI began unlocking earlier.
    /// A cancelled or superseded record is never a fresh Confirm.
    pub fn release<S: Sink>(
        &mut self,
        sink: &mut S,
        txid: &str,
        chain: &ChainInput,
        now: u64,
    ) -> Value {
        self.resume(sink, txid, chain, now, Action::Release)
    }

    pub fn redisplay<S: Sink>(
        &mut self,
        sink: &mut S,
        txid: &str,
        chain: &ChainInput,
        now: u64,
    ) -> Value {
        self.resume(sink, txid, chain, now, Action::Redisplay)
    }

    /// What a Trezor may ask for while it signs the released payment `id`
    /// (§3.4), after the checks of [`App::redisplay`]. The approval was
    /// recorded as exposed when it was released, before this can succeed. The
    /// error is the answer `redisplay` gives.
    pub fn trezor_plan<S: Sink>(&mut self, sink: &mut S, id: &str, chain: &ChainInput, now: u64) -> Result<Plan, Value> {
        let shown = self.redisplay(sink, id, chain, now);
        if shown["result"] != "show" {
            return Err(shown);
        }
        let txid = txid_parse(id).map_err(|_| hold("Invalid payment ID."))?;
        let (Some(e), Some(psbt), Some(a)) = (
            &self.enrollment,
            self.extras.iter().find(|e| e.txid == txid).map(|e| &e.psbt),
            self.state.approval(&txid),
        ) else {
            return Err(hold("Missing approval data."));
        };
        let p = decoded(psbt)?;
        let ext = self.external(chain, now, a.intended.clone()).map_err(|e| hold(&e))?;
        // The permission itself, on a copy: `redisplay` returns its bytes only.
        let permit = match self.state.clone().confirm(&mut Preview, ext.clone(), &p) {
            Ok(Confirmed::Show(q)) => q,
            _ => return Err(hold("Payment no longer eligible for this action.")),
        };
        let mut previous: Vec<_> = non_witness_utxos(psbt).into_iter().flatten().flatten().collect();
        previous.extend_from_slice(&chain.txs);
        Plan::new(permit, &self.state.context(ext, &p), &p, e, self.network(), &previous)
            .map_err(|e| hold(&format!("This payment cannot be signed with a Trezor: {e:?}")))
    }

    fn resume<S: Sink>(
        &mut self,
        sink: &mut S,
        id: &str,
        chain: &ChainInput,
        now: u64,
        action: Action<'_>,
    ) -> Value {
        let Ok(txid) = txid_parse(id) else {
            return hold("Invalid payment ID.");
        };
        if let Err(v) = self.observe(sink, chain, now, false) {
            return v;
        }
        let expected = if action == Action::Release {
            Status::Held
        } else {
            Status::Released
        };
        let Some(a) = self
            .state
            .approval(&txid)
            .filter(|a| a.status == expected && !self.state.spent.contains(&txid))
        else {
            return hold("Payment no longer eligible for this action.");
        };
        let Some(extra) = self.extras.iter().find(|e| e.txid == txid) else {
            return hold("Missing approval data.");
        };
        let psbt = extra.psbt.clone();
        if !matches!(decoded(&psbt), Ok(p) if p.txid == txid) {
            return hold("Stored payment differs from the approval.");
        }
        let intended = a.intended.clone();
        // No computer took part in a payment built on the phone (§3.5), so
        // there is no evidence to keep.
        let built = extra.built;
        let mut result = self.submit(sink, &psbt, chain, now, intended, action);
        if built && result["result"] == "refused" {
            result["built"] = json!(true);
        } else if result["tampering"] == true {
            // The activity has no copy of this proposal after restart. Return
            // only the rejected wallet bytes for local §7 evidence.
            result["proposal"] = json!(hex(&psbt));
        }
        result
    }

    /// Prepare all exposure material before State's only approval commit.
    /// A failed callback drops the candidate, including its Relay bytes.
    fn submit<S: Sink>(
        &mut self,
        sink: &mut S,
        psbt: &[u8],
        chain: &ChainInput,
        now: u64,
        intended: Option<Intended>,
        action: Action<'_>,
    ) -> Value {
        let n = self.network();
        let psbt = &*self.intake(psbt);
        let p = match decoded(psbt) {
            Ok(p) => p,
            Err(v) => return json!({"result": "refused", "decision": v["decision"], "findings": v["findings"]}),
        };
        if self.cancel_only(&p.txid) {
            return hold("Instruction unavailable. Cancel the held payment.");
        }
        let ext = match self.external(chain, now, intended) {
            Ok(e) => e,
            Err(e) => return hold(&e),
        };
        if let Some(why) = self.state.already_on_chain(&chain.spends, &p.txid, ext.intended.as_ref()) {
            return hold(why);
        }
        let ctx = self.state.context(ext.clone(), &p);
        let s = summarize(&ctx, &p, n);
        let mut extras = self.extras.clone();
        let existing = self.state.approval(&p.txid);
        // A HOLD or REJECT is refused below as usual; this catches a
        // confirmable decision that is not the one the owner saw.
        if let Action::Confirm { shown: Some(shown), .. } = action {
            if matches!(s.decision, Decision::Matched | Decision::Wait)
                && shown != describe::decision_name(s.decision)
            {
                return json!({
                    "result": "changed",
                    "decision": describe::decision_name(s.decision),
                    "error": format!(
                        "The decision is now {} (the summary showed {shown}). Nothing was confirmed; check the payment again.",
                        describe::decision_name(s.decision)
                    ),
                });
            }
        }
        if existing.is_none() {
            let Action::Confirm { built, .. } = action else {
                return hold("Missing approval.");
            };
            extras.push(Extra {
                txid: p.txid,
                psbt: psbt.to_vec(),
                cancel_only: false,
                built,
                relay: None,
                approved: None,
                brief: brief(&s),
            });
        }
        let Some(extra) = extras.iter_mut().find(|e| e.txid == p.txid) else {
            return hold("Missing approval data.");
        };
        if extra.psbt != psbt {
            return hold("Proposal bytes differ from the stored payment.");
        }
        let already_held = existing.is_some_and(|a| a.status == Status::Held);
        let prepared =
            if s.decision == Decision::Matched && !(already_held && matches!(action, Action::Confirm { .. })) {
                let relay = match signing_qr(&ctx, psbt, &chain.txs) {
                    Ok(r) => r,
                    Err(e) => return json!({"result": "error", "error": e}),
                };
                let Ok(approved) = Approved::new(&ctx, &p) else {
                    return hold("Could not bind the signed-return check.");
                };
                if existing.is_some_and(|a| a.status == Status::Released) {
                    // Re-display is read-only. Keep the original fee ceiling.
                    if extra.relay.as_ref() != Some(&relay)
                        || !extra.approved.as_ref().is_some_and(|old| {
                            old.tx() == approved.tx() && old.funding() == approved.funding()
                        })
                    {
                        return hold("Stored exposure does not match the rebuilt payment.");
                    }
                } else {
                    extra.relay = Some(relay.clone());
                    extra.approved = Some(approved);
                }
                Some(relay)
            } else {
                None
            };
        let clock = now.min(chain.chain.mtp);
        let report = self.refusal(s.decision, chain, now, &ctx, &p);
        let result = self.with_store(sink, clock, extras, |st, c| match action {
            Action::Release => st.release(c, ext, &p).map(Confirmed::Show),
            // State::confirm rechecks existing released approvals without
            // committing or reserving them again.
            Action::Confirm { .. } | Action::Redisplay => st.confirm(c, ext, &p),
        });
        let shown = |end| self.wait_end(&p, end, Clocks::new(now, chain.chain.mtp));
        match result {
            Ok(Confirmed::Held { txid, release_at }) => json!({
                "result": "held", "txid": txid_display(&txid), "release_at": shown(release_at),
            }),
            Ok(Confirmed::Show(q)) => match prepared {
                Some(bytes) if q.txid == p.txid => json!({
                    "result": "show", "txid": txid_display(&q.txid), "relay_psbt": hex(&bytes),
                }),
                _ => hold("No matching exposure."),
            },
            Err(e) => {
                let mut v = match &e {
                    StateError::NotApprovable(_, fs) => {
                        let fs = fs.clone();
                        explain_shared_change(state_err(e, n), &ctx, &p, &fs, n)
                    }
                    StateError::TooEarly { release_at } => state_err(StateError::TooEarly { release_at: shown(*release_at) }, n),
                    _ => state_err(e, n),
                };
                if v["result"] == "refused" {
                    v["report"] = report;
                }
                v
            }
        }
    }

    /// Cancel a held payment. No authentication (§5.6).
    /// `_now` is unused: a Cancel reads no clock (State::cancel takes none).
    pub fn cancel<S: Sink>(&mut self, sink: &mut S, txid: &str, _now: u64) -> Value {
        let n = self.network();
        let txid = match txid_parse(txid) {
            Ok(t) => t,
            Err(e) => return json!({"result": "error", "error": e}),
        };
        // Held -> Mined happens without any QR shown (SpentBySelf while
        // held), so whether Aegis exposed a payment is read from its stored
        // Relay bytes, not from the status alone.
        let status = self.state.approval(&txid).map(|a| a.status);
        let spent = self.state.spent.contains(&txid);
        let exposed = self.extras.iter().any(|e| e.txid == txid && e.relay.is_some());
        match (status, spent, exposed) {
            (Some(Status::Released), _, _) | (_, _, true) => {
                return json!({"result": "already_exposed", "error": "The signing QR was already exposed. Cancellation cannot recall it."});
            }
            (Some(Status::Mined), _, false) => {
                return json!({"result": "already_confirmed", "error": "This payment is already confirmed on chain. No signing QR was shown by Aegis."});
            }
            (Some(Status::Voided), _, false) | (_, true, _) => {
                return json!({"result": "already_settled", "error": "This payment is already settled or invalidated on chain."});
            }
            (Some(Status::Held), false, false) | (None, false, false) => {}
        }
        let extras = self.extras.clone();
        match self.with_store(sink, 0, extras, |st, c| st.cancel(c, &txid)) {
            Ok(()) => json!({"result": "ok"}),
            Err(e) => state_err(e, n),
        }
    }

    /// The signer's return (§5.4), against the stored approval of `txid`.
    /// A MATCH also records the keys its witnesses carry as public (§4.6): the
    /// phone knows the transaction from here on, even if no server lists it.
    /// Without that record and the one of its nonces, saved, there is no MATCH
    /// and no transaction in the answer: `"saved": false`.
    ///
    /// Nonces are also compared with those of earlier checks on this phone and
    /// with the account's earlier signatures in `chain` (§5.4 step 6),
    /// whatever its age. What was not compared never changes the decision; `history_note` tells the owner.
    pub fn check_signed<S: Sink>(&mut self, sink: &mut S, txid: &str, returned: &[u8], chain: Option<&ChainInput>, now: u64) -> Value {
        let txid = match txid_parse(txid) {
            Ok(t) => t,
            Err(e) => return json!({"decision": "HOLD", "findings": [e]}),
        };
        if !self
            .state
            .approval(&txid)
            .is_some_and(|a| a.status == Status::Released && !self.state.spent.contains(&txid))
        {
            // Also after a send whose answer was lost: say what became of it.
            let (why, advice) = match self.state.approval(&txid).map(|a| a.status) {
                Some(Status::Mined) => ("This payment is already confirmed on chain.", "Do not send or create it again."),
                Some(Status::Voided) => ("Another payment spent this one's coins, so this one can no longer confirm.", "Do not broadcast it."),
                _ => ("No live released approval.", "Do not broadcast it."),
            };
            let mut r = hold(why);
            r["advice"] = json!(advice);
            return r;
        }
        let Some(a) = self
            .extras
            .iter()
            .find(|e| e.txid == txid)
            .and_then(|e| e.approved.as_ref())
        else {
            return json!({"decision": "HOLD", "findings": ["No approved payment with that txid."]});
        };
        let history = chain.and_then(|c| c.snapshot(self.network()));
        let c = match &history {
            Some(s) => check_signed_with_history(a, returned, &self.signed_nonces, Some(&s.earlier_spends())),
            None => check_signed_with_history(a, returned, &self.signed_nonces, None),
        };
        let old = !history.is_some_and(|s| now.checked_sub(s.synced_at).is_some_and(|age| age <= HISTORY_FRESH));
        let had = (self.public_keys.len(), self.signed_nonces.len());
        for n in &c.nonces {
            if !self.signed_nonces.contains(n) {
                self.signed_nonces.push(*n);
            }
        }
        let tx = c.tx.as_deref().and_then(|t| parse_tx(t, true).ok());
        for key in tx.iter().flat_map(|t| &t.inputs).filter_map(|i| i.witness.last()?.as_slice().try_into().ok()) {
            let script = p2wpkh_script(key);
            if !self.public_keys.contains(&script) {
                self.public_keys.push(script);
            }
        }
        let extras = self.extras.clone();
        let saved = (self.public_keys.len(), self.signed_nonces.len()) == had || self.rewrite(sink, extras).is_ok();
        if !saved {
            self.public_keys.truncate(had.0);
            self.signed_nonces.truncate(had.1);
        }
        let mut r = describe::signed_report(&c.findings);
        r["saved"] = json!(saved);
        if c.decision == Decision::Matched && !saved {
            // Passed on without this record, a later repeat of its nonces could
            // go unnoticed. The signer's result can be scanned again.
            r["decision"] = json!("HOLD");
            r["findings"] = json!([describe::SIGNATURE_NOT_RECORDED]);
            r["advice"] = json!(describe::SIGNATURE_NOT_RECORDED_ADVICE);
            return r;
        }
        r["decision"] = json!(describe::decision_name(c.decision));
        if c.decision != Decision::Matched {
            r["report"] = json!(chain.and_then(|chain| self.signed_refusal(&txid, chain, now, &c.findings)));
        }
        r["tx"] = json!(c.tx.as_ref().map(|t| hex(t)));
        r["history_note"] = json!(describe::earlier(c.earlier, old));
        r["history_gap"] = json!(old || c.earlier.is_none_or(|e| e.unverified > 0));
        // The app offers to send only what it built (§3.5).
        r["built"] = json!(self.extras.iter().any(|e| e.txid == txid && e.built));
        r
    }

    // ------------------------------------------------------------ Payee book and rules

    #[allow(clippy::too_many_arguments)]
    pub fn add_payee<S: Sink>(
        &mut self,
        sink: &mut S,
        name: &str,
        addr: &str,
        method: Method,
        cooling_off: u64,
        now: u64,
        mtp: u64,
        highest_used: PerChain<Option<u32>>,
    ) -> Value {
        let n = self.network();
        let (account, script) = match self.account(highest_used, Clocks::new(now, mtp)).and_then(|a| Ok((a, address_script(n, addr)?))) {
            Ok(x) => x,
            Err(e) => return json!({"result": "error", "error": e}),
        };
        let name = name.trim().to_string();
        if name.is_empty() {
            return json!({"result": "error", "error": "Give the payee a name."});
        }
        let extras = self.extras.clone();
        let existing = self.state.payees.iter().find(|e| e.name == name).map(|e| e.cooling_off);
        // The cooling-off is the payee's, not the address's: a longer one typed
        // here would be dropped without a word.
        if let Some(hours) = existing.filter(|e| cooling_off > *e).map(|e| e / 3600) {
            return json!({"result": "error", "error": format!(
                "{name} is already enrolled with a cooling-off of {hours} hours, which a new address uses too. \
                 Enter {hours} hours, or use another name for a longer one."
            )});
        }
        // Beyond the window in force too: a later payment or a wider window
        // would reach the address (§4.2).
        if self.enrollment.as_ref().is_some_and(|e| e.owns(&script, highest_used)) {
            return state_err(StateError::OwnScript, n);
        }
        let clocks = Clocks::new(now, mtp);
        let r = self.with_store(sink, now.min(mtp), extras, |st, c| {
            if existing.is_some() {
                st.add_address(c, &account, &name, script.clone(), method, clocks)
            } else {
                st.add_payee(c, &account, name.clone(), script.clone(), method, cooling_off, clocks)
            }
        });
        match r {
            Ok(()) => json!({"result": "ok"}),
            Err(e) => state_err(e, n),
        }
    }

    /// `_now` is unused: removing a payee reads no clock.
    pub fn remove_payee<S: Sink>(&mut self, sink: &mut S, name: &str, _now: u64) -> Value {
        let n = self.network();
        let extras = self.extras.clone();
        match self.with_store(sink, 0, extras, |st, c| st.remove_payee(c, name)) {
            Ok(cancelled) => json!({
                "result": "ok",
                "cancelled": cancelled.iter().map(txid_display).collect::<Vec<_>>(),
            }),
            Err(e) => state_err(e, n),
        }
    }

    pub fn set_rule<S: Sink>(&mut self, sink: &mut S, setting: Setting, now: u64, mtp: u64) -> Value {
        let n = self.network();
        let extras = self.extras.clone();
        match self.with_store(sink, now.min(mtp), extras, |st, c| st.set(c, setting, Clocks::new(now, mtp))) {
            Ok(at) => json!({"result": "ok", "effective_at": at}),
            Err(e) => state_err(e, n),
        }
    }

    /// Whether [`App::set_rule`] would make this setting wait as a loosening.
    /// It then has to be dated, so the caller needs a recent sync (§3.1).
    pub fn loosens(&self, setting: &Setting, now: u64, mtp: u64) -> bool {
        match self.state.clone().set(&mut Preview, setting.clone(), Clocks::new(now, mtp)) {
            // A tightening takes effect at the phone clock, a loosening a day
            // or more after it.
            Ok(at) => at > now,
            Err(e) => matches!(e, StateError::ClockAhead),
        }
    }

    // ------------------------------------------------------------ Receiving (§4.4)

    /// The address for the Receive screen. It is recorded as given out in the
    /// ledger before this returns it, so call it only when the owner asks for
    /// an address, not when a screen is redrawn. `chain` is `None` before the
    /// first sync.
    ///
    /// The QR code holds `address` and nothing else. The screen shows every
    /// note that is not null, and `signer_note` until the owner has confirmed
    /// the comparison with the signer.
    pub fn receive<S: Sink>(&mut self, sink: &mut S, chain: Option<&ChainInput>, now: u64) -> Value {
        let n = self.network();
        let none = PerChain { external: None, internal: None };
        // Without a sync no loosening is settled: the rules' clock stays at 0.
        let clocks = Clocks::new(now, chain.map_or(0, |c| c.chain.mtp));
        let (account, path) = match (
            self.account(chain.map_or(none, |c| c.highest_used), clocks),
            &self.enrollment,
        ) {
            (Ok(a), Some(e)) => (a, e.account_path.clone()),
            (Err(e), _) => return json!({"result": "error", "error": e}),
            (_, None) => return json!({"result": "error", "error": "Enroll an account first."}),
        };
        // An address whose key is on record as public was used, also when the
        // server no longer lists that (§4.6).
        let mut paid = self.public_keys.clone();
        paid.extend(chain.iter().flat_map(|c| c.chain.used.iter().chain(&c.unconfirmed)).cloned());
        paid.extend(chain.and_then(|c| self.snapshot(c)).iter().flat_map(|s| addresses_to_avoid(s, &[])));
        let extras = self.extras.clone();
        let rule_now = now.min(chain.map_or(0, |c| c.chain.mtp));
        let r = match self.with_store(sink, rule_now, extras, |st, c| st.give_out(c, &account, &paid, clocks)) {
            Ok(r) => r,
            // No server has a part in this one.
            Err(StateError::NoReceiveAddress) if account.window.external == 0 => {
                return json!({"result": "error", "error": "NoReceiveAddress", "message": describe::NO_RECEIVE_WINDOW})
            }
            Err(e) => return state_err(e, n),
        };
        let Some(a) = address(n, &r.script) else {
            return json!({"result": "error", "error": "This account type has no receive address."});
        };
        let mut path = path.iter().fold("m".to_string(), |s, i| format!("{s}/{}'", i - H));
        path.push_str(&format!("/0/{}", r.index));
        let synced_at = chain.map(|c| c.chain.synced_at).filter(|t| *t != 0);
        let known = self.state.timer.is_none() || chain.is_some_and(|c| self.sync_age(c).is_some());
        json!({
            "result": "ok",
            "network": network_name(n),
            "index": r.index,
            "address": a,
            "address_grouped": grouped(&a),
            "given_before": r.given_before,
            // No date to show if only a restart ago is known.
            "synced_at": synced_at.filter(|_| known),
            "sync_note": describe::receive_sync_note(synced_at, now),
            "day_old_note": describe::DAY_OLD_SYNC,
            "given_before_note": r.given_before.then_some(describe::GIVEN_BEFORE_NOTE),
            "signer_note": describe::receive_signer_note(r.index, &path),
            "path": path,
            "copy_note": describe::RECEIVE_COPY_NOTE,
        })
    }

    // ------------------------------------------------------------ View

    /// Everything the screens and the reminders show. Pending loosenings
    /// show as settled only once both clocks pass them, as at a check.
    pub fn view(&self, now: u64, mtp: u64) -> Value {
        let n = self.network();
        let clocks = Clocks::new(now, mtp);
        let st = self.state.settled(clocks);
        json!({
            "enroll": self.enroll.as_ref().map(|e| json!({
                "descriptor": e.descriptor,
                "network": network_name(e.network),
                "kind": match self.enrollment.as_ref().map(|x| x.kind) {
                    Some(ScriptKind::P2tr) => "p2tr",
                    _ => "p2wpkh",
                },
                "receive0": self.enrollment.as_ref()
                    .and_then(|x| x.derive(aegis_check::rules::Chain::External, 0).ok())
                    .and_then(|k| address(n, &k.script))
                    .map(|a| grouped(&a)),
            })),
            "backup": self.backup.as_ref().map(|b| {
                let mut v = codec::backup_json(b);
                v["advice"] = json!(describe::backup_advice(b.passed));
                v
            }),
            // Whether the timer's count is to be saved now and then: soon while
            // a wait of a day or so runs, else while a payment counts this month.
            "timer": if st.waiting() { json!("wait") } else if st.counting() { json!("month") } else { Value::Null },
            "rules": codec::rules_json(&st.rules),
            "window": {"external": st.window.external, "internal": st.window.internal},
            "pending": st.pending_from(clocks).into_iter().map(|(at, s)| json!({"at": at, "setting": codec::setting_json(s)})).collect::<Vec<_>>(),
            "payees": st.payees.iter().map(|e| json!({
                "name": e.name,
                "cooling_off": e.cooling_off,
                "cap": e.cap, "day_cap": e.day_cap, "month_cap": e.month_cap,
                "addresses": e.addresses.iter().map(|a| json!({
                    "address": address(n, &a.script).map(|x| grouped(&x)),
                    "script": hex(&a.script),
                    "usable": script_kind(&a.script).standard(),
                    "added_at": a.added_at,
                    "cooling_until": st.cooling_until(e, a, clocks),
                    "method": match a.method { Method::Scanned => "scanned", Method::TypedAndConfirmed => "typed" },
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "approvals": st.approvals.iter().map(|a| {
                let x = self.extras.iter().find(|e| e.txid == a.txid);
                let held = x.filter(|_| a.status == Status::Held).and_then(|x| decoded(&x.psbt).ok());
                // For the reminders, in seconds that the phone clock cannot move.
                let timer = held.as_ref().and_then(|p| st.hold_timer(p));
                json!({
                    "txid": txid_display(&a.txid),
                    "status": codec::status_name(a.status),
                    "confirmed_at": a.confirmed_at,
                    "release_at": held.as_ref().map_or(a.release_at, |p| st.wait_end(p, a.release_at, clocks)),
                    "waited": timer.map(|t| t.0),
                    "left": timer.map(|t| t.1),
                    "debit": a.debit,
                    "exposed": x.is_some_and(|e| e.relay.is_some()),
                    "cancel_only": x.is_some_and(|e| e.cancel_only),
                    "signable": a.status == Status::Released
                        && !st.spent.contains(&a.txid)
                        && x.and_then(|x| x.approved.as_ref()).is_some(),
                    "brief": x.map(|x| brief_json(&x.brief)),
                })
            }).collect::<Vec<_>>(),
        })
    }

    /// Debug helper: the kind of a script, for the payee screen.
    pub fn script_kind_name(script: &[u8]) -> &'static str {
        match script_kind(script) {
            ScriptKind::P2wpkh => "P2WPKH",
            ScriptKind::P2wsh => "P2WSH",
            ScriptKind::P2tr => "P2TR",
            ScriptKind::P2pkh => "P2PKH",
            ScriptKind::P2sh => "P2SH",
            ScriptKind::OpReturn => "OP_RETURN",
            ScriptKind::Other => "other",
        }
    }
}

/// An unsigned decimal with at most `places` decimals, times 10^`places`.
fn decimal(s: &str, places: usize) -> Option<u64> {
    let (whole, part) = s.split_once('.').unwrap_or((s, ""));
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    if whole.len() + part.len() == 0 || part.len() > places || !digits(whole) || !digits(part) {
        return None;
    }
    format!("{whole}{part:0<places$}").parse().ok()
}

/// Parse the app's rule-change JSON.
pub fn parse_setting(s: &str) -> R<Setting> {
    let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
    codec::setting_parse(&v)
}

/// Whether the instruction is for a payment this phone built (§3.5), or a move.
/// A scanned request checked against a wallet's payment also has a `script`,
/// but no `built`.
pub(crate) fn is_built(s: &str) -> bool {
    moves::is_move(s) || serde_json::from_str::<Value>(s).is_ok_and(|v| v["built"] == true)
}

/// Parse an intended payment (payee, sats, optional exact script hex), or `None` for an
/// empty string.
pub fn parse_intended(s: &str) -> R<Option<Intended>> {
    if s.trim().is_empty() {
        return Ok(None);
    }
    let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
    let o = v.as_object().ok_or("intended: not an object")?;
    Ok(Some(Intended {
        payee: codec::str_of(o, "payee")?.to_string(),
        amount: codec::u64_of(o, "sats")?,
        script: o
            .get("script")
            .map(|_| codec::unhex(codec::str_of(o, "script")?))
            .transpose()?,
    }))
}

/// The Relay PSBT for the signer, or why none can be shown: the rebuild must
/// succeed and the result must fit one BC-UR message (§3.1). Checked before an
/// approval is recorded, so nothing is confirmed or released that the phone
/// cannot then display.
fn signing_qr(ctx: &aegis_check::rules::Context, psbt: &[u8], txs: &[aegis_check::tx::Tx]) -> Result<Vec<u8>, String> {
    let relay = rebuild_bytes(ctx, psbt, txs).map_err(|e| format!("No signing QR can be made: {e:?}"))?;
    UrEncoder::psbt(&relay, 250).map_err(|_| {
        format!(
            "No signing QR can be made: the signing PSBT is {} bytes, over the {} byte QR transport limit.",
            relay.len(),
            MAX_MESSAGE_LEN - 5
        )
    })?;
    Ok(relay)
}

/// The limit [`signing_qr`] applies, less the CBOR head around the PSBT.
const MAX_SIGNER_BYTES: u64 = MAX_MESSAGE_LEN as u64 - 5;

/// A store for previews: the state it is given is thrown away.
struct Preview;

impl Store for Preview {
    type Error = core::convert::Infallible;
    fn commit(&mut self, _: &State) -> Result<(), Self::Error> {
        Ok(())
    }
}

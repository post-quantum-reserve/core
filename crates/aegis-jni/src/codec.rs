//! JSON encodings that cross the bridge or reach the app's sealed file.
//!
//! Two documents are stored (§4.2, §5.2):
//!
//! * the **config**: the enrolled account, the payee book, the rules, the
//!   windows and the pending loosenings. The app writes it only with a
//!   signature from a Keystore key that needs the owner's authentication for
//!   every use.
//! * the **ledger**: the approvals with their reservations and timed holds,
//!   the bytes the app needs to release, re-show or check a payment later, and
//!   the receive addresses given out (§4.4) and the addresses whose key is
//!   known to be public (§4.6). It is sealed but needs no authentication, so a held payment can be
//!   cancelled without unlocking (§5.6).
//!
//! Decoding is strict: an unknown version, a missing field or a value of the
//! wrong type is an error. An otherwise intact, unexposed hold may be
//! opened for cancellation only when its instruction cannot be restored.

use std::fmt::{self, Write};

use aegis_chain::wallet::{Snapshot, UsedScript, WalletTx};
use aegis_check::address::Network;
use aegis_check::rules::{
    Amount, Bytes, CapKind, Chain, ChainState, HoldRecord, OutPoint, Paid, PerChain, Rules, TxOut,
    Txid,
};
use aegis_check::signed::{Approved, SignedNonce};
use aegis_check::state::{
    ApprovalRecord, Method, PayeeAddress, PayeeEntry, Setting, State, Status,
};
use aegis_check::timer::Timer;
use aegis_check::tx::{parse_tx, Tx};
use serde_json::{json, Map, Value};

pub type R<T> = Result<T, String>;

// ---------------------------------------------------------------- Primitives

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

pub fn unhex(s: &str) -> R<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    // `from_str_radix` alone would also take a plus sign.
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|d| u8::from_str_radix(d, 16).ok())
                .ok_or_else(|| "bad hex".to_string())
        })
        .collect()
}

/// A txid as explorers show it: byte-reversed hex.
pub fn txid_display(t: &Txid) -> String {
    let mut r = *t;
    r.reverse();
    hex(&r)
}

pub fn txid_parse(s: &str) -> R<Txid> {
    let mut b: Txid = unhex(s)?
        .try_into()
        .map_err(|_| "txid must be 32 bytes".to_string())?;
    b.reverse();
    Ok(b)
}

pub fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

pub fn network_parse(s: &str) -> R<Network> {
    Ok(match s {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        _ => return Err(format!("unknown network {s}")),
    })
}

fn obj<'a>(v: &'a Value, what: &str) -> R<&'a Map<String, Value>> {
    v.as_object().ok_or_else(|| format!("{what}: not an object"))
}

fn field<'a>(o: &'a Map<String, Value>, k: &str) -> R<&'a Value> {
    o.get(k).ok_or_else(|| format!("missing field {k}"))
}

pub fn u64_of(o: &Map<String, Value>, k: &str) -> R<u64> {
    field(o, k)?
        .as_u64()
        .ok_or_else(|| format!("{k}: not an unsigned integer"))
}

fn u32_of(o: &Map<String, Value>, k: &str) -> R<u32> {
    u32::try_from(u64_of(o, k)?).map_err(|_| format!("{k}: too large"))
}

pub fn str_of<'a>(o: &'a Map<String, Value>, k: &str) -> R<&'a str> {
    field(o, k)?
        .as_str()
        .ok_or_else(|| format!("{k}: not a string"))
}

fn bool_of(o: &Map<String, Value>, k: &str) -> R<bool> {
    field(o, k)?
        .as_bool()
        .ok_or_else(|| format!("{k}: not a boolean"))
}

fn arr_of<'a>(o: &'a Map<String, Value>, k: &str) -> R<&'a Vec<Value>> {
    field(o, k)?
        .as_array()
        .ok_or_else(|| format!("{k}: not an array"))
}

fn opt_u64_of(o: &Map<String, Value>, k: &str) -> R<Option<u64>> {
    match field(o, k)? {
        Value::Null => Ok(None),
        v => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{k}: not an unsigned integer or null")),
    }
}

fn opt_u32_of(o: &Map<String, Value>, k: &str) -> R<Option<u32>> {
    opt_u64_of(o, k)?
        .map(|v| u32::try_from(v).map_err(|_| format!("{k}: too large")))
        .transpose()
}

fn hex_of(o: &Map<String, Value>, k: &str) -> R<Vec<u8>> {
    unhex(str_of(o, k)?)
}

fn scripts_of(o: &Map<String, Value>, k: &str) -> R<Vec<Bytes>> {
    arr_of(o, k)?
        .iter()
        .map(|s| s.as_str().ok_or_else(|| format!("{k}: not a string")).and_then(unhex))
        .collect()
}

fn txs_of(o: &Map<String, Value>, k: &str) -> R<Vec<Tx>> {
    arr_of(o, k)?
        .iter()
        .map(|t| {
            let b = unhex(t.as_str().ok_or_else(|| format!("{k}: not a string"))?)?;
            parse_tx(&b, true).map_err(|e| format!("{k}: {e:?}"))
        })
        .collect()
}

fn version(o: &Map<String, Value>) -> R<()> {
    if u64_of(o, "v")? != 1 {
        return Err("unsupported document version".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- Config

/// The enrolled account as the owner gave it: an output descriptor and the
/// network the account, payees and chain source are bound to (§4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollRecord {
    pub descriptor: String,
    pub network: Network,
}

/// The config part of the persisted state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub enroll: Option<EnrollRecord>,
    pub payees: Vec<PayeeEntry>,
    pub rules: Rules,
    pub window: PerChain<u32>,
    pub pending: Vec<(u64, Setting)>,
}

impl Config {
    pub fn of(enroll: &Option<EnrollRecord>, s: &State) -> Config {
        Config {
            enroll: enroll.clone(),
            payees: s.payees.clone(),
            rules: s.rules.clone(),
            window: s.window,
            pending: s.pending.clone(),
        }
    }
}

fn method_name(m: Method) -> &'static str {
    match m {
        Method::Scanned => "scanned",
        Method::TypedAndConfirmed => "typed",
    }
}

pub fn method_parse(s: &str) -> R<Method> {
    match s {
        "scanned" => Ok(Method::Scanned),
        "typed" => Ok(Method::TypedAndConfirmed),
        _ => Err(format!("unknown method {s}")),
    }
}

fn chain_name(c: Chain) -> &'static str {
    match c {
        Chain::External => "external",
        Chain::Internal => "internal",
    }
}

fn chain_name_parse(s: &str) -> R<Chain> {
    match s {
        "external" => Ok(Chain::External),
        "internal" => Ok(Chain::Internal),
        _ => Err(format!("unknown chain {s}")),
    }
}

pub fn rules_json(r: &Rules) -> Value {
    json!({
        "fee_rate_cap": r.fee_rate_cap,
        "fee_cap": r.fee_cap,
        "payment_cap": r.payment_cap,
        "day_cap": r.day_cap,
        "month_cap": r.month_cap,
        "allow_rbf": r.allow_rbf,
    })
}

fn rules_parse(v: &Value) -> R<Rules> {
    let o = obj(v, "rules")?;
    Ok(Rules {
        fee_rate_cap: u64_of(o, "fee_rate_cap")?,
        fee_cap: u64_of(o, "fee_cap")?,
        payment_cap: u64_of(o, "payment_cap")?,
        day_cap: u64_of(o, "day_cap")?,
        month_cap: u64_of(o, "month_cap")?,
        allow_rbf: bool_of(o, "allow_rbf")?,
    })
}

/// A rule change, as the app sends it and as pending loosenings are stored:
/// `{"kind": "...", "value": ..., "payee": "...", "chain": "..."}`.
pub fn setting_json(s: &Setting) -> Value {
    match s {
        Setting::FeeRateCap(v) => json!({"kind": "fee_rate_cap", "value": v}),
        Setting::FeeCap(v) => json!({"kind": "fee_cap", "value": v}),
        Setting::PaymentCap(v) => json!({"kind": "payment_cap", "value": v}),
        Setting::DayCap(v) => json!({"kind": "day_cap", "value": v}),
        Setting::MonthCap(v) => json!({"kind": "month_cap", "value": v}),
        Setting::AllowRbf(v) => json!({"kind": "allow_rbf", "value": v}),
        Setting::Window(c, v) => json!({"kind": "window", "chain": chain_name(*c), "value": v}),
        Setting::PayeeCap(n, v) => json!({"kind": "payee_cap", "payee": n, "value": v}),
        Setting::PayeeDayCap(n, v) => json!({"kind": "payee_day_cap", "payee": n, "value": v}),
        Setting::PayeeMonthCap(n, v) => {
            json!({"kind": "payee_month_cap", "payee": n, "value": v})
        }
        Setting::CoolingOff(n, v) => json!({"kind": "cooling_off", "payee": n, "value": v}),
    }
}

pub fn setting_parse(v: &Value) -> R<Setting> {
    let o = obj(v, "setting")?;
    let payee = || str_of(o, "payee").map(str::to_string);
    Ok(match str_of(o, "kind")? {
        "fee_rate_cap" => Setting::FeeRateCap(u64_of(o, "value")?),
        "fee_cap" => Setting::FeeCap(u64_of(o, "value")?),
        "payment_cap" => Setting::PaymentCap(u64_of(o, "value")?),
        "day_cap" => Setting::DayCap(u64_of(o, "value")?),
        "month_cap" => Setting::MonthCap(u64_of(o, "value")?),
        "allow_rbf" => Setting::AllowRbf(bool_of(o, "value")?),
        "window" => Setting::Window(chain_name_parse(str_of(o, "chain")?)?, u32_of(o, "value")?),
        "payee_cap" => Setting::PayeeCap(payee()?, opt_u64_of(o, "value")?),
        "payee_day_cap" => Setting::PayeeDayCap(payee()?, opt_u64_of(o, "value")?),
        "payee_month_cap" => Setting::PayeeMonthCap(payee()?, opt_u64_of(o, "value")?),
        "cooling_off" => Setting::CoolingOff(payee()?, u64_of(o, "value")?),
        k => return Err(format!("unknown setting {k}")),
    })
}

fn payee_json(e: &PayeeEntry) -> Value {
    json!({
        "name": e.name,
        "cooling_off": e.cooling_off,
        "cap": e.cap,
        "day_cap": e.day_cap,
        "month_cap": e.month_cap,
        "addresses": e.addresses.iter().map(|a| json!({
            "script": hex(&a.script),
            "added_at": a.added_at,
            "method": method_name(a.method),
        })).collect::<Vec<_>>(),
    })
}

fn payee_parse(v: &Value) -> R<PayeeEntry> {
    let o = obj(v, "payee")?;
    Ok(PayeeEntry {
        name: str_of(o, "name")?.to_string(),
        cooling_off: u64_of(o, "cooling_off")?,
        cap: opt_u64_of(o, "cap")?,
        day_cap: opt_u64_of(o, "day_cap")?,
        month_cap: opt_u64_of(o, "month_cap")?,
        addresses: arr_of(o, "addresses")?
            .iter()
            .map(|a| {
                let a = obj(a, "address")?;
                Ok(PayeeAddress {
                    script: hex_of(a, "script")?,
                    added_at: u64_of(a, "added_at")?,
                    method: method_parse(str_of(a, "method")?)?,
                })
            })
            .collect::<R<_>>()?,
    })
}

pub fn config_encode(c: &Config) -> Vec<u8> {
    json!({
        "v": 1,
        "enroll": c.enroll.as_ref().map(|e| json!({
            "descriptor": e.descriptor,
            "network": network_name(e.network),
        })),
        "payees": c.payees.iter().map(payee_json).collect::<Vec<_>>(),
        "rules": rules_json(&c.rules),
        "window": {"external": c.window.external, "internal": c.window.internal},
        "pending": c.pending.iter().map(|(at, s)| json!({"at": at, "setting": setting_json(s)})).collect::<Vec<_>>(),
    })
    .to_string()
    .into_bytes()
}

pub fn config_decode(b: &[u8]) -> R<Config> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("config: {e}"))?;
    let o = obj(&v, "config")?;
    version(o)?;
    let enroll = match field(o, "enroll")? {
        Value::Null => None,
        e => {
            let e = obj(e, "enroll")?;
            Some(EnrollRecord {
                descriptor: str_of(e, "descriptor")?.to_string(),
                network: network_parse(str_of(e, "network")?)?,
            })
        }
    };
    let w = obj(field(o, "window")?, "window")?;
    Ok(Config {
        enroll,
        payees: arr_of(o, "payees")?
            .iter()
            .map(payee_parse)
            .collect::<R<_>>()?,
        rules: rules_parse(field(o, "rules")?)?,
        window: PerChain {
            external: u32_of(w, "external")?,
            internal: u32_of(w, "internal")?,
        },
        pending: arr_of(o, "pending")?
            .iter()
            .map(|p| {
                let p = obj(p, "pending")?;
                Ok((u64_of(p, "at")?, setting_parse(field(p, "setting")?)?))
            })
            .collect::<R<_>>()?,
    })
}

// ---------------------------------------------------------------- Ledger

/// What the app keeps per approval beyond [`ApprovalRecord`]: the wallet's
/// PSBT (re-checked byte for byte at release, §5.6), the Relay PSBT once
/// shown, the approval the signer's return is checked against (§5.4), and the
/// short text the hold reminders repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extra {
    pub txid: Txid,
    pub psbt: Vec<u8>,
    /// Never normalize unreadable intent to an intentional absence on rewrite.
    pub cancel_only: bool,
    /// This phone built the payment (§3.5), or the move (§4.6): no computer
    /// took part. Fixed at Confirm.
    pub built: bool,
    pub relay: Option<Vec<u8>>,
    pub approved: Option<Approved>,
    pub brief: Vec<BriefLine>,
}

/// One output to a payee or to a receive address of the account, for the owner
/// to compare: name, amount and grouped address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BriefLine {
    pub name: String,
    pub sats: u64,
    pub address: String,
}

fn outpoint_json(o: &OutPoint) -> Value {
    json!({"txid": txid_display(&o.txid), "vout": o.vout})
}

fn outpoint_parse(v: &Value) -> R<OutPoint> {
    let o = obj(v, "outpoint")?;
    Ok(OutPoint {
        txid: txid_parse(str_of(o, "txid")?)?,
        vout: u32_of(o, "vout")?,
    })
}

fn cap_json(c: &CapKind, limit: u64) -> Value {
    let (kind, payee) = match c {
        CapKind::Payee(n) => ("payee", Some(n)),
        CapKind::PayeeDay(n) => ("payee_day", Some(n)),
        CapKind::PayeeMonth(n) => ("payee_month", Some(n)),
        CapKind::Payment => ("payment", None),
        CapKind::Day => ("day", None),
        CapKind::Month => ("month", None),
    };
    json!({"kind": kind, "payee": payee, "limit": limit})
}

fn cap_parse(v: &Value) -> R<(CapKind, u64)> {
    let o = obj(v, "cap")?;
    let payee = || str_of(o, "payee").map(str::to_string);
    let k = match str_of(o, "kind")? {
        "payee" => CapKind::Payee(payee()?),
        "payee_day" => CapKind::PayeeDay(payee()?),
        "payee_month" => CapKind::PayeeMonth(payee()?),
        "payment" => CapKind::Payment,
        "day" => CapKind::Day,
        "month" => CapKind::Month,
        k => return Err(format!("unknown cap {k}")),
    };
    Ok((k, u64_of(o, "limit")?))
}

/// The ledger (from v2) and view name of an approval status.
pub fn status_name(s: Status) -> &'static str {
    match s {
        Status::Held => "held",
        Status::Released => "released",
        Status::Voided => "voided",
        Status::Mined => "mined",
    }
}

/// The current ledger document version. Version 1 kept `voided` and `mined`
/// flags beside a held/released status, and versions 1 and 2 have no record of
/// receive addresses given out. Both are still read (and migrated), but only
/// version 3 is written. The config document stays at version 1.
pub const LEDGER_VERSION: u64 = 3;

/// An approval's status from a ledger of version `v`. Version 1's
/// (status, voided, mined) triples map one to one onto the four statuses;
/// combinations no version-1 build could write are refused.
fn status_parse(o: &Map<String, Value>, v: u64) -> R<Status> {
    let name = str_of(o, "status")?;
    if v == 1 {
        let base = match name {
            "held" => Status::Held,
            "released" => Status::Released,
            s => return Err(format!("unknown status {s}")),
        };
        return match (base, bool_of(o, "voided")?, bool_of(o, "mined")?) {
            (Status::Held, false, false) => Ok(Status::Held),
            (Status::Released, false, false) => Ok(Status::Released),
            (Status::Released, true, false) => Ok(Status::Voided),
            (Status::Released, false, true) => Ok(Status::Mined),
            _ => Err("impossible version 1 approval flags".into()),
        };
    }
    if o.contains_key("voided") || o.contains_key("mined") {
        return Err("approvals after version 1 have no voided or mined flags".into());
    }
    match name {
        "held" => Ok(Status::Held),
        "released" => Ok(Status::Released),
        "voided" => Ok(Status::Voided),
        "mined" => Ok(Status::Mined),
        s => Err(format!("unknown status {s}")),
    }
}

fn approval_json(a: &ApprovalRecord, cancel_only: bool) -> Value {
    let mut value = json!({
        "txid": txid_display(&a.txid),
        "confirmed_at": a.confirmed_at,
        "debit": a.debit,
        "paid": a.paid.iter().map(|q| json!([q.payee, hex(&q.script), q.amount])).collect::<Vec<_>>(),
        "reserved": a.reserved.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "inputs": a.inputs.iter().map(outpoint_json).collect::<Vec<_>>(),
        "status": status_name(a.status),
        "hold": a.hold.as_ref().map(|h| json!({
            "txid": txid_display(&h.txid),
            "confirmed_at": h.confirmed_at,
            "tip_at_confirm": h.tip_at_confirm,
            "caps": h.caps.iter().map(|(c, l)| cap_json(c, *l)).collect::<Vec<_>>(),
        })),
        "release_at": a.release_at,
        "intended": a.intended.as_ref().map(|i| json!({
            "payee": i.payee, "amount": i.amount, "script": i.script.as_deref().map(hex),
        })),
    });
    if cancel_only {
        value["intended"] = json!({"unavailable": true});
    }
    value
}

fn stored_intent(o: &Map<String, Value>) -> R<Option<aegis_check::rules::Intended>> {
    let value = field(o, "intended")?;
    if value.is_null() {
        return Ok(None);
    }
    let i = obj(value, "intended")?;
    Ok(Some(aegis_check::rules::Intended {
        payee: str_of(i, "payee")?.to_owned(),
        amount: u64_of(i, "amount")?,
        script: match field(i, "script")? {
            Value::Null => None,
            _ => Some(hex_of(i, "script")?),
        },
    }))
}

/// `[name, script, sats]`. Test builds before scripts were kept wrote
/// `[name, sats]`; [`paid_outputs`] finds their scripts.
fn paid_parse(v: &Value) -> R<Paid> {
    let (payee, script, amount) = match v.as_array().map(Vec::as_slice) {
        Some([Value::String(n), Value::String(s), a]) => (n, unhex(s)?, a),
        Some([Value::String(n), a]) => (n, Vec::new(), a),
        _ => return Err("paid: expected [name, script, sats]".into()),
    };
    Ok(Paid {
        payee: payee.clone(),
        script,
        amount: amount.as_u64().ok_or("paid: bad amount")?,
    })
}

/// The outputs of `p` that paid a payee, for a record without their scripts. An
/// approved output is the owner's, which the record reserves, or a payee's, and
/// `brief` lists the payees' ones in the same order, among the owner's.
fn paid_outputs(a: &ApprovalRecord, brief: &[BriefLine], p: &aegis_check::rules::Psbt) -> Vec<Paid> {
    let mut lines = brief.iter().filter(|b| a.paid.iter().any(|q| q.payee == b.name));
    p.outputs
        .iter()
        .map(|o| &o.txout)
        .filter(|t| !a.reserved.contains(&t.script))
        .filter_map(|t| {
            let line = lines.find(|b| b.sats == t.value)?;
            Some(Paid { payee: line.name.clone(), script: t.script.clone(), amount: t.value })
        })
        .collect()
}

fn approval_parse(v: &Value, extra: &mut Extra, version: u64) -> R<ApprovalRecord> {
    let o = obj(v, "approval")?;
    let mut a = ApprovalRecord {
        txid: txid_parse(str_of(o, "txid")?)?,
        confirmed_at: u64_of(o, "confirmed_at")?,
        debit: u64_of(o, "debit")?,
        paid: arr_of(o, "paid")?
            .iter()
            .map(paid_parse)
            .collect::<R<_>>()?,
        reserved: arr_of(o, "reserved")?
            .iter()
            .map(|s| s.as_str().ok_or("reserved: not a string".to_string()).and_then(unhex))
            .collect::<R<_>>()?,
        inputs: arr_of(o, "inputs")?
            .iter()
            .map(outpoint_parse)
            .collect::<R<_>>()?,
        status: status_parse(o, version)?,
        hold: match field(o, "hold")? {
            Value::Null => None,
            h => {
                let h = obj(h, "hold")?;
                Some(HoldRecord {
                    txid: txid_parse(str_of(h, "txid")?)?,
                    confirmed_at: u64_of(h, "confirmed_at")?,
                    tip_at_confirm: u64_of(h, "tip_at_confirm")?,
                    caps: arr_of(h, "caps")?.iter().map(cap_parse).collect::<R<_>>()?,
                })
            }
        },
        release_at: u64_of(o, "release_at")?,
        intended: None,
    };
    if a.txid != extra.txid
        || a.hold
            .as_ref()
            .is_some_and(|h| h.txid != a.txid || h.confirmed_at != a.confirmed_at)
    {
        return Err("inconsistent approval identity".into());
    }
    let aegis_check::psbt::DecodeResult::Ok(p) = aegis_check::psbt::decode(&extra.psbt) else {
        return Err("stored PSBT cannot be decoded".into());
    };
    if p.txid != a.txid {
        return Err("stored PSBT differs from approval".into());
    }
    // Exposure is exactly the Relay bytes plus the approved transaction.
    // Held: never shown. Released and Voided: shown (Voided needs a release
    // first). Mined: either shown, or confirmed on chain while still held.
    let unexposed = extra.relay.is_none() && extra.approved.is_none();
    let verified_exposure = || -> R<()> {
        let (Some(approved), Some(raw)) = (&extra.approved, &extra.relay) else {
            return Err("incomplete exposure record".into());
        };
        if approved.tx() != &aegis_check::signed::unsigned_tx(&p)
            || !matches!(aegis_check::psbt::decode(raw), aegis_check::psbt::DecodeResult::Ok(q) if q.txid == a.txid)
        {
            return Err("inconsistent exposure record".into());
        }
        Ok(())
    };
    match a.status {
        Status::Held => {
            if a.hold.is_none() || !unexposed {
                return Err("inconsistent held approval".into());
            }
        }
        Status::Released | Status::Voided => verified_exposure()?,
        Status::Mined if unexposed => {}
        Status::Mined => verified_exposure()?,
    }
    a.restore_scripts(paid_outputs(&a, &extra.brief, &p));
    // Only an authenticated explicit null means no instruction. An unreadable
    // or stale binding must not prevent cancelling a demonstrably held record.
    match stored_intent(o) {
        Ok(None) => {}
        Ok(Some(i))
            if matches!(a.paid.as_slice(), [q] if q.payee == i.payee && q.amount == i.amount)
                && i.script.as_ref().is_none_or(|s| {
                    p.outputs
                        .iter()
                        .any(|out| out.txout.script == *s && out.txout.value == i.amount)
                }) =>
        {
            a.intended = Some(i);
        }
        // Only a record never shown may fall back to Cancel-only; an exposed
        // one with an unreadable binding is refused.
        _ if a.status == Status::Held || (a.status == Status::Mined && extra.relay.is_none()) => {
            extra.cancel_only = true
        }
        _ => return Err("unreadable or inconsistent instruction".into()),
    }
    Ok(a)
}

fn txout_json(t: &TxOut) -> Value {
    json!({"value": t.value, "script": hex(&t.script)})
}

fn txout_parse(v: &Value) -> R<TxOut> {
    let o = obj(v, "txout")?;
    Ok(TxOut {
        value: u64_of(o, "value")?,
        script: hex_of(o, "script")?,
    })
}

fn extra_json(e: &Extra) -> Value {
    json!({
        "txid": txid_display(&e.txid),
        "psbt": hex(&e.psbt),
        "built": e.built,
        "relay": e.relay.as_ref().map(|r| hex(r)),
        "approved": e.approved.as_ref().map(|a| json!({
            "tx": hex(&a.tx().serialize_no_witness()),
            "funding": a.funding().iter().map(txout_json).collect::<Vec<_>>(),
            "fee_cap": a.fee_cap().to_string(),
        })),
        "brief": e.brief.iter().map(|b| json!({"name": b.name, "sats": b.sats, "address": b.address})).collect::<Vec<_>>(),
    })
}

fn extra_parse(v: &Value) -> R<Extra> {
    let o = obj(v, "extra")?;
    Ok(Extra {
        txid: txid_parse(str_of(o, "txid")?)?,
        psbt: hex_of(o, "psbt")?,
        cancel_only: false,
        built: o.contains_key("built") && bool_of(o, "built")?,
        relay: match field(o, "relay")? {
            Value::Null => None,
            r => Some(unhex(r.as_str().ok_or("relay: not a string")?)?),
        },
        approved: match field(o, "approved")? {
            Value::Null => None,
            a => {
                let a = obj(a, "approved")?;
                let tx: Tx = parse_tx(&hex_of(a, "tx")?, false)
                    .map_err(|e| format!("approved tx: {e:?}"))?;
                let funding = arr_of(a, "funding")?
                    .iter()
                    .map(txout_parse)
                    .collect::<R<_>>()?;
                let fee_cap = str_of(a, "fee_cap")?
                    .parse::<Amount>()
                    .map_err(|_| "fee_cap: not a number".to_string())?;
                Some(
                    Approved::from_parts(tx, funding, fee_cap)
                        .map_err(|e| format!("approved: {e:?}"))?,
                )
            }
        },
        brief: arr_of(o, "brief")?
            .iter()
            .map(|b| {
                let b = obj(b, "brief")?;
                Ok(BriefLine {
                    name: str_of(b, "name")?.to_string(),
                    sats: u64_of(b, "sats")?,
                    address: str_of(b, "address")?.to_string(),
                })
            })
            .collect::<R<_>>()?,
    })
}

/// How a backup check was made (§4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupMethod {
    /// The backup was restored on a second signer, whose account was scanned.
    SpareSigner,
}

impl BackupMethod {
    pub fn name(self) -> &'static str {
        match self {
            BackupMethod::SpareSigner => "spare_signer",
        }
    }
}

/// The last completed backup check of the enrolled account (§4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupRecord {
    /// Phone clock, Unix seconds.
    pub at: u64,
    pub method: BackupMethod,
    pub passed: bool,
}

pub fn backup_json(b: &BackupRecord) -> Value {
    json!({"at": b.at, "method": b.method.name(), "passed": b.passed})
}

fn backup_parse(v: &Value) -> R<BackupRecord> {
    let o = obj(v, "backup")?;
    Ok(BackupRecord {
        at: u64_of(o, "at")?,
        method: match str_of(o, "method")? {
            "spare_signer" => BackupMethod::SpareSigner,
            m => return Err(format!("unknown backup check method {m}")),
        },
        passed: bool_of(o, "passed")?,
    })
}

/// The ledger's backup-check record. A ledger written before the check
/// existed has no such field and reads as never checked.
pub fn ledger_backup(b: &[u8]) -> R<Option<BackupRecord>> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("ledger: {e}"))?;
    match obj(&v, "ledger")?.get("backup") {
        None | Some(Value::Null) => Ok(None),
        Some(b) => backup_parse(b).map(Some),
    }
}

/// The ledger's list of addresses whose public key is known to be public
/// (§4.6), oldest first. A ledger written before the list existed has no such
/// field and reads as empty; the next sync fills it again. The same goes for
/// the older field `public_keys`, which is ignored and no longer written: a
/// server could fill it with addresses that were never spent from, which took
/// them out of use for good, and nothing in it tells the false ones from the
/// true ones.
pub fn ledger_public_keys(b: &[u8]) -> R<Vec<Bytes>> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("ledger: {e}"))?;
    let o = obj(&v, "ledger")?;
    if !o.contains_key("proven_keys") {
        return Ok(Vec::new());
    }
    let keys = scripts_of(o, "proven_keys")?;
    if keys.iter().collect::<std::collections::BTreeSet<_>>().len() != keys.len() {
        return Err("duplicate proven_keys script".into());
    }
    Ok(keys)
}

/// The ledger's list of signature nonces from earlier checks (§5.4 step 6),
/// oldest first, each as nonce and signed digest. A ledger written before the
/// list existed has no such field and reads as empty.
pub fn ledger_signed_nonces(b: &[u8]) -> R<Vec<SignedNonce>> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("ledger: {e}"))?;
    let o = obj(&v, "ledger")?;
    if !o.contains_key("signed_nonces") {
        return Ok(Vec::new());
    }
    let list = arr_of(o, "signed_nonces")?
        .iter()
        .map(|x| {
            let b = unhex(x.as_str().ok_or("signed_nonces: not a string")?)?;
            match (b.first_chunk::<32>(), b.last_chunk::<32>(), b.len()) {
                (Some(&nonce), Some(&digest), 64) => Ok(SignedNonce { nonce, digest }),
                _ => Err("signed_nonces: not 64 bytes".to_string()),
            }
        })
        .collect::<R<Vec<_>>>()?;
    if list.iter().collect::<std::collections::BTreeSet<_>>().len() != list.len() {
        return Err("duplicate signed_nonces entry".into());
    }
    Ok(list)
}

/// The latest time a chain snapshot proved to this phone (§3.1). A ledger
/// written before it was kept has no such field and reads as 0; the next sync
/// fills it.
pub fn ledger_latest_seen(b: &[u8]) -> R<u64> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("ledger: {e}"))?;
    let o = obj(&v, "ledger")?;
    if !o.contains_key("latest_seen") {
        return Ok(0);
    }
    u64_of(o, "latest_seen")
}

#[allow(clippy::too_many_arguments)]
pub fn ledger_encode(
    approvals: &[ApprovalRecord],
    spent: &[Txid],
    given_out: &[Bytes],
    extras: &[Extra],
    backup: Option<&BackupRecord>,
    public_keys: &[Bytes],
    signed_nonces: &[SignedNonce],
    latest_seen: u64,
    timer: Option<&Timer>,
) -> Vec<u8> {
    let mut v = json!({
        "v": LEDGER_VERSION,
        "approvals": approvals.iter().map(|a| {
            let blocked = extras.iter().any(|x| x.txid == a.txid && x.cancel_only);
            approval_json(a, blocked)
        }).collect::<Vec<_>>(),
        "spent": spent.iter().map(txid_display).collect::<Vec<_>>(),
        "given_out": given_out.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "extras": extras.iter().map(extra_json).collect::<Vec<_>>(),
        "backup": backup.map(backup_json),
        "proven_keys": public_keys.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "signed_nonces": signed_nonces.iter().map(|n| hex(&[n.nonce, n.digest].concat())).collect::<Vec<_>>(),
        "latest_seen": latest_seen,
    });
    if let Some(t) = timer {
        v["timer"] = timer_json(t);
    }
    v.to_string().into_bytes()
}

fn timer_json(t: &Timer) -> Value {
    json!({
        "count": t.count,
        "uptime": t.uptime,
        "payees": t.payees.iter().map(|(s, n)| json!({"script": hex(s), "at": n})).collect::<Vec<_>>(),
        "approvals": t.approvals.iter().map(|(x, n)| json!({"txid": txid_display(x), "at": n})).collect::<Vec<_>>(),
        "loosenings": t.loosenings.iter()
            .map(|((due, s), n)| json!({"due": due, "setting": setting_json(s), "at": n})).collect::<Vec<_>>(),
    })
}

/// The phone's running timer (§3.1). A ledger written before it was kept has no
/// such field, and every record in it waits its full length once more.
pub fn ledger_timer(b: &[u8]) -> R<Option<Timer>> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("ledger: {e}"))?;
    let Some(t) = obj(&v, "ledger")?.get("timer") else {
        return Ok(None);
    };
    let t = obj(t, "timer")?;
    let count = u64_of(t, "count")?;
    let at = |o| match u64_of(o, "at")? {
        n if n <= count => Ok(n),
        _ => Err("timer: a record from after the count".to_string()),
    };
    let list = |k| arr_of(t, k)?.iter().map(|x| obj(x, "timer")).collect::<R<Vec<_>>>();
    Ok(Some(Timer {
        count,
        uptime: u64_of(t, "uptime")?,
        payees: list("payees")?.into_iter().map(|o| Ok((unhex(str_of(o, "script")?)?, at(o)?))).collect::<R<_>>()?,
        approvals: list("approvals")?.into_iter().map(|o| Ok((txid_parse(str_of(o, "txid")?)?, at(o)?))).collect::<R<_>>()?,
        loosenings: list("loosenings")?
            .into_iter()
            .map(|o| {
                let s = setting_parse(o.get("setting").ok_or("timer: no setting")?)?;
                Ok(((u64_of(o, "due")?, s), at(o)?))
            })
            .collect::<R<_>>()?,
    }))
}

/// Approvals, txids of forgotten voided or mined approvals, scripts given out
/// for receiving (oldest first), and extras.
pub type Ledger = (Vec<ApprovalRecord>, Vec<Txid>, Vec<Bytes>, Vec<Extra>);

pub fn ledger_decode(b: &[u8]) -> R<Ledger> {
    let v: Value = serde_json::from_slice(b).map_err(|e| format!("ledger: {e}"))?;
    let o = obj(&v, "ledger")?;
    let ver = u64_of(o, "v")?;
    if !(1..=LEDGER_VERSION).contains(&ver) {
        return Err("unsupported document version".into());
    }
    let records = arr_of(o, "approvals")?;
    let mut extras = arr_of(o, "extras")?
        .iter()
        .map(extra_parse)
        .collect::<R<Vec<_>>>()?;
    if records.len() != extras.len() {
        return Err("missing or extra approval data".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let approvals = records
        .iter()
        .zip(&mut extras)
        .zip(arr_of(o, "extras")?)
        .map(|((v, x), raw)| {
            if !seen.insert(x.txid) {
                return Err("duplicate approval".into());
            }
            let a = approval_parse(v, x, ver)?;
            // Before `built` was kept, a move said so, and of the payments only
            // one built on the phone named its script.
            if raw.get("built").is_none() {
                x.built = raw.get("move").is_some_and(|m| *m == true) || a.intended.as_ref().is_some_and(|i| i.script.is_some());
            }
            Ok(a)
        })
        .collect::<R<_>>()?;
    // A tombstone is a forgotten approval: never also a live one, never twice.
    let mut tombstones = std::collections::BTreeSet::new();
    let spent = arr_of(o, "spent")?
        .iter()
        .map(|t| {
            let t = txid_parse(t.as_str().ok_or("spent: not a string")?)?;
            if seen.contains(&t) {
                return Err("txid is both an approval and spent".to_string());
            }
            if !tombstones.insert(t) {
                return Err("duplicate spent txid".to_string());
            }
            Ok(t)
        })
        .collect::<R<_>>()?;
    let given_out = match (ver, o.contains_key("given_out")) {
        (1 | 2, false) => Vec::new(),
        (1 | 2, true) => return Err("given_out needs ledger version 3".into()),
        _ => scripts_of(o, "given_out")?,
    };
    if given_out.iter().collect::<std::collections::BTreeSet<_>>().len() != given_out.len() {
        return Err("duplicate given_out script".into());
    }
    Ok((approvals, spent, given_out, extras))
}

// ---------------------------------------------------------------- Chain input

/// Chain state from the app's chain source, plus full transactions it holds.
///
/// ```json
/// {"tip": 200, "mtp": 1800000000, "synced_at": 1800000000,
///  "highest_used": {"external": 1, "internal": null},
///  "used": ["0014…"], "utxos": [{"txid": "…", "vout": 0, "value": 1, "script": "…"}],
///  "confirmations": [{"txid": "…", "vout": 0, "n": 3}], "txs": ["0200…"],
///  "spends": [{"txid": "…", "vout": 0, "by": "…", "n": 6}],
///  "unconfirmed": ["0014…"],
///  "wallet": {"paths": [[0, 1]], "heights": [198], "pending": ["0200…"]},
///  "block": {"hash": "…", "time": 1800000300}}
/// ```
///
/// Txids and the block hash are in display order. `spends` and `unconfirmed` may be omitted (none
/// seen; but see [`chain_parse_origin`]). `txs` are full transactions; each is
/// used only where it hashes to an input's previous txid (§5.5).
#[derive(Clone, Debug)]
pub struct ChainInput {
    pub chain: ChainState,
    /// The phone clock at the sync, as stored. `chain.synced_at` reads as 0 in
    /// a snapshot no check may use; this still says when it was made, for the
    /// time it proves (§3.1).
    pub clock: u64,
    /// Which start of the phone the sync was in, and the seconds since that
    /// start when it began (`began`). The app adds it when it stores a snapshot.
    pub began: Option<(String, u64)>,
    /// Spends of the owner's coins the chain source saw: (outpoint, spending
    /// txid, confirmations). They void or settle approvals (§5.2, §5.3).
    pub spends: Vec<(OutPoint, Txid, u64)>,
    pub highest_used: PerChain<Option<u32>>,
    pub txs: Vec<Tx>,
    /// Owner scripts paid only by unconfirmed transactions, which are the
    /// server's word alone. The Receive screen (§4.4) and the check of a move
    /// (§4.6) read them, to avoid such an address; no other check does.
    pub unconfirmed: Vec<Bytes>,
    /// What else the wallet's history takes ([`ChainInput::snapshot`]). `None`
    /// in an import without it and in a snapshot of an older build.
    pub wallet: Option<WalletPart>,
    /// Hash and time of the block at `chain.tip`, for a report of a refused
    /// payment (§7.1). No check reads it. `None` like `wallet`.
    pub block: Option<([u8; 32], u64)>,
}

/// The rest of the wallet's history as the last sync found it. It says which
/// keys are public and which coins stay behind (§4.6). Two checks read it: that
/// of a signed return (§5.4 step 6) and that a move goes to a new address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletPart {
    /// Chain and index of each script in `used`, then of each in `unconfirmed`.
    pub paths: Vec<(Chain, u32)>,
    /// The block height of each transaction in `txs`.
    pub heights: Vec<u64>,
    /// Unconfirmed transactions, which are the server's word alone. Never
    /// funding evidence.
    pub pending: Vec<Tx>,
}

impl WalletPart {
    fn parse(v: &Value) -> R<WalletPart> {
        let o = obj(v, "wallet")?;
        Ok(WalletPart {
            paths: arr_of(o, "paths")?
                .iter()
                .map(|p| {
                    let index = |i: &Value| i.as_u64().and_then(|i| u32::try_from(i).ok());
                    match p.as_array().map(Vec::as_slice) {
                        Some([c, i]) => match (c.as_u64(), index(i)) {
                            (Some(0), Some(i)) => Ok((Chain::External, i)),
                            (Some(1), Some(i)) => Ok((Chain::Internal, i)),
                            _ => Err("paths: not a chain and an index".to_string()),
                        },
                        _ => Err("paths: not a pair".to_string()),
                    }
                })
                .collect::<R<_>>()?,
            heights: arr_of(o, "heights")?
                .iter()
                .map(|h| h.as_u64().ok_or_else(|| "heights: not a number".to_string()))
                .collect::<R<_>>()?,
            pending: txs_of(o, "pending")?,
        })
    }
}

impl ChainInput {
    /// The wallet's history as `aegis-chain` reads it, without the block
    /// hashes and proofs, which the sync has checked. `None` when the data
    /// does not carry it.
    pub fn snapshot(&self, network: Network) -> Option<Snapshot> {
        let w = self.wallet.as_ref()?;
        let tx = |t: &Tx, height| WalletTx { txid: t.txid(), raw: Vec::new(), tx: t.clone(), height, proof: None };
        let scripts = self.chain.used.iter().map(|s| (s, true)).chain(self.unconfirmed.iter().map(|s| (s, false)));
        Some(Snapshot {
            network: match network {
                Network::Mainnet => aegis_chain::Network::Mainnet,
                Network::Testnet => aegis_chain::Network::Testnet4,
                Network::Signet => aegis_chain::Network::Signet,
                Network::Regtest => aegis_chain::Network::Regtest,
            },
            tip_height: self.chain.tip,
            tip_hash: [0; 32],
            mtp: self.chain.mtp,
            synced_at: self.chain.synced_at,
            highest_used: self.highest_used,
            window: PerChain { external: 0, internal: 0 },
            used: scripts
                .zip(&w.paths)
                .map(|((s, confirmed), &(chain, index))| UsedScript { chain, index, script: s.clone(), confirmed })
                .collect(),
            txs: self
                .txs
                .iter()
                .zip(&w.heights)
                .map(|(t, h)| tx(t, Some(*h)))
                .chain(w.pending.iter().map(|t| tx(t, None)))
                .collect(),
        })
    }
}

/// What a snapshot from the app's own chain source was made for. An imported
/// file carries none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainOrigin {
    /// [`account_tag`] of the account that was scanned.
    pub account: String,
    /// The window that was scanned past the highest used index.
    pub window: PerChain<u32>,
}

/// Names an account and its network in a snapshot, so a snapshot of one
/// account is never read for another (§4.1).
pub fn account_tag(e: &EnrollRecord) -> String {
    let t = format!("aegis account\n{}\n{}", network_name(e.network), e.descriptor);
    hex(&aegis_check::tx::sha256d(t.as_bytes()))
}

/// Text that refuses to grow past `max` bytes, so whatever writes into it stops
/// there. A length measured afterwards would come once the memory is taken.
struct Capped {
    text: String,
    max: usize,
}

impl Write for Capped {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.max - self.text.len() {
            return Err(fmt::Error);
        }
        self.text.push_str(s);
        Ok(())
    }
}

/// `[…]`, one item after the other.
fn list<W: Write, T>(
    w: &mut W,
    items: impl IntoIterator<Item = T>,
    mut item: impl FnMut(&mut W, T) -> fmt::Result,
) -> fmt::Result {
    w.write_char('[')?;
    for (i, x) in items.into_iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        item(w, x)?;
    }
    w.write_char(']')
}

/// `"…"` with `b` in hex, a piece at a time.
fn hex_text(w: &mut impl Write, b: &[u8]) -> fmt::Result {
    w.write_char('"')?;
    for piece in b.chunks(64) {
        w.write_str(&hex(piece))?;
    }
    w.write_char('"')
}

/// The chain JSON of [`chain_parse`] for a snapshot of the app's chain source,
/// with what the checks read from it (`chain`, `spends`) and the time of its
/// tip's block. `None` if it would be
/// longer than `max` bytes, found without holding more than that of it. Keys
/// are in the order `serde_json` writes them.
pub fn chain_encode(
    s: &Snapshot,
    chain: &ChainState,
    spends: &[(OutPoint, Txid, u64)],
    origin: &ChainOrigin,
    tip_time: u64,
    max: usize,
) -> Option<String> {
    let mut w = Capped { text: String::new(), max };
    chain_write(&mut w, s, chain, spends, origin, tip_time).ok()?;
    Some(w.text)
}

fn chain_write(
    w: &mut Capped,
    s: &Snapshot,
    chain: &ChainState,
    spends: &[(OutPoint, Txid, u64)],
    origin: &ChainOrigin,
    tip_time: u64,
) -> fmt::Result {
    // Confirmed ones only, for the checks: an unconfirmed one costs a server
    // nothing to make up, and a coin it funds needs its previous transaction in
    // the PSBT anyway (§5.1#2). `wallet` has the others, for §4.6.
    let txs = |confirmed| s.txs.iter().filter(move |t| t.height.is_some() == confirmed);
    let used = |confirmed| s.used.iter().filter(move |u| u.confirmed == confirmed);
    let point = |o: &OutPoint| format!(r#""txid":"{}","vout":{}"#, txid_display(&o.txid), o.vout);
    let index = |i: Option<u32>| i.map_or("null".to_string(), |i| i.to_string());

    write!(w, r#"{{"block":{{"hash":"{}","time":{tip_time}}},"confirmations":"#, txid_display(&s.tip_hash))?;
    list(w, &chain.confirmations, |w, (o, n)| write!(w, r#"{{"n":{n},{}}}"#, point(o)))?;
    let h = s.highest_used;
    write!(w, r#","highest_used":{{"external":{},"internal":{}}}"#, index(h.external), index(h.internal))?;
    write!(w, r#","mtp":{},"origin":{{"account":{},"window":"#, chain.mtp, json!(origin.account))?;
    write!(w, r#"{{"external":{},"internal":{}}}}}"#, origin.window.external, origin.window.internal)?;
    w.write_str(r#","spends":"#)?;
    list(w, spends, |w, (o, by, n)| write!(w, r#"{{"by":"{}","n":{n},{}}}"#, txid_display(by), point(o)))?;
    write!(w, r#","synced_at":{},"tip":{},"txs":"#, chain.synced_at, chain.tip)?;
    list(w, txs(true), |w, t| hex_text(w, &t.raw))?;
    w.write_str(r#","unconfirmed":"#)?;
    list(w, used(false), |w, u| hex_text(w, &u.script))?;
    w.write_str(r#","used":"#)?;
    list(w, &chain.used, |w, x| hex_text(w, x))?;
    w.write_str(r#","utxos":"#)?;
    list(w, &chain.utxos, |w, (o, t)| {
        w.write_str(r#"{"script":"#)?;
        hex_text(w, &t.script)?;
        write!(w, r#","txid":"{}","value":{},"vout":{}}}"#, txid_display(&o.txid), t.value, o.vout)
    })?;
    w.write_str(r#","wallet":{"heights":"#)?;
    list(w, txs(true).filter_map(|t| t.height), |w, h| write!(w, "{h}"))?;
    w.write_str(r#","paths":"#)?;
    list(w, used(true).chain(used(false)), |w, u| {
        write!(w, "[{},{}]", matches!(u.chain, Chain::Internal) as u32, u.index)
    })?;
    w.write_str(r#","pending":"#)?;
    list(w, txs(false), |w, t| hex_text(w, &t.raw))?;
    w.write_str("}}")
}

/// Parse chain JSON and, if the app's chain source made it, its origin. The
/// chain source always writes `unconfirmed`, so a snapshot of its own without
/// the field is from an older build that did not record such payments. It
/// reads as never synced, or §4.4 could offer an address with a pending one.
pub fn chain_parse_origin(b: &str) -> R<(ChainInput, Option<ChainOrigin>)> {
    let v: Value = serde_json::from_str(b).map_err(|e| format!("chain: {e}"))?;
    let origin = match obj(&v, "chain")?.get("origin") {
        None => None,
        Some(x) => {
            let o = obj(x, "origin")?;
            let w = obj(field(o, "window")?, "window")?;
            Some(ChainOrigin {
                account: str_of(o, "account")?.to_string(),
                window: PerChain {
                    external: u32_of(w, "external")?,
                    internal: u32_of(w, "internal")?,
                },
            })
        }
    };
    let mut c = chain_value(&v)?;
    if origin.is_some() && v.get("unconfirmed").is_none() {
        c.chain.synced_at = 0;
    }
    Ok((c, origin))
}

pub fn chain_parse(b: &str) -> R<ChainInput> {
    chain_parse_origin(b).map(|(c, _)| c)
}

fn chain_value(v: &Value) -> R<ChainInput> {
    let o = obj(v, "chain")?;
    let hu = obj(field(o, "highest_used")?, "highest_used")?;
    let c = ChainInput {
        clock: u64_of(o, "synced_at")?,
        began: match o.get("began") {
            None => None,
            Some(b) => {
                let b = obj(b, "began")?;
                Some((str_of(b, "boot")?.to_string(), u64_of(b, "uptime")?))
            }
        },
        chain: ChainState {
            tip: u64_of(o, "tip")?,
            synced_at: u64_of(o, "synced_at")?,
            mtp: u64_of(o, "mtp")?,
            utxos: arr_of(o, "utxos")?
                .iter()
                .map(|u| Ok((outpoint_parse(u)?, txout_parse(u)?)))
                .collect::<R<_>>()?,
            used: scripts_of(o, "used")?,
            reserved: Vec::new(),
            confirmations: arr_of(o, "confirmations")?
                .iter()
                .map(|c| Ok((outpoint_parse(c)?, u64_of(obj(c, "confirmation")?, "n")?)))
                .collect::<R<_>>()?,
        },
        spends: match o.get("spends") {
            None => Vec::new(),
            Some(v) => v
                .as_array()
                .ok_or("spends: not an array")?
                .iter()
                .map(|x| {
                    let xo = obj(x, "spend")?;
                    Ok((outpoint_parse(x)?, txid_parse(str_of(xo, "by")?)?, u64_of(xo, "n")?))
                })
                .collect::<R<_>>()?,
        },
        highest_used: PerChain {
            external: opt_u32_of(hu, "external")?,
            internal: opt_u32_of(hu, "internal")?,
        },
        txs: txs_of(o, "txs")?,
        unconfirmed: if o.contains_key("unconfirmed") {
            scripts_of(o, "unconfirmed")?
        } else {
            Vec::new()
        },
        wallet: o.get("wallet").map(WalletPart::parse).transpose()?,
        block: match o.get("block") {
            None => None,
            Some(b) => {
                let b = obj(b, "block")?;
                Some((txid_parse(str_of(b, "hash")?)?, u64_of(b, "time")?))
            }
        },
    };
    if let Some(w) = &c.wallet {
        if w.paths.len() != c.chain.used.len() + c.unconfirmed.len() || w.heights.len() != c.txs.len() {
            return Err("wallet: does not match the chain data".into());
        }
    }
    Ok(c)
}

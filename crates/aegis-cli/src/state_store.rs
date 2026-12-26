//! Durable atomic JSON [`Store`] implementation for [`aegis_check::state::State`].

use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_check::address::Network;
use aegis_check::rules::{
    CapKind, Chain, Context, HoldRecord, Intended, OutPoint, PerChain, Rules, Txid, DAY,
};
use aegis_check::state::{
    ApprovalRecord, Method, PayeeAddress, PayeeEntry, Setting, State, Status, Store, MAX_WINDOW,
};
use serde_json::{json, Value};

use crate::codec::{
    format_display_txid, hex_decode, hex_encode, network_name, parse_display_txid,
    parse_json_no_dup_keys, parse_network, read_utf8_file_limited,
};
use crate::error::CliError;

/// File-backed atomic [`Store`]: writes a new `<path>.tmp.<pid>.<random>`
/// file (`0o600` on Unix), `sync_all()`s it, renames it over `<path>` and syncs
/// the parent directory before [`Store::commit`] returns `Ok(())`.
pub struct JsonStateStore {
    path: PathBuf,
    expected_network: Option<Network>,
    loaded_network: Cell<Option<Network>>,
}

impl JsonStateStore {
    /// Create a store bound to `network` so `state.json` cannot cross Bitcoin
    /// networks (`mainnet` vs `testnet`/`signet`/`regtest`). There is no
    /// unbound constructor: every state file it writes carries its network,
    /// and an unbound one is refused on load.
    pub fn new(path: impl Into<PathBuf>, network: Network) -> Self {
        Self {
            path: path.into(),
            expected_network: Some(network),
            loaded_network: Cell::new(Some(network)),
        }
    }

    /// Take an exclusive advisory lock on `<path>.lock` for a whole
    /// load-check-commit transaction. Without it, two concurrent runs could
    /// both load the same state, both pass the caps, and the later commit would
    /// drop the earlier approval. The lock is released when the returned file
    /// is dropped.
    pub fn lock(&self) -> Result<File, CliError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliError::Io(format!(
                        "failed to create state directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let lock_path = format!("{}.lock", self.path.display());
        if fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CliError::Io(format!(
                "refusing to lock '{lock_path}': it is a symlink"
            )));
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| CliError::Io(format!("failed to open '{lock_path}': {e}")))?;
        file.lock()
            .map_err(|e| CliError::Io(format!("failed to lock '{lock_path}': {e}")))?;
        Ok(file)
    }

    fn verify_network(&self, file_net: Option<Network>) -> Result<(), CliError> {
        if let Some(expected) = self.expected_network {
            let Some(got) = file_net else {
                return Err(CliError::Config(format!(
                    "state file '{}' is missing bound 'network' field",
                    self.path.display()
                )));
            };
            if got != expected {
                return Err(CliError::Config(format!(
                    "state file '{}' is bound to network '{}', cannot use with context network '{}'",
                    self.path.display(),
                    network_name(got),
                    network_name(expected)
                )));
            }
            self.loaded_network.set(Some(expected));
        } else {
            // Even without an expected network, an unbound state file is
            // refused rather than loaded and re-committed without a binding.
            if file_net.is_none() {
                return Err(CliError::Config(format!(
                    "state file '{}' is missing bound 'network' field",
                    self.path.display()
                )));
            }
            self.loaded_network.set(file_net);
        }
        Ok(())
    }

    /// Load existing [`State`] from disk, or initialize a fresh [`State`] from
    /// `seed_ctx` when the state file does not exist yet.
    pub fn load_or_seed(&self, seed_ctx: &Context) -> Result<State, CliError> {
        if self.state_file_exists()? {
            let raw = read_utf8_file_limited(&self.path, "state")?;
            let (st, file_net) = decode_state_json_with_network(&raw)?;
            self.verify_network(file_net)?;
            Ok(st)
        } else if seed_ctx.hold.is_some() {
            // A context hold record cannot be carried into a new state file
            // (its approval, reservations and tally are not in the context).
            // Dropping it could release a held payment early (§5.6), so refuse.
            Err(CliError::Config(
                "context 'hold' cannot seed a new state file; remove it or use an existing --state"
                    .into(),
            ))
        } else if seed_ctx
            .history
            .iter()
            .enumerate()
            .any(|(i, h)| seed_ctx.history[..i].iter().any(|g| g.txid == h.txid))
        {
            // The state keeps one approval per txid (decode refuses two).
            Err(CliError::Config(
                "context 'history' lists a txid twice; it cannot seed a state file".into(),
            ))
        } else {
            self.loaded_network.set(self.expected_network);
            Ok(seed_state_from_context(seed_ctx))
        }
    }

    /// Whether the state file exists. Only `NotFound` means "absent": any
    /// other error (EACCES, ELOOP, ENOTDIR) fails closed instead of seeding a
    /// fresh state over the durable one. A dangling symlink is refused too,
    /// since seeding would write where someone else pointed it.
    fn state_file_exists(&self) -> Result<bool, CliError> {
        match fs::metadata(&self.path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&self.path).is_ok() {
                    return Err(CliError::Io(format!(
                        "state file '{}' is a dangling symlink",
                        self.path.display()
                    )));
                }
                Ok(false)
            }
            Err(e) => Err(CliError::Io(format!(
                "cannot access state file '{}': {e}",
                self.path.display()
            ))),
        }
    }

    /// Whether the state file already exists on disk.
    pub(crate) fn exists(&self) -> Result<bool, CliError> {
        self.state_file_exists()
    }

    /// Load an existing [`State`] file (failing if absent).
    pub fn load_existing(&self) -> Result<State, CliError> {
        let raw = read_utf8_file_limited(&self.path, "state")?;
        let (st, file_net) = decode_state_json_with_network(&raw)?;
        self.verify_network(file_net)?;
        Ok(st)
    }
}

impl Store for JsonStateStore {
    type Error = CliError;

    fn commit(&mut self, state: &State) -> Result<(), Self::Error> {
        let net = self.expected_network.or_else(|| self.loaded_network.get());
        let doc = encode_state_json_with_network(state, net);
        let mut bytes = serde_json::to_vec_pretty(&doc)
            .map_err(|e| CliError::Config(format!("failed to serialize state JSON: {e}")))?;
        bytes.push(b'\n');

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliError::Io(format!(
                        "failed to create state directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let tmp_name = crate::codec::temp_name(&self.path.display().to_string());
        let tmp_path = Path::new(&tmp_name);
        let mut file = crate::codec::create_new_file(tmp_path)?;
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(tmp_path);
            return Err(CliError::Io(format!("failed to sync '{tmp_name}': {e}")));
        }
        drop(file);
        if let Err(e) = fs::rename(tmp_path, &self.path) {
            let _ = fs::remove_file(tmp_path);
            return Err(CliError::Io(format!(
                "failed to atomically rename state to '{}': {e}",
                self.path.display()
            )));
        }
        crate::codec::sync_parent_dir(&self.path)
    }
}

/// Seed an initial [`State`] from a static [`Context`] document.
pub fn seed_state_from_context(ctx: &Context) -> State {
    let payees = ctx
        .payees
        .iter()
        .map(|p| PayeeEntry {
            name: p.name.clone(),
            addresses: p
                .scripts
                .iter()
                .map(|s| PayeeAddress {
                    script: s.clone(),
                    added_at: p.enrolled_at,
                    method: Method::Scanned,
                })
                .collect(),
            cooling_off: core::cmp::max(p.cooling_off, DAY),
            cap: p.cap,
            day_cap: p.day_cap,
            month_cap: p.month_cap,
        })
        .collect();

    let approvals = ctx
        .history
        .iter()
        .map(|h| ApprovalRecord {
            txid: h.txid,
            confirmed_at: h.time,
            debit: h.debit,
            paid: h.paid.clone(),
            reserved: Vec::new(),
            inputs: Vec::new(),
            status: if h.voided {
                Status::Voided
            } else {
                Status::Released
            },
            hold: None,
            release_at: h.time,
            intended: None,
        })
        .collect();

    State {
        payees,
        rules: ctx.rules.clone(),
        window: ctx.account.window,
        pending: Vec::new(),
        approvals,
        spent: Vec::new(),
        given_out: Vec::new(),
    }
}

fn encode_cap_kind(c: &CapKind) -> Value {
    match c {
        CapKind::Payment => json!({ "tag": "payment" }),
        CapKind::Day => json!({ "tag": "day" }),
        CapKind::Month => json!({ "tag": "month" }),
        CapKind::Payee(n) => json!({ "tag": "payee", "payee": n }),
        CapKind::PayeeDay(n) => json!({ "tag": "payee_day", "payee": n }),
        CapKind::PayeeMonth(n) => json!({ "tag": "payee_month", "payee": n }),
    }
}

fn decode_cap_kind(v: &Value) -> Result<CapKind, CliError> {
    let tag = v
        .get("tag")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Config("missing cap kind tag".into()))?;
    match tag {
        "payment" => Ok(CapKind::Payment),
        "day" => Ok(CapKind::Day),
        "month" => Ok(CapKind::Month),
        "payee" => Ok(CapKind::Payee(req_str(v, "payee")?.to_string())),
        "payee_day" => Ok(CapKind::PayeeDay(req_str(v, "payee")?.to_string())),
        "payee_month" => Ok(CapKind::PayeeMonth(req_str(v, "payee")?.to_string())),
        other => Err(CliError::Config(format!("unknown cap kind '{other}'"))),
    }
}

pub(crate) fn encode_setting(s: &Setting) -> Value {
    match s {
        Setting::FeeRateCap(v) => json!({ "kind": "fee_rate_cap", "value": v }),
        Setting::FeeCap(v) => json!({ "kind": "fee_cap", "value": v }),
        Setting::PaymentCap(v) => json!({ "kind": "payment_cap", "value": v }),
        Setting::DayCap(v) => json!({ "kind": "day_cap", "value": v }),
        Setting::MonthCap(v) => json!({ "kind": "month_cap", "value": v }),
        Setting::AllowRbf(v) => json!({ "kind": "allow_rbf", "value": v }),
        Setting::Window(c, v) => json!({
            "kind": "window",
            "chain": match c { Chain::External => "external", Chain::Internal => "internal" },
            "value": v,
        }),
        Setting::PayeeCap(n, v) => json!({ "kind": "payee_cap", "payee": n, "value": v }),
        Setting::PayeeDayCap(n, v) => json!({ "kind": "payee_day_cap", "payee": n, "value": v }),
        Setting::PayeeMonthCap(n, v) => {
            json!({ "kind": "payee_month_cap", "payee": n, "value": v })
        }
        Setting::CoolingOff(n, v) => json!({ "kind": "cooling_off", "payee": n, "value": v }),
    }
}

fn decode_setting(v: &Value) -> Result<Setting, CliError> {
    let kind = req_str(v, "kind")?;
    match kind {
        "fee_rate_cap" => Ok(Setting::FeeRateCap(req_u64(v, "value")?)),
        "fee_cap" => Ok(Setting::FeeCap(req_u64(v, "value")?)),
        "payment_cap" => Ok(Setting::PaymentCap(req_u64(v, "value")?)),
        "day_cap" => Ok(Setting::DayCap(req_u64(v, "value")?)),
        "month_cap" => Ok(Setting::MonthCap(req_u64(v, "value")?)),
        "allow_rbf" => {
            let b = v
                .get("value")
                .and_then(Value::as_bool)
                .ok_or_else(|| CliError::Config("allow_rbf setting value must be bool".into()))?;
            Ok(Setting::AllowRbf(b))
        }
        "window" => {
            let chain = match req_str(v, "chain")? {
                "external" => Chain::External,
                "internal" => Chain::Internal,
                other => return Err(CliError::Config(format!("unknown chain '{other}'"))),
            };
            let val = u32::try_from(req_u64(v, "value")?)
                .map_err(|_| CliError::Config("window exceeds u32".into()))?;
            if val > MAX_WINDOW {
                return Err(CliError::Config(format!(
                    "pending window ({val}) exceeds maximum {MAX_WINDOW}"
                )));
            }
            Ok(Setting::Window(chain, val))
        }
        "payee_cap" => Ok(Setting::PayeeCap(
            req_str(v, "payee")?.to_string(),
            opt_u64(v, "value")?,
        )),
        "payee_day_cap" => Ok(Setting::PayeeDayCap(
            req_str(v, "payee")?.to_string(),
            opt_u64(v, "value")?,
        )),
        "payee_month_cap" => Ok(Setting::PayeeMonthCap(
            req_str(v, "payee")?.to_string(),
            opt_u64(v, "value")?,
        )),
        "cooling_off" => {
            let secs = req_u64(v, "value")?;
            if secs < DAY {
                return Err(CliError::Config(format!(
                    "pending cooling_off ({secs}) is shorter than minimum {DAY}"
                )));
            }
            Ok(Setting::CoolingOff(req_str(v, "payee")?.to_string(), secs))
        }
        other => Err(CliError::Config(format!("unknown setting kind '{other}'"))),
    }
}

/// Serialize [`State`] into deterministic JSON.
pub fn encode_state_json(st: &State) -> Value {
    encode_state_json_with_network(st, None)
}

/// Serialize [`State`] with optional bound [`Network`].
pub(crate) fn encode_state_json_with_network(st: &State, network: Option<Network>) -> Value {
    let payees: Vec<Value> = st
        .payees
        .iter()
        .map(|e| {
            let addrs: Vec<Value> = e
                .addresses
                .iter()
                .map(|a| {
                    json!({
                        "script": hex_encode(&a.script),
                        "added_at": a.added_at,
                        "method": match a.method {
                            Method::Scanned => "scanned",
                            Method::TypedAndConfirmed => "typed_and_confirmed",
                        },
                    })
                })
                .collect();
            json!({
                "name": e.name,
                "addresses": addrs,
                "cooling_off": e.cooling_off,
                "cap": e.cap,
                "day_cap": e.day_cap,
                "month_cap": e.month_cap,
            })
        })
        .collect();

    let pending: Vec<Value> = st
        .pending
        .iter()
        .map(|(at, s)| json!({ "effective_at": at, "setting": encode_setting(s) }))
        .collect();

    let approvals: Vec<Value> = st
        .approvals
        .iter()
        .map(|a| {
            let paid: Vec<Value> = a.paid.iter().map(|q| json!([q.payee, hex_encode(&q.script), q.amount])).collect();
            let reserved: Vec<String> = a.reserved.iter().map(|s| hex_encode(s)).collect();
            let inputs: Vec<Value> = a
                .inputs
                .iter()
                .map(|o| json!({ "txid": format_display_txid(&o.txid), "vout": o.vout }))
                .collect();
            let hold = a.hold.as_ref().map(|h| {
                let caps: Vec<Value> = h
                    .caps
                    .iter()
                    .map(|(c, lim)| json!({ "cap": encode_cap_kind(c), "limit": lim }))
                    .collect();
                json!({
                    "txid": format_display_txid(&h.txid),
                    "confirmed_at": h.confirmed_at,
                    "tip_at_confirm": h.tip_at_confirm,
                    "caps": caps,
                })
            });
            let intended = a.intended.as_ref().map(|i| {
                json!({
                    "payee": i.payee,
                    "amount": i.amount,
                    "script": i.script.as_deref().map(hex_encode),
                })
            });
            json!({
                "txid": format_display_txid(&a.txid),
                "confirmed_at": a.confirmed_at,
                "debit": a.debit,
                "paid": paid,
                "reserved": reserved,
                "inputs": inputs,
                "status": match a.status {
                    Status::Held => "held",
                    Status::Released => "released",
                    Status::Voided => "voided",
                    Status::Mined => "mined",
                    Status::OnChain => "on_chain",
                    Status::Cancelled => "cancelled",
                },
                "hold": hold,
                "release_at": a.release_at,
                "intended": intended,
            })
        })
        .collect();

    let spent: Vec<String> = st.spent.iter().map(format_display_txid).collect();
    let given_out: Vec<String> = st.given_out.iter().map(|s| hex_encode(s)).collect();

    let mut doc = json!({
        "schema_version": SCHEMA_VERSION,
        "payees": payees,
        "rules": {
            "fee_rate_cap": st.rules.fee_rate_cap,
            "fee_cap": st.rules.fee_cap,
            "payment_cap": st.rules.payment_cap,
            "day_cap": st.rules.day_cap,
            "month_cap": st.rules.month_cap,
            "allow_rbf": st.rules.allow_rbf,
        },
        "window": {
            "external": st.window.external,
            "internal": st.window.internal,
        },
        "pending": pending,
        "approvals": approvals,
        "spent": spent,
        "given_out": given_out,
    });
    if let (Some(net), Some(obj)) = (network, doc.as_object_mut()) {
        obj.insert("network".into(), Value::String(network_name(net).into()));
    }
    doc
}

fn req_str<'a>(v: &'a Value, k: &str) -> Result<&'a str, CliError> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Config(format!("state field '{k}' must be a string")))
}

fn req_u64(v: &Value, k: &str) -> Result<u64, CliError> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Config(format!("state field '{k}' must be u64")))
}

fn req_bool(v: &Value, k: &str) -> Result<bool, CliError> {
    v.get(k)
        .and_then(Value::as_bool)
        .ok_or_else(|| CliError::Config(format!("state field '{k}' must be bool")))
}

fn opt_u64(v: &Value, k: &str) -> Result<Option<u64>, CliError> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| CliError::Config(format!("state field '{k}' must be u64 or null"))),
    }
}

/// The state file's format. Version 2 stores an approval's life as one
/// status (held, released, voided, mined, on_chain, cancelled); version 1
/// stored held/released with separate `voided` and `mined` flags and is still
/// read.
pub const SCHEMA_VERSION: u64 = 2;

/// Parse [`State`] from JSON produced by [`encode_state_json`].
pub fn decode_state_json(raw: &str) -> Result<State, CliError> {
    decode_state_json_with_network(raw).map(|(st, _)| st)
}

/// Parse [`State`] and its optional bound [`Network`] from JSON.
pub(crate) fn decode_state_json_with_network(
    raw: &str,
) -> Result<(State, Option<Network>), CliError> {
    let root = parse_json_no_dup_keys(raw, "state JSON")?;
    // A file without a schema_version predates it and is version 1.
    let version = match root.get("schema_version") {
        None => 1,
        Some(sv) => match sv.as_u64() {
            Some(v @ (1 | SCHEMA_VERSION)) => v,
            _ => {
                return Err(CliError::Config(format!(
                    "unsupported state schema_version: {sv}"
                )))
            }
        },
    };

    let network = match root.get("network") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| CliError::Config("state 'network' must be a string".into()))?;
            Some(parse_network(s)?)
        }
    };

    let mut payees = Vec::new();
    for e in root
        .get("payees")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::Config("state missing 'payees'".into()))?
    {
        let name = req_str(e, "name")?.to_string();
        if payees.iter().any(|p: &PayeeEntry| p.name == name) {
            return Err(CliError::Config(format!(
                "duplicate payee '{name}' in state JSON"
            )));
        }
        let cooling_off = req_u64(e, "cooling_off")?;
        if cooling_off < DAY {
            return Err(CliError::Config(format!(
                "state payee '{name}' cooling_off ({cooling_off}) is shorter than minimum {DAY}"
            )));
        }
        let mut addresses = Vec::new();
        for a in e
            .get("addresses")
            .and_then(Value::as_array)
            .ok_or_else(|| CliError::Config("payee missing 'addresses'".into()))?
        {
            let method = match req_str(a, "method")? {
                "scanned" => Method::Scanned,
                "typed_and_confirmed" => Method::TypedAndConfirmed,
                other => return Err(CliError::Config(format!("unknown method '{other}'"))),
            };
            addresses.push(PayeeAddress {
                script: hex_decode(req_str(a, "script")?)?,
                added_at: req_u64(a, "added_at")?,
                method,
            });
        }
        for a in &addresses {
            if let Some(other) = payees
                .iter()
                .find(|p: &&PayeeEntry| p.addresses.iter().any(|b| b.script == a.script))
            {
                return Err(CliError::Config(format!(
                    "state payees '{}' and '{name}' share a script",
                    other.name
                )));
            }
        }
        payees.push(PayeeEntry {
            name,
            addresses,
            cooling_off,
            cap: opt_u64(e, "cap")?,
            day_cap: opt_u64(e, "day_cap")?,
            month_cap: opt_u64(e, "month_cap")?,
        });
    }

    let r = root
        .get("rules")
        .ok_or_else(|| CliError::Config("state missing 'rules'".into()))?;
    let rules = Rules {
        fee_rate_cap: req_u64(r, "fee_rate_cap")?,
        fee_cap: req_u64(r, "fee_cap")?,
        payment_cap: req_u64(r, "payment_cap")?,
        day_cap: req_u64(r, "day_cap")?,
        month_cap: req_u64(r, "month_cap")?,
        allow_rbf: req_bool(r, "allow_rbf")?,
    };

    let w = root
        .get("window")
        .ok_or_else(|| CliError::Config("state missing 'window'".into()))?;
    let window = PerChain {
        external: u32::try_from(req_u64(w, "external")?)
            .map_err(|_| CliError::Config("window.external exceeds u32".into()))?,
        internal: u32::try_from(req_u64(w, "internal")?)
            .map_err(|_| CliError::Config("window.internal exceeds u32".into()))?,
    };
    if window.external > MAX_WINDOW || window.internal > MAX_WINDOW {
        return Err(CliError::Config(format!(
            "state window ({}, {}) exceeds maximum {MAX_WINDOW}",
            window.external, window.internal
        )));
    }

    let mut pending = Vec::new();
    for p in root
        .get("pending")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::Config("state missing 'pending'".into()))?
    {
        let at = req_u64(p, "effective_at")?;
        let setting = decode_setting(
            p.get("setting")
                .ok_or_else(|| CliError::Config("pending entry missing 'setting'".into()))?,
        )?;
        pending.push((at, setting));
    }

    let mut approvals = Vec::new();
    for a in root
        .get("approvals")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::Config("state missing 'approvals'".into()))?
    {
        let mut paid = Vec::new();
        for pair in a
            .get("paid")
            .and_then(Value::as_array)
            .ok_or_else(|| CliError::Config("approval missing 'paid'".into()))?
        {
            paid.push(crate::context::parse_paid(pair)?);
        }

        let mut reserved = Vec::new();
        for s in a
            .get("reserved")
            .and_then(Value::as_array)
            .ok_or_else(|| CliError::Config("approval missing 'reserved'".into()))?
        {
            let h = s
                .as_str()
                .ok_or_else(|| CliError::Config("reserved script must be hex".into()))?;
            reserved.push(hex_decode(h)?);
        }

        let mut inputs = Vec::new();
        for i in a
            .get("inputs")
            .and_then(Value::as_array)
            .ok_or_else(|| CliError::Config("approval missing 'inputs'".into()))?
        {
            let txid = parse_display_txid(req_str(i, "txid")?)?;
            let vout = u32::try_from(req_u64(i, "vout")?)
                .map_err(|_| CliError::Config("vout exceeds u32".into()))?;
            inputs.push(OutPoint { txid, vout });
        }

        let status = if version == 1 {
            // Version 1: held/released with voided and mined flags beside it.
            // Only a released record could carry one, and never both.
            let base = match req_str(a, "status")? {
                "held" => Status::Held,
                "released" => Status::Released,
                other => return Err(CliError::Config(format!("unknown status '{other}'"))),
            };
            match (base, req_bool(a, "voided")?, req_bool(a, "mined")?) {
                (s, false, false) => s,
                (Status::Released, true, false) => Status::Voided,
                (Status::Released, false, true) => Status::Mined,
                (s, v, m) => {
                    return Err(CliError::Config(format!(
                        "approval status {s:?} with voided={v} mined={m} is not a valid record"
                    )))
                }
            }
        } else {
            if a.get("voided").is_some() || a.get("mined").is_some() {
                return Err(CliError::Config(
                    "schema_version 2 approvals have no voided or mined flags".into(),
                ));
            }
            match req_str(a, "status")? {
                "held" => Status::Held,
                "released" => Status::Released,
                "voided" => Status::Voided,
                "mined" => Status::Mined,
                "on_chain" => Status::OnChain,
                "cancelled" => Status::Cancelled,
                other => return Err(CliError::Config(format!("unknown status '{other}'"))),
            }
        };

        let hold = match a.get("hold") {
            None | Some(Value::Null) => None,
            Some(hv) => {
                let mut caps = Vec::new();
                for c in hv
                    .get("caps")
                    .and_then(Value::as_array)
                    .ok_or_else(|| CliError::Config("hold missing 'caps'".into()))?
                {
                    let ck = decode_cap_kind(
                        c.get("cap")
                            .ok_or_else(|| CliError::Config("hold cap missing 'cap'".into()))?,
                    )?;
                    caps.push((ck, req_u64(c, "limit")?));
                }
                Some(HoldRecord {
                    txid: parse_display_txid(req_str(hv, "txid")?)?,
                    confirmed_at: req_u64(hv, "confirmed_at")?,
                    tip_at_confirm: req_u64(hv, "tip_at_confirm")?,
                    caps,
                })
            }
        };

        let intended = match a.get("intended") {
            None | Some(Value::Null) => None,
            Some(iv) => {
                let script = match iv.get("script") {
                    None | Some(Value::Null) => None,
                    Some(sv) => {
                        let sh = sv.as_str().ok_or_else(|| {
                            CliError::Config("intended.script must be hex".into())
                        })?;
                        Some(hex_decode(sh)?)
                    }
                };
                Some(Intended {
                    payee: req_str(iv, "payee")?.to_string(),
                    amount: req_u64(iv, "amount")?,
                    script,
                })
            }
        };

        approvals.push(ApprovalRecord {
            txid: parse_display_txid(req_str(a, "txid")?)?,
            confirmed_at: req_u64(a, "confirmed_at")?,
            debit: req_u64(a, "debit")?,
            paid,
            reserved,
            inputs,
            status,
            hold,
            release_at: req_u64(a, "release_at")?,
            intended,
        });
    }

    let mut spent: Vec<Txid> = Vec::new();
    for s in root
        .get("spent")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::Config("state missing 'spent'".into()))?
    {
        let h = s
            .as_str()
            .ok_or_else(|| CliError::Config("spent txid must be hex".into()))?;
        spent.push(parse_display_txid(h)?);
    }
    // The state keeps one record per txid, and a tombstoned txid has no
    // record (the table removes it); a file breaking either is refused.
    let spent_set: std::collections::BTreeSet<&Txid> = spent.iter().collect();
    let mut seen = std::collections::BTreeSet::new();
    for a in &approvals {
        if !seen.insert(a.txid) {
            return Err(CliError::Config(format!(
                "two approvals for txid {}",
                format_display_txid(&a.txid)
            )));
        }
        if spent_set.contains(&a.txid) {
            return Err(CliError::Config(format!(
                "txid {} is both an approval and spent",
                format_display_txid(&a.txid)
            )));
        }
    }

    // Absent from files written before §4.4: nothing was given out.
    let mut given_out = Vec::new();
    if let Some(v) = root.get("given_out") {
        for s in v
            .as_array()
            .ok_or_else(|| CliError::Config("state 'given_out' must be an array".into()))?
        {
            let h = s
                .as_str()
                .ok_or_else(|| CliError::Config("given_out script must be hex".into()))?;
            given_out.push(hex_decode(h)?);
        }
    }

    Ok((
        State {
            payees,
            rules,
            window,
            pending,
            approvals,
            spent,
            given_out,
        },
        network,
    ))
}

/// §4.2: a payee script must never be one of the owner's own scripts. The
/// context's payees are checked when parsed; a loaded state replaces them, so
/// its payees are checked here against the account the rules will use.
pub(crate) fn check_payees_against_account(
    st: &State,
    account: &aegis_check::rules::Account,
) -> Result<(), CliError> {
    match st.own_payee(account) {
        Some(name) => Err(CliError::Config(format!(
            "state payee '{name}' contains a script derived from the owner's own account (§4.2)"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_check::rules::Paid;

    fn seeded() -> State {
        let doc: Value =
            serde_json::from_str(include_str!("../tests/data/p01_fixtures.json")).expect("fixture");
        let loaded =
            crate::context::parse_context_json(&doc["context"].to_string()).expect("context");
        seed_state_from_context(&loaded.ctx)
    }

    fn record(id: u8, status: Status) -> ApprovalRecord {
        ApprovalRecord {
            txid: [id; 32],
            confirmed_at: 1_800_000_000,
            debit: 51_000,
            paid: vec![Paid {
                payee: "alice".into(),
                script: vec![0x51],
                amount: 50_000,
            }],
            reserved: Vec::new(),
            inputs: Vec::new(),
            status,
            hold: None,
            release_at: 1_800_000_000,
            intended: None,
        }
    }

    #[test]
    fn every_approval_status_survives_a_round_trip() {
        let mut st = seeded();
        st.approvals = [
            Status::Held,
            Status::Released,
            Status::Voided,
            Status::Mined,
            Status::OnChain,
            Status::Cancelled,
        ]
        .into_iter()
        .zip(1u8..)
        .map(|(s, id)| record(id, s))
        .collect();
        let raw = encode_state_json(&st).to_string();
        assert_eq!(decode_state_json(&raw).expect("decode"), st);
        // Receive addresses given out are kept; older files have none.
        let mut given = st.clone();
        given.given_out = vec![vec![0, 20, 1], vec![0, 20, 0]];
        let mut v = encode_state_json(&given);
        assert_eq!(decode_state_json(&v.to_string()).expect("decode"), given);
        v["given_out"] = json!("0014");
        assert!(decode_state_json(&v.to_string()).is_err());
        v.as_object_mut().expect("object").remove("given_out");
        assert_eq!(decode_state_json(&v.to_string()).expect("decode"), st);
        // Two records for one txid, or a record for a spent txid, are refused.
        let mut spent = st.clone();
        spent.spent.push([2; 32]);
        assert!(decode_state_json(&encode_state_json(&spent).to_string()).is_err());
        st.approvals.push(record(1, Status::Released));
        assert!(decode_state_json(&encode_state_json(&st).to_string()).is_err());
    }

    /// Files from before scripts were kept hold `[name, sats]`.
    #[test]
    fn an_approval_stored_without_scripts_still_reads() {
        let mut st = seeded();
        st.approvals = vec![record(1, Status::Released)];
        let mut v = encode_state_json(&st);
        assert_eq!(v["approvals"][0]["paid"], json!([["alice", "51", 50_000]]));
        v["approvals"][0]["paid"] = json!([["alice", 50_000]]);
        st.approvals[0].paid[0].script = Vec::new();
        let back = decode_state_json(&v.to_string()).expect("decode");
        assert_eq!(back, st);
        assert_eq!(decode_state_json(&encode_state_json(&back).to_string()).expect("decode"), st);
        for bad in [json!([["alice"]]), json!([["alice", "5", 1]]), json!([["alice", 1, 1]])] {
            v["approvals"][0]["paid"] = bad;
            assert!(decode_state_json(&v.to_string()).is_err());
        }
    }

    #[test]
    fn version_1_flags_become_statuses() {
        let mut st = seeded();
        st.approvals = vec![record(1, Status::Released), record(2, Status::Released)];
        let mut v = encode_state_json(&st);
        assert_eq!(v["schema_version"], json!(SCHEMA_VERSION));
        v["schema_version"] = json!(1);
        for (a, (voided, mined)) in v["approvals"]
            .as_array_mut()
            .expect("approvals")
            .iter_mut()
            .zip([(true, false), (false, true)])
        {
            a["voided"] = json!(voided);
            a["mined"] = json!(mined);
        }
        let back = decode_state_json(&v.to_string()).expect("decode");
        assert_eq!(back.approvals[0].status, Status::Voided);
        assert_eq!(back.approvals[1].status, Status::Mined);
        // A file from before schema_version existed reads as version 1.
        let mut unversioned = v.clone();
        unversioned
            .as_object_mut()
            .expect("object")
            .remove("schema_version");
        assert_eq!(
            decode_state_json(&unversioned.to_string()).expect("decode"),
            back
        );
        // Combinations no version 1 file could hold, a version 2 status in a
        // version 1 file, and flags in a version 2 file are refused.
        for (version, status, voided, mined) in [
            (1, "released", true, true),
            (1, "held", true, false),
            (1, "held", false, true),
            (1, "voided", false, false),
            (2, "released", true, false),
            (2, "voided", false, false),
        ] {
            let mut bad = v.clone();
            bad["schema_version"] = json!(version);
            let a = &mut bad["approvals"][0];
            a["status"] = json!(status);
            a["voided"] = json!(voided);
            a["mined"] = json!(mined);
            assert!(
                decode_state_json(&bad.to_string()).is_err(),
                "v{version} {status} voided={voided} mined={mined}"
            );
        }
        let mut unknown = encode_state_json(&st);
        unknown["schema_version"] = json!(3);
        assert!(decode_state_json(&unknown.to_string()).is_err());
    }
}

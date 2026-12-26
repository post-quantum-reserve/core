//! JSON context loader and CLI flag overrides for `aegis-cli`.

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{
    Account, Approval, CapKind, Chain, ChainState, Context, DerivedKey, HoldRecord, Intended,
    KeyOrigin, OutPoint, Paid, Payee, PerChain, Rules, ScriptKind, TxOut,
};
use aegis_check::state::{PayeeEntry, MAX_WINDOW};
use aegis_check::tx::{self, Tx};
use aegis_qr::account::{
    AccountProgress, AccountScanner, AccountScript, CoinNetwork, EnrolledAccount,
    EnrolledDescriptor,
};
use aegis_qr::bip21::{is_bip21, parse_bip21, MAX_MONEY_SATS};
use aegis_qr::descriptor::{consistent, supported};
use serde_json::Value;

use crate::codec::{
    decode_address, format_display_txid, hex_decode, network_name, parse_bip32_path,
    parse_chain_network, parse_descriptor, parse_display_txid, parse_internal_txid,
    parse_json_no_dup_keys, parse_network, xpub_matches_network,
};
use crate::error::CliError;

/// A parsed BIP 21 payment request (`bitcoin:<address>?amount=<btc>...`, §5.2)
/// whose address has been decoded and network-checked into a locking script,
/// ready to resolve against the active payee book (`context.json` in stateless
/// runs, or durable `state.json` in `--state` runs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip21Intended {
    pub address: String,
    pub script: Vec<u8>,
    pub amount: u64,
}

impl Bip21Intended {
    fn unenrolled_payee_name<'a, I>(&self, names: I) -> String
    where
        I: IntoIterator<Item = &'a str>,
    {
        let existing: Vec<&str> = names.into_iter().collect();
        let mut candidate = format!("unenrolled:{}", self.address);
        while existing.contains(&candidate.as_str()) {
            candidate.push('_');
        }
        candidate
    }

    /// Resolve against a `Context` payee list (`rules::Payee`). When no
    /// enrolled payee owns `self.script`, returns a non-colliding unenrolled
    /// payee name so `aegis_check::rules::check` deterministically `REJECT`s
    /// the payment (§5.2).
    pub fn resolve_in_payees(&self, payees: &[Payee]) -> Intended {
        let payee = match payees.iter().find(|p| p.scripts.contains(&self.script)) {
            Some(p) => p.name.clone(),
            None => self.unenrolled_payee_name(payees.iter().map(|p| p.name.as_str())),
        };
        Intended {
            payee,
            amount: self.amount,
            script: Some(self.script.clone()),
        }
    }

    /// Resolve against durable `State` payee entries (`state::PayeeEntry`).
    pub fn resolve_in_state(&self, payees: &[PayeeEntry]) -> Intended {
        let payee = match payees
            .iter()
            .find(|p| p.addresses.iter().any(|a| a.script == self.script))
        {
            Some(p) => p.name.clone(),
            None => self.unenrolled_payee_name(payees.iter().map(|p| p.name.as_str())),
        };
        Intended {
            payee,
            amount: self.amount,
            script: Some(self.script.clone()),
        }
    }
}

/// Owner verification context loaded from JSON, paired with the bound network
/// and any full previous transactions held by the chain source for Relay
/// rebuilds (§3.1, §5.5).
#[derive(Clone, Debug)]
pub struct LoadedContext {
    pub network: Network,
    /// Bound `aegis-chain` header network (`Mainnet`, `Testnet4`, `Signet`, or
    /// `Regtest`); `None` when `context.json` specified legacy `"testnet3"`.
    pub chain_network: Option<aegis_chain::Network>,
    pub ctx: Context,
    pub prev_txs: Vec<Tx>,
    /// The enrolled account (`descriptor`, `xpub`, or `ur` mode), so a stateful
    /// command can derive the owner's keys for the state's own window (§5.3).
    /// `None` in `keys` mode, where the listed keys are all there is.
    pub enrollment: Option<Enrollment>,
    /// When the intended payment came from a BIP 21 request (§5.2), preserved
    /// so `--state` commands resolve enrollment against `state.json`'s payee
    /// book rather than `context.json`'s `payees`.
    pub bip21_intended: Option<Bip21Intended>,
}

fn req_field<'a>(obj: &'a Value, key: &str) -> Result<&'a Value, CliError> {
    obj.get(key)
        .ok_or_else(|| CliError::Config(format!("missing required field '{key}'")))
}

fn req_u64(obj: &Value, key: &str) -> Result<u64, CliError> {
    req_field(obj, key)?.as_u64().ok_or_else(|| {
        CliError::Config(format!("field '{key}' must be an unsigned 64-bit integer"))
    })
}

fn req_u32(obj: &Value, key: &str) -> Result<u32, CliError> {
    let n = req_u64(obj, key)?;
    u32::try_from(n).map_err(|_| CliError::Config(format!("field '{key}' ({n}) exceeds u32::MAX")))
}

fn req_str<'a>(obj: &'a Value, key: &str) -> Result<&'a str, CliError> {
    req_field(obj, key)?
        .as_str()
        .ok_or_else(|| CliError::Config(format!("field '{key}' must be a string")))
}

fn req_bool(obj: &Value, key: &str) -> Result<bool, CliError> {
    req_field(obj, key)?
        .as_bool()
        .ok_or_else(|| CliError::Config(format!("field '{key}' must be a boolean")))
}

fn opt_u64(obj: &Value, key: &str) -> Result<Option<u64>, CliError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| CliError::Config(format!("field '{key}' must be u64 or null"))),
    }
}

fn opt_u32(obj: &Value, key: &str) -> Result<Option<u32>, CliError> {
    match opt_u64(obj, key)? {
        None => Ok(None),
        Some(n) => u32::try_from(n)
            .map(Some)
            .map_err(|_| CliError::Config(format!("field '{key}' ({n}) exceeds u32::MAX"))),
    }
}

fn parse_txid_obj(obj: &Value) -> Result<[u8; 32], CliError> {
    let display = match obj.get("txid") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| CliError::Config("'txid' must be a hex string".into()))?;
            Some(parse_display_txid(s)?)
        }
    };
    let internal = match obj.get("txid_internal") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| CliError::Config("'txid_internal' must be a hex string".into()))?;
            Some(parse_internal_txid(s)?)
        }
    };
    match (display, internal) {
        (Some(d), Some(i)) => {
            if d != i {
                return Err(CliError::Config(
                    "conflicting 'txid' and 'txid_internal' values".into(),
                ));
            }
            Ok(d)
        }
        (Some(d), None) => Ok(d),
        (None, Some(i)) => Ok(i),
        (None, None) => Err(CliError::Config(
            "expected 'txid' (display hex) or 'txid_internal'".into(),
        )),
    }
}

/// `nested` (if present and not null) or the object itself, refusing an
/// object that gives both the nested form and any of the `flat` fields, so
/// two disagreeing copies can never both be accepted.
fn nested_or_flat<'a>(obj: &'a Value, nested: &str, flat: &[&str]) -> Result<&'a Value, CliError> {
    match obj.get(nested) {
        None | Some(Value::Null) => Ok(obj),
        Some(inner) => {
            if let Some(f) = flat
                .iter()
                .find(|f| obj.get(**f).is_some_and(|v| !v.is_null()))
            {
                return Err(CliError::Config(format!(
                    "'{nested}' and flat '{f}' given together"
                )));
            }
            if !inner.is_object() {
                return Err(CliError::Config(format!("'{nested}' must be an object")));
            }
            Ok(inner)
        }
    }
}

/// A non-null optional field that must be a JSON object.
fn opt_object<'a>(obj: &'a Value, key: &str) -> Result<Option<&'a Value>, CliError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) if v.is_object() => Ok(Some(v)),
        Some(_) => Err(CliError::Config(format!(
            "'{key}' must be an object or null"
        ))),
    }
}

fn parse_outpoint(obj: &Value) -> Result<OutPoint, CliError> {
    let target = nested_or_flat(obj, "outpoint", &["txid", "txid_internal", "vout"])?;
    Ok(OutPoint {
        txid: parse_txid_obj(target)?,
        vout: req_u32(target, "vout")?,
    })
}

fn parse_script_or_address(network: Network, obj: &Value) -> Result<Vec<u8>, CliError> {
    let from_script = match obj.get("script") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| CliError::Config("'script' must be a hex string".into()))?;
            Some(hex_decode(s)?)
        }
    };
    let from_addr = match obj.get("address") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let addr = v
                .as_str()
                .ok_or_else(|| CliError::Config("'address' must be a string".into()))?;
            Some(decode_address(network, addr)?)
        }
    };
    match (from_script, from_addr) {
        (Some(s), Some(a)) => {
            if s != a {
                return Err(CliError::Config(
                    "conflicting 'script' and 'address' fields".into(),
                ));
            }
            Ok(s)
        }
        (Some(s), None) | (None, Some(s)) => Ok(s),
        (None, None) => Err(CliError::Config(
            "expected 'script' (hex) or 'address'".into(),
        )),
    }
}

fn parse_txout(network: Network, obj: &Value) -> Result<TxOut, CliError> {
    Ok(TxOut {
        value: req_u64(obj, "value")?,
        script: parse_script_or_address(network, obj)?,
    })
}

fn parse_script_kind(s: &str) -> Result<ScriptKind, CliError> {
    match s {
        "p2wpkh" => Ok(ScriptKind::P2wpkh),
        "p2tr" => Ok(ScriptKind::P2tr),
        "p2wsh" => Ok(ScriptKind::P2wsh),
        "p2pkh" => Ok(ScriptKind::P2pkh),
        "p2sh" => Ok(ScriptKind::P2sh),
        "op_return" => Ok(ScriptKind::OpReturn),
        "other" => Ok(ScriptKind::Other),
        other => Err(CliError::Config(format!("unknown script kind '{other}'"))),
    }
}

fn parse_fingerprint(s: &str) -> Result<[u8; 4], CliError> {
    let raw = hex_decode(s)?;
    if raw.len() != 4 {
        return Err(CliError::Config(
            "master fingerprint must be 4 bytes (8 hex chars)".into(),
        ));
    }
    let mut fp = [0u8; 4];
    fp.copy_from_slice(&raw);
    Ok(fp)
}

fn parse_path_value(v: &Value) -> Result<Vec<u32>, CliError> {
    if let Some(s) = v.as_str() {
        parse_bip32_path(s)
    } else if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let n = item
                .as_u64()
                .ok_or_else(|| CliError::Config("BIP32 path elements must be integers".into()))?;
            let step = u32::try_from(n)
                .map_err(|_| CliError::Config(format!("BIP32 path index {n} exceeds u32::MAX")))?;
            out.push(step);
        }
        Ok(out)
    } else {
        Err(CliError::Config(
            "path must be a BIP32 string or an array of u32 integers".into(),
        ))
    }
}

fn parse_ur_script(s: &str) -> Result<AccountScript, CliError> {
    match s {
        "p2wpkh" | "wpkh" => Ok(AccountScript::P2wpkh),
        "p2tr" | "tr" => Ok(AccountScript::P2tr),
        "p2sh-p2wpkh" | "sh-wpkh" => Ok(AccountScript::P2shP2wpkh),
        "p2pkh" | "pkh" => Ok(AccountScript::P2pkh),
        other => Err(CliError::Config(format!(
            "unknown account 'ur_script' '{other}' (expected 'p2wpkh' or 'p2tr')"
        ))),
    }
}

fn parse_account_ur_frames(ur_val: &Value) -> Result<EnrolledAccount, CliError> {
    let frames: Vec<&str> = if let Some(s) = ur_val.as_str() {
        s.lines().map(str::trim).filter(|l| !l.is_empty()).collect()
    } else if let Some(arr) = ur_val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or_else(|| {
                CliError::Config(format!("account 'ur' frame {} must be a string", idx + 1))
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
                return Err(CliError::Config(format!(
                    "account 'ur' array element {} must be a single non-empty UR frame",
                    idx + 1
                )));
            }
            out.push(trimmed);
        }
        out
    } else {
        return Err(CliError::Config(
            "account 'ur' must be a UR string or an array of UR frame strings".into(),
        ));
    };

    if frames.is_empty() {
        return Err(CliError::Config(
            "account 'ur' contains no UR frames".into(),
        ));
    }

    let mut scanner = AccountScanner::new();
    for (idx, frame) in frames.iter().enumerate() {
        match scanner.receive(frame) {
            Ok(AccountProgress::Complete(enrolled)) => {
                if idx + 1 < frames.len() {
                    return Err(CliError::Config(format!(
                        "unexpected trailing UR frame {} after completed account enrollment",
                        idx + 2
                    )));
                }
                return Ok(enrolled);
            }
            Ok(AccountProgress::Incomplete { .. }) => {}
            Err(err) => {
                return Err(CliError::Config(format!(
                    "invalid account enrollment UR on frame {}: {err:?}",
                    idx + 1
                )));
            }
        }
    }
    Err(CliError::Config(
        "incomplete multipart account enrollment UR".into(),
    ))
}

fn parse_account(network: Network, obj: &Value) -> Result<(Account, Option<Enrollment>), CliError> {
    if !obj.is_object() {
        return Err(CliError::Config("'account' must be an object".into()));
    }
    let highest_used = match opt_object(obj, "highest_used")? {
        Some(hu) => PerChain {
            external: opt_u32(hu, "external")?,
            internal: opt_u32(hu, "internal")?,
        },
        _ => PerChain {
            external: None,
            internal: None,
        },
    };
    let window = match opt_object(obj, "window")? {
        Some(w) => PerChain {
            external: opt_u32(w, "external")?.unwrap_or(20),
            internal: opt_u32(w, "internal")?.unwrap_or(20),
        },
        _ => PerChain {
            external: 20,
            internal: 20,
        },
    };
    if window.external > MAX_WINDOW || window.internal > MAX_WINDOW {
        return Err(CliError::Config(format!(
            "account window ({}, {}) exceeds maximum {MAX_WINDOW}",
            window.external, window.internal
        )));
    }

    let has_desc = obj.get("descriptor").is_some_and(|v| !v.is_null());
    let has_xpub = obj.get("xpub").is_some_and(|v| !v.is_null());
    let has_ur = obj.get("ur").is_some_and(|v| !v.is_null());
    let has_keys = obj.get("keys").is_some_and(|v| !v.is_null());
    let modes = (has_desc as u8) + (has_xpub as u8) + (has_ur as u8) + (has_keys as u8);
    if modes > 1 {
        return Err(CliError::Config(
            "account must specify only one of 'descriptor', 'xpub', 'ur', or 'keys'".into(),
        ));
    }
    if !has_ur && obj.get("ur_script").is_some_and(|v| !v.is_null()) {
        return Err(CliError::Config(
            "'ur_script' is only valid when account specifies 'ur'".into(),
        ));
    }

    if has_desc {
        let desc = req_str(obj, "descriptor")?;
        let enrollment = parse_descriptor(desc, network)?;
        let account = enrollment.account(highest_used, window);
        return Ok((account, Some(enrollment)));
    }

    if has_ur {
        for forbidden in ["kind", "fingerprint", "account_path"] {
            if obj.get(forbidden).is_some_and(|v| !v.is_null()) {
                return Err(CliError::Config(format!(
                    "account 'ur' must not be combined with '{forbidden}'"
                )));
            }
        }
        let want_script = match obj.get("ur_script") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    CliError::Config("account 'ur_script' must be a string or null".into())
                })?;
                Some(parse_ur_script(s)?)
            }
        };
        let enrolled = parse_account_ur_frames(req_field(obj, "ur")?)?;
        let chosen: &EnrolledDescriptor = match want_script {
            Some(want) => {
                let matches: Vec<&EnrolledDescriptor> = enrolled
                    .descriptors
                    .iter()
                    .filter(|d| d.script == want)
                    .collect();
                match matches.as_slice() {
                    [single] => single,
                    [] => {
                        return Err(CliError::Config(format!(
                            "account UR contains no {want:?} descriptor"
                        )));
                    }
                    _ => {
                        return Err(CliError::Config(format!(
                            "account UR contains multiple {want:?} descriptors; export a single account descriptor"
                        )));
                    }
                }
            }
            None => match enrolled.descriptors.as_slice() {
                [single] => single,
                [] => {
                    return Err(CliError::Config(
                        "account UR contains no descriptors".into(),
                    ));
                }
                _ => {
                    return Err(CliError::Config(
                        "account UR contains multiple descriptors; set 'ur_script' ('p2wpkh' or 'p2tr') to select one".into(),
                    ));
                }
            },
        };
        let want_coin_net = match network {
            Network::Mainnet => CoinNetwork::Mainnet,
            Network::Testnet | Network::Signet | Network::Regtest => CoinNetwork::Testnet,
        };
        if chosen.network != want_coin_net {
            return Err(CliError::Config(format!(
                "account UR coin network ({:?}) does not match context network '{}'",
                chosen.network,
                network_name(network)
            )));
        }
        let enrollment = parse_descriptor(&chosen.to_descriptor_string(), network)?;
        let account = enrollment.account(highest_used, window);
        return Ok((account, Some(enrollment)));
    }

    if has_xpub {
        let xpub_str = req_str(obj, "xpub")?;
        let kind = parse_script_kind(req_str(obj, "kind")?)?;
        let fingerprint = parse_fingerprint(req_str(obj, "fingerprint")?)?;
        let account_path = parse_path_value(req_field(obj, "account_path")?)?;
        let xpub = Xpub::parse(xpub_str)
            .map_err(|e| CliError::Config(format!("invalid account xpub: {e:?}")))?;
        if !xpub_matches_network(&xpub, network) {
            return Err(CliError::Config(format!(
                "account xpub version does not match network '{}'",
                network_name(network)
            )));
        }
        let enrollment = Enrollment {
            kind,
            xpub,
            fingerprint,
            account_path,
        };
        if matches!(kind, ScriptKind::P2wpkh | ScriptKind::P2tr) {
            // The same limits as for a description (§4.1).
            consistent(&enrollment)
                .and_then(|()| supported(&enrollment, network))
                .map_err(|e| CliError::Config(format!("account: {e}")))?;
            enrollment
                .derive(Chain::External, 0)
                .map_err(|e| CliError::Config(format!("account xpub/path mismatch: {e:?}")))?;
        }
        let account = enrollment.account(highest_used, window);
        return Ok((account, Some(enrollment)));
    }

    if has_keys {
        let keys_arr = obj
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| CliError::Config("account 'keys' must be an array".into()))?;
        let kind = parse_script_kind(req_str(obj, "kind")?)?;
        let fingerprint = parse_fingerprint(req_str(obj, "fingerprint")?)?;
        let mut keys = Vec::with_capacity(keys_arr.len());
        for k in keys_arr {
            let chain = match req_str(k, "chain")? {
                "external" => Chain::External,
                "internal" => Chain::Internal,
                other => {
                    return Err(CliError::Config(format!(
                        "unknown derivation chain '{other}'"
                    )));
                }
            };
            let index = req_u32(k, "index")?;
            let script = hex_decode(req_str(k, "script")?)?;
            let orig = req_field(k, "origin")?;
            let origin = KeyOrigin {
                key: hex_decode(req_str(orig, "key")?)?,
                fingerprint: parse_fingerprint(req_str(orig, "fingerprint")?)?,
                path: parse_path_value(req_field(orig, "path")?)?,
            };
            keys.push(DerivedKey {
                chain,
                index,
                script,
                origin,
            });
        }
        return Ok((
            Account {
                kind,
                fingerprint,
                keys,
                highest_used,
                window,
            },
            None,
        ));
    }

    Err(CliError::Config(
        "account must specify 'descriptor', 'xpub', 'ur', or 'keys'".into(),
    ))
}

fn parse_payees(network: Network, account: &Account, val: &Value) -> Result<Vec<Payee>, CliError> {
    let arr = val
        .as_array()
        .ok_or_else(|| CliError::Config("'payees' must be an array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = req_str(item, "name")?.to_string();
        if out.iter().any(|p: &Payee| p.name == name) {
            return Err(CliError::Config(format!("duplicate payee name '{name}'")));
        }
        let mut scripts = Vec::new();
        if let Some(addrs) = item.get("addresses") {
            if !addrs.is_null() {
                let list = addrs
                    .as_array()
                    .ok_or_else(|| CliError::Config("payee 'addresses' must be an array".into()))?;
                for a in list {
                    let s = a.as_str().ok_or_else(|| {
                        CliError::Config("payee address entry must be a string".into())
                    })?;
                    scripts.push(decode_address(network, s)?);
                }
            }
        }
        if let Some(scrs) = item.get("scripts") {
            if !scrs.is_null() {
                let list = scrs
                    .as_array()
                    .ok_or_else(|| CliError::Config("payee 'scripts' must be an array".into()))?;
                for s in list {
                    let h = s.as_str().ok_or_else(|| {
                        CliError::Config("payee script entry must be a hex string".into())
                    })?;
                    scripts.push(hex_decode(h)?);
                }
            }
        }
        for script in &scripts {
            if account.keys.iter().any(|k| &k.script == script) {
                return Err(CliError::Config(format!(
                    "payee '{name}' contains a script derived from the owner's own account (§4.2)"
                )));
            }
            if let Some(other) = out.iter().find(|p: &&Payee| p.scripts.contains(script)) {
                return Err(CliError::Config(format!(
                    "payees '{}' and '{name}' share a script",
                    other.name
                )));
            }
        }
        let enrolled_at = req_u64(item, "enrolled_at")?;
        let cooling_off = opt_u64(item, "cooling_off")?.unwrap_or(86_400);
        out.push(Payee {
            name,
            scripts,
            enrolled_at,
            cooling_off,
            cap: opt_u64(item, "cap")?,
            day_cap: opt_u64(item, "day_cap")?,
            month_cap: opt_u64(item, "month_cap")?,
        });
    }
    Ok(out)
}

fn parse_rules(val: &Value) -> Result<Rules, CliError> {
    Ok(Rules {
        fee_rate_cap: req_u64(val, "fee_rate_cap")?,
        fee_cap: req_u64(val, "fee_cap")?,
        payment_cap: req_u64(val, "payment_cap")?,
        day_cap: req_u64(val, "day_cap")?,
        month_cap: req_u64(val, "month_cap")?,
        allow_rbf: req_bool(val, "allow_rbf")?,
    })
}

/// What an approval paid to a payee: `[name, script, sats]`, or an object with
/// `payee`, `script` and `amount`. Without a script, as in files written before
/// scripts were kept, the payment counts by the payee's name alone.
pub(crate) fn parse_paid(entry: &Value) -> Result<Paid, CliError> {
    let bad = |what: &str| CliError::Config(format!("approval 'paid' {what}"));
    let (payee, script, amount) = match entry.as_array().map(Vec::as_slice) {
        Some([n, a]) => (n, None, a),
        Some([n, s, a]) => (n, Some(s), a),
        Some(_) => return Err(bad("entry must be [name, script, sats]")),
        None => (&entry["payee"], entry.get("script"), &entry["amount"]),
    };
    Ok(Paid {
        payee: payee
            .as_str()
            .ok_or_else(|| bad("payee name must be a string"))?
            .to_string(),
        script: match script {
            None => Vec::new(),
            Some(s) => hex_decode(s.as_str().ok_or_else(|| bad("script must be hex"))?)?,
        },
        amount: amount
            .as_u64()
            .ok_or_else(|| bad("amount must be u64"))?,
    })
}

fn parse_history(val: Option<&Value>) -> Result<Vec<Approval>, CliError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| CliError::Config("'history' must be an array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for h in arr {
        let txid = parse_txid_obj(h)?;
        let time = req_u64(h, "time")?;
        let debit = req_u64(h, "debit")?;
        let voided = match h.get("voided") {
            None | Some(Value::Null) => false,
            Some(b) => b
                .as_bool()
                .ok_or_else(|| CliError::Config("approval 'voided' must be bool".into()))?,
        };
        let mut paid = Vec::new();
        if let Some(p_val) = h.get("paid") {
            if !p_val.is_null() {
                let p_arr = p_val
                    .as_array()
                    .ok_or_else(|| CliError::Config("approval 'paid' must be an array".into()))?;
                for entry in p_arr {
                    paid.push(parse_paid(entry)?);
                }
            }
        }
        out.push(Approval {
            txid,
            time,
            debit,
            voided,
            paid,
        });
    }
    Ok(out)
}

fn parse_chain(network: Network, val: &Value) -> Result<(ChainState, Vec<Tx>), CliError> {
    let tip = req_u64(val, "tip")?;
    let synced_at = req_u64(val, "synced_at")?;
    let mtp = req_u64(val, "mtp")?;

    let mut prev_txs = Vec::new();
    if let Some(pt_val) = val.get("prev_txs") {
        if !pt_val.is_null() {
            let arr = pt_val
                .as_array()
                .ok_or_else(|| CliError::Config("'chain.prev_txs' must be an array".into()))?;
            for item in arr {
                let hex_str = item.as_str().ok_or_else(|| {
                    CliError::Config("'chain.prev_txs' entries must be hex strings".into())
                })?;
                let raw = hex_decode(hex_str)?;
                let parsed = tx::parse_tx(&raw, true).map_err(|e| {
                    CliError::Config(format!(
                        "invalid raw transaction in 'chain.prev_txs': {e:?}"
                    ))
                })?;
                prev_txs.push(parsed);
            }
        }
    }

    let mut utxos = Vec::new();
    if let Some(u_val) = val.get("utxos") {
        if !u_val.is_null() {
            let arr = u_val
                .as_array()
                .ok_or_else(|| CliError::Config("'chain.utxos' must be an array".into()))?;
            for item in arr {
                let op = parse_outpoint(item)?;
                let txo_val = req_field(item, "txout")?;
                let txo = parse_txout(network, txo_val)?;
                if let Some((_, existing)) = utxos.iter().find(|(o, _)| *o == op) {
                    if existing != &txo {
                        return Err(CliError::Config(format!(
                            "conflicting duplicate outpoint {}:{} in 'chain.utxos'",
                            format_display_txid(&op.txid),
                            op.vout
                        )));
                    }
                    continue;
                }
                utxos.push((op, txo));
            }
        }
    }

    for ptx in &prev_txs {
        let ptxid = ptx.txid();
        for (op, txo) in &utxos {
            if op.txid == ptxid {
                let Some(actual) = ptx.outputs.get(op.vout as usize) else {
                    return Err(CliError::Config(format!(
                        "chain.utxos outpoint {}:{} exceeds output count ({}) of matching chain.prev_txs transaction",
                        format_display_txid(&op.txid),
                        op.vout,
                        ptx.outputs.len()
                    )));
                };
                if actual != txo {
                    return Err(CliError::Config(format!(
                        "chain.utxos entry {}:{} disagrees with matching transaction in chain.prev_txs",
                        format_display_txid(&op.txid),
                        op.vout
                    )));
                }
            }
        }
        for (idx, out) in ptx.outputs.iter().enumerate() {
            let Ok(vout) = u32::try_from(idx) else {
                continue;
            };
            let op = OutPoint { txid: ptxid, vout };
            if !utxos.iter().any(|(existing, _)| *existing == op) {
                utxos.push((op, out.clone()));
            }
        }
    }

    let mut used = Vec::new();
    if let Some(u_val) = val.get("used") {
        if !u_val.is_null() {
            let arr = u_val
                .as_array()
                .ok_or_else(|| CliError::Config("'chain.used' must be an array".into()))?;
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CliError::Config("'chain.used' entries must be strings".into())
                })?;
                used.push(hex_decode(s)?);
            }
        }
    }
    if let Some(ua_val) = val.get("used_addresses") {
        if !ua_val.is_null() {
            let arr = ua_val.as_array().ok_or_else(|| {
                CliError::Config("'chain.used_addresses' must be an array".into())
            })?;
            for item in arr {
                let addr = item.as_str().ok_or_else(|| {
                    CliError::Config("'chain.used_addresses' entries must be strings".into())
                })?;
                used.push(decode_address(network, addr)?);
            }
        }
    }

    let mut reserved = Vec::new();
    if let Some(r_val) = val.get("reserved") {
        if !r_val.is_null() {
            let arr = r_val
                .as_array()
                .ok_or_else(|| CliError::Config("'chain.reserved' must be an array".into()))?;
            for item in arr {
                let script = parse_script_or_address(network, item)?;
                let txid = parse_txid_obj(item)?;
                reserved.push((script, txid));
            }
        }
    }

    let mut confirmations = Vec::new();
    if let Some(c_val) = val.get("confirmations") {
        if !c_val.is_null() {
            let arr = c_val
                .as_array()
                .ok_or_else(|| CliError::Config("'chain.confirmations' must be an array".into()))?;
            for item in arr {
                let op = parse_outpoint(item)?;
                let count = req_u64(item, "count")?;
                if confirmations
                    .iter()
                    .any(|(o, _): &(OutPoint, u64)| *o == op)
                {
                    return Err(CliError::Config(format!(
                        "duplicate outpoint {}:{} in 'chain.confirmations'",
                        format_display_txid(&op.txid),
                        op.vout
                    )));
                }
                confirmations.push((op, count));
            }
        }
    }

    Ok((
        ChainState {
            tip,
            synced_at,
            utxos,
            used,
            reserved,
            confirmations,
            mtp,
        },
        prev_txs,
    ))
}

fn decode_bip21_uri(
    network: Network,
    uri: &str,
    explicit_amount: Option<u64>,
) -> Result<Bip21Intended, String> {
    let parsed =
        parse_bip21(uri).map_err(|e| format!("invalid BIP 21 payment request '{uri}': {e:?}"))?;
    let script =
        aegis_check::address::decode_address(network, &parsed.address).ok_or_else(|| {
            format!(
                "BIP 21 address '{}' is not a valid {} address",
                parsed.address,
                network_name(network)
            )
        })?;
    let amount = match (parsed.amount_sats, explicit_amount) {
        (Some(uri_amt), Some(exp_amt)) => {
            if uri_amt != exp_amt {
                return Err(format!(
                    "conflicting BIP 21 'amount=' ({uri_amt} sats) and 'intended.amount' ({exp_amt} sats)"
                ));
            }
            uri_amt
        }
        (Some(uri_amt), None) => uri_amt,
        (None, Some(exp_amt)) => {
            if exp_amt == 0 || exp_amt > MAX_MONEY_SATS {
                return Err(format!(
                    "intended amount {exp_amt} sats must lie in 1..={MAX_MONEY_SATS}"
                ));
            }
            exp_amt
        }
        (None, None) => {
            return Err(format!(
                "BIP 21 payment request '{uri}' is missing a required 'amount=' parameter"
            ));
        }
    };
    Ok(Bip21Intended {
        address: parsed.address,
        script,
        amount,
    })
}

fn parse_intended_json(
    network: Network,
    payees: &[Payee],
    val: Option<&Value>,
) -> Result<(Option<Intended>, Option<Bip21Intended>), CliError> {
    let Some(v) = val else {
        return Ok((None, None));
    };
    if v.is_null() {
        return Ok((None, None));
    }
    if let Some(uri) = v.as_str() {
        let bip = decode_bip21_uri(network, uri, None).map_err(CliError::Config)?;
        let resolved = bip.resolve_in_payees(payees);
        return Ok((Some(resolved), Some(bip)));
    }
    if !v.is_object() {
        return Err(CliError::Config(
            "'intended' must be an object, a BIP 21 URI string, or null".into(),
        ));
    }
    if let Some(bip_val) = v.get("bip21") {
        if !bip_val.is_null() {
            for forbidden in ["payee", "name", "address", "script"] {
                if v.get(forbidden).is_some_and(|f| !f.is_null()) {
                    return Err(CliError::Config(format!(
                        "'intended.bip21' must not be combined with 'intended.{forbidden}'"
                    )));
                }
            }
            let uri = bip_val
                .as_str()
                .ok_or_else(|| CliError::Config("'intended.bip21' must be a string".into()))?;
            let explicit_amount = opt_u64(v, "amount")?;
            let bip = decode_bip21_uri(network, uri, explicit_amount).map_err(CliError::Config)?;
            let resolved = bip.resolve_in_payees(payees);
            return Ok((Some(resolved), Some(bip)));
        }
    }
    let payee_field = match v.get("payee") {
        None | Some(Value::Null) => None,
        Some(s) => Some(
            s.as_str()
                .ok_or_else(|| CliError::Config("'intended.payee' must be a string".into()))?,
        ),
    };
    let name_field = match v.get("name") {
        None | Some(Value::Null) => None,
        Some(s) => Some(
            s.as_str()
                .ok_or_else(|| CliError::Config("'intended.name' must be a string".into()))?,
        ),
    };
    let payee = match (payee_field, name_field) {
        (Some(p), Some(n)) => {
            if p != n {
                return Err(CliError::Config(
                    "conflicting 'intended.payee' and 'intended.name' fields".into(),
                ));
            }
            p.to_string()
        }
        (Some(p), None) | (None, Some(p)) => p.to_string(),
        (None, None) => {
            return Err(CliError::Config(
                "'intended' must include 'payee' (or 'name') or 'bip21'".into(),
            ));
        }
    };
    let amount = req_u64(v, "amount")?;

    let from_addr = match v.get("address") {
        None | Some(Value::Null) => None,
        Some(addr_val) => {
            let addr = addr_val
                .as_str()
                .ok_or_else(|| CliError::Config("'intended.address' must be a string".into()))?;
            Some(decode_address(network, addr)?)
        }
    };
    let from_script = match v.get("script") {
        None | Some(Value::Null) => None,
        Some(scr_val) => {
            let h = scr_val
                .as_str()
                .ok_or_else(|| CliError::Config("'intended.script' must be hex".into()))?;
            Some(hex_decode(h)?)
        }
    };
    let script = match (from_addr, from_script) {
        (Some(a), Some(s)) => {
            if a != s {
                return Err(CliError::Config(
                    "conflicting 'intended.address' and 'intended.script' fields".into(),
                ));
            }
            Some(a)
        }
        (Some(a), None) => Some(a),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };
    Ok((
        Some(Intended {
            payee,
            amount,
            script,
        }),
        None,
    ))
}

fn parse_cap_kind(val: &Value) -> Result<CapKind, CliError> {
    let tag = req_str(val, "tag")?;
    match tag {
        "payment" => Ok(CapKind::Payment),
        "day" => Ok(CapKind::Day),
        "month" => Ok(CapKind::Month),
        "payee" => Ok(CapKind::Payee(payee_arg(val)?)),
        "payee_day" => Ok(CapKind::PayeeDay(payee_arg(val)?)),
        "payee_month" => Ok(CapKind::PayeeMonth(payee_arg(val)?)),
        other => Err(CliError::Config(format!("unknown hold cap tag '{other}'"))),
    }
}

fn payee_arg(val: &Value) -> Result<String, CliError> {
    let from_payee = match val.get("payee") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| CliError::Config("cap 'payee' must be a string".into()))?,
        ),
    };
    let from_args = match val.get("args") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_array().map(Vec::as_slice) {
            Some([Value::String(s)]) => Some(s.as_str()),
            _ => {
                return Err(CliError::Config(
                    "cap 'args' must be an array of exactly one payee name".into(),
                ))
            }
        },
    };
    match (from_payee, from_args) {
        (Some(p), Some(a)) if p != a => Err(CliError::Config(
            "conflicting cap 'payee' and 'args' values".into(),
        )),
        (Some(p), _) | (None, Some(p)) => Ok(p.to_string()),
        (None, None) => Err(CliError::Config(
            "payee cap kind requires 'payee' string".into(),
        )),
    }
}

fn parse_hold_json(val: Option<&Value>) -> Result<Option<HoldRecord>, CliError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let txid = parse_txid_obj(v)?;
    let confirmed_at = req_u64(v, "confirmed_at")?;
    let tip_at_confirm = req_u64(v, "tip_at_confirm")?;
    let mut caps = Vec::new();
    if let Some(c_val) = v.get("caps") {
        let arr = c_val
            .as_array()
            .ok_or_else(|| CliError::Config("'hold.caps' must be an array".into()))?;
        for item in arr {
            let cap_obj = nested_or_flat(item, "cap", &["tag", "payee", "args"])?;
            let kind = parse_cap_kind(cap_obj)?;
            let limit = req_u64(item, "limit")?;
            caps.push((kind, limit));
        }
    }
    Ok(Some(HoldRecord {
        txid,
        confirmed_at,
        tip_at_confirm,
        caps,
    }))
}

/// Ensure no payee in `payees` holds a script derived from `account` (§4.2).
pub(crate) fn verify_payees_not_owner(account: &Account, payees: &[Payee]) -> Result<(), CliError> {
    for p in payees {
        for script in &p.scripts {
            if account.keys.iter().any(|k| &k.script == script) {
                return Err(CliError::Config(format!(
                    "payee '{}' contains a script derived from the owner's own account (§4.2)",
                    p.name
                )));
            }
        }
    }
    Ok(())
}

fn empty_chain_state() -> ChainState {
    ChainState {
        tip: 0,
        synced_at: 0,
        utxos: Vec::new(),
        used: Vec::new(),
        reserved: Vec::new(),
        confirmations: Vec::new(),
        mtp: 0,
    }
}

fn parse_context_json_inner(
    json_str: &str,
    require_chain: bool,
) -> Result<LoadedContext, CliError> {
    let root = parse_json_no_dup_keys(json_str, "context JSON")?;
    let raw_net = req_str(&root, "network")?;
    let network = parse_network(raw_net)?;
    let chain_network = parse_chain_network(raw_net)?;
    let now = req_u64(&root, "now")?;
    let (account, enrollment) = parse_account(network, req_field(&root, "account")?)?;
    let payees = parse_payees(network, &account, req_field(&root, "payees")?)?;
    let rules = parse_rules(req_field(&root, "rules")?)?;
    let history = parse_history(root.get("history"))?;
    let (chain, prev_txs) = match root.get("chain") {
        Some(c) if !c.is_null() => parse_chain(network, c)?,
        _ if !require_chain => (empty_chain_state(), Vec::new()),
        _ => return Err(CliError::Config("missing required field 'chain'".into())),
    };
    let (intended, bip21_intended) = parse_intended_json(network, &payees, root.get("intended"))?;
    let hold = parse_hold_json(root.get("hold"))?;

    Ok(LoadedContext {
        network,
        chain_network,
        ctx: Context {
            now,
            account,
            payees,
            rules,
            history,
            chain,
            intended,
            hold,
        },
        prev_txs,
        enrollment,
        bip21_intended,
    })
}

/// Parse a JSON context document into a [`LoadedContext`] (`"chain"` required).
pub fn parse_context_json(json_str: &str) -> Result<LoadedContext, CliError> {
    parse_context_json_inner(json_str, true)
}

/// Parse a JSON context document when `--electrum` or `--chain-cache` supplies
/// the verified chain state, allowing `"chain"` to be omitted or `null`.
pub fn parse_context_json_with_optional_chain(json_str: &str) -> Result<LoadedContext, CliError> {
    parse_context_json_inner(json_str, false)
}

/// True when `--intended <spec>` is a BIP 21 `bitcoin:` URI rather than the
/// `<payee>:<sats>[:<address_or_script>]` shorthand (preserving a payee
/// literally named `"bitcoin"` when followed by an integer satoshi amount).
pub fn is_bip21_intended_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if !is_bip21(trimmed) {
        return false;
    }
    let rest = &trimmed["bitcoin:".len()..];
    if rest.contains('?') {
        return true;
    }
    let first_seg = rest.split(':').next().unwrap_or("");
    !(!first_seg.is_empty() && first_seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse `--intended bitcoin:<address>?amount=<btc>[&...]` into a [`Bip21Intended`].
pub fn parse_bip21_intended_flag(network: Network, spec: &str) -> Result<Bip21Intended, CliError> {
    decode_bip21_uri(network, spec, None).map_err(CliError::Usage)
}

/// Parse `--intended <payee>:<sats>[:<address_or_hex_script>]`.
pub fn parse_intended_flag(network: Network, spec: &str) -> Result<Intended, CliError> {
    let mut parts = spec.splitn(3, ':');
    let payee = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::Usage("--intended requires <payee>:<sats>[:<address>]".into()))?
        .to_string();
    let amount_str = parts
        .next()
        .ok_or_else(|| CliError::Usage("--intended requires <payee>:<sats>[:<address>]".into()))?;
    let amount: u64 = amount_str
        .parse()
        .map_err(|_| CliError::Usage(format!("invalid satoshi amount '{amount_str}'")))?;
    let script = match parts.next() {
        None => None,
        Some("") => {
            return Err(CliError::Usage(
                "trailing ':' in --intended without address or script".into(),
            ));
        }
        Some(target) => match decode_address(network, target) {
            Ok(s) => Some(s),
            Err(_) => Some(hex_decode(target).map_err(|_| {
                CliError::Usage(format!(
                    "--intended target '{target}' is neither a valid {} address nor script hex",
                    crate::codec::network_name(network)
                ))
            })?),
        },
    };
    Ok(Intended {
        payee,
        amount,
        script,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form with separate fields follows §4.1 as a description does.
    #[test]
    fn an_account_in_separate_fields_has_the_same_limits() {
        // The account of the BIP 84 test vector.
        let xpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
        let good = serde_json::json!({"kind": "p2wpkh", "xpub": xpub, "fingerprint": "73c5da0a", "account_path": "m/84'/0'/0'"});
        assert!(parse_account(Network::Mainnet, &good).is_ok());
        for (field, bad) in [
            ("fingerprint", "00000000"),
            ("account_path", "m/86'/0'/0'"),
            ("account_path", "m/84'/1'/0'"),
            ("account_path", "m/84/0/0'"),
            ("account_path", "m/84'/0'/1'"),
        ] {
            let mut v = good.clone();
            v[field] = bad.into();
            assert!(parse_account(Network::Mainnet, &v).is_err(), "{field} {bad}");
        }
        // A `zpub` is a key for `wpkh`; the same key as an `xpub` fits `tr` too.
        let mut v = good.clone();
        (v["kind"], v["account_path"]) = ("p2tr".into(), "m/86'/0'/0'".into());
        assert!(parse_account(Network::Mainnet, &v).is_err());
        v["xpub"] = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V".into();
        assert!(parse_account(Network::Mainnet, &v).is_ok());
    }
}

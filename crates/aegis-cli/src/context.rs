//! JSON context loader and CLI flag overrides for `aegis-cli`.

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{
    Account, Approval, CapKind, Chain, ChainState, Context, DerivedKey, HoldRecord, Intended,
    KeyOrigin, OutPoint, Payee, PerChain, Rules, ScriptKind, TxOut,
};
use aegis_check::tx::{self, Tx};
use serde_json::Value;

use crate::codec::{
    decode_address, hex_decode, parse_bip32_path, parse_descriptor, parse_display_txid,
    parse_internal_txid, parse_network,
};
use crate::error::CliError;

/// Owner verification context loaded from JSON, paired with the bound network
/// and any full previous transactions held by the chain source for Relay
/// rebuilds (§3.1, §5.5).
#[derive(Clone, Debug)]
pub struct LoadedContext {
    pub network: Network,
    pub ctx: Context,
    pub prev_txs: Vec<Tx>,
}

fn req_field<'a>(obj: &'a Value, key: &str) -> Result<&'a Value, CliError> {
    obj.get(key)
        .ok_or_else(|| CliError::Config(format!("missing required field '{key}'")))
}

fn req_u64(obj: &Value, key: &str) -> Result<u64, CliError> {
    req_field(obj, key)?
        .as_u64()
        .ok_or_else(|| CliError::Config(format!("field '{key}' must be an unsigned 64-bit integer")))
}

fn req_u32(obj: &Value, key: &str) -> Result<u32, CliError> {
    let n = req_u64(obj, key)?;
    u32::try_from(n)
        .map_err(|_| CliError::Config(format!("field '{key}' ({n}) exceeds u32::MAX")))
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
    if let Some(v) = obj.get("txid") {
        let s = v
            .as_str()
            .ok_or_else(|| CliError::Config("'txid' must be a hex string".into()))?;
        parse_display_txid(s)
    } else if let Some(v) = obj.get("txid_internal") {
        let s = v
            .as_str()
            .ok_or_else(|| CliError::Config("'txid_internal' must be a hex string".into()))?;
        parse_internal_txid(s)
    } else {
        Err(CliError::Config(
            "expected 'txid' (display hex) or 'txid_internal'".into(),
        ))
    }
}

fn parse_outpoint(obj: &Value) -> Result<OutPoint, CliError> {
    let target = obj.get("outpoint").unwrap_or(obj);
    Ok(OutPoint {
        txid: parse_txid_obj(target)?,
        vout: req_u32(target, "vout")?,
    })
}

fn parse_script_or_address(network: Network, obj: &Value) -> Result<Vec<u8>, CliError> {
    if let Some(s) = obj.get("script").and_then(Value::as_str) {
        hex_decode(s)
    } else if let Some(addr) = obj.get("address").and_then(Value::as_str) {
        decode_address(network, addr)
    } else {
        Err(CliError::Config(
            "expected 'script' (hex) or 'address'".into(),
        ))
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

fn parse_account(obj: &Value) -> Result<Account, CliError> {
    let highest_used = match obj.get("highest_used") {
        Some(hu) => PerChain {
            external: opt_u32(hu, "external")?,
            internal: opt_u32(hu, "internal")?,
        },
        None => PerChain {
            external: None,
            internal: None,
        },
    };
    let window = match obj.get("window") {
        Some(w) => PerChain {
            external: opt_u32(w, "external")?.unwrap_or(20),
            internal: opt_u32(w, "internal")?.unwrap_or(20),
        },
        None => PerChain {
            external: 20,
            internal: 20,
        },
    };

    if let Some(desc) = obj.get("descriptor").and_then(Value::as_str) {
        let enrollment = parse_descriptor(desc)?;
        return Ok(enrollment.account(highest_used, window));
    }

    if let Some(xpub_str) = obj.get("xpub").and_then(Value::as_str) {
        let kind = parse_script_kind(req_str(obj, "kind")?)?;
        let fingerprint = parse_fingerprint(req_str(obj, "fingerprint")?)?;
        let account_path = parse_path_value(req_field(obj, "account_path")?)?;
        let xpub = Xpub::parse(xpub_str)
            .map_err(|e| CliError::Config(format!("invalid account xpub: {e:?}")))?;
        let enrollment = Enrollment {
            kind,
            xpub,
            fingerprint,
            account_path,
        };
        if matches!(kind, ScriptKind::P2wpkh | ScriptKind::P2tr) {
            enrollment
                .derive(Chain::External, 0)
                .map_err(|e| CliError::Config(format!("account xpub/path mismatch: {e:?}")))?;
        }
        return Ok(enrollment.account(highest_used, window));
    }

    if let Some(keys_arr) = obj.get("keys").and_then(Value::as_array) {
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
        return Ok(Account {
            kind,
            fingerprint,
            keys,
            highest_used,
            window,
        });
    }

    Err(CliError::Config(
        "account must specify 'descriptor', 'xpub', or 'keys'".into(),
    ))
}

fn parse_payees(network: Network, val: &Value) -> Result<Vec<Payee>, CliError> {
    let arr = val
        .as_array()
        .ok_or_else(|| CliError::Config("'payees' must be an array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = req_str(item, "name")?.to_string();
        let mut scripts = Vec::new();
        if let Some(addrs) = item.get("addresses") {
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
        if let Some(scrs) = item.get("scripts") {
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
        let voided = h.get("voided").and_then(Value::as_bool).unwrap_or(false);
        let mut paid = Vec::new();
        if let Some(p_val) = h.get("paid") {
            let p_arr = p_val
                .as_array()
                .ok_or_else(|| CliError::Config("approval 'paid' must be an array".into()))?;
            for entry in p_arr {
                if let Some(pair) = entry.as_array() {
                    if pair.len() != 2 {
                        return Err(CliError::Config(
                            "approval 'paid' tuple must have [name, sats]".into(),
                        ));
                    }
                    let n = pair[0].as_str().ok_or_else(|| {
                        CliError::Config("approval 'paid' payee name must be a string".into())
                    })?;
                    let amt = pair[1].as_u64().ok_or_else(|| {
                        CliError::Config("approval 'paid' amount must be u64".into())
                    })?;
                    paid.push((n.to_string(), amt));
                } else {
                    paid.push((req_str(entry, "payee")?.to_string(), req_u64(entry, "amount")?));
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
        let arr = pt_val
            .as_array()
            .ok_or_else(|| CliError::Config("'chain.prev_txs' must be an array".into()))?;
        for item in arr {
            let hex_str = item.as_str().ok_or_else(|| {
                CliError::Config("'chain.prev_txs' entries must be hex strings".into())
            })?;
            let raw = hex_decode(hex_str)?;
            let parsed = tx::parse_tx(&raw, true).map_err(|e| {
                CliError::Config(format!("invalid raw transaction in 'chain.prev_txs': {e:?}"))
            })?;
            prev_txs.push(parsed);
        }
    }

    let mut utxos = Vec::new();
    if let Some(u_val) = val.get("utxos") {
        let arr = u_val
            .as_array()
            .ok_or_else(|| CliError::Config("'chain.utxos' must be an array".into()))?;
        for item in arr {
            let op = parse_outpoint(item)?;
            let txo_val = req_field(item, "txout")?;
            let txo = parse_txout(network, txo_val)?;
            utxos.push((op, txo));
        }
    }

    let mut used = Vec::new();
    if let Some(u_val) = val.get("used") {
        let arr = u_val
            .as_array()
            .ok_or_else(|| CliError::Config("'chain.used' must be an array".into()))?;
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| CliError::Config("'chain.used' entries must be strings".into()))?;
            used.push(hex_decode(s)?);
        }
    }
    if let Some(ua_val) = val.get("used_addresses") {
        let arr = ua_val
            .as_array()
            .ok_or_else(|| CliError::Config("'chain.used_addresses' must be an array".into()))?;
        for item in arr {
            let addr = item.as_str().ok_or_else(|| {
                CliError::Config("'chain.used_addresses' entries must be strings".into())
            })?;
            used.push(decode_address(network, addr)?);
        }
    }

    let mut reserved = Vec::new();
    if let Some(r_val) = val.get("reserved") {
        let arr = r_val
            .as_array()
            .ok_or_else(|| CliError::Config("'chain.reserved' must be an array".into()))?;
        for item in arr {
            let script = parse_script_or_address(network, item)?;
            let txid = parse_txid_obj(item)?;
            reserved.push((script, txid));
        }
    }

    let mut confirmations = Vec::new();
    if let Some(c_val) = val.get("confirmations") {
        let arr = c_val
            .as_array()
            .ok_or_else(|| CliError::Config("'chain.confirmations' must be an array".into()))?;
        for item in arr {
            let op = parse_outpoint(item)?;
            let count = req_u64(item, "count")?;
            confirmations.push((op, count));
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

fn parse_intended_json(network: Network, val: Option<&Value>) -> Result<Option<Intended>, CliError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let payee = match v.get("payee").or_else(|| v.get("name")) {
        Some(s) => s
            .as_str()
            .ok_or_else(|| CliError::Config("'intended.payee' must be a string".into()))?
            .to_string(),
        None => {
            return Err(CliError::Config(
                "'intended' must include 'payee' (or 'name')".into(),
            ));
        }
    };
    let amount = req_u64(v, "amount")?;
    let script = if let Some(addr_val) = v.get("address") {
        if addr_val.is_null() {
            None
        } else {
            let addr = addr_val
                .as_str()
                .ok_or_else(|| CliError::Config("'intended.address' must be a string".into()))?;
            Some(decode_address(network, addr)?)
        }
    } else if let Some(scr_val) = v.get("script") {
        if scr_val.is_null() {
            None
        } else {
            let h = scr_val
                .as_str()
                .ok_or_else(|| CliError::Config("'intended.script' must be hex".into()))?;
            Some(hex_decode(h)?)
        }
    } else {
        None
    };
    Ok(Some(Intended {
        payee,
        amount,
        script,
    }))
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
    if let Some(p) = val.get("payee").and_then(Value::as_str) {
        return Ok(p.to_string());
    }
    if let Some(first) = val
        .get("args")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
    {
        return Ok(first.to_string());
    }
    Err(CliError::Config(
        "payee cap kind requires 'payee' string".into(),
    ))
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
            let cap_obj = item.get("cap").unwrap_or(item);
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

/// Parse a JSON context document into a [`LoadedContext`].
pub fn parse_context_json(json_str: &str) -> Result<LoadedContext, CliError> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|e| CliError::Config(format!("invalid context JSON: {e}")))?;
    let network = parse_network(req_str(&root, "network")?)?;
    let now = req_u64(&root, "now")?;
    let account = parse_account(req_field(&root, "account")?)?;
    let payees = parse_payees(network, req_field(&root, "payees")?)?;
    let rules = parse_rules(req_field(&root, "rules")?)?;
    let history = parse_history(root.get("history"))?;
    let (chain, prev_txs) = parse_chain(network, req_field(&root, "chain")?)?;
    let intended = parse_intended_json(network, root.get("intended"))?;
    let hold = parse_hold_json(root.get("hold"))?;

    Ok(LoadedContext {
        network,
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
    })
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

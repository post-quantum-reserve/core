//! Durable payee-book (§4.2), rule-change (§4.3), and state-inspection
//! subcommands wrapping [`aegis_check::state::State`].

use std::collections::BTreeSet;

use aegis_check::address::{address as encode_script_address, Network};
use aegis_check::rules::{self, Account, Bytes, Chain, Decision, PerChain, DAY};
use aegis_check::state::{self, Method, Setting, State, Status, MAX_WINDOW};
use aegis_check::time::Clocks;
use aegis_qr::bip21::parse_bip21;
use serde_json::{json, Value};

use crate::chain_sync::ChainOverlayResult;
use crate::codec::{decode_address, format_display_txid, hex_encode, network_name, parse_network};
use crate::context::{is_bip21_intended_spec, LoadedContext};
use crate::error::CliError;
use crate::report::{EXIT_HOLD, EXIT_MATCH, EXIT_REJECT};
use crate::state_store::{encode_setting, encode_state_json, JsonStateStore};
use crate::{
    load_context_with_overrides_and_chain, next_arg, parse_bool_arg, parse_chain_flag,
    CommonOverrides, NoopStore, RunOutput,
};

fn validate_payee_name(flag: &str, name: &str) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(CliError::Usage(format!("{flag} must not be empty")));
    }
    if name.chars().any(char::is_control) {
        return Err(CliError::Usage(format!(
            "{flag} must not contain control characters"
        )));
    }
    Ok(())
}

fn parse_method_arg(val: &str) -> Result<Method, CliError> {
    match val {
        "scanned" => Ok(Method::Scanned),
        "typed" | "typed_and_confirmed" => Ok(Method::TypedAndConfirmed),
        other => Err(CliError::Usage(format!(
            "invalid --method '{other}'; expected scanned or typed"
        ))),
    }
}

fn method_name(m: Method) -> &'static str {
    match m {
        Method::Scanned => "scanned",
        Method::TypedAndConfirmed => "typed_and_confirmed",
    }
}

/// Decode a payee address or (when `method == Method::Scanned`) a `bitcoin:`
/// BIP 21 QR URI bound to `network` (§4.1, §4.2).
fn parse_payee_address_spec(
    network: Network,
    spec: &str,
    method: Method,
) -> Result<(String, Bytes), CliError> {
    if is_bip21_intended_spec(spec) {
        if method != Method::Scanned {
            return Err(CliError::Usage(
                "typed payee enrollment requires a bare address, not a 'bitcoin:' URI (§4.2)"
                    .into(),
            ));
        }
        let parsed = parse_bip21(spec)
            .map_err(|e| CliError::Config(format!("invalid BIP 21 URI '{spec}': {e:?}")))?;
        let script = decode_address(network, &parsed.address)?;
        Ok((parsed.address, script))
    } else {
        let script = decode_address(network, spec)?;
        let canonical = encode_script_address(network, &script).unwrap_or_else(|| spec.to_string());
        Ok((canonical, script))
    }
}

/// True when the active chain state has completed a sync within the last 24h
/// (`aegis/phone-verifier.md` §5.5). Exact `u128` addition avoids overflow near
/// `u64::MAX`.
fn is_chain_fresh(loaded: &LoadedContext, chain_res: &ChainOverlayResult) -> bool {
    !chain_res.unsynced
        && u128::from(loaded.ctx.now) <= u128::from(loaded.ctx.chain.synced_at) + u128::from(DAY)
}

/// Component-wise maximum window across the context, the stored state, the
/// settled state, every pending window loosening, and an optional target
/// window, all bounded by `MAX_WINDOW`.
fn union_window(
    loaded: &LoadedContext,
    st: &State,
    clocks: Clocks,
    extra: Option<PerChain<u32>>,
) -> PerChain<u32> {
    let settled = st.settled(clocks);
    let mut ext = loaded
        .ctx
        .account
        .window
        .external
        .max(st.window.external)
        .max(settled.window.external);
    let mut int = loaded
        .ctx
        .account
        .window
        .internal
        .max(st.window.internal)
        .max(settled.window.internal);
    for (_, s) in &st.pending {
        match s {
            Setting::Window(Chain::External, w) => ext = ext.max(*w),
            Setting::Window(Chain::Internal, w) => int = int.max(*w),
            _ => {}
        }
    }
    if let Some(w) = extra {
        ext = ext.max(w.external);
        int = int.max(w.internal);
    }
    PerChain {
        external: ext.min(MAX_WINDOW),
        internal: int.min(MAX_WINDOW),
    }
}

fn verify_chain_keys_present(acct: &Account, chain: Chain) -> Result<(), CliError> {
    let needed = rules::bound(acct, chain);
    let present: BTreeSet<u32> = acct
        .keys
        .iter()
        .filter(|k| k.chain == chain)
        .map(|k| k.index)
        .collect();
    let chain_label = match chain {
        Chain::External => "external",
        Chain::Internal => "internal",
    };
    for idx_u64 in 0..needed {
        let Ok(idx) = u32::try_from(idx_u64) else {
            return Err(CliError::Config(format!(
                "derivation bound {needed} on {chain_label} chain exceeds u32"
            )));
        };
        if !present.contains(&idx) {
            return Err(CliError::Config(format!(
                "account in 'keys' mode is missing {chain_label} index {idx} (need 0..{needed}) required to enforce §4.2 own-script check; use 'descriptor', 'xpub', or 'ur' enrollment"
            )));
        }
    }
    Ok(())
}

/// Build an [`Account`] whose derived key table covers `0..bound(H, window)` on
/// both chains so §4.2 own-script checks cannot miss an owner script after (or
/// during) a window widening. In pre-derived `"keys"` mode, verifies complete
/// index coverage across `0..bound(H, window)` and errors closed if sparse.
fn account_covering_window(
    loaded: &LoadedContext,
    window: PerChain<u32>,
) -> Result<Account, CliError> {
    if let Some(enrollment) = &loaded.enrollment {
        return Ok(enrollment.account(loaded.ctx.account.highest_used, window));
    }
    let mut acct = loaded.ctx.account.clone();
    acct.window = window;
    for chain in [Chain::External, Chain::Internal] {
        verify_chain_keys_present(&acct, chain)?;
    }
    Ok(acct)
}

/// §4.2: whether a new payee script is the owner's own. A context with explicit
/// `keys` has no xpub, so there only the listed keys within `account` are known.
fn is_own_script(loaded: &LoadedContext, account: &Account, script: &[u8]) -> bool {
    rules::locate(account, script).is_some()
        || loaded
            .enrollment
            .as_ref()
            .is_some_and(|e| e.owns(script, account.highest_used))
}

/// Build an [`Account`] covering `0..bound(H, win)` on `chain` alone (with the
/// opposite chain omitted from the check) for checking whether widening `chain`
/// collides with an already-enrolled payee.
fn account_covering_chain(
    loaded: &LoadedContext,
    chain: Chain,
    win: u32,
) -> Result<Account, CliError> {
    let target = match chain {
        Chain::External => PerChain {
            external: win,
            internal: 0,
        },
        Chain::Internal => PerChain {
            external: 0,
            internal: win,
        },
    };
    if let Some(enrollment) = &loaded.enrollment {
        let mut acct = enrollment.account(loaded.ctx.account.highest_used, target);
        acct.keys.retain(|k| k.chain == chain);
        return Ok(acct);
    }
    let mut acct = loaded.ctx.account.clone();
    acct.window = target;
    acct.keys.retain(|k| k.chain == chain);
    verify_chain_keys_present(&acct, chain)?;
    Ok(acct)
}

fn opt_looser(old: Option<u64>, new: Option<u64>) -> bool {
    match (old, new) {
        (Some(_), None) => true,
        (Some(o), Some(n)) => n > o,
        (None, _) => false,
    }
}

fn setting_payee(s: &Setting) -> Option<&str> {
    match s {
        Setting::PayeeCap(n, _)
        | Setting::PayeeDayCap(n, _)
        | Setting::PayeeMonthCap(n, _)
        | Setting::CoolingOff(n, _) => Some(n.as_str()),
        _ => None,
    }
}

fn is_loosening(settled: &State, s: &Setting) -> bool {
    let r = &settled.rules;
    let entry = setting_payee(s).and_then(|n| settled.payees.iter().find(|e| e.name == n));
    match s {
        Setting::FeeRateCap(v) => *v > r.fee_rate_cap,
        Setting::FeeCap(v) => *v > r.fee_cap,
        Setting::PaymentCap(v) => *v > r.payment_cap,
        Setting::DayCap(v) => *v > r.day_cap,
        Setting::MonthCap(v) => *v > r.month_cap,
        Setting::AllowRbf(v) => *v && !r.allow_rbf,
        Setting::Window(c, v) => *v > settled.window.get(*c),
        Setting::PayeeCap(_, v) => entry.is_some_and(|e| opt_looser(e.cap, *v)),
        Setting::PayeeDayCap(_, v) => entry.is_some_and(|e| opt_looser(e.day_cap, *v)),
        Setting::PayeeMonthCap(_, v) => entry.is_some_and(|e| opt_looser(e.month_cap, *v)),
        Setting::CoolingOff(_, v) => entry.is_some_and(|e| *v < e.cooling_off),
    }
}

fn refusal_output(
    decision: Decision,
    reason_tag: &str,
    detail: &str,
    as_json: bool,
    warning: &str,
) -> RunOutput {
    let (exit_code, status, label) = match decision {
        Decision::Reject => (EXIT_REJECT, "reject", "REJECT"),
        _ => (EXIT_HOLD, "hold", "HOLD"),
    };
    if as_json {
        let mut text = json!({
            "status": status,
            "reason": reason_tag,
            "detail": detail,
        })
        .to_string();
        text.push('\n');
        RunOutput {
            exit_code,
            stdout: text.into_bytes(),
            stderr: warning.to_string(),
        }
    } else {
        RunOutput {
            exit_code,
            stdout: Vec::new(),
            stderr: format!("{warning}{label}: {detail}\n"),
        }
    }
}

fn map_state_error(
    err: state::Error<CliError>,
    as_json: bool,
    warning: &str,
) -> Result<RunOutput, CliError> {
    match err {
        state::Error::Store(e) => Err(e),
        state::Error::NonStandardScript => Ok(refusal_output(
            Decision::Reject,
            "non_standard_script",
            "Bitcoin has not activated this address type, so anyone could take coins sent there (only P2WPKH, P2WSH, P2TR, P2PKH and P2SH are accepted; §4.2, §5.2)",
            as_json,
            warning,
        )),
        state::Error::OwnScript => Ok(refusal_output(
            Decision::Reject,
            "own_script",
            "address is derived from the owner's own enrolled account (§4.2)",
            as_json,
            warning,
        )),
        state::Error::CoolingOffTooShort => Ok(refusal_output(
            Decision::Reject,
            "cooling_off_too_short",
            "cooling-off period must be at least 86400 seconds (24 hours, §4.2)",
            as_json,
            warning,
        )),
        state::Error::WindowTooLarge => Ok(refusal_output(
            Decision::Hold,
            "window_too_large",
            "address window exceeds maximum 1000 (§5.3)",
            as_json,
            warning,
        )),
        state::Error::ClockAhead => Ok(refusal_output(
            Decision::Hold,
            "clock_ahead",
            "phone clock runs more than 7200s ahead of synced tip MTP",
            as_json,
            warning,
        )),
        state::Error::DuplicateName => Ok(refusal_output(
            Decision::Hold,
            "duplicate_name",
            "a payee with that name is already enrolled (§4.2)",
            as_json,
            warning,
        )),
        state::Error::ScriptInUse => Ok(refusal_output(
            Decision::Hold,
            "script_in_use",
            "address is already enrolled in the payee book (§4.2)",
            as_json,
            warning,
        )),
        state::Error::UnknownPayee => Ok(refusal_output(
            Decision::Hold,
            "unknown_payee",
            "no enrolled payee with that name",
            as_json,
            warning,
        )),
        other => Ok(refusal_output(
            Decision::Hold,
            "state_refused",
            &format!("state update refused ({other:?})"),
            as_json,
            warning,
        )),
    }
}

fn reconcile_spends_if_any(
    st: &mut State,
    store: &mut JsonStateStore,
    existed: bool,
    loaded: &LoadedContext,
    chain_res: &ChainOverlayResult,
) -> Result<(), CliError> {
    let Some(ss) = &chain_res.synced_spends else {
        return Ok(());
    };
    let clocks = Clocks::new(loaded.ctx.now, ss.mtp);
    let res = if existed {
        st.observe_spends(store, &ss.spends, clocks)
    } else {
        st.observe_spends(&mut NoopStore, &ss.spends, clocks)
            .map_err(|e| match e {
                state::Error::Store(ce) => state::Error::Store(ce),
                _ => state::Error::NotHeld,
            })
    };
    res.map_err(|e| match e {
        state::Error::Store(ce) => ce,
        other => CliError::Config(format!("observe_spends error: {other:?}")),
    })
}

pub(crate) fn run_add_payee(args: &[String]) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut name_arg: Option<&str> = None;
    let mut address_arg: Option<&str> = None;
    let mut method_arg: Option<Method> = None;
    let mut cooling_off: u64 = DAY;
    let mut as_json = false;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--name" => name_arg = Some(next_arg(args, &mut i, "--name")?),
            "--address" => address_arg = Some(next_arg(args, &mut i, "--address")?),
            "--method" => {
                method_arg = Some(parse_method_arg(next_arg(args, &mut i, "--method")?)?);
            }
            "--cooling-off" => {
                let v = next_arg(args, &mut i, "--cooling-off")?;
                cooling_off = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --cooling-off '{v}'")))?;
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                overrides.now = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?,
                );
            }
            "--json" => as_json = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'add-payee'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'add-payee' requires --context <file>".into()))?;
    let st_file =
        state_path.ok_or_else(|| CliError::Usage("'add-payee' requires --state <file>".into()))?;
    let name =
        name_arg.ok_or_else(|| CliError::Usage("'add-payee' requires --name <name>".into()))?;
    validate_payee_name("--name", name)?;
    let addr_spec = address_arg
        .ok_or_else(|| CliError::Usage("'add-payee' requires --address <addr_or_bip21>".into()))?;
    let method = method_arg
        .ok_or_else(|| CliError::Usage("'add-payee' requires --method <scanned|typed>".into()))?;

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, Some(st_file))?;
    let (canonical_addr, script) = parse_payee_address_spec(loaded.network, addr_spec, method)?;

    let mut store = JsonStateStore::new(st_file, loaded.network);
    let _state_lock = store.lock()?;
    let existed = store.exists()?;
    let mut st = store.load_or_seed(&loaded.ctx)?;
    reconcile_spends_if_any(&mut st, &mut store, existed, &loaded, &chain_res)?;

    let clocks = Clocks::new(loaded.ctx.now, loaded.ctx.chain.mtp);
    let check_win = union_window(&loaded, &st, clocks, None);
    let check_acct = account_covering_window(&loaded, check_win)?;

    // §5.6 precedence: definite §4.2 violations (REJECT) win over HOLDs
    // (including missing/stale chain sync).
    if cooling_off < DAY {
        return map_state_error(
            state::Error::CoolingOffTooShort,
            as_json,
            &chain_res.warning,
        );
    }
    if !rules::script_kind(&script).standard() {
        return map_state_error(
            state::Error::NonStandardScript,
            as_json,
            &chain_res.warning,
        );
    }
    if is_own_script(&loaded, &check_acct, &script) {
        return map_state_error(state::Error::OwnScript, as_json, &chain_res.warning);
    }
    if st.payees.iter().any(|e| e.name == name) {
        return map_state_error(state::Error::DuplicateName, as_json, &chain_res.warning);
    }
    if st
        .payees
        .iter()
        .any(|e| e.addresses.iter().any(|a| a.script == script))
    {
        return map_state_error(state::Error::ScriptInUse, as_json, &chain_res.warning);
    }
    if !is_chain_fresh(&loaded, &chain_res) {
        return Ok(refusal_output(
            Decision::Hold,
            "stale_chain_data",
            "fresh synced chain data (within 24h) is required to enroll a payee (§4.2, §5.5)",
            as_json,
            &chain_res.warning,
        ));
    }

    match st.add_payee(
        &mut store,
        &check_acct,
        name.to_string(),
        script.clone(),
        method,
        cooling_off,
        clocks,
    ) {
        Ok(()) => {
            let added_at = st
                .payees
                .iter()
                .find(|e| e.name == name)
                .and_then(|e| e.addresses.last())
                .map_or(loaded.ctx.now.max(loaded.ctx.chain.mtp), |a| a.added_at);
            let cooling_off_ends_at = added_at.saturating_add(cooling_off);
            let stdout = if as_json {
                let mut s = json!({
                    "status": "ok",
                    "network": network_name(loaded.network),
                    "payee": name,
                    "address": canonical_addr,
                    "script": hex_encode(&script),
                    "method": method_name(method),
                    "added_at": added_at,
                    "cooling_off": cooling_off,
                    "cooling_off_ends_at": cooling_off_ends_at,
                })
                .to_string();
                s.push('\n');
                s.into_bytes()
            } else {
                format!(
                    "PAYEE_ADDED: name={name} address={canonical_addr} method={} added_at={added_at} cooling_off_ends_at={cooling_off_ends_at}\n",
                    method_name(method)
                )
                .into_bytes()
            };
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: chain_res.warning,
            })
        }
        Err(err) => map_state_error(err, as_json, &chain_res.warning),
    }
}

pub(crate) fn run_add_payee_address(args: &[String]) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut name_arg: Option<&str> = None;
    let mut address_arg: Option<&str> = None;
    let mut method_arg: Option<Method> = None;
    let mut as_json = false;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--name" => name_arg = Some(next_arg(args, &mut i, "--name")?),
            "--address" => address_arg = Some(next_arg(args, &mut i, "--address")?),
            "--method" => {
                method_arg = Some(parse_method_arg(next_arg(args, &mut i, "--method")?)?);
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                overrides.now = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?,
                );
            }
            "--json" => as_json = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'add-payee-address'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'add-payee-address' requires --context <file>".into()))?;
    let st_file = state_path
        .ok_or_else(|| CliError::Usage("'add-payee-address' requires --state <file>".into()))?;
    let name = name_arg
        .ok_or_else(|| CliError::Usage("'add-payee-address' requires --name <name>".into()))?;
    validate_payee_name("--name", name)?;
    let addr_spec = address_arg.ok_or_else(|| {
        CliError::Usage("'add-payee-address' requires --address <addr_or_bip21>".into())
    })?;
    let method = method_arg.ok_or_else(|| {
        CliError::Usage("'add-payee-address' requires --method <scanned|typed>".into())
    })?;

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, Some(st_file))?;
    let (canonical_addr, script) = parse_payee_address_spec(loaded.network, addr_spec, method)?;

    let mut store = JsonStateStore::new(st_file, loaded.network);
    let _state_lock = store.lock()?;
    let existed = store.exists()?;
    let mut st = store.load_or_seed(&loaded.ctx)?;
    reconcile_spends_if_any(&mut st, &mut store, existed, &loaded, &chain_res)?;

    let clocks = Clocks::new(loaded.ctx.now, loaded.ctx.chain.mtp);
    let check_win = union_window(&loaded, &st, clocks, None);
    let check_acct = account_covering_window(&loaded, check_win)?;

    if !rules::script_kind(&script).standard() {
        return map_state_error(
            state::Error::NonStandardScript,
            as_json,
            &chain_res.warning,
        );
    }
    if is_own_script(&loaded, &check_acct, &script) {
        return map_state_error(state::Error::OwnScript, as_json, &chain_res.warning);
    }
    if st
        .payees
        .iter()
        .any(|e| e.addresses.iter().any(|a| a.script == script))
    {
        return map_state_error(state::Error::ScriptInUse, as_json, &chain_res.warning);
    }
    if !st.payees.iter().any(|e| e.name == name) {
        return map_state_error(state::Error::UnknownPayee, as_json, &chain_res.warning);
    }
    if !is_chain_fresh(&loaded, &chain_res) {
        return Ok(refusal_output(
            Decision::Hold,
            "stale_chain_data",
            "fresh synced chain data (within 24h) is required to enroll a payee address (§4.2, §5.5)",
            as_json,
            &chain_res.warning,
        ));
    }

    match st.add_address(
        &mut store,
        &check_acct,
        name,
        script.clone(),
        method,
        clocks,
    ) {
        Ok(()) => {
            let (added_at, cooling_off) = st
                .payees
                .iter()
                .find(|e| e.name == name)
                .map(|e| {
                    let at = e
                        .addresses
                        .last()
                        .map_or(loaded.ctx.now.max(loaded.ctx.chain.mtp), |a| a.added_at);
                    (at, e.cooling_off)
                })
                .unwrap_or((loaded.ctx.now.max(loaded.ctx.chain.mtp), DAY));
            let cooling_off_ends_at = added_at.saturating_add(cooling_off);
            let stdout = if as_json {
                let mut s = json!({
                    "status": "ok",
                    "network": network_name(loaded.network),
                    "payee": name,
                    "address": canonical_addr,
                    "script": hex_encode(&script),
                    "method": method_name(method),
                    "added_at": added_at,
                    "cooling_off": cooling_off,
                    "cooling_off_ends_at": cooling_off_ends_at,
                })
                .to_string();
                s.push('\n');
                s.into_bytes()
            } else {
                format!(
                    "PAYEE_ADDRESS_ADDED: name={name} address={canonical_addr} method={} added_at={added_at} cooling_off_ends_at={cooling_off_ends_at}\n",
                    method_name(method)
                )
                .into_bytes()
            };
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: chain_res.warning,
            })
        }
        Err(err) => map_state_error(err, as_json, &chain_res.warning),
    }
}

pub(crate) fn run_remove_payee(args: &[String]) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut name_arg: Option<&str> = None;
    let mut network_arg: Option<Network> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--name" => name_arg = Some(next_arg(args, &mut i, "--name")?),
            "--network" => {
                network_arg = Some(parse_network(next_arg(args, &mut i, "--network")?)?);
            }
            "--json" => as_json = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'remove-payee'"
                )));
            }
        }
        i += 1;
    }

    let st_file = state_path
        .ok_or_else(|| CliError::Usage("'remove-payee' requires --state <file>".into()))?;
    let name =
        name_arg.ok_or_else(|| CliError::Usage("'remove-payee' requires --name <name>".into()))?;
    validate_payee_name("--name", name)?;

    let (net, loaded_opt) = match (context_path, network_arg) {
        (Some(ctx_file), maybe_net) => {
            let (loaded, _) = load_context_with_overrides_and_chain(
                ctx_file,
                &CommonOverrides::default(),
                Some(st_file),
            )?;
            if let Some(explicit_net) = maybe_net {
                if explicit_net != loaded.network {
                    return Err(CliError::Usage(format!(
                        "--network '{}' disagrees with --context network '{}'",
                        network_name(explicit_net),
                        network_name(loaded.network)
                    )));
                }
            }
            (loaded.network, Some(loaded))
        }
        (None, Some(n)) => (n, None),
        (None, None) => {
            return Err(CliError::Usage(
                "'remove-payee' requires --network <net> or --context <file>".into(),
            ));
        }
    };

    let mut store = JsonStateStore::new(st_file, net);
    let _state_lock = store.lock()?;
    let mut st = match &loaded_opt {
        Some(loaded) => store.load_or_seed(&loaded.ctx)?,
        None => store.load_existing()?,
    };

    match st.remove_payee(&mut store, name) {
        Ok(cancelled) => {
            let cancelled_hex: Vec<String> = cancelled.iter().map(format_display_txid).collect();
            let stdout = if as_json {
                let mut s = json!({
                    "status": "ok",
                    "network": network_name(net),
                    "removed_payee": name,
                    "cancelled_txids": cancelled_hex,
                })
                .to_string();
                s.push('\n');
                s.into_bytes()
            } else {
                format!(
                    "PAYEE_REMOVED: name={name} cancelled_holds={}\n",
                    cancelled_hex.len()
                )
                .into_bytes()
            };
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: String::new(),
            })
        }
        Err(err) => map_state_error(err, as_json, ""),
    }
}

fn parse_u64_setting(rule: &str, val: &str) -> Result<u64, CliError> {
    val.parse()
        .map_err(|_| CliError::Usage(format!("invalid integer value '{val}' for rule '{rule}'")))
}

fn parse_opt_u64_setting(rule: &str, val: &str) -> Result<Option<u64>, CliError> {
    if val.eq_ignore_ascii_case("none")
        || val.eq_ignore_ascii_case("null")
        || val.eq_ignore_ascii_case("unset")
    {
        Ok(None)
    } else {
        Ok(Some(parse_u64_setting(rule, val)?))
    }
}

fn parse_window_value(rule: &str, val: &str) -> Result<u32, CliError> {
    let raw: u64 = parse_u64_setting(rule, val)?;
    Ok(u32::try_from(raw).unwrap_or(MAX_WINDOW + 1))
}

fn parse_chain_name(val: &str) -> Result<Chain, CliError> {
    match val {
        "external" => Ok(Chain::External),
        "internal" => Ok(Chain::Internal),
        other => Err(CliError::Usage(format!(
            "invalid --chain '{other}'; expected external or internal"
        ))),
    }
}

fn build_setting(
    rule_raw: &str,
    value_opt: Option<&str>,
    payee_opt: Option<&str>,
    chain_opt: Option<Chain>,
) -> Result<Setting, CliError> {
    let (rule_key, val_str) = match (rule_raw.split_once('='), value_opt) {
        (Some((k, _)), Some(_)) => {
            return Err(CliError::Usage(format!(
                "do not pass both '--rule {k}=...' and '--value'"
            )));
        }
        (Some((k, v)), None) => (k, v),
        (None, Some(v)) => (rule_raw, v),
        (None, None) => {
            return Err(CliError::Usage(format!(
                "missing rule value for '{rule_raw}'; pass '--rule {rule_raw}=<val>' or '--value <val>'"
            )));
        }
    };
    let normalized = rule_key.trim().replace('-', "_");

    let forbid_payee = |r: &str, hint: Option<&str>| -> Result<(), CliError> {
        if payee_opt.is_some() {
            let suffix = match hint {
                Some(h) => format!(" (did you mean '{h}'?)"),
                None => String::new(),
            };
            return Err(CliError::Usage(format!(
                "wallet-wide rule '{r}' does not accept --payee{suffix}"
            )));
        }
        Ok(())
    };
    let forbid_chain = |r: &str| -> Result<(), CliError> {
        if chain_opt.is_some() {
            return Err(CliError::Usage(format!(
                "rule '{r}' does not accept --chain"
            )));
        }
        Ok(())
    };
    let require_payee = |r: &str| -> Result<String, CliError> {
        let p = payee_opt.ok_or_else(|| {
            CliError::Usage(format!("per-payee rule '{r}' requires --payee <name>"))
        })?;
        validate_payee_name("--payee", p)?;
        Ok(p.to_string())
    };

    match normalized.as_str() {
        "fee_rate_cap" => {
            forbid_payee("fee_rate_cap", None)?;
            forbid_chain("fee_rate_cap")?;
            Ok(Setting::FeeRateCap(parse_u64_setting(
                "fee_rate_cap",
                val_str,
            )?))
        }
        "fee_cap" => {
            forbid_payee("fee_cap", None)?;
            forbid_chain("fee_cap")?;
            Ok(Setting::FeeCap(parse_u64_setting("fee_cap", val_str)?))
        }
        "payment_cap" => {
            forbid_payee("payment_cap", Some("payee_cap"))?;
            forbid_chain("payment_cap")?;
            Ok(Setting::PaymentCap(parse_u64_setting(
                "payment_cap",
                val_str,
            )?))
        }
        "day_cap" => {
            forbid_payee("day_cap", Some("payee_day_cap"))?;
            forbid_chain("day_cap")?;
            Ok(Setting::DayCap(parse_u64_setting("day_cap", val_str)?))
        }
        "month_cap" => {
            forbid_payee("month_cap", Some("payee_month_cap"))?;
            forbid_chain("month_cap")?;
            Ok(Setting::MonthCap(parse_u64_setting("month_cap", val_str)?))
        }
        "allow_rbf" => {
            forbid_payee("allow_rbf", None)?;
            forbid_chain("allow_rbf")?;
            Ok(Setting::AllowRbf(parse_bool_arg("allow_rbf", val_str)?))
        }
        "external_window" => {
            forbid_payee("external_window", None)?;
            forbid_chain("external_window")?;
            Ok(Setting::Window(
                Chain::External,
                parse_window_value("external_window", val_str)?,
            ))
        }
        "internal_window" => {
            forbid_payee("internal_window", None)?;
            forbid_chain("internal_window")?;
            Ok(Setting::Window(
                Chain::Internal,
                parse_window_value("internal_window", val_str)?,
            ))
        }
        "window" => {
            forbid_payee("window", None)?;
            let c = chain_opt.ok_or_else(|| {
                CliError::Usage(
                    "rule 'window' requires --chain <external|internal> (or use 'external_window' / 'internal_window')".into(),
                )
            })?;
            Ok(Setting::Window(c, parse_window_value("window", val_str)?))
        }
        "payee_cap" => {
            forbid_chain("payee_cap")?;
            let p = require_payee("payee_cap")?;
            Ok(Setting::PayeeCap(
                p,
                parse_opt_u64_setting("payee_cap", val_str)?,
            ))
        }
        "payee_day_cap" => {
            forbid_chain("payee_day_cap")?;
            let p = require_payee("payee_day_cap")?;
            Ok(Setting::PayeeDayCap(
                p,
                parse_opt_u64_setting("payee_day_cap", val_str)?,
            ))
        }
        "payee_month_cap" => {
            forbid_chain("payee_month_cap")?;
            let p = require_payee("payee_month_cap")?;
            Ok(Setting::PayeeMonthCap(
                p,
                parse_opt_u64_setting("payee_month_cap", val_str)?,
            ))
        }
        "cooling_off" => {
            forbid_chain("cooling_off")?;
            let p = require_payee("cooling_off")?;
            Ok(Setting::CoolingOff(
                p,
                parse_u64_setting("cooling_off", val_str)?,
            ))
        }
        other => Err(CliError::Usage(format!(
            "unknown --rule '{other}'; expected fee_rate_cap, fee_cap, payment_cap, day_cap, month_cap, allow_rbf, external_window, internal_window, window, payee_cap, payee_day_cap, payee_month_cap, or cooling_off"
        ))),
    }
}

pub(crate) fn run_set_rule(args: &[String]) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut rule_arg: Option<&str> = None;
    let mut value_arg: Option<&str> = None;
    let mut payee_arg: Option<&str> = None;
    let mut chain_arg: Option<Chain> = None;
    let mut as_json = false;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--rule" => rule_arg = Some(next_arg(args, &mut i, "--rule")?),
            "--value" => value_arg = Some(next_arg(args, &mut i, "--value")?),
            "--payee" => payee_arg = Some(next_arg(args, &mut i, "--payee")?),
            "--chain" => chain_arg = Some(parse_chain_name(next_arg(args, &mut i, "--chain")?)?),
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                overrides.now = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?,
                );
            }
            "--json" => as_json = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'set-rule'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'set-rule' requires --context <file>".into()))?;
    let st_file =
        state_path.ok_or_else(|| CliError::Usage("'set-rule' requires --state <file>".into()))?;
    let rule_raw =
        rule_arg.ok_or_else(|| CliError::Usage("'set-rule' requires --rule <rule>".into()))?;
    let setting = build_setting(rule_raw, value_arg, payee_arg, chain_arg)?;

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, Some(st_file))?;

    let mut store = JsonStateStore::new(st_file, loaded.network);
    let _state_lock = store.lock()?;
    let existed = store.exists()?;
    let mut st = store.load_or_seed(&loaded.ctx)?;
    reconcile_spends_if_any(&mut st, &mut store, existed, &loaded, &chain_res)?;

    let clocks = Clocks::new(loaded.ctx.now, loaded.ctx.chain.mtp);
    let settled = st.settled(clocks);
    let delayed = is_loosening(&settled, &setting);

    // Static bounds and payee existence before chain-freshness checks (§5.6).
    if let Some(p_name) = setting_payee(&setting) {
        if !st.payees.iter().any(|e| e.name == p_name) {
            return map_state_error(state::Error::UnknownPayee, as_json, &chain_res.warning);
        }
    }
    match &setting {
        Setting::CoolingOff(_, v) if *v < DAY => {
            return map_state_error(
                state::Error::CoolingOffTooShort,
                as_json,
                &chain_res.warning,
            );
        }
        Setting::Window(_, v) if *v > MAX_WINDOW => {
            return map_state_error(state::Error::WindowTooLarge, as_json, &chain_res.warning);
        }
        // Only a widening can bring an enrolled payee script inside the owner
        // derivation window; narrowing (tightening) needs no derived keys.
        Setting::Window(c, v) if delayed && !st.payees.is_empty() => {
            let check_acct = account_covering_chain(&loaded, *c, *v)?;
            for payee in &st.payees {
                for addr in &payee.addresses {
                    if rules::locate(&check_acct, &addr.script).is_some() {
                        return Ok(refusal_output(
                            Decision::Reject,
                            "own_script",
                            &format!(
                                "widening window would collide with enrolled payee '{}' derived from the owner's own account (§4.2)",
                                payee.name
                            ),
                            as_json,
                            &chain_res.warning,
                        ));
                    }
                }
            }
        }
        _ => {}
    }

    if delayed && !is_chain_fresh(&loaded, &chain_res) {
        return Ok(refusal_output(
            Decision::Hold,
            "stale_chain_data",
            "fresh synced chain data (within 24h) is required to schedule a rule loosening (§4.3, §5.5)",
            as_json,
            &chain_res.warning,
        ));
    }

    match st.set(&mut store, setting.clone(), clocks) {
        Ok(effective_at) => {
            let stdout = if as_json {
                let mut s = json!({
                    "status": "ok",
                    "network": network_name(loaded.network),
                    "delayed": delayed,
                    "effective_at": effective_at,
                    "setting": encode_setting(&setting),
                })
                .to_string();
                s.push('\n');
                s.into_bytes()
            } else if delayed {
                format!(
                    "RULE_QUEUED: effective_at={effective_at} {}\n",
                    encode_setting(&setting)
                )
                .into_bytes()
            } else {
                format!(
                    "RULE_APPLIED: effective_at={effective_at} {}\n",
                    encode_setting(&setting)
                )
                .into_bytes()
            };
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: chain_res.warning,
            })
        }
        Err(err) => map_state_error(err, as_json, &chain_res.warning),
    }
}

pub(crate) fn run_show_state(args: &[String]) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut network_arg: Option<Network> = None;
    let mut now_arg: Option<u64> = None;
    let mut mtp_arg: Option<u64> = None;
    let mut as_json = false;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--network" => {
                network_arg = Some(parse_network(next_arg(args, &mut i, "--network")?)?);
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                let ts: u64 = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?;
                now_arg = Some(ts);
                overrides.now = Some(ts);
            }
            "--mtp" => {
                let v = next_arg(args, &mut i, "--mtp")?;
                mtp_arg = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --mtp timestamp '{v}'")))?,
                );
            }
            "--json" => as_json = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'show-state'"
                )));
            }
        }
        i += 1;
    }

    let st_file =
        state_path.ok_or_else(|| CliError::Usage("'show-state' requires --state <file>".into()))?;

    let (net, clocks_opt, warning) = match context_path {
        Some(ctx_file) => {
            if mtp_arg.is_some() {
                return Err(CliError::Usage(
                    "--mtp cannot be combined with --context on 'show-state'".into(),
                ));
            }
            let (loaded, chain_res) =
                load_context_with_overrides_and_chain(ctx_file, &overrides, Some(st_file))?;
            if let Some(explicit_net) = network_arg {
                if explicit_net != loaded.network {
                    return Err(CliError::Usage(format!(
                        "--network '{}' disagrees with --context network '{}'",
                        network_name(explicit_net),
                        network_name(loaded.network)
                    )));
                }
            }
            // Only evaluate settled deadlines when the chain reading is synced;
            // passing an unsynced mtp=0 would misreport deadlines, and L-261220-t1sx
            // forbids substituting Clocks::new(now, now).
            let clocks =
                (!chain_res.unsynced).then(|| Clocks::new(loaded.ctx.now, loaded.ctx.chain.mtp));
            (loaded.network, clocks, chain_res.warning)
        }
        None => {
            if overrides.chain.is_active() {
                return Err(CliError::Usage(
                    "chain-source flags (--electrum / --chain-cache) on 'show-state' require --context <file>".into(),
                ));
            }
            let net = network_arg.ok_or_else(|| {
                CliError::Usage("'show-state' requires --network <net> or --context <file>".into())
            })?;
            let clocks = match (now_arg, mtp_arg) {
                (Some(n), Some(m)) => Some(Clocks::new(n, m)),
                (None, None) => None,
                _ => {
                    return Err(CliError::Usage(
                        "'show-state' without --context requires both --now and --mtp together to evaluate deadlines".into(),
                    ));
                }
            };
            (net, clocks, String::new())
        }
    };

    let store = JsonStateStore::new(st_file, net);
    let _state_lock = store.lock()?;
    let st = store.load_existing()?;
    let settled_opt = clocks_opt.map(|c| (c, st.settled(c)));
    let active = settled_opt.as_ref().map_or(&st, |(_, s)| s);

    if as_json {
        let payees_json: Vec<Value> = active
            .payees
            .iter()
            .map(|p| {
                let addrs: Vec<Value> = p
                    .addresses
                    .iter()
                    .map(|a| {
                        let ends_at = u128::from(a.added_at) + u128::from(p.cooling_off);
                        let in_cooling = clocks_opt.map(|c| !c.rule().reached(ends_at));
                        json!({
                            "address": encode_script_address(net, &a.script),
                            "script": hex_encode(&a.script),
                            "usable": rules::script_kind(&a.script).standard(),
                            "added_at": a.added_at,
                            "method": method_name(a.method),
                            "cooling_off_ends_at": a.added_at.saturating_add(p.cooling_off),
                            "in_cooling_off": in_cooling,
                        })
                    })
                    .collect();
                json!({
                    "name": p.name,
                    "cooling_off": p.cooling_off,
                    "cap": p.cap,
                    "day_cap": p.day_cap,
                    "month_cap": p.month_cap,
                    "addresses": addrs,
                })
            })
            .collect();

        let pending_json: Vec<Value> = st
            .pending
            .iter()
            .map(|(at, s)| {
                let due = clocks_opt.map(|c| c.rule().reached(u128::from(*at)));
                json!({
                    "effective_at": at,
                    "due": due,
                    "setting": encode_setting(s),
                })
            })
            .collect();

        let settled_json = settled_opt.as_ref().map(|(_, settled)| {
            let raw_settled = encode_state_json(settled);
            json!({
                "rules": raw_settled["rules"],
                "window": raw_settled["window"],
                "payees": raw_settled["payees"],
            })
        });

        let stored_raw = encode_state_json(&st);
        let mut out = json!({
            "status": "ok",
            "network": network_name(net),
            "stored": {
                "rules": stored_raw["rules"],
                "window": stored_raw["window"],
                "payees": stored_raw["payees"],
            },
            "settled": settled_json,
            "pending": pending_json,
            "payees": payees_json,
            "approvals": stored_raw["approvals"],
            "spent": stored_raw["spent"],
        })
        .to_string();
        out.push('\n');
        return Ok(RunOutput {
            exit_code: EXIT_MATCH,
            stdout: out.into_bytes(),
            stderr: warning,
        });
    }

    let mut lines = Vec::new();
    lines.push(format!("NETWORK: {}", network_name(net)));
    lines.push(format!(
        "RULES{}: fee_rate_cap={} fee_cap={} payment_cap={} day_cap={} month_cap={} allow_rbf={}",
        if settled_opt.is_some() {
            " (settled)"
        } else {
            " (stored)"
        },
        active.rules.fee_rate_cap,
        active.rules.fee_cap,
        active.rules.payment_cap,
        active.rules.day_cap,
        active.rules.month_cap,
        active.rules.allow_rbf,
    ));
    lines.push(format!(
        "WINDOW: external={} internal={}",
        active.window.external, active.window.internal
    ));
    lines.push(format!("PAYEES: {}", active.payees.len()));
    for p in &active.payees {
        lines.push(format!(
            "  - {} (addresses={}, cooling_off={}s, cap={:?}, day_cap={:?}, month_cap={:?})",
            p.name,
            p.addresses.len(),
            p.cooling_off,
            p.cap,
            p.day_cap,
            p.month_cap
        ));
        for a in &p.addresses {
            if !rules::script_kind(&a.script).standard() {
                let shown = encode_script_address(net, &a.script)
                    .unwrap_or_else(|| hex_encode(&a.script));
                lines.push(format!("    unusable address type: {shown}"));
            }
        }
    }
    lines.push(format!("PENDING_LOOSENINGS: {}", st.pending.len()));
    for (at, s) in &st.pending {
        lines.push(format!("  - effective_at={at} {}", encode_setting(s)));
    }
    let held_count = st
        .approvals
        .iter()
        .filter(|a| a.status == Status::Held)
        .count();
    let released_count = st
        .approvals
        .iter()
        .filter(|a| a.status == Status::Released)
        .count();
    let mined_count = st
        .approvals
        .iter()
        .filter(|a| a.status == Status::Mined)
        .count();
    let voided_count = st
        .approvals
        .iter()
        .filter(|a| a.status == Status::Voided)
        .count();
    lines.push(format!(
        "APPROVALS: total={} held={held_count} released={released_count} mined={mined_count} voided={voided_count} spent_tombstones={}",
        st.approvals.len(),
        st.spent.len()
    ));
    let mut text = lines.join("\n");
    text.push('\n');
    Ok(RunOutput {
        exit_code: EXIT_MATCH,
        stdout: text.into_bytes(),
        stderr: warning,
    })
}

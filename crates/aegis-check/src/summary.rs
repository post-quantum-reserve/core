//! The summary screen (§6) as data. Every value is computed from the decoded
//! bytes and the owner's context; an amount the checker could not establish is
//! `None` (shown as unknown, never as zero). Outputs and inputs keep their
//! transaction order, so two transactions that differ only in output order
//! give different summaries.
//!
//! Display strings (BTC amounts, grouped addresses, sat/vB) are produced here
//! too, so every front end shows the same text.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::address::{address, grouped, Network};
use crate::rules::{
    findings, input_funding, nominal_vsize, output_roles, release_time, verdict, Amount, Chain,
    Context, Decision, Finding, FundingSource, OutPoint, OutputRole, Psbt, ScriptKind, Txid,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// An enrolled payee, by name.
    Payee(String),
    /// Change to internal address N.
    Change(u32),
    /// Back to the owner's receive address N (transfers to self only).
    SelfOut(u32),
    /// Not the owner's and not enrolled: shown in red.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputLine {
    pub role: Role,
    pub sats: u64,
    /// `sats` in BTC with eight decimals, e.g. "0.00050000".
    pub btc: String,
    /// `None` for a script with no address (OP_RETURN, nonstandard).
    pub address: Option<String>,
    /// The address in groups of four characters.
    pub address_grouped: Option<String>,
    pub script: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputLine {
    pub outpoint: OutPoint,
    /// The txid as block explorers display it (byte-reversed hex).
    pub txid_display: String,
    /// The amount, or `None` when the checker could not establish it, when
    /// any finding disputes this input's funding or the transaction spends it
    /// twice, or when it rests on a Taproot `WITNESS_UTXO` claim in an account
    /// that is not Taproot or claims a script the owner does not hold. A
    /// verified amount is shown even for a script the owner does not hold.
    pub sats: Option<u64>,
    /// Where `sats` came from; `None` exactly when `sats` is.
    pub source: Option<FundingSource>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub decision: Decision,
    /// The reasons for a WAIT, HOLD or REJECT, in the checker's order.
    pub findings: Vec<Finding>,
    /// The network the account is bound to; anything but mainnet is highlighted.
    pub network: Network,
    pub txid: Txid,
    pub outputs: Vec<OutputLine>,
    pub inputs: Vec<InputLine>,
    /// Established inputs minus outputs, when every input's funding is
    /// established (includes Taproot claims in a P2TR account; see `InputLine::source`).
    pub fee: Option<u64>,
    /// The nominal virtual size the fee cap uses (§5.2).
    pub vsize: u64,
    /// The fee rate over `vsize`, in sat/vB rounded up to two decimals.
    pub fee_rate: Option<String>,
    /// Established inputs minus change and self outputs: all payee outputs plus
    /// fee (same funding as `fee`).
    pub debit: Option<u64>,
    /// For WAIT: the time the timed hold releases at if confirmed now (§5.6),
    /// or at the existing hold record's release. Release needs both the phone
    /// clock and the median time past of a freshly synced tip to pass it, so
    /// it can already be past on the phone clock while the chain lags.
    pub release_time: Option<u128>,
}

/// Satoshis as BTC with exactly eight decimals.
pub fn btc(sats: u64) -> String {
    let frac = sats % 100_000_000;
    let mut s = alloc::format!("{}.", sats / 100_000_000);
    let digits = alloc::format!("{frac}");
    for _ in digits.len()..8 {
        s.push('0');
    }
    s.push_str(&digits);
    s
}

/// `fee / vsize` in sat/vB, rounded up to two decimals, so the screen never
/// shows a rate below the true nominal rate.
pub fn fee_rate(fee: u64, vsize: u64) -> Option<String> {
    if vsize == 0 {
        return None;
    }
    let hundredths = (fee as u128 * 100).div_ceil(vsize as u128);
    Some(alloc::format!(
        "{}.{:02}",
        hundredths / 100,
        hundredths % 100
    ))
}

fn display_txid(t: &Txid) -> String {
    let mut s = String::with_capacity(64);
    for b in t.iter().rev() {
        s.push_str(&alloc::format!("{b:02x}"));
    }
    s
}

/// The summary of a decoded PSBT under `ctx` on `network`.
pub fn summarize(ctx: &Context, p: &Psbt, network: Network) -> Summary {
    let fs = findings(ctx, p);
    let decision = verdict(&fs);
    // Funding the summary may show: none for an input whose evidence a
    // finding disputes or that the transaction spends twice, and a Taproot
    // claim only in a Taproot account and only for a script the owner holds
    // (nothing verifies a claim on someone else's script).
    // One pass over the findings, so the work stays O(n log n) on a large PSBT.
    let mut disputed_set: BTreeSet<(Txid, u32)> = BTreeSet::new();
    let mut not_owned_set: BTreeSet<(Txid, u32)> = BTreeSet::new();
    for f in &fs {
        match f {
            Finding::PrevTxMismatch(x)
            | Finding::PrevIndexMissing(x)
            | Finding::FundingConflict(x)
            | Finding::FundingMissing(x)
            | Finding::DuplicateInput(x) => {
                disputed_set.insert((x.txid, x.vout));
            }
            Finding::InputNotOwned(x) => {
                not_owned_set.insert((x.txid, x.vout));
            }
            _ => {}
        }
    }
    let funding: Vec<_> = input_funding(ctx, p)
        .into_iter()
        .zip(&p.inputs)
        .map(|(f, i)| {
            let o = (i.prevout.txid, i.prevout.vout);
            f.filter(|f| {
                !disputed_set.contains(&o)
                    && (f.source == FundingSource::Verified
                        || (ctx.account.kind == ScriptKind::P2tr && !not_owned_set.contains(&o)))
            })
        })
        .collect();
    let roles = output_roles(ctx, p);

    let outputs: Vec<OutputLine> = p
        .outputs
        .iter()
        .zip(roles)
        .map(|(o, r)| {
            let addr = address(network, &o.txout.script);
            OutputLine {
                role: match r {
                    OutputRole::Payee(n) => Role::Payee(n),
                    OutputRole::Change(k) if k.chain == Chain::Internal => Role::Change(k.index),
                    OutputRole::SelfOut(k) if k.chain == Chain::External => Role::SelfOut(k.index),
                    _ => Role::Unknown,
                },
                sats: o.txout.value,
                btc: btc(o.txout.value),
                address_grouped: addr.as_deref().map(grouped),
                address: addr,
                script: o.txout.script.clone(),
            }
        })
        .collect();

    let inputs: Vec<InputLine> = p
        .inputs
        .iter()
        .zip(&funding)
        .map(|(i, f)| InputLine {
            outpoint: i.prevout,
            txid_display: display_txid(&i.prevout.txid),
            sats: f.as_ref().map(|f| f.txout.value),
            source: f.as_ref().map(|f| f.source),
        })
        .collect();

    let in_sum: Option<Amount> = funding
        .iter()
        .map(|f| f.as_ref().map(|f| f.txout.value as Amount))
        .sum();
    let out_sum: Amount = outputs.iter().map(|o| o.sats as Amount).sum();
    let owner_return: Amount = outputs
        .iter()
        .filter(|o| matches!(o.role, Role::Change(_) | Role::SelfOut(_)))
        .map(|o| o.sats as Amount)
        .sum();
    let fee = in_sum
        .and_then(|i| i.checked_sub(out_sum))
        .and_then(|f| u64::try_from(f).ok());
    let debit = in_sum
        .filter(|&i| i >= out_sum)
        .and_then(|i| i.checked_sub(owner_return))
        .and_then(|d| u64::try_from(d).ok());
    let vsize = nominal_vsize(ctx.account.kind, p);

    Summary {
        decision,
        release_time: if decision == Decision::Wait {
            release_time(ctx, p, &fs)
        } else {
            None
        },
        findings: fs,
        network,
        txid: p.txid,
        outputs,
        inputs,
        fee,
        vsize,
        fee_rate: fee.and_then(|f| fee_rate(f, vsize)),
        debit,
    }
}

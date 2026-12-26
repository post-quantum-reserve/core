//! The checker rules: a port of `lean/aegis-checker/AegisChecker/RulesSpec.lean`.
//!
//! Every function here mirrors the Lean definition of the same name (in
//! `snake_case`), in the same order, so a reviewer can read the two side by side.
//! The Lean file is the specification; where the two differ, this file is wrong.
//! Another exception is [`tally`] at the end, which has no Lean counterpart:
//! the state layer's bookkeeping is tested, not modelled in Lean.
//!
//! Exceptions: `owner_keys` (after `locate`, which it equals as a map),
//! `Place` (with [`Finding`]), `OutputRole`, `output_roles`, `FundingSource`,
//! `Funding`, `input_funding`, `release_time` and `cooling_off_ends` (after
//! `has_payee`), `PayeeTotals` and `payee_totals` (before
//! `payee_cap_findings`), and `located_findings` (before `findings`) have no
//! Lean counterpart. They expose `locate`, `classify`, `funding`, per-output
//! cooling-off end times, per-payee cap totals, each finding's position and the
//! §5.6 release time for the summary (§6), the Relay rebuild (§3.1) and the
//! refused-payment report (§7.1). `clocks` and
//! `synced_within` (before `clock`) name the clock comparisons the Lean rules
//! write inline; [`crate::time`] holds the only two ways to combine the clocks.
//! The funding evidence functions (`trusted`, `claimed`, `allTaproot`,
//! `funding`) sit in a private module. `funding` returns `Established` in
//! place of Lean's bare `TxOut` and takes `allTaproot` as `AllTaproot`, so
//! input amounts are read only from funding the rules accept; the values are
//! the same.
//!
//! Differences forced by machine integers, all chosen so the result equals the
//! Lean result on every input this crate can represent:
//!
//! * Amounts are `u64` on the wire. Every sum is taken in `u128`, which cannot
//!   overflow for any list that fits in memory, so a total above `MAX_MONEY` is
//!   seen as such (the Lean rules use unbounded `Nat`).
//! * Subtraction saturates at zero where Lean's `Nat` subtraction does:
//!   `est - out_sum` and `est - owner_return` in [`partial_amount_findings`] and
//!   `tip - 100` in [`locktime_allowed`] (Lean `tipAtConfirm - 100` too).
//! * Times, heights and window bounds are `u64`; the sums `enrolled_at +
//!   cooling_off`, `confirmed_at + day`, `synced_at + day` (or `+ 3600`) and
//!   `time + len` are widened to `u128` by `plus` and compared exactly, as
//!   Lean's `Nat` sums are. Only the subtractions listed above saturate.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::time::{Clocks, RuleTime};

pub type Bytes = Vec<u8>;
pub type Txid = [u8; 32];
/// Computed totals: wide enough that no sum of `u64` amounts overflows.
pub type Amount = u128;

// ---------------------------------------------------------------- Scripts

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptKind {
    P2wpkh,
    P2wsh,
    P2tr,
    P2pkh,
    P2sh,
    OpReturn,
    Other,
}

/// Output script templates (`scriptKind`).
pub fn script_kind(s: &[u8]) -> ScriptKind {
    if s.len() == 22 && s.starts_with(&[0x00, 0x14]) {
        ScriptKind::P2wpkh
    } else if s.len() == 34 && s.starts_with(&[0x00, 0x20]) {
        ScriptKind::P2wsh
    } else if s.len() == 34 && s.starts_with(&[0x51, 0x20]) {
        ScriptKind::P2tr
    } else if s.len() == 25 && s.starts_with(&[0x76, 0xa9, 0x14]) && s.ends_with(&[0x88, 0xac]) {
        ScriptKind::P2pkh
    } else if s.len() == 23 && s.starts_with(&[0xa9, 0x14]) && s.ends_with(&[0x87]) {
        ScriptKind::P2sh
    } else if s.first() == Some(&0x6a) {
        ScriptKind::OpReturn
    } else {
        ScriptKind::Other
    }
}

impl ScriptKind {
    pub fn standard(self) -> bool {
        !matches!(self, ScriptKind::OpReturn | ScriptKind::Other)
    }
}

/// 21 million BTC in satoshis (Bitcoin Core `MAX_MONEY`).
pub const MAX_MONEY: Amount = 2_100_000_000_000_000;

// ---------------------------------------------------------------- Decoded PSBT

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Txid,
    pub vout: u32,
}

/// A `NON_WITNESS_UTXO`: the decoder's hash of the supplied transaction and its outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevTx {
    pub txid: Txid,
    pub outputs: Vec<TxOut>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    External,
    Internal,
}

/// Key, master fingerprint and full path, as in a PSBT derivation entry. For
/// P2TR the key is the 32-byte x-only internal key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOrigin {
    pub key: Bytes,
    pub fingerprint: [u8; 4],
    pub path: Vec<u32>,
}

/// One `BIP32_DERIVATION` (`tap = false`) or `TAP_BIP32_DERIVATION` (`tap = true`) entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derivation {
    pub origin: KeyOrigin,
    pub tap: bool,
    pub leaf_hashes: Vec<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GlobalKey {
    UnsignedTx,
    Xpub,
    TxVersion,
    FallbackLocktime,
    InputCount,
    OutputCount,
    TxModifiable(u8),
    Version,
    Proprietary,
    Other(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputKey {
    NonWitnessUtxo,
    WitnessUtxo,
    PartialSig,
    SighashType,
    RedeemScript,
    WitnessScript,
    Bip32Derivation,
    FinalScriptSig,
    FinalScriptWitness,
    PreviousTxid,
    OutputIndex,
    Sequence,
    RequiredTimeLocktime,
    RequiredHeightLocktime,
    TapKeySig,
    TapScriptSig,
    TapLeafScript,
    TapBip32Derivation,
    TapInternalKey,
    TapMerkleRoot,
    Proprietary,
    Other(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutputKey {
    RedeemScript,
    WitnessScript,
    Bip32Derivation,
    Amount,
    Script,
    TapInternalKey,
    TapTree,
    TapBip32Derivation,
    Proprietary,
    Other(u64),
}

/// One PSBT input. `keys` lists every key type the decoder found in the input
/// map; the other fields are the decoded values of the allowlisted keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub prevout: OutPoint,
    pub sequence: u32,
    pub keys: Vec<InputKey>,
    pub non_witness_utxo: Option<PrevTx>,
    pub witness_utxo: Option<TxOut>,
    pub sighash: Option<u32>,
    pub derivations: Vec<Derivation>,
    pub tap_internal_key: Option<Bytes>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub txout: TxOut,
    pub keys: Vec<OutputKey>,
    pub derivations: Vec<Derivation>,
    pub tap_internal_key: Option<Bytes>,
}

/// A decoded PSBT (version 0 or 2). `txid` is the decoder's hash of the unsigned transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Psbt {
    pub psbt_version: u32,
    pub global_keys: Vec<GlobalKey>,
    pub txid: Txid,
    pub tx_version: u32,
    pub locktime: u32,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
}

// ---------------------------------------------------------------- Owner context

/// One address the phone derived itself from the enrolled account (§4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedKey {
    pub chain: Chain,
    pub index: u32,
    pub script: Bytes,
    pub origin: KeyOrigin,
}

/// A value for each chain; Lean's `Chain → α`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerChain<T> {
    pub external: T,
    pub internal: T,
}

impl<T: Copy> PerChain<T> {
    pub fn get(&self, c: Chain) -> T {
        match c {
            Chain::External => self.external,
            Chain::Internal => self.internal,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub kind: ScriptKind,
    pub fingerprint: [u8; 4],
    pub keys: Vec<DerivedKey>,
    /// Highest index seen used on each chain (`None` stands for −1).
    pub highest_used: PerChain<Option<u32>>,
    /// Receive gap limit (external) and change window (internal), §5.3.
    pub window: PerChain<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payee {
    pub name: alloc::string::String,
    pub scripts: Vec<Bytes>,
    /// Unix time the cooling-off period started (§4.2).
    pub enrolled_at: u64,
    /// Cooling-off length in seconds; zero when waived.
    pub cooling_off: u64,
    pub cap: Option<u64>,
    pub day_cap: Option<u64>,
    pub month_cap: Option<u64>,
}

/// One output an approval paid to a payee: the payee's name when the owner
/// confirmed, the script and the amount in satoshis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid {
    pub payee: alloc::string::String,
    /// Empty in a record written before scripts were kept.
    pub script: Bytes,
    pub amount: u64,
}

/// An earlier approval, counted in the rolling caps (§5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub txid: Txid,
    pub time: u64,
    pub debit: u64,
    /// One of its inputs is confirmed spent by a different transaction.
    pub voided: bool,
    /// What it paid to payees, one entry for each such output.
    pub paid: Vec<Paid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub fee_rate_cap: u64,
    pub fee_cap: u64,
    pub payment_cap: u64,
    pub day_cap: u64,
    pub month_cap: u64,
    pub allow_rbf: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    pub tip: u64,
    pub synced_at: u64,
    /// Funding outputs from the phone's own chain source (§5.5).
    pub utxos: Vec<(OutPoint, TxOut)>,
    /// Scripts in chain history.
    pub used: Vec<Bytes>,
    /// Change and self scripts reserved when the owner confirmed an approval,
    /// with that approval's unsigned txid (§5.3).
    pub reserved: Vec<(Bytes, Txid)>,
    /// Verified confirmations of funding outputs, where the chain source knows them.
    pub confirmations: Vec<(OutPoint, u64)>,
    /// Median time past of the synced tip. Every time rule reads the earlier of
    /// it and the phone clock (`clock`, §3.1).
    pub mtp: u64,
}

/// The caps a timed hold can cover (§5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapKind {
    Payee(alloc::string::String),
    PayeeDay(alloc::string::String),
    PayeeMonth(alloc::string::String),
    Payment,
    Day,
    Month,
}

/// §5.6: what the phone wrote durably when the owner confirmed a WAIT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldRecord {
    /// The exact unsigned transaction the owner confirmed.
    pub txid: Txid,
    pub confirmed_at: u64,
    /// The tip at Confirm, which sets the locktime lower bound at release.
    pub tip_at_confirm: u64,
    /// The caps that were exceeded at Confirm, each with its limit at that time.
    pub caps: Vec<(CapKind, u64)>,
}

/// An intended payment (§5.2): an amount the owner entered on the phone, or a
/// BIP 21 request scanned with the phone camera, which also fixes the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intended {
    pub payee: alloc::string::String,
    pub amount: u64,
    /// The BIP 21 request's address, as a script; `None` for a manual entry.
    pub script: Option<Bytes>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub now: u64,
    pub account: Account,
    pub payees: Vec<Payee>,
    pub rules: Rules,
    pub history: Vec<Approval>,
    pub chain: ChainState,
    /// The intended payment, when the owner entered or scanned one (§5.2).
    pub intended: Option<Intended>,
    /// The timed-hold record, when the owner confirmed a WAIT (§5.6).
    pub hold: Option<HoldRecord>,
}

// ---------------------------------------------------------------- Findings and decision

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// §5.6, in rising precedence: MATCH, WAIT, HOLD, REJECT.
pub enum Decision {
    Matched,
    Wait,
    Hold,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    // Unsupported input or configuration (HOLD)
    UnsupportedAccount,
    UnsupportedPsbtVersion,
    WindowTooLarge,
    StaleChainData,
    StaleTip,
    // Structure (REJECT)
    NoInputs,
    NoOutputs,
    DuplicateInput(OutPoint),
    // PSBT key allowlist (HOLD)
    GlobalKeyNotAllowed(GlobalKey),
    InputKeyNotAllowed(OutPoint, InputKey),
    OutputKeyNotAllowed(Bytes, OutputKey),
    // Funding evidence
    PrevTxMismatch(OutPoint),
    PrevIndexMissing(OutPoint),
    FundingConflict(OutPoint),
    FundingMissing(OutPoint),
    InputNotOwned(OutPoint),
    // Signer metadata (REJECT)
    SighashNotAllowed(OutPoint),
    InputDerivationMismatch(OutPoint),
    OutputDerivationMismatch(Bytes),
    OutputClaimsOwner(Bytes),
    // Outputs
    NonStandardOutput(Bytes),
    UnknownOutput(Bytes),
    SelfInPayment(Bytes),
    SplitChange,
    PayeeCoolingOff(alloc::string::String),
    // Amounts (REJECT)
    AmountOutOfRange,
    OutputsExceedInputs,
    FeeOverCap {
        fee: Amount,
        cap: Amount,
    },
    PayeeCapExceeded(alloc::string::String),
    PaymentCapExceeded(Amount),
    DayCapExceeded(Amount),
    MonthCapExceeded(Amount),
    // Timelocks and replacement
    VersionNotTwo,
    LocktimeNotAllowed,
    RelativeTimelock(OutPoint),
    RelativeLockAge(OutPoint),
    RbfNotAllowed,
    // Added with spec v0.2 revisions (REJECT)
    DustOutput(Bytes),
    IntendedAmountMismatch(alloc::string::String),
    UnintendedPayee(Bytes),
    PayeeDayCapExceeded(alloc::string::String),
    PayeeMonthCapExceeded(alloc::string::String),
    // Intended payment output count and BIP 21 address (REJECT)
    IntendedOutputCount(alloc::string::String),
    IntendedScriptMismatch(alloc::string::String),
    /// A hold over a cap that has not run its 24 hours on `clock` (WAIT).
    HoldNotReleased,
}

/// Which part of the payment or payee book a [`Finding`] is about. Not in Lean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Payment,
    Input(usize),
    Output(usize),
    Payee(usize),
}

impl Finding {
    /// §7 mismatch response is narrower than §5.6 REJECT. In particular
    /// neither an input derivation mismatch nor a high fee alone qualifies.
    pub fn is_tampering(&self) -> bool {
        use Finding::*;
        // Exhaustive, no wildcard: a new variant does not compile until it is
        // classified (Muse on #263 at 99574a5).
        match self {
            UnknownOutput { .. }
            | SelfInPayment { .. }
            | OutputClaimsOwner { .. }
            | RelativeTimelock { .. }
            | PrevTxMismatch { .. }
            | PrevIndexMissing { .. }
            | FundingConflict { .. }
            | SighashNotAllowed { .. }
            | IntendedAmountMismatch { .. }
            | UnintendedPayee { .. }
            | IntendedOutputCount { .. }
            | IntendedScriptMismatch { .. } => true,
            UnsupportedAccount
            | UnsupportedPsbtVersion
            | WindowTooLarge
            | StaleChainData
            | StaleTip
            | NoInputs
            | NoOutputs
            | DuplicateInput { .. }
            | GlobalKeyNotAllowed { .. }
            | InputKeyNotAllowed { .. }
            | OutputKeyNotAllowed { .. }
            | FundingMissing { .. }
            | InputNotOwned { .. }
            | InputDerivationMismatch { .. }
            | OutputDerivationMismatch { .. }
            | NonStandardOutput { .. }
            | SplitChange
            | PayeeCoolingOff { .. }
            | AmountOutOfRange
            | OutputsExceedInputs
            | FeeOverCap { .. }
            | PayeeCapExceeded { .. }
            | PaymentCapExceeded { .. }
            | DayCapExceeded { .. }
            | MonthCapExceeded { .. }
            | VersionNotTwo
            | LocktimeNotAllowed
            | RelativeLockAge { .. }
            | RbfNotAllowed
            | DustOutput { .. }
            | PayeeDayCapExceeded { .. }
            | PayeeMonthCapExceeded { .. }
            | HoldNotReleased => false,
        }
    }

    pub fn severity(&self) -> Decision {
        use Finding::*;
        match self {
            UnsupportedAccount
            | UnsupportedPsbtVersion
            | WindowTooLarge
            | StaleChainData
            | StaleTip
            | GlobalKeyNotAllowed(_)
            | InputKeyNotAllowed(..)
            | OutputKeyNotAllowed(..)
            | FundingMissing(_)
            | InputNotOwned(_)
            | SplitChange
            | VersionNotTwo
            | LocktimeNotAllowed
            | RelativeLockAge(_)
            | RbfNotAllowed => Decision::Hold,
            PayeeCoolingOff(_)
            | PayeeCapExceeded(_)
            | PayeeDayCapExceeded(_)
            | PayeeMonthCapExceeded(_)
            | PaymentCapExceeded(_)
            | DayCapExceeded(_)
            | MonthCapExceeded(_)
            | HoldNotReleased => Decision::Wait,
            _ => Decision::Reject,
        }
    }
}

/// §5.6: a definite violation takes precedence over missing evidence, either
/// takes precedence over a timed hold, and MATCH needs every check to pass.
pub fn verdict(fs: &[Finding]) -> Decision {
    if fs.iter().any(|f| f.severity() == Decision::Reject) {
        Decision::Reject
    } else if fs.iter().any(|f| f.severity() == Decision::Hold) {
        Decision::Hold
    } else if fs.is_empty() {
        Decision::Matched
    } else {
        Decision::Wait
    }
}

fn need(ok: bool, f: Finding) -> Vec<Finding> {
    if ok {
        Vec::new()
    } else {
        alloc::vec![f]
    }
}

pub const DAY: u64 = 86400;

// ---------------------------------------------------------------- Timed hold (§5.6)

/// The hold record, only when it is for this exact unsigned transaction.
fn hold_for<'a>(ctx: &'a Context, p: &Psbt) -> Option<&'a HoldRecord> {
    ctx.hold.as_ref().filter(|h| h.txid == p.txid)
}

fn clocks(ctx: &Context) -> Clocks {
    Clocks::new(ctx.now, ctx.chain.mtp)
}

/// The phone clock is within `secs` of the last sync, on the phone clock.
fn synced_within(ctx: &Context, secs: u64) -> bool {
    clocks(ctx).synced_within(ctx.chain.synced_at, secs)
}

/// The time the cooling-off, hold and rolling-window rules read: the earlier
/// of the phone clock and the synced tip's median time past, with or without a
/// hold record, so moving the phone clock forward shortens nothing (§3.1).
fn clock(ctx: &Context, _p: &Psbt) -> RuleTime {
    clocks(ctx).rule()
}

/// §5.6: a hold over a cap lasts until 24 hours after Confirm on `clock`,
/// whatever the rolling totals have done since. A hold for cooling-off only
/// (no caps) ends with the cooling-off rule.
fn hold_findings(ctx: &Context, p: &Psbt) -> Vec<Finding> {
    match hold_for(ctx, p) {
        Some(h) => need(
            h.caps.is_empty() || clock(ctx, p).reached(plus(h.confirmed_at, DAY)),
            Finding::HoldNotReleased,
        ),
        None => Vec::new(),
    }
}

/// A time sum with Lean's exact `Nat` semantics: in `u128` it cannot overflow,
/// so no comparison flips near `u64::MAX`.
fn plus(t: u64, d: u64) -> u128 {
    t as u128 + d as u128
}

/// Cooling-off lasts at least 24 hours whatever the entry says (§4.2).
fn cooling_end(e: &Payee) -> u128 {
    plus(e.enrolled_at, core::cmp::max(e.cooling_off, DAY))
}

/// The limit a cap has now, if it is set (`capLimit`).
pub fn cap_limit(ctx: &Context, c: &CapKind) -> Option<u64> {
    // `nameLimit`: the lowest limit on any entry with this name, so a repeated
    // name cannot let a looser entry stand in for a tighter one.
    let lowest = |n: &str, f: fn(&Payee) -> Option<u64>| {
        ctx.payees
            .iter()
            .filter(|e| e.name == n)
            .filter_map(f)
            .min()
    };
    match c {
        CapKind::Payee(n) => lowest(n, |e| e.cap),
        CapKind::PayeeDay(n) => lowest(n, |e| e.day_cap),
        CapKind::PayeeMonth(n) => lowest(n, |e| e.month_cap),
        CapKind::Payment => Some(ctx.rules.payment_cap),
        CapKind::Day => Some(ctx.rules.day_cap),
        CapKind::Month => Some(ctx.rules.month_cap),
    }
}

/// The record covers `c` when it lists `c` with a limit no higher than the
/// limit now: a cap tightened during the hold, or one not listed, is not covered.
/// A cap with no limit now is never covered; with no limit its rule raises no
/// finding to cover.
fn covers(ctx: &Context, h: &HoldRecord, c: &CapKind) -> bool {
    h.caps.iter().any(|(k, v)| {
        k == c
            && match cap_limit(ctx, c) {
                Some(l) => l >= *v,
                None => false,
            }
    })
}

/// A cap counts as met when the hold record for this exact txid covers it, 24
/// hours have passed since Confirm on both clocks, and the tip was synced
/// within the last hour.
pub fn waived(ctx: &Context, p: &Psbt, c: &CapKind) -> bool {
    match hold_for(ctx, p) {
        Some(h) => {
            covers(ctx, h, c)
                && synced_within(ctx, 3600)
                && clock(ctx, p).reached(plus(h.confirmed_at, DAY))
        }
        None => false,
    }
}

// ---------------------------------------------------------------- Address windows (§5.3)

/// The total of output amounts. Input amounts are summed by [`in_total`], from
/// established funding only.
fn sum_values<'a>(l: impl IntoIterator<Item = &'a TxOut>) -> Amount {
    l.into_iter().map(|t| t.value as Amount).sum()
}

/// Indices `0 .. H + window` on a chain.
pub fn bound(a: &Account, c: Chain) -> u64 {
    let used = match a.highest_used.get(c) {
        None => 0,
        Some(h) => h as u64 + 1,
    };
    used + a.window.get(c) as u64
}

/// The phone's own derivation of `s` within the derivation bounds, if any.
pub fn locate<'a>(a: &'a Account, s: &[u8]) -> Option<&'a DerivedKey> {
    a.keys
        .iter()
        .find(|k| k.script == s && (k.index as u64) < bound(a, k.chain))
}

/// `locate` as an ordered map built once: each script's first in-bound key,
/// in table order, so `owner_keys(a).get(s) == locate(a, s)`. Not in Lean;
/// it keeps callers that look up many scripts O(n log n).
pub fn owner_keys(a: &Account) -> BTreeMap<&[u8], &DerivedKey> {
    let mut owned = BTreeMap::new();
    for k in a
        .keys
        .iter()
        .filter(|k| (k.index as u64) < bound(a, k.chain))
    {
        owned.entry(k.script.as_slice()).or_insert(k);
    }
    owned
}

// ---------------------------------------------------------------- Funding evidence (§5.1#2)

use evidence::{all_taproot, funding, funding_findings, Established};

/// The only rules code that reads an input's funding evidence. Outside this
/// module an input amount exists only as an [`Established`], which only
/// [`funding`] makes, and `funding` accepts a claim only with an `AllTaproot`
/// that only [`all_taproot`] makes. So a total, fee, debit or cap is never
/// taken from an unchecked `WITNESS_UTXO` that §5.1#2 does not accept. The
/// `Input` fields themselves stay public to the crate.
mod evidence {
    use super::*;

    fn nwu_out(i: &Input) -> Option<&TxOut> {
        match &i.non_witness_utxo {
            Some(p) if p.txid == i.prevout.txid => p.outputs.get(i.prevout.vout as usize),
            _ => None,
        }
    }

    fn chain_out<'a>(ctx: &'a Context, i: &Input) -> Option<&'a TxOut> {
        ctx.chain
            .utxos
            .iter()
            .find(|u| u.0 == i.prevout)
            .map(|u| &u.1)
    }

    /// Funding the computer cannot forge: a hash-checked `NON_WITNESS_UTXO` output,
    /// or the phone's own chain source.
    fn trusted<'a>(ctx: &'a Context, i: &'a Input) -> Option<&'a TxOut> {
        nwu_out(i).or_else(|| chain_out(ctx, i))
    }

    /// Funding as any evidence claims it: trusted evidence when there is some,
    /// otherwise an unchecked `WITNESS_UTXO`.
    #[derive(Clone, Copy)]
    enum Evidence<'a> {
        Verified(&'a TxOut),
        Claimed(&'a TxOut),
    }

    impl<'a> Evidence<'a> {
        /// The script, which is all a claim may be used for before §5.1#2
        /// accepts it (`allTaproot` reads only the script kind).
        fn script(&self) -> &'a [u8] {
            match self {
                Evidence::Verified(t) | Evidence::Claimed(t) => &t.script,
            }
        }
    }

    /// `claimed`: funding as any evidence claims it, including an unchecked
    /// `WITNESS_UTXO`.
    fn claimed<'a>(ctx: &'a Context, i: &'a Input) -> Option<Evidence<'a>> {
        match trusted(ctx, i) {
            Some(t) => Some(Evidence::Verified(t)),
            None => i.witness_utxo.as_ref().map(Evidence::Claimed),
        }
    }

    /// Whether every input is Taproot. Only [`all_taproot`] makes one.
    #[derive(Clone, Copy)]
    pub(crate) struct AllTaproot(bool);

    pub(crate) fn all_taproot(ctx: &Context, p: &Psbt) -> AllTaproot {
        AllTaproot(p.inputs.iter().all(|i| match claimed(ctx, i) {
            Some(e) => script_kind(e.script()) == ScriptKind::P2tr,
            None => false,
        }))
    }

    /// An input's funding output that §5.1#2 accepts, with its source. Only
    /// [`funding`] makes one.
    #[derive(Clone, Copy)]
    pub(crate) struct Established<'a> {
        txout: &'a TxOut,
        source: FundingSource,
    }

    impl<'a> Established<'a> {
        pub(crate) fn txout(&self) -> &'a TxOut {
            self.txout
        }
        pub(crate) fn value(&self) -> Amount {
            self.txout.value as Amount
        }
        pub(crate) fn script(&self) -> &'a [u8] {
            &self.txout.script
        }
        pub(crate) fn source(&self) -> FundingSource {
            self.source
        }
    }

    /// §5.1#2: `WITNESS_UTXO` alone is enough only when every input is Taproot.
    /// `taproot` is `all_taproot(ctx, p)`, computed once per PSBT.
    pub(crate) fn funding<'a>(
        ctx: &'a Context,
        taproot: AllTaproot,
        i: &'a Input,
    ) -> Option<Established<'a>> {
        match claimed(ctx, i)? {
            Evidence::Verified(txout) => Some(Established {
                txout,
                source: FundingSource::Verified,
            }),
            Evidence::Claimed(txout) if taproot.0 => Some(Established {
                txout,
                source: FundingSource::TaprootClaim,
            }),
            Evidence::Claimed(_) => None,
        }
    }

    pub(crate) fn funding_findings(ctx: &Context, i: &Input) -> Vec<Finding> {
        let mut fs = Vec::new();
        if let Some(prev) = &i.non_witness_utxo {
            if prev.txid == i.prevout.txid {
                fs.extend(need(
                    (i.prevout.vout as usize) < prev.outputs.len(),
                    Finding::PrevIndexMissing(i.prevout),
                ));
            } else {
                fs.push(Finding::PrevTxMismatch(i.prevout));
            }
        }
        if let (Some(w), Some(t)) = (&i.witness_utxo, trusted(ctx, i)) {
            fs.extend(need(w == t, Finding::FundingConflict(i.prevout)));
        }
        if let (Some(a), Some(b)) = (nwu_out(i), chain_out(ctx, i)) {
            fs.extend(need(a == b, Finding::FundingConflict(i.prevout)));
        }
        fs
    }
}

/// The input total: the sum of established funding amounts, in `u128`.
fn in_total<'a>(l: impl IntoIterator<Item = &'a Established<'a>>) -> Amount {
    l.into_iter().map(|t| t.value()).sum()
}

/// The facts about one PSBT that several rules share, computed once.
struct View<'a> {
    ctx: &'a Context,
    p: &'a Psbt,
    taproot: evidence::AllTaproot,
    /// Scripts this transaction spends, from established funding only (`spentScripts`).
    spent: BTreeSet<&'a [u8]>,
    /// `locate` as a map: each script's first in-bound key, in table order.
    owned: BTreeMap<&'a [u8], &'a DerivedKey>,
    /// Some output pays an enrolled payee (`hasPayee`).
    has_payee: bool,
    /// Scripts in chain history (`chain.used`).
    used: BTreeSet<&'a [u8]>,
    /// Scripts reserved by an approval of another unsigned txid.
    reserved_elsewhere: BTreeSet<&'a [u8]>,
    /// `payeeOf` as a map: each script's first payee entry, in book order.
    payee_by_script: BTreeMap<&'a [u8], &'a Payee>,
    /// `onName` as a map: the names each script is enrolled under.
    names_by_script: BTreeMap<&'a [u8], BTreeSet<&'a str>>,
    /// `paidTo` per name: the outputs whose script is on any entry with
    /// that name.
    paid: BTreeMap<&'a str, Amount>,
}

impl<'a> View<'a> {
    fn new(ctx: &'a Context, p: &'a Psbt) -> Self {
        let taproot = all_taproot(ctx, p);
        let spent = p
            .inputs
            .iter()
            .filter_map(|i| funding(ctx, taproot, i).map(|t| t.script()))
            .collect();
        // Computed once so no rule is quadratic in outputs or table size.
        let owned = owner_keys(&ctx.account);
        let mut payee_by_script = BTreeMap::new();
        let mut names_by_script: BTreeMap<&[u8], BTreeSet<&str>> = BTreeMap::new();
        for e in &ctx.payees {
            for x in &e.scripts {
                payee_by_script.entry(x.as_slice()).or_insert(e);
                names_by_script
                    .entry(x.as_slice())
                    .or_default()
                    .insert(e.name.as_str());
            }
        }
        let mut paid: BTreeMap<&str, Amount> = BTreeMap::new();
        for o in &p.outputs {
            for n in names_by_script
                .get(o.txout.script.as_slice())
                .into_iter()
                .flatten()
            {
                *paid.entry(n).or_insert(0) += o.txout.value as Amount;
            }
        }
        // `classify` answers Payee exactly when `payee_of` finds an entry.
        let has_payee = p
            .outputs
            .iter()
            .any(|o| payee_by_script.contains_key(o.txout.script.as_slice()));
        let used = ctx.chain.used.iter().map(|u| u.as_slice()).collect();
        let reserved_elsewhere = ctx
            .chain
            .reserved
            .iter()
            .filter(|r| r.1 != p.txid)
            .map(|r| r.0.as_slice())
            .collect();
        View {
            ctx,
            p,
            taproot,
            spent,
            owned,
            has_payee,
            used,
            reserved_elsewhere,
            payee_by_script,
            names_by_script,
            paid,
        }
    }

    /// `payeeOf`, from the map.
    fn payee_of(&self, s: &[u8]) -> Option<&'a Payee> {
        self.payee_by_script.get(s).copied()
    }

    /// `onName`: `s` is on an entry with the payee's name.
    fn on_name(&self, e: &Payee, s: &[u8]) -> bool {
        self.names_by_script
            .get(s)
            .is_some_and(|names| names.contains(e.name.as_str()))
    }

    /// `paidTo`, from the per-name totals.
    fn paid_to(&self, e: &Payee) -> Amount {
        self.paid.get(e.name.as_str()).copied().unwrap_or(0)
    }

    /// `locate`, from the map.
    fn locate(&self, s: &[u8]) -> Option<&'a DerivedKey> {
        self.owned.get(s).copied()
    }

    fn funding(&self, i: &'a Input) -> Option<Established<'a>> {
        funding(self.ctx, self.taproot, i)
    }

    /// Every input's funding, once all of them are established (`fundingAll`).
    fn funding_all(&self) -> Option<Vec<Established<'a>>> {
        self.p.inputs.iter().map(|i| self.funding(i)).collect()
    }

    /// `p.inputs.filterMap (funding ctx p)`.
    fn established(&self) -> Vec<Established<'a>> {
        self.p
            .inputs
            .iter()
            .filter_map(|i| self.funding(i))
            .collect()
    }
}

// ---------------------------------------------------------------- Inputs

fn derivation_matches(a: &Account, k: &DerivedKey, d: &Derivation) -> bool {
    d.origin == k.origin && d.tap == (a.kind == ScriptKind::P2tr) && d.leaf_hashes.is_empty()
}

fn internal_key_matches(k: &DerivedKey, x: &Option<Bytes>) -> bool {
    match x {
        None => true,
        Some(x) => *x == k.origin.key,
    }
}

pub fn input_key_allowed(a: &Account, v: u32, k: InputKey) -> bool {
    use InputKey::*;
    match k {
        NonWitnessUtxo | WitnessUtxo | SighashType => true,
        Bip32Derivation => a.kind == ScriptKind::P2wpkh,
        TapBip32Derivation | TapInternalKey => a.kind == ScriptKind::P2tr,
        PreviousTxid | OutputIndex | Sequence => v == 2,
        _ => false,
    }
}

/// §5.1#5: an absent type is `SIGHASH_ALL` (or `SIGHASH_DEFAULT` for P2TR).
fn sighash_allowed(a: &Account, s: Option<u32>) -> bool {
    match s {
        None | Some(1) => true,
        Some(0) => a.kind == ScriptKind::P2tr,
        Some(_) => false,
    }
}

/// BIP 68: disable flag (bit 31) clear and a non-zero lock value.
fn relative_lock(seq: u32) -> bool {
    seq < 0x8000_0000 && !seq.is_multiple_of(0x10000)
}

/// BIP 68 type flag (bit 22): the lock counts time, not blocks.
fn time_based(seq: u32) -> bool {
    (seq / 0x40_0000) % 2 == 1
}

fn confirmations(ctx: &Context, o: &OutPoint) -> Option<u64> {
    ctx.chain
        .confirmations
        .iter()
        .find(|c| c.0 == *o)
        .map(|c| c.1)
}

/// REJECT for a time-based or unmatured lock, HOLD when the input's
/// confirmations are unknown.
fn relative_lock_findings(ctx: &Context, i: &Input) -> Vec<Finding> {
    if !relative_lock(i.sequence) {
        return Vec::new();
    }
    if time_based(i.sequence) {
        return alloc::vec![Finding::RelativeTimelock(i.prevout)];
    }
    match confirmations(ctx, &i.prevout) {
        // Unmatured against a tip older than an hour is left to `staleTip`
        // (HOLD): the lock may have matured meanwhile (§5.2, §5.5).
        Some(c) => need(
            (i.sequence % 0x10000) as u64 <= c || !synced_within(ctx, 3600),
            Finding::RelativeTimelock(i.prevout),
        ),
        None => alloc::vec![Finding::RelativeLockAge(i.prevout)],
    }
}

fn input_findings(v: &View, i: &Input) -> Vec<Finding> {
    let a = &v.ctx.account;
    let mut fs = funding_findings(v.ctx, i);
    let fund = v.funding(i);
    fs.extend(need(fund.is_some(), Finding::FundingMissing(i.prevout)));
    if let Some(t) = fund {
        match v.locate(t.script()) {
            None => fs.push(Finding::InputNotOwned(i.prevout)),
            Some(k) => fs.extend(need(
                i.derivations.iter().all(|d| derivation_matches(a, k, d))
                    && internal_key_matches(k, &i.tap_internal_key),
                Finding::InputDerivationMismatch(i.prevout),
            )),
        }
    }
    fs.extend(
        i.keys
            .iter()
            .filter(|k| !input_key_allowed(a, v.p.psbt_version, **k))
            .map(|k| Finding::InputKeyNotAllowed(i.prevout, *k)),
    );
    fs.extend(need(
        sighash_allowed(a, i.sighash),
        Finding::SighashNotAllowed(i.prevout),
    ));
    fs.extend(relative_lock_findings(v.ctx, i));
    fs
}

// ---------------------------------------------------------------- Outputs (§5.1#4, §5.1#6)

/// Bitcoin Core's dust threshold at the default 3 sat/vB dust relay fee (§5.1#1).
pub fn dust_limit(k: ScriptKind) -> u64 {
    match k {
        ScriptKind::P2pkh => 546,
        ScriptKind::P2sh => 540,
        ScriptKind::P2wpkh => 294,
        ScriptKind::P2wsh | ScriptKind::P2tr => 330,
        ScriptKind::OpReturn | ScriptKind::Other => 0,
    }
}

enum OutputClass<'a> {
    Payee(&'a Payee),
    Change(&'a DerivedKey),
    SelfOut(&'a DerivedKey),
    Unknown,
}

/// Unused: absent from chain history and from the scripts this transaction
/// spends and, for a self output (external chain), not reserved by another
/// approval. Change may return to an address another approval reserved: a wallet
/// keeps offering the same change address until a payment to it is broadcast
/// (§5.3).
fn fresh(v: &View, chain: Chain, s: &[u8]) -> bool {
    !v.used.contains(s)
        && (chain == Chain::Internal || !v.reserved_elsewhere.contains(s))
        && !v.spent.contains(s)
}

/// `f` only says that a change address of this approved payment is now used on
/// chain, and another approval reserved the same address. Both payments were
/// approved here, and once one is on chain the other is refused. The REJECT
/// stands, but it is no sign of a bad computer (§5.3, §7). Key data that would
/// be wrong for the address even if it were unused is not excused. Not in Lean:
/// no decision reads it.
pub fn is_shared_change(ctx: &Context, p: &Psbt, f: &Finding) -> bool {
    let (Finding::UnknownOutput(s)
    | Finding::OutputClaimsOwner(s)
    | Finding::OutputKeyNotAllowed(s, _)) = f
    else {
        return false;
    };
    let reserved = |own: bool| {
        ctx.chain
            .reserved
            .iter()
            .any(|(r, t)| r == s && (*t == p.txid) == own)
    };
    if !(ctx.chain.used.contains(s) && reserved(true) && reserved(false)) {
        return false;
    }
    match f {
        Finding::OutputClaimsOwner(_) => locate(&ctx.account, s).is_some_and(|k| {
            p.outputs
                .iter()
                .filter(|o| &o.txout.script == s)
                .all(|o| owner_metadata(ctx, o, k).is_empty())
        }),
        Finding::OutputKeyNotAllowed(_, k) => {
            output_key_allowed(&ctx.account, p.psbt_version, true, *k)
        }
        _ => true,
    }
}

fn classify<'a>(v: &View<'a>, o: &Output) -> OutputClass<'a> {
    let s = &o.txout.script;
    if let Some(e) = v.payee_of(s) {
        return OutputClass::Payee(e);
    }
    match v.locate(s) {
        Some(k) if fresh(v, k.chain, s) => match k.chain {
            Chain::Internal => OutputClass::Change(k),
            Chain::External => OutputClass::SelfOut(k),
        },
        _ => OutputClass::Unknown,
    }
}

fn is_change(v: &View, o: &Output) -> bool {
    matches!(classify(v, o), OutputClass::Change(_))
}

fn is_self(v: &View, o: &Output) -> bool {
    matches!(classify(v, o), OutputClass::SelfOut(_))
}

fn has_payee(v: &View) -> bool {
    v.has_payee
}

/// What an output is to the owner (§5.1#4), for the summary (§6) and the
/// Relay rebuild (§3.1). Not part of the Lean rules: it exposes `classify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputRole {
    Payee(alloc::string::String),
    Change(DerivedKey),
    SelfOut(DerivedKey),
    Unknown,
}

/// Every output's role, in transaction order.
pub fn output_roles(ctx: &Context, p: &Psbt) -> Vec<OutputRole> {
    let v = View::new(ctx, p);
    p.outputs
        .iter()
        .map(|o| match classify(&v, o) {
            OutputClass::Payee(e) => OutputRole::Payee(e.name.clone()),
            OutputClass::Change(k) => OutputRole::Change(k.clone()),
            OutputClass::SelfOut(k) => OutputRole::SelfOut(k.clone()),
            OutputClass::Unknown => OutputRole::Unknown,
        })
        .collect()
}

/// Where an input's funding amount and script came from (§5.1#2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundingSource {
    /// A hash-checked `NON_WITNESS_UTXO` or the phone's own chain source.
    Verified,
    /// An unchecked Taproot `WITNESS_UTXO`, accepted only because every input
    /// is Taproot. A BIP 341 signature commits to it, so a false value only
    /// makes the signature invalid, but the phone has not verified it.
    TaprootClaim,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Funding {
    pub txout: TxOut,
    pub source: FundingSource,
}

/// Every input's funding output as the rules established it (§5.1#2), with
/// its source, in input order (not part of the Lean rules: it exposes
/// `funding`); `None` where no acceptable evidence exists.
pub fn input_funding(ctx: &Context, p: &Psbt) -> Vec<Option<Funding>> {
    let v = View::new(ctx, p);
    p.inputs
        .iter()
        .map(|i| {
            v.funding(i).map(|t| Funding {
                txout: t.txout().clone(),
                source: t.source(),
            })
        })
        .collect()
}

/// The release time a WAIT would get if the owner confirmed it now
/// (§5.6): the end of the cooling-off period of every payee entry an output
/// pays that is still cooling off and, when a cap is exceeded, a day after
/// Confirm: the recorded Confirm when this transaction's hold record covers
/// that cap, otherwise a day after the date a fresh Confirm would get (the
/// later clock, [`crate::time::Clocks::date`]). It is the rules' answer for a
/// fresh Confirm, and the state layer can differ from it in three cases, where
/// the app shows the state's answer: with the phone clock more than 2 h ahead
/// of the median time past, the state refuses that Confirm
/// (`state::Error::ClockAhead`); a payment already held keeps its recorded
/// release time on reconfirm, even when a cap tightened since is not covered
/// by its hold record (it must be cancelled and confirmed again to move it);
/// and the state stores times as saturating `u64`, so within a day of
/// `u64::MAX` it records `u64::MAX` where this exact sum is larger. Release also
/// waits for the median time past (§5.6), so the result can be below
/// `ctx.now` while the chain lags. Not part of the Lean rules: no Lean
/// statement covers it. `relay_summary.rs` checks it against the rules on
/// every Lean WAIT vector (released at it, still WAIT a second earlier). Entries
/// are found by script, as the rules find them, so two entries sharing a name
/// cannot give the wrong one. Exact, like the rules' time sums. `None` when
/// nothing is held.
pub fn release_time(ctx: &Context, p: &Psbt, fs: &[Finding]) -> Option<u128> {
    let clock = clock(ctx, p);
    let v = View::new(ctx, p);
    let cooling = fs
        .iter()
        .any(|f| matches!(f, Finding::PayeeCoolingOff(_)))
        .then(|| {
            p.outputs
                .iter()
                .filter_map(|o| v.payee_of(&o.txout.script))
                .map(cooling_end)
                .filter(|&end| !clock.reached(end))
                .max()
        })
        .flatten();
    let hold = hold_for(ctx, p);
    let held = |c: CapKind| {
        hold.filter(|h| covers(ctx, h, &c))
            .map(|h| plus(h.confirmed_at, DAY))
    };
    let cap = fs
        .iter()
        .filter_map(|f| {
            // A cap the hold record covers releases a day after the recorded
            // Confirm; any other needs a fresh Confirm, a day after now.
            let kind = match f {
                Finding::PayeeCapExceeded(n) => CapKind::Payee(n.clone()),
                Finding::PayeeDayCapExceeded(n) => CapKind::PayeeDay(n.clone()),
                Finding::PayeeMonthCapExceeded(n) => CapKind::PayeeMonth(n.clone()),
                Finding::PaymentCapExceeded(_) => CapKind::Payment,
                Finding::DayCapExceeded(_) => CapKind::Day,
                Finding::MonthCapExceeded(_) => CapKind::Month,
                Finding::HoldNotReleased => {
                    return hold.map(|h| plus(h.confirmed_at, DAY));
                }
                _ => return None,
            };
            Some(held(kind).unwrap_or_else(|| plus(clocks(ctx).preview(), DAY)))
        })
        .max();
    cooling.max(cap)
}

/// Each output's cooling-off end time (`cooling_end`) when it pays an enrolled
/// payee, or `None` for any other output, in output order. Not in Lean.
pub fn cooling_off_ends(ctx: &Context, p: &Psbt) -> Vec<Option<u128>> {
    let v = View::new(ctx, p);
    p.outputs
        .iter()
        .map(|o| v.payee_of(&o.txout.script).map(cooling_end))
        .collect()
}

pub fn output_key_allowed(a: &Account, v: u32, owner_output: bool, k: OutputKey) -> bool {
    use OutputKey::*;
    match k {
        Bip32Derivation => owner_output && a.kind == ScriptKind::P2wpkh,
        TapBip32Derivation | TapInternalKey => owner_output && a.kind == ScriptKind::P2tr,
        Amount | Script => v == 2,
        _ => false,
    }
}

fn owner_metadata(ctx: &Context, o: &Output, k: &DerivedKey) -> Vec<Finding> {
    need(
        o.derivations
            .iter()
            .all(|d| derivation_matches(&ctx.account, k, d))
            && internal_key_matches(k, &o.tap_internal_key),
        Finding::OutputDerivationMismatch(o.txout.script.clone()),
    )
}

fn claims_owner(ctx: &Context, o: &Output) -> bool {
    o.derivations
        .iter()
        .any(|d| d.origin.fingerprint == ctx.account.fingerprint)
}

fn output_findings(v: &View, o: &Output) -> Vec<Finding> {
    let s = &o.txout.script;
    let ctx = v.ctx;
    let a = &ctx.account;
    let owner = is_change(v, o) || is_self(v, o);
    let mut fs = need(
        script_kind(s).standard(),
        Finding::NonStandardOutput(s.clone()),
    );
    fs.extend(need(
        dust_limit(script_kind(s)) <= o.txout.value,
        Finding::DustOutput(s.clone()),
    ));
    match classify(v, o) {
        OutputClass::Payee(e) => {
            fs.extend(need(
                clock(ctx, v.p).reached(cooling_end(e)),
                Finding::PayeeCoolingOff(e.name.clone()),
            ));
            fs.extend(need(
                !claims_owner(ctx, o),
                Finding::OutputClaimsOwner(s.clone()),
            ));
        }
        OutputClass::Change(k) => fs.extend(owner_metadata(ctx, o, k)),
        OutputClass::SelfOut(k) => {
            fs.extend(need(!has_payee(v), Finding::SelfInPayment(s.clone())));
            fs.extend(owner_metadata(ctx, o, k));
        }
        OutputClass::Unknown => {
            fs.push(Finding::UnknownOutput(s.clone()));
            fs.extend(need(
                !claims_owner(ctx, o),
                Finding::OutputClaimsOwner(s.clone()),
            ));
        }
    }
    fs.extend(
        o.keys
            .iter()
            .filter(|k| !output_key_allowed(a, v.p.psbt_version, owner, **k))
            .map(|k| Finding::OutputKeyNotAllowed(s.clone(), *k)),
    );
    fs
}

// ---------------------------------------------------------------- Fee and caps (§5.2)

fn compact_size(n: usize) -> u64 {
    if n < 253 {
        1
    } else if n <= 0xffff {
        3
    } else if n as u64 <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Nominal key-path witness bytes per input.
fn nominal_witness(k: ScriptKind) -> u64 {
    if k == ScriptKind::P2tr {
        1 + 1 + 64
    } else {
        1 + 1 + 71 + 1 + 33
    }
}

/// Size of the unsigned transaction without witness: every scriptSig is empty.
fn base_size(p: &Psbt) -> u64 {
    4 + compact_size(p.inputs.len())
        + 41 * p.inputs.len() as u64
        + compact_size(p.outputs.len())
        + p.outputs
            .iter()
            .map(|o| 8 + compact_size(o.txout.script.len()) + o.txout.script.len() as u64)
            .sum::<u64>()
        + 4
}

/// `ceil(weight / 4)` under BIP 141, with the marker and flag bytes.
pub fn nominal_vsize(k: ScriptKind, p: &Psbt) -> u64 {
    (4 * base_size(p) + 2 + p.inputs.len() as u64 * nominal_witness(k)).div_ceil(4)
}

/// The §5.2 fee cap: the owner's rate cap times the nominal vsize, at most the absolute cap.
pub fn fee_limit(ctx: &Context, p: &Psbt) -> Amount {
    core::cmp::min(
        ctx.rules.fee_rate_cap as Amount * nominal_vsize(ctx.account.kind, p) as Amount,
        ctx.rules.fee_cap as Amount,
    )
}

/// Approvals still counted in a window of `len` seconds.
fn counted<'a>(ctx: &'a Context, p: &'a Psbt, len: u64) -> impl Iterator<Item = &'a Approval> {
    ctx.history
        .iter()
        .filter(move |h| !h.voided && h.txid != p.txid && !clock(ctx, p).reached(plus(h.time, len)))
}

fn window_total(ctx: &Context, p: &Psbt, len: u64) -> Amount {
    counted(ctx, p, len).map(|h| h.debit as Amount).sum()
}

/// Approved in the window to this payee: every earlier payment to one of its
/// addresses, whatever the payee was called then, and every one made under its
/// name, whatever the address was. So removing a payee and adding it again, with
/// another name or another address, keeps what was approved.
fn payee_window_total(v: &View, e: &Payee, len: u64) -> Amount {
    counted(v.ctx, v.p, len)
        .map(|h| {
            h.paid
                .iter()
                .filter(|q| q.payee == e.name || v.on_name(e, &q.script))
                .map(|q| q.amount as Amount)
                .sum::<Amount>()
        })
        .sum()
}

// `paidTo` (`View::paid_to`): paid in this transaction to the payee's name,
// every output whose script is on any entry with that name, so a name
// repeated across entries cannot split a payment under its caps or its
// intended amount.

fn owner_return(v: &View) -> Amount {
    sum_values(
        v.p.outputs
            .iter()
            .filter(|o| is_change(v, o) || is_self(v, o))
            .map(|o| &o.txout),
    )
}

fn out_sum(p: &Psbt) -> Amount {
    sum_values(p.outputs.iter().map(|o| &o.txout))
}

/// `ownerOnly`: every output is change or self, so there is no payee output
/// (§5.2). Such a transfer skips the debit caps so the §7 emergency spend
/// always works; the fee cap still applies.
fn owner_only(v: &View) -> bool {
    v.p.outputs.iter().all(|o| is_change(v, o) || is_self(v, o))
}

/// The fee cap, then `debitCapFindings`.
fn cap_findings(v: &View, fee: Amount, fee_cap: Amount, debit: Amount) -> Vec<Finding> {
    let (ctx, p) = (v.ctx, v.p);
    let mut fs = need(fee <= fee_cap, Finding::FeeOverCap { fee, cap: fee_cap });
    if owner_only(v) {
        return fs;
    }
    let day24 = window_total(ctx, p, DAY) + debit;
    let day30 = window_total(ctx, p, 30 * DAY) + debit;
    fs.extend(need(
        debit <= ctx.rules.payment_cap as Amount || waived(ctx, p, &CapKind::Payment),
        Finding::PaymentCapExceeded(debit),
    ));
    fs.extend(need(
        day24 <= ctx.rules.day_cap as Amount || waived(ctx, p, &CapKind::Day),
        Finding::DayCapExceeded(day24),
    ));
    fs.extend(need(
        day30 <= ctx.rules.month_cap as Amount || waived(ctx, p, &CapKind::Month),
        Finding::MonthCapExceeded(day30),
    ));
    fs
}

fn amount_findings(v: &View, fs: &[Established]) -> Vec<Finding> {
    let in_sum = in_total(fs);
    let out = out_sum(v.p);
    let in_range = fs.iter().all(|t| t.value() <= MAX_MONEY)
        && v.p
            .outputs
            .iter()
            .all(|o| o.txout.value as Amount <= MAX_MONEY)
        && in_sum <= MAX_MONEY
        && out <= MAX_MONEY;
    if !in_range {
        return alloc::vec![Finding::AmountOutOfRange];
    }
    if out > in_sum {
        return alloc::vec![Finding::OutputsExceedInputs];
    }
    let fee = in_sum - out;
    // `inSum - ownerReturn`: owner outputs are among the outputs, so this never saturates here.
    let debit = in_sum.saturating_sub(owner_return(v));
    cap_findings(v, fee, fee_limit(v.ctx, v.p), debit)
}

/// Range checks that need no complete funding.
fn range_findings(v: &View) -> Vec<Finding> {
    need(
        v.p.outputs
            .iter()
            .all(|o| o.txout.value as Amount <= MAX_MONEY)
            && out_sum(v.p) <= MAX_MONEY
            && v.established().iter().all(|t| t.value() <= MAX_MONEY),
        Finding::AmountOutOfRange,
    )
}

/// Amount checks while some input's funding is missing: the established inputs
/// are a lower bound on the input total. Subtractions saturate as in Lean.
fn partial_amount_findings(v: &View) -> Vec<Finding> {
    let est = in_total(&v.established());
    let out = out_sum(v.p);
    if !(est <= MAX_MONEY && out <= MAX_MONEY) {
        return alloc::vec![Finding::AmountOutOfRange];
    }
    let fee = est.saturating_sub(out);
    let debit = est.saturating_sub(owner_return(v));
    // The fee limit depends only on the account kind and the input and output
    // counts, not on funding, so it applies in full.
    cap_findings(v, fee, fee_limit(v.ctx, v.p), debit)
}

/// The amounts [`payee_cap_findings`] compares with a payee entry's
/// per-payment, 24-hour and 30-day caps (§5.2). Not in Lean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayeeTotals {
    pub payment: Amount,
    pub day: Amount,
    pub month: Amount,
}

fn view_payee_totals(v: &View) -> Vec<PayeeTotals> {
    v.ctx
        .payees
        .iter()
        .map(|e| {
            let payment = v.paid_to(e);
            PayeeTotals {
                payment,
                day: payee_window_total(v, e, DAY) + payment,
                month: payee_window_total(v, e, 30 * DAY) + payment,
            }
        })
        .collect()
}

/// Per-payment, 24-hour and 30-day amounts for each entry in `ctx.payees`, in
/// book order: the exact totals [`payee_cap_findings`] compares with the three
/// caps. Not in Lean.
pub fn payee_totals(ctx: &Context, p: &Psbt) -> Vec<PayeeTotals> {
    view_payee_totals(&View::new(ctx, p))
}

/// §5.2 per-payee caps, from outputs and history only. The rolling caps are
/// checked only for a payee this transaction pays.
fn payee_cap_findings(v: &View) -> Vec<(Place, Finding)> {
    let (ctx, p) = (v.ctx, v.p);
    let totals = view_payee_totals(v);
    let mut fs: Vec<(Place, Finding)> = ctx
        .payees
        .iter()
        .zip(&totals)
        .enumerate()
        .filter(|(_, (e, t))| {
            matches!(e.cap, Some(c) if (c as Amount) < t.payment)
                && !waived(ctx, p, &CapKind::Payee(e.name.clone()))
        })
        .map(|(n, (e, _))| (Place::Payee(n), Finding::PayeeCapExceeded(e.name.clone())))
        .collect();
    fs.extend(
        ctx.payees
            .iter()
            .zip(&totals)
            .enumerate()
            .filter(|(_, (e, t))| {
                matches!(e.day_cap, Some(c) if t.payment > 0 && (c as Amount) < t.day)
                    && !waived(ctx, p, &CapKind::PayeeDay(e.name.clone()))
            })
            .map(|(n, (e, _))| {
                (
                    Place::Payee(n),
                    Finding::PayeeDayCapExceeded(e.name.clone()),
                )
            }),
    );
    fs.extend(
        ctx.payees
            .iter()
            .zip(&totals)
            .enumerate()
            .filter(|(_, (e, t))| {
                matches!(e.month_cap, Some(c) if t.payment > 0 && (c as Amount) < t.month)
                    && !waived(ctx, p, &CapKind::PayeeMonth(e.name.clone()))
            })
            .map(|(n, (e, _))| {
                (
                    Place::Payee(n),
                    Finding::PayeeMonthCapExceeded(e.name.clone()),
                )
            }),
    );
    fs
}

// ---------------------------------------------------------------- Transaction-level rules

/// The tip that sets the locktime lower bound: the tip at Confirm when
/// releasing a timed hold (§5.6).
fn lock_floor_tip(ctx: &Context, p: &Psbt) -> u64 {
    match hold_for(ctx, p) {
        Some(h) => h.tip_at_confirm,
        None => ctx.chain.tip,
    }
}

fn locktime_allowed(ctx: &Context, p: &Psbt) -> bool {
    let lt = p.locktime as u64;
    lt == 0
        || (lt < 500_000_000
            && lock_floor_tip(ctx, p).saturating_sub(100) <= lt
            && lt <= ctx.chain.tip)
}

fn signals_rbf(p: &Psbt) -> bool {
    p.inputs.iter().any(|i| i.sequence < 0xffff_fffe)
}

pub fn global_key_allowed(v: u32, k: GlobalKey) -> bool {
    use GlobalKey::*;
    match k {
        UnsignedTx => v == 0,
        Version => true,
        TxVersion | FallbackLocktime | InputCount | OutputCount => v == 2,
        TxModifiable(f) => v == 2 && f == 0,
        _ => false,
    }
}

fn tx_findings(v: &View) -> Vec<Finding> {
    let (ctx, p) = (v.ctx, v.p);
    let a = &ctx.account;
    let mut fs = need(
        a.kind == ScriptKind::P2wpkh || a.kind == ScriptKind::P2tr,
        Finding::UnsupportedAccount,
    );
    fs.extend(need(
        p.psbt_version == 0 || p.psbt_version == 2,
        Finding::UnsupportedPsbtVersion,
    ));
    fs.extend(need(
        a.window.external <= 1000 && a.window.internal <= 1000,
        Finding::WindowTooLarge,
    ));
    fs.extend(need(synced_within(ctx, DAY), Finding::StaleChainData));
    fs.extend(need(
        // §5.5: a nonzero locktime or a BIP 68 relative lock needs a tip
        // synced within the hour.
        (p.locktime == 0
            && !p.inputs.iter().any(|i| relative_lock(i.sequence))
            && hold_for(ctx, p).is_none())
            || synced_within(ctx, 3600),
        Finding::StaleTip,
    ));
    fs.extend(need(!p.inputs.is_empty(), Finding::NoInputs));
    fs.extend(need(!p.outputs.is_empty(), Finding::NoOutputs));
    fs.extend(
        p.global_keys
            .iter()
            .filter(|k| !global_key_allowed(p.psbt_version, **k))
            .map(|k| Finding::GlobalKeyNotAllowed(*k)),
    );
    fs.extend(need(p.tx_version == 2, Finding::VersionNotTwo));
    fs.extend(need(locktime_allowed(ctx, p), Finding::LocktimeNotAllowed));
    fs.extend(need(
        ctx.rules.allow_rbf || !signals_rbf(p),
        Finding::RbfNotAllowed,
    ));
    fs.extend(need(
        p.outputs.iter().filter(|o| is_change(v, o)).count() <= 1,
        Finding::SplitChange,
    ));
    fs
}

/// One finding for each input whose outpoint appears more than once.
fn duplicate_findings(p: &Psbt) -> Vec<(Place, Finding)> {
    // Count once (O(n log n)), then report each repeated outpoint at every
    // occurrence, in input order, as the Lean filter does.
    let mut count: alloc::collections::BTreeMap<OutPoint, usize> = Default::default();
    for i in &p.inputs {
        *count.entry(i.prevout).or_default() += 1;
    }
    p.inputs
        .iter()
        .enumerate()
        .filter(|(_, i)| count.get(&i.prevout).is_some_and(|&c| c > 1))
        .map(|(n, i)| (Place::Input(n), Finding::DuplicateInput(i.prevout)))
        .collect()
}

/// §5.2 intended payment: the named payee is enrolled, there is exactly one
/// payee output, it pays exactly the intended amount, for a BIP 21 request its
/// script is the request's address, and no other payee is paid.
fn intended_findings(v: &View) -> Vec<(Place, Finding)> {
    let (ctx, p) = (v.ctx, v.p);
    let Some(i) = &ctx.intended else {
        return Vec::new();
    };
    let n = &i.payee;
    let pays: Vec<&Output> = p
        .outputs
        .iter()
        .filter(|o| v.payee_of(&o.txout.script).is_some())
        .collect();
    let mut payment = match ctx.payees.iter().find(|e| e.name == *n) {
        Some(e) => need(
            v.paid_to(e) == i.amount as Amount,
            Finding::IntendedAmountMismatch(n.clone()),
        ),
        None => alloc::vec![Finding::IntendedAmountMismatch(n.clone())],
    };
    payment.extend(need(
        pays.len() == 1,
        Finding::IntendedOutputCount(n.clone()),
    ));
    if let Some(s) = &i.script {
        payment.extend(need(
            pays.iter().all(|o| o.txout.script == *s),
            Finding::IntendedScriptMismatch(n.clone()),
        ));
    }
    let mut fs: Vec<(Place, Finding)> = payment.into_iter().map(|f| (Place::Payment, f)).collect();
    fs.extend(
        p.outputs
            .iter()
            .enumerate()
            .filter(|(_, o)| matches!(v.payee_of(&o.txout.script), Some(e) if e.name != *n))
            .map(|(idx, o)| {
                (
                    Place::Output(idx),
                    Finding::UnintendedPayee(o.txout.script.clone()),
                )
            }),
    );
    fs
}

/// Every finding with the input, output or payee entry it is about, in the
/// order of [`findings`]. Not in Lean.
pub fn located_findings(ctx: &Context, p: &Psbt) -> Vec<(Place, Finding)> {
    let v = View::new(ctx, p);
    let payment = |fs: Vec<Finding>| fs.into_iter().map(|f| (Place::Payment, f));
    let mut fs: Vec<(Place, Finding)> = payment(tx_findings(&v)).collect();
    fs.extend(payment(hold_findings(ctx, p)));
    fs.extend(intended_findings(&v));
    fs.extend(duplicate_findings(p));
    fs.extend(payment(range_findings(&v)));
    fs.extend(payee_cap_findings(&v));
    for (n, i) in p.inputs.iter().enumerate() {
        fs.extend(
            input_findings(&v, i)
                .into_iter()
                .map(|f| (Place::Input(n), f)),
        );
    }
    for (n, o) in p.outputs.iter().enumerate() {
        fs.extend(
            output_findings(&v, o)
                .into_iter()
                .map(|f| (Place::Output(n), f)),
        );
    }
    match v.funding_all() {
        Some(all) => fs.extend(payment(amount_findings(&v, &all))),
        None => fs.extend(payment(partial_amount_findings(&v))),
    }
    fs
}

/// Every finding, in the order of the Lean `findings`.
pub fn findings(ctx: &Context, p: &Psbt) -> Vec<Finding> {
    located_findings(ctx, p)
        .into_iter()
        .map(|(_, f)| f)
        .collect()
}

/// Every input's established funding output, in input order, or `None` while
/// any is missing (`fundingAll`). The signed-transaction check (§5.4) verifies
/// signatures against these.
pub fn funding_outputs(ctx: &Context, p: &Psbt) -> Option<Vec<TxOut>> {
    View::new(ctx, p)
        .funding_all()
        .map(|all| all.iter().map(|t| t.txout().clone()).collect())
}

/// **The checker rules.**
pub fn check(ctx: &Context, p: &Psbt) -> Decision {
    verdict(&findings(ctx, p))
}

// ---------------------------------------------------------------- Approval tally (not in Lean)

/// What an approval records (§5.2, §5.3): the wallet-wide debit, what it pays
/// to payees, and the change and self scripts to reserve. This is not
/// part of the Lean `check`; it reads the same classification and sums the
/// rules use, so the state layer ([`crate::state`]) never classifies outputs
/// itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tally {
    /// Verified inputs minus change and self outputs: payee outputs plus fee.
    /// Zero for an owner-only transfer, which the debit caps exempt.
    pub debit: u64,
    /// Every output that pays a payee, in order (`payeeOutputs`).
    pub paid: Vec<Paid>,
    /// Scripts of the change and self outputs.
    pub owner_scripts: Vec<Bytes>,
}

/// The tally, or `None` while some input's funding is not established or an
/// amount is out of range. It is meaningful only for a MATCH or WAIT.
pub fn tally(ctx: &Context, p: &Psbt) -> Option<Tally> {
    let v = View::new(ctx, p);
    let in_sum = in_total(&v.funding_all()?);
    if in_sum > MAX_MONEY || out_sum(p) > in_sum {
        return None;
    }
    // §5.2: owner-only transfers are exempt from the debit caps, so they
    // record no debit for later rolling windows either (`owner_only`).
    let debit = if owner_only(&v) {
        0
    } else {
        u64::try_from(in_sum - owner_return(&v)).ok()?
    };
    let paid = p
        .outputs
        .iter()
        .filter_map(|o| {
            v.payee_of(&o.txout.script).map(|e| Paid {
                payee: e.name.clone(),
                script: o.txout.script.clone(),
                amount: o.txout.value,
            })
        })
        .collect();
    let owner_scripts = p
        .outputs
        .iter()
        .filter(|o| is_change(&v, o) || is_self(&v, o))
        .map(|o| o.txout.script.clone())
        .collect();
    Some(Tally {
        debit,
        paid,
        owner_scripts,
    })
}

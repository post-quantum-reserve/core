//! Plain-language text for checker findings, so every screen shows the rule
//! and the evidence (§5.6, §7). Amounts and addresses come from the finding
//! itself; nothing is looked up from the wallet.

use aegis_chain::payment::{BuildError, MoveError};
use aegis_check::address::{address, grouped, Network};
use aegis_check::backup::{path_text, Difference};
use aegis_check::bip32::Enrollment;
use aegis_check::psbt::Malformed;
use aegis_check::rules::{Decision, Finding, OutPoint, ScriptKind, DAY};
use aegis_check::signed::{Earlier, SignedFinding};

use crate::codec::txid_display;

pub fn decision_name(d: Decision) -> &'static str {
    match d {
        Decision::Matched => "MATCH",
        Decision::Wait => "WAIT",
        Decision::Hold => "HOLD",
        Decision::Reject => "REJECT",
    }
}

/// Shown with every receive address: the phone cannot protect it once it
/// passes through the computer (§4.4).
pub const RECEIVE_COPY_NOTE: &str = "Give the payer this address from the phone's screen or its QR code. If you copy it to the computer, or send it through an account the computer controls, the computer can replace it on the way and Aegis cannot see that.";

pub const GIVEN_BEFORE_NOTE: &str = "No new address is left, so this is one you gave out before. No payment to it is known. Two payers using one address can see each other's payments.";

pub const NO_RECEIVE_ADDRESS: &str = "There is no receive address to show. For each one within the limit, the server reports a payment or shows its key, or it is set aside for a payment you confirmed. If you do not expect that, the server may be wrong: use another one, then sync again. Otherwise sync again after an incoming payment confirms.";

pub const NO_RECEIVE_WINDOW: &str = "There is no receive address to show, because the receive window is 0.";

/// Also for an address still on screen a day after its sync.
pub const DAY_OLD_SYNC: &str = "The last sync was more than 24 hours ago, or before the phone last started. This address may already have been used.";

/// The warning when chain data is missing or more than 24 hours old (§4.4). A
/// sync dated after `now` has no known age, so it warns too.
pub fn receive_sync_note(synced_at: Option<u64>, now: u64) -> Option<&'static str> {
    match synced_at.map(|t| now.checked_sub(t)) {
        None => Some("The chain has not been synced for this account. This address may already have been used."),
        Some(Some(age)) if age <= DAY => None,
        Some(Some(_)) => Some(DAY_OLD_SYNC),
        Some(None) => Some("The last sync is dated later than the phone's clock. This address may already have been used."),
    }
}

pub fn receive_signer_note(index: u32, path: &str) -> String {
    format!("Not checked on the signer. On the signer, show receive address {index} of this account ({path}) and compare the whole address with this screen.")
}

fn op(o: &OutPoint) -> String {
    format!("{}:{}", txid_display(&o.txid), o.vout)
}

fn addr(n: Network, script: &[u8]) -> String {
    match address(n, script) {
        Some(a) => grouped(&a),
        None => format!("script {}", crate::codec::hex(script)),
    }
}

/// A payee with one of the owner's own addresses (§4.2). Nothing is checked
/// until it is removed.
pub fn own_payee(name: &str) -> String {
    format!(
        "The payee \u{201c}{name}\u{201d} has an address of your own wallet. Aegis would show money sent there as paid to someone else, so it checks no payment while that payee is there. Remove the payee first."
    )
}

pub fn finding(f: &Finding, n: Network) -> String {
    use Finding::*;
    match f {
        IntendedOutputCount(p) => format!("Expected one payment to {p}."),
        IntendedScriptMismatch(p) => format!("Destination differs from the request for {p}."),
        HoldNotReleased => "The payment is still on hold.".into(),
        UnsupportedAccount => "This account type is not supported yet.".into(),
        UnsupportedPsbtVersion => "This PSBT version is not supported.".into(),
        WindowTooLarge => "An address window is larger than allowed.".into(),
        StaleChainData => "Chain data is older than 24 hours. Sync and scan again.".into(),
        StaleTip => "This check needs a chain tip synced within the last hour.".into(),
        NoInputs => "The transaction has no inputs.".into(),
        NoOutputs => "The transaction has no outputs.".into(),
        DuplicateInput(o) => format!("Input {} is spent twice.", op(o)),
        GlobalKeyNotAllowed(k) => format!("The PSBT carries a global field outside the profile ({k:?})."),
        InputKeyNotAllowed(o, k) => format!("Input {} carries a field outside the profile ({k:?}).", op(o)),
        OutputKeyNotAllowed(s, k) => format!("Output {} carries a field outside the profile ({k:?}).", addr(n, s)),
        PrevTxMismatch(o) => format!("The previous transaction given for input {} does not hash to its txid.", op(o)),
        PrevIndexMissing(o) => format!("The previous transaction for input {} has no output at that index.", op(o)),
        FundingConflict(o) => format!("The funding records for input {} disagree.", op(o)),
        FundingMissing(o) => format!("The amount of input {} cannot be verified.", op(o)),
        InputNotOwned(o) => format!("Input {} is not from your enrolled account.", op(o)),
        SighashNotAllowed(o) => format!("Input {} asks for a signature type that lets others change the payment.", op(o)),
        InputDerivationMismatch(o) => format!("Input {} carries key data that does not match your account.", op(o)),
        OutputDerivationMismatch(s) => format!("Output {} carries key data that does not match your account.", addr(n, s)),
        OutputClaimsOwner(s) => format!("Output {} claims to be yours but is not your change. Signers may hide it.", addr(n, s)),
        NonStandardOutput(s) => format!("Output {} is non-standard or OP_RETURN.", addr(n, s)),
        UnknownOutput(s) => format!("Unknown recipient {}: not in your payee book and not your change.", addr(n, s)),
        SelfInPayment(s) => format!("Output {} returns money to a receive address inside a payment.", addr(n, s)),
        SplitChange => "The change is split over more than one output.".into(),
        PayeeCoolingOff(p) => format!("{p} is a new payee in the cooling-off period."),
        AmountOutOfRange => "An amount is out of range.".into(),
        OutputsExceedInputs => "The outputs are larger than the inputs.".into(),
        FeeOverCap { fee, cap } => format!("The fee of {fee} sats is above your cap of {cap} sats."),
        PayeeCapExceeded(p) => format!("The amount to {p} is above that payee's per-payment cap."),
        PaymentCapExceeded(a) => format!("The total of {a} sats is above your per-payment cap."),
        DayCapExceeded(a) => format!("This payment brings the last 24 hours to {a} sats, above your daily cap."),
        MonthCapExceeded(a) => format!("This payment brings the last 30 days to {a} sats, above your 30-day cap."),
        VersionNotTwo => "The transaction version is not 2.".into(),
        LocktimeNotAllowed => "The locktime is outside the allowed range.".into(),
        RelativeTimelock(o) => format!("Input {} carries a time-based or unmatured relative timelock.", op(o)),
        RelativeLockAge(o) => format!("The relative lock on input {} cannot be checked against a fresh tip.", op(o)),
        RbfNotAllowed => "The transaction signals replace-by-fee, which you turned off.".into(),
        DustOutput(s) => format!("Output {} is below the dust limit.", addr(n, s)),
        IntendedAmountMismatch(p) => format!("The amount to {p} is not the amount you entered."),
        UnintendedPayee(s) => format!("Output {} is not the payee you entered.", addr(n, s)),
        PayeeDayCapExceeded(p) => format!("Payments to {p} in the last 24 hours are above that payee's daily cap."),
        PayeeMonthCapExceeded(p) => format!("Payments to {p} in the last 30 days are above that payee's 30-day cap."),
    }
}

/// A single-key account's script type, for the owner.
pub(crate) fn account_kind(k: ScriptKind) -> &'static str {
    match k {
        ScriptKind::P2wpkh => "Native SegWit (BIP 84)",
        ScriptKind::P2tr => "Taproot (BIP 86)",
        ScriptKind::P2sh => "Nested SegWit (BIP 49)",
        ScriptKind::P2pkh => "Legacy (BIP 44)",
        _ => "unknown",
    }
}

/// How the account a restored signer showed differs from the enrolled one
/// (§4.5). Keys are not repeated.
pub fn backup_difference(d: Difference, n: Network, enrolled: &Enrollment, restored: &Enrollment) -> String {
    let kind = |e: &Enrollment| account_kind(e.kind);
    match d {
        Difference::Network if n == Network::Mainnet => {
            "Network: the scanned account is for a test network, the enrolled one for mainnet.".into()
        }
        Difference::Network => {
            "Network: the scanned account is for mainnet, the enrolled one for a test network.".into()
        }
        Difference::ScriptType => format!(
            "Script type: the scanned account is {}, the enrolled one {}.",
            kind(restored),
            kind(enrolled)
        ),
        Difference::AccountPath => format!(
            "Account path: the scanned account is at {}, the enrolled one at {}.",
            path_text(&restored.account_path),
            path_text(&enrolled.account_path)
        ),
        Difference::MasterFingerprint => format!(
            "Master fingerprint: the scanned account has {}, the enrolled account {}.",
            crate::codec::hex(&restored.fingerprint),
            crate::codec::hex(&enrolled.fingerprint)
        ),
        Difference::AccountKey => "Account key: the scanned account has a different key.".into(),
    }
}

/// Why the phone built no payment (§3.5).
pub fn build_error(e: &BuildError) -> String {
    match e {
        BuildError::UnsupportedAccount => "This account type cannot make payments on the phone.".into(),
        BuildError::UnsupportedPayee => "Aegis cannot pay this address type.".into(),
        BuildError::AmountBelowDust { minimum } => format!("The amount is too small for the network to relay. The least for this address is {minimum} sats."),
        BuildError::NoFeeRate => "Enter a fee rate above zero.".into(),
        BuildError::FeeRateOverCap { cap } => format!("The fee rate is above your cap of {cap} sat/vB."),
        BuildError::Insufficient { short_by, committed: 0 } => format!("The confirmed coins the phone knows are {short_by} sats short of the amount and its fee."),
        BuildError::Insufficient { short_by, committed } => format!("The free coins are {short_by} sats short of the amount and its fee. {committed} sats more are held back for payments you approved earlier."),
        BuildError::OverFeeOrSizeLimit => "Your coins cover this payment, but not within your fee cap and the size a signer can take. Try a lower fee rate or a smaller amount.".into(),
        BuildError::ChangeTooSmall => "What is left over is too small to return to you and too large to add to the fee. Change the amount a little, or lower the fee rate.".into(),
        BuildError::NoFreshChange => "No unused change address is left. Sync again after your pending payments confirm. If you have none, the server may be wrong: use another one, then sync again.".into(),
    }
}

pub const NO_HISTORY: &str = "The wallet's history is not on the phone yet. Sync the chain first.";

/// What key exposure means for the account's address type (§4.6).
pub fn exposure(kind: ScriptKind) -> &'static str {
    match kind {
        ScriptKind::P2tr => "This is a Taproot account. Every Taproot address carries its public key from the start, so there is no split to show: the key of every address here is public.",
        _ => "An address hides its public key until you first spend from it. Coins that stay on that address, or arrive later, no longer have that protection.",
    }
}

/// Why the phone built no move (§4.6).
pub fn move_error(e: &MoveError) -> String {
    match e {
        MoveError::UnsupportedAccount => "Only an account with addresses that hide their key can move coins this way.".into(),
        MoveError::KeyNotPublic => "The phone does not know this address's key to be public. Moving its coins would only make it public.".into(),
        MoveError::NoFeeRate => "Enter a fee rate above zero.".into(),
        MoveError::FeeRateOverCap { cap } => format!("The fee rate is above your cap of {cap} sat/vB."),
        MoveError::NothingWorthMoving { committed: 0 } => "No confirmed coin here is worth moving at this fee rate: the fee would use it up. Coins that are not confirmed yet cannot move.".into(),
        MoveError::NothingWorthMoving { committed } => format!("Nothing here can move at this fee rate without coins that are held back: {committed} sats are for payments you approved earlier."),
        MoveError::OverFeeOrSizeLimit => "These coins cannot move within your fee cap and the size a signer can take. Try a lower fee rate.".into(),
        MoveError::NoFreshReceive => "The phone has no new receive address to move the coins to. Every one in reach is used, reserved or was given out before. If you do not expect that, the server may be wrong: use another one, then sync again.".into(),
    }
}

pub const MOVE_ADDRESS_TAKEN: &str = "The new address was given out for receiving, was paid, or its key became public after the phone built this move. Go back and build the move again.";
/// A payment approved here is refused later because another one approved here,
/// with the same change address, is on chain (§5.3).
pub const CHANGE_USED_BY_ANOTHER: &str = "Another payment you confirmed on this phone returned change to the same address, and that address is now used on chain. If this payment is still held, cancel it, then make it again: it will get a new change address. If your signer already signed it, first check whether it reached the network.";
pub const NOT_A_MOVE: &str = "This is not a move to one new address of yours. Go back and build the move again.";

pub const SINGLE_WAY: &str = "Each address has a single way to spend, your account's key: the phone derived it with no script path.";

/// A signed payment checked out, but the record of its signatures (§5.4) and keys (§4.6) was not saved.
pub const SIGNATURE_NOT_RECORDED: &str = "The signature checks out, but the phone could not save its record of it. Without that record, a signer that repeats a secret number in a later payment could go unnoticed.";
pub const SIGNATURE_NOT_RECORDED_ADVICE: &str = "Do not send it yet. The phone's storage may be full or failing. Free some space, then scan the signer's result again. If the signer no longer shows it, sign the same payment again.";

pub const EXPOSURE_LIMITS: &str = "This covers only what your server showed the phone, which can be incomplete. The phone cannot know whether a computer wallet, a server or another person holds this account's extended public key, which exposes every address in it.";

/// Next to the amount a payment leaves on an address it spends from (§4.6).
pub fn left_behind(kind: Option<ScriptKind>) -> &'static str {
    match kind {
        Some(ScriptKind::P2tr) => "This does not change the decision.",
        _ => "Spending from an address makes its public key public, and these coins stay behind it. This does not change the decision.",
    }
}

pub const LEFT_BEHIND_UNKNOWN: &str = "Whether this payment leaves coins on an address it spends from is not known: the chain data does not hold the wallet's history.";

/// What the owner must know next to a backup check's result (§4.5).
pub fn backup_advice(passed: bool) -> &'static str {
    if passed {
        "The scanned code shows your enrolled account. This tests your backup only if the code came from a signer you restored from the written backup: the phone cannot tell which device showed it. It does not show that nobody else has a copy."
    } else {
        "Keep your working signer and do not erase it. The scanned code does not show your enrolled account."
    }
}

pub fn malformed(m: &Malformed) -> String {
    format!("The PSBT is malformed ({m:?}).")
}

/// What to do with a returned transaction that is not a MATCH. A repeated nonce
/// means the signer itself is unsafe (§5.4 step 6), so it must not get the
/// advice to sign another payment (§7 step 5).
pub fn signed_advice(findings: &[SignedFinding]) -> &'static str {
    if findings.iter().any(|f| matches!(f, SignedFinding::RepeatedNonce(_))) {
        "Do not broadcast it."
    } else {
        "Do not broadcast it. If the signer returned a transaction other than the one you approved, spend the affected coins to one of your own addresses in a fresh, checked payment."
    }
}

/// What the owner is told about a returned transaction, from a scan or over USB.
pub fn signed_report(findings: &[SignedFinding]) -> serde_json::Value {
    serde_json::json!({
        "tampering": findings.iter().any(|f| f.is_tampering()),
        "findings": findings.iter().map(signed).collect::<Vec<_>>(),
        "advice": signed_advice(findings),
    })
}

pub fn signed(f: &SignedFinding) -> String {
    use SignedFinding::*;
    match f {
        FieldForOtherVersion => "Unexpected field for this PSBT version.".into(),
        UnsupportedPsbtVersion(v) => format!("PSBT version {v} is not supported."),
        MalformedPsbt(m) => malformed(m),
        MalformedTx(e) => format!("The transaction is malformed ({e:?})."),
        MalformedFinalWitness(i) => format!("Input {i} has a malformed final witness."),
        PartlyFinalized => "Some inputs are finalized and others are not.".into(),
        NotFinalizable(i) => format!("Input {i} does not carry exactly one signature."),
        NotApproved => "The signed transaction is not the one you approved.".into(),
        UnsupportedScript(i) => format!("Input {i} spends a script type that is not supported."),
        ScriptSigNotEmpty(i) => format!("Input {i} has a non-empty scriptSig."),
        WitnessShape(i) => format!("Input {i} has a witness of the wrong shape."),
        SignatureEncoding(i) => format!("Input {i} has a badly encoded signature."),
        HighS(i) => format!("Input {i} has a non-canonical (high S) signature."),
        SighashNotAll(i) => format!("Input {i} is signed with a sighash type other than ALL."),
        KeyNotCompressed(i) => format!("Input {i} uses an uncompressed key."),
        KeyMismatch(i) => format!("Input {i} is signed with a key that does not own the coin."),
        BadSignature(i) => format!("Input {i} has an invalid signature."),
        RepeatedNonce(i) => format!("Input {i} repeats a signature nonce. Stop using this signer and move your coins to a new seed on a different signer."),
        FeeOverCap { fee, cap } => format!("The fee of {fee} sats is above the cap of {cap} sats."),
    }
}

/// How far the nonces were compared with earlier signatures (§5.4 step 6).
/// `old`: the last sync is over ten minutes old or did not cover the account.
pub fn earlier(e: Option<Earlier>, old: bool) -> String {
    let Some(e) = e else {
        return "The signature nonces were compared only with payments that this phone checked before, because it has no synced history of the account. A signer that repeats a nonce from any other earlier payment would not be noticed. Sync the chain, then scan the signer's result again, or sign on the Trezor again.".into();
    };
    let mut s = format!(
        "The signature nonces were compared with {} earlier signature{} in the synced history and with the payments that this phone checked before. The server can leave payments out, so this does not prove that the signer never repeated one.",
        e.compared,
        if e.compared == 1 { "" } else { "s" },
    );
    if e.unverified > 0 {
        s += &format!(
            " Not compared: {} earlier spend{} of your coins without a signature that this phone can verify. That is normal for a Taproot payment made together with someone else. Otherwise the server may have changed the signature.",
            e.unverified,
            if e.unverified == 1 { "" } else { "s" },
        );
    }
    if old {
        s += " The history is out of date, so it may lack recent payments. Sync the chain, then scan the signer's result again, or sign on the Trezor again.";
    }
    s
}

/// Why a scanned payment request cannot be used.
pub(crate) fn request_error(e: aegis_qr::bip21::Bip21Error) -> &'static str {
    use aegis_qr::bip21::Bip21Error::*;
    match e {
        UnsupportedRequiredParam => "The request needs something Aegis does not support.",
        DuplicateParam => "The request has more than one amount, or repeats another field.",
        InvalidAmount | ZeroAmount | AmountOutOfRange => "The request's amount cannot be read.",
        EmptyOrInvalidAddress => "Not a valid address in the request.",
        Size | Syntax | PercentEncoding => "This payment request cannot be read.",
    }
}

/// `t` as "25 December 2026, 08:10 UTC". Later than the year 9999 reads as its end.
fn utc(t: u64) -> String {
    const MONTHS: [(&str, u64); 12] = [
        ("January", 31), ("February", 28), ("March", 31), ("April", 30), ("May", 31), ("June", 30),
        ("July", 31), ("August", 31), ("September", 30), ("October", 31), ("November", 30), ("December", 31),
    ];
    let t = t.min(253_402_300_799);
    let (mut days, mut year) = (t / 86_400, 1970);
    let leap = |y: u64| u64::from(y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)));
    while days >= 365 + leap(year) {
        days -= 365 + leap(year);
        year += 1;
    }
    let mut month = 0;
    loop {
        let len = MONTHS[month].1 + if month == 1 { leap(year) } else { 0 };
        if days < len {
            break;
        }
        days -= len;
        month += 1;
    }
    format!("{} {} {year}, {:02}:{:02} UTC", days + 1, MONTHS[month].0, t / 3600 % 24, t / 60 % 60)
}

/// Why nothing may be dated before `seen` now, and what the owner can do
/// (§3.1). Someone who set the clock back would like the owner to install Aegis
/// again, so it warns of that, and compares with another device: by this
/// phone's own date, `seen` is always still to come.
pub fn clock_behind(seen: u64) -> String {
    let date = utc(seen);
    format!(
        "Aegis has on record that it was already {date}. This phone's clock now shows an earlier time. If someone told you to \
         change the date or the server, or to install Aegis again, stop: it may be a scam. Set the date and time to automatic, \
         sync from a server you trust, then try again.\n\n\
         Only if another device also shows that {date} is still to come: this phone's date was wrong during an earlier sync, \
         and Aegis refuses this until then. Waiting is the safe way. Installing Aegis again would clear the record, but it also \
         erases the payees, limits, payments on hold and other records, and with them the check that stopped this. Your coins \
         are not affected: their keys are in your signer."
    )
}

#[cfg(test)]
mod tests {
    use super::utc;

    /// Expected dates from `date -u -d @<t>` of GNU coreutils.
    #[test]
    fn dates_match_the_calendar() {
        for (t, d) in [
            (0, "1 January 1970, 00:00 UTC"),
            (951_782_400, "29 February 2000, 00:00 UTC"),
            (1_798_186_212, "25 December 2026, 08:10 UTC"),
            (1_830_297_599, "31 December 2027, 23:59 UTC"),
            (1_835_395_200, "29 February 2028, 00:00 UTC"),
            (4_107_542_400, "1 March 2100, 00:00 UTC"),
            (u64::MAX, "31 December 9999, 23:59 UTC"),
        ] {
            assert_eq!(utc(t), d);
        }
    }
}

//! Signed-transaction checks (`aegis/phone-verifier.md` §5.4), for the Relay
//! return: the signer hands back a signed PSBT, a finalized PSBT or a raw
//! signed transaction, and the phone checks it against the transaction the
//! owner approved before broadcasting it.
//!
//! The flow is:
//!
//! 1. At approval, [`Approved::new`] records the unsigned transaction, every
//!    input's established funding output and the §5.2 fee cap, and only when
//!    the rules return MATCH for it.
//! 2. When the signer's result comes back, [`check_signed`] (or
//!    [`check_signed_with_history`]) builds the transaction that would be
//!    broadcast and checks it:
//!    * a finalized PSBT or a raw transaction is checked exactly as returned;
//!    * an unfinalized PSBT is finalized here, only from exactly one
//!      `PARTIAL_SIG` (P2WPKH) or `TAP_KEY_SIG` (P2TR) per input and no
//!      `FINAL_*` field on any input;
//!    * the witness-stripped result must equal the approved transaction byte
//!      for byte (step 2);
//!    * every input has an empty scriptSig and a canonical single-key
//!      witness, and its signature verifies against its funding output under
//!      BIP 143 or BIP 341: strict DER, low S and `SIGHASH_ALL` with a
//!      compressed key for ECDSA; BIP 340, 64 bytes or 65 ending in 0x01 for
//!      Schnorr (step 4);
//!    * every verified signature's 32-byte nonce (`r` in ECDSA, `R` in
//!      BIP 340) is compared with the other verified signatures in the
//!      transaction and with any supplied earlier transactions of the account
//!      (a signature over the same message is a rescan, not a repeat);
//!    * the fee is rechecked against the recorded cap (step 5).
//!
//! Step 3 (Gate mode without an approved PSBT) is not here: version 1 ships
//! Relay only.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::elliptic_curve::scalar::IsHigh;

use crate::bip32::hash160;
use crate::psbt::{self, DecodeResult, Malformed};
use crate::rules::{
    self, script_kind, Amount, Context, Decision, OutPoint, Psbt, ScriptKind, TxOut,
};
use crate::sighash;
use crate::tx::{self, ParseError, Reader, Tx, TxIn};

/// What the phone recorded when the owner approved a transaction (§5.2).
/// The fields are private so every value passes [`Approved::new`] or the
/// checks of [`Approved::from_parts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    tx: Tx,
    funding: Vec<TxOut>,
    fee_cap: Amount,
}

/// Why [`Approved::from_parts`] refused a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadRecord {
    /// A scriptSig or witness in the unsigned transaction.
    NotUnsigned,
    /// Not one funding output per input.
    FundingCount,
    /// Outputs worth more than the funding.
    OutputsExceedFunding,
    /// No inputs (the rules REJECT this as `NoInputs`).
    NoInputs,
    /// The same outpoint spent twice (the rules REJECT this as
    /// `DuplicateInput`).
    DuplicateInput,
    /// A funding script, at this input, that is neither P2WPKH nor P2TR (the
    /// rules MATCH only those).
    UnsupportedScript(usize),
}

impl Approved {
    /// Record an approval. Only a PSBT the rules MATCH can be approved; any
    /// other decision is returned as the error.
    pub fn new(ctx: &Context, p: &Psbt) -> Result<Approved, Decision> {
        let d = rules::check(ctx, p);
        if d != Decision::Matched {
            return Err(d);
        }
        // MATCH implies every input's funding is established.
        let funding = rules::funding_outputs(ctx, p).ok_or(Decision::Hold)?;
        Approved::from_parts(unsigned_tx(p), funding, rules::fee_limit(ctx, p))
            .map_err(|_| Decision::Reject)
    }

    /// Rebuild an approval record, for example one read back from the phone's
    /// durable store. It checks the record's own consistency, not the rules:
    /// only store what [`Approved::new`] returned. [`check_signed`] treats the
    /// record as the authority, so the store must be integrity-protected
    /// (phone-verifier.md §8.3): anyone who can edit it can approve any
    /// transaction, with any fee cap.
    pub fn from_parts(tx: Tx, funding: Vec<TxOut>, fee_cap: Amount) -> Result<Approved, BadRecord> {
        if tx
            .inputs
            .iter()
            .any(|i| !i.script_sig.is_empty() || !i.witness.is_empty())
        {
            return Err(BadRecord::NotUnsigned);
        }
        if tx.inputs.is_empty() {
            return Err(BadRecord::NoInputs);
        }
        let mut seen: Vec<OutPoint> = tx.inputs.iter().map(|i| i.prevout).collect();
        seen.sort_unstable();
        if seen.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(BadRecord::DuplicateInput);
        }
        if funding.len() != tx.inputs.len() {
            return Err(BadRecord::FundingCount);
        }
        if let Some(n) = funding.iter().position(|o| {
            !matches!(
                script_kind(&o.script),
                ScriptKind::P2wpkh | ScriptKind::P2tr
            )
        }) {
            return Err(BadRecord::UnsupportedScript(n));
        }
        let funded: Amount = funding.iter().map(|o| o.value as Amount).sum();
        let paid: Amount = tx.outputs.iter().map(|o| o.value as Amount).sum();
        if paid > funded {
            return Err(BadRecord::OutputsExceedFunding);
        }
        Ok(Approved {
            tx,
            funding,
            fee_cap,
        })
    }

    /// The approved unsigned transaction (every scriptSig empty, no witness).
    pub fn tx(&self) -> &Tx {
        &self.tx
    }

    /// Each input's established funding output, in input order (§5.1#2).
    pub fn funding(&self) -> &[TxOut] {
        &self.funding
    }

    /// The §5.2 fee cap on the nominal vsize.
    pub fn fee_cap(&self) -> Amount {
        self.fee_cap
    }
}

/// The unsigned transaction a decoded PSBT describes.
pub fn unsigned_tx(p: &Psbt) -> Tx {
    Tx {
        version: p.tx_version,
        inputs: p
            .inputs
            .iter()
            .map(|i| TxIn {
                prevout: i.prevout,
                script_sig: Vec::new(),
                sequence: i.sequence,
                witness: Vec::new(),
            })
            .collect(),
        outputs: p.outputs.iter().map(|o| o.txout.clone()).collect(),
        locktime: p.locktime,
    }
}

/// Why a signed return does not pass. Every finding is REJECT except
/// [`SignedFinding::UnsupportedPsbtVersion`] and
/// [`SignedFinding::UnsupportedScript`], which are HOLD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedFinding {
    /// A PSBT version the reader cannot read (HOLD).
    UnsupportedPsbtVersion(u32),
    /// The bytes are neither a well-formed PSBT nor a transaction.
    MalformedPsbt(Malformed),
    MalformedTx(ParseError),
    /// A `FINAL_SCRIPTWITNESS` value that is not one witness stack.
    MalformedFinalWitness(usize),
    /// A field BIP 370 forbids in this PSBT version: a v2-only field in a v0
    /// PSBT, or `UNSIGNED_TX` in a v2 PSBT. Either can carry a second copy of
    /// the transaction that the decoder does not read.
    FieldForOtherVersion,
    /// Some inputs are finalized and others are not.
    PartlyFinalized,
    /// An unfinalized input without exactly one signature of its type.
    NotFinalizable(usize),
    /// The witness-stripped transaction is not the approved one.
    NotApproved,
    /// A funding output that is neither P2WPKH nor P2TR (HOLD).
    UnsupportedScript(usize),
    ScriptSigNotEmpty(usize),
    /// Wrong witness item count: missing, extra items or an annex.
    WitnessShape(usize),
    /// ECDSA: not strict DER (BIP 66). Schnorr: not 64 or 65 bytes.
    SignatureEncoding(usize),
    /// ECDSA S above half the group order (BIP 146).
    HighS(usize),
    /// A sighash type other than `SIGHASH_ALL` (or `SIGHASH_DEFAULT` for P2TR).
    SighashNotAll(usize),
    /// ECDSA public key not a 33-byte compressed key.
    KeyNotCompressed(usize),
    /// ECDSA public key that does not hash to the funding script's program.
    KeyMismatch(usize),
    /// The signature does not verify.
    BadSignature(usize),
    /// Signature nonce (`r` in ECDSA, `R` in BIP 340) repeats another input's
    /// or an earlier signature of the account.
    RepeatedNonce(usize),
    FeeOverCap {
        fee: Amount,
        cap: Amount,
    },
}

impl SignedFinding {
    /// §7 covers changed transactions and invalid or non-canonical signatures.
    /// `RepeatedNonce` points at the signer rather than the host computer.
    pub fn is_tampering(&self) -> bool {
        use SignedFinding::*;
        // Exhaustive, no wildcard: a new variant does not compile until it is
        // classified (Muse on #263 at 99574a5).
        match self {
            NotApproved
            | MalformedFinalWitness { .. }
            | ScriptSigNotEmpty { .. }
            | WitnessShape { .. }
            | SignatureEncoding { .. }
            | HighS { .. }
            | SighashNotAll { .. }
            | KeyNotCompressed { .. }
            | KeyMismatch { .. }
            | BadSignature { .. } => true,
            UnsupportedPsbtVersion { .. }
            | MalformedPsbt { .. }
            | MalformedTx { .. }
            | FieldForOtherVersion
            | PartlyFinalized
            | NotFinalizable { .. }
            | UnsupportedScript { .. }
            | RepeatedNonce { .. }
            | FeeOverCap { .. } => false,
        }
    }

    pub fn severity(&self) -> Decision {
        match self {
            SignedFinding::UnsupportedPsbtVersion(_) | SignedFinding::UnsupportedScript(_) => {
                Decision::Hold
            }
            _ => Decision::Reject,
        }
    }
}

/// The result of [`check_signed`]. `tx` is the network serialization to
/// broadcast, present only on MATCH. It is the only output to pass on, to the
/// network or back to the wallet: MATCH says nothing about the returned
/// container's other fields, so never forward the returned PSBT itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheck {
    pub decision: Decision,
    pub findings: Vec<SignedFinding>,
    pub tx: Option<Vec<u8>>,
    /// How far the nonces were compared with earlier transactions. `None`
    /// means not at all, which the owner must be told: MATCH then covers only
    /// repeats inside this transaction.
    pub earlier: Option<Earlier>,
    /// On MATCH, each signature's nonce, for the caller to keep and pass to
    /// [`check_signed_with_history`] next time. Empty otherwise.
    pub nonces: Vec<SignedNonce>,
}

/// The nonce of a signature that passed the check, and the digest it signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignedNonce {
    pub nonce: [u8; 32],
    pub digest: [u8; 32],
}

/// An earlier transaction that spends coins of the account (§5.4 step 6).
#[derive(Clone, Debug)]
pub struct EarlierTx<'a> {
    pub tx: &'a Tx,
    /// For each input, the output it spends when that output belongs to the
    /// account, and `None` for any other or unknown one.
    pub funding: Vec<Option<&'a TxOut>>,
    /// Whether an inclusion proof shows the transaction in a block. If not, it
    /// is the server's word alone.
    pub confirmed: bool,
}

/// What [`check_signed_with_history`] found in the transactions it was given.
/// It cannot count what a server left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Earlier {
    /// Signatures of the account in confirmed transactions that verified and
    /// were compared.
    pub compared: usize,
    /// Spends of the account's coins in confirmed transactions without a
    /// signature that verifies here, so not compared, and unconfirmed ones that
    /// claim a nonce of this payment but do not verify or are too many. No proof covers a witness, so a server can alter one.
    /// A P2TR input also counts when its transaction spends anyone else's coin.
    pub unverified: usize,
}

/// Unconfirmed signatures checked beyond one for each input of the payment. An
/// honest server lists one with the same nonce only for a copy of the payment
/// or for a repeat. The limit keeps a false one from using up the phone's time.
const EXTRA_UNCONFIRMED: usize = 16;

fn done(
    findings: Vec<SignedFinding>,
    final_tx: &Tx,
    earlier: Option<Earlier>,
    nonces: Vec<SignedNonce>,
) -> SignedCheck {
    let decision = if findings.iter().any(|f| f.severity() == Decision::Reject) {
        Decision::Reject
    } else if findings.is_empty() {
        Decision::Matched
    } else {
        Decision::Hold
    };
    let tx = (decision == Decision::Matched).then(|| final_tx.serialize());
    SignedCheck {
        decision,
        findings,
        nonces: if tx.is_some() { nonces } else { Vec::new() },
        tx,
        earlier,
    }
}

fn fail(f: SignedFinding) -> SignedCheck {
    let decision = f.severity();
    SignedCheck {
        decision,
        findings: alloc::vec![f],
        tx: None,
        earlier: None,
        nonces: Vec::new(),
    }
}

/// **§5.4**: check what the signer returned (PSBT or raw transaction bytes,
/// not base64) against the approval. Nonces are compared only within the
/// transaction ([`SignedCheck::earlier`] is `None`).
pub fn check_signed(a: &Approved, returned: &[u8]) -> SignedCheck {
    check_return(a, returned, &[], None)
}

/// **§5.4**: [`check_signed`], also comparing every verified signature's nonce
/// with those of the account's earlier transactions. Only signatures that
/// verify under the account's own coins are compared, so a server cannot cause
/// a false alarm. A P2TR signature can be verified only when every funding
/// output of its transaction is known.
///
/// `own` are the nonces of earlier checks ([`SignedCheck::nonces`]). They hold
/// a payment that no server lists yet, and a server cannot hide them. Without
/// a chain history, `history` is `None`.
pub fn check_signed_with_history(
    a: &Approved,
    returned: &[u8],
    own: &[SignedNonce],
    history: Option<&[EarlierTx]>,
) -> SignedCheck {
    check_return(a, returned, own, history)
}

fn check_return(
    a: &Approved,
    returned: &[u8],
    own: &[SignedNonce],
    history: Option<&[EarlierTx]>,
) -> SignedCheck {
    let final_tx = if returned.starts_with(b"psbt\xff") {
        match finalize(a, returned) {
            Ok(t) => t,
            Err(f) => return fail(f),
        }
    } else {
        match tx::parse_tx(returned, true) {
            Ok(t) => t,
            Err(e) => return fail(SignedFinding::MalformedTx(e)),
        }
    };
    check_final(a, &final_tx, own, history)
}

/// The signature fields of one returned input.
#[derive(Default)]
struct InputSigs<'a> {
    partial: Vec<(&'a [u8], &'a [u8])>,
    tap_key: Option<&'a [u8]>,
    tap_script: bool,
    final_script_sig: Option<&'a [u8]>,
    final_witness: Option<&'a [u8]>,
}

impl InputSigs<'_> {
    fn finalized(&self) -> bool {
        self.final_script_sig.is_some() || self.final_witness.is_some()
    }
}

fn witness_stack(b: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    let mut r = Reader::new(b);
    let n = r.count(1)?;
    let mut w = Vec::with_capacity(n);
    for _ in 0..n {
        w.push(r.var_bytes()?.to_vec());
    }
    if !r.is_empty() {
        return Err(ParseError::TrailingBytes);
    }
    Ok(w)
}

/// Step 1 for a PSBT return: the transaction it would broadcast.
fn finalize(a: &Approved, bytes: &[u8]) -> Result<Tx, SignedFinding> {
    let p = match psbt::decode(bytes) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => return Err(SignedFinding::MalformedPsbt(m)),
        DecodeResult::Unsupported(v) => return Err(SignedFinding::UnsupportedPsbtVersion(v)),
    };
    if !version_fields_ok(&p) {
        return Err(SignedFinding::FieldForOtherVersion);
    }
    // Both are unsigned, so a changed transaction is caught here, before any
    // input map is read for signatures or final fields.
    let mut t = unsigned_tx(&p);
    if t != a.tx {
        return Err(SignedFinding::NotApproved);
    }
    // The decoder has validated the whole structure; read the maps again for
    // the signature values it does not keep.
    let mut r = Reader::new(bytes.get(5..).unwrap_or_default());
    let malformed = SignedFinding::MalformedPsbt;
    psbt::read_map(&mut r).map_err(malformed)?;
    let mut sigs = Vec::with_capacity(p.inputs.len());
    for _ in 0..p.inputs.len() {
        let mut s = InputSigs::default();
        for rec in psbt::read_map(&mut r).map_err(malformed)? {
            match rec.key_type {
                0x02 => s.partial.push((rec.key_data, rec.value)),
                0x07 => s.final_script_sig = Some(rec.value),
                0x08 => s.final_witness = Some(rec.value),
                0x13 => s.tap_key = Some(rec.value),
                0x14 => s.tap_script = true,
                _ => {}
            }
        }
        sigs.push(s);
    }

    if sigs.iter().all(InputSigs::finalized) {
        for (n, (i, s)) in t.inputs.iter_mut().zip(&sigs).enumerate() {
            i.script_sig = s.final_script_sig.unwrap_or_default().to_vec();
            if let Some(w) = s.final_witness {
                i.witness =
                    witness_stack(w).map_err(|_| SignedFinding::MalformedFinalWitness(n))?;
            }
        }
        return Ok(t);
    }
    if sigs.iter().any(InputSigs::finalized) {
        return Err(SignedFinding::PartlyFinalized);
    }
    // Build each witness from the one signature its approved funding script calls for.
    for (n, ((i, s), f)) in t.inputs.iter_mut().zip(&sigs).zip(&a.funding).enumerate() {
        i.witness = match (
            script_kind(&f.script),
            &s.partial[..],
            s.tap_key,
            s.tap_script,
        ) {
            (ScriptKind::P2wpkh, [(key, sig)], None, false) => {
                alloc::vec![sig.to_vec(), key.to_vec()]
            }
            (ScriptKind::P2tr, [], Some(sig), false) => alloc::vec![sig.to_vec()],
            (ScriptKind::P2wpkh | ScriptKind::P2tr, ..) => {
                return Err(SignedFinding::NotFinalizable(n))
            }
            _ => return Err(SignedFinding::UnsupportedScript(n)),
        };
    }
    Ok(t)
}

/// BIP 370 field placement. The decoder lists these keys and leaves the
/// judgement to the rules' allowlist, which the signed return does not pass
/// through, so it is checked here.
fn version_fields_ok(p: &Psbt) -> bool {
    use crate::rules::{GlobalKey as G, InputKey as I, OutputKey as O};
    if p.psbt_version == 2 {
        return !p.global_keys.contains(&G::UnsignedTx);
    }
    !p.global_keys.iter().any(|k| {
        matches!(
            k,
            G::TxVersion
                | G::FallbackLocktime
                | G::InputCount
                | G::OutputCount
                | G::TxModifiable(_)
        )
    }) && !p.inputs.iter().flat_map(|i| &i.keys).any(|k| {
        matches!(
            k,
            I::PreviousTxid
                | I::OutputIndex
                | I::Sequence
                | I::RequiredTimeLocktime
                | I::RequiredHeightLocktime
        )
    }) && !p
        .outputs
        .iter()
        .flat_map(|o| &o.keys)
        .any(|k| matches!(k, O::Amount | O::Script))
}

/// The BIP 143 or BIP 341 digest a signature signs. It commits to the key, the
/// input and everything in the transaction but the scriptSigs, which a server
/// could invent. Two signatures with one nonce and one digest are the same
/// signature (a rescan); with two digests they are a repeat.
type Digest32 = [u8; 32];

#[derive(Clone, Copy)]
enum Seen {
    One(Digest32),
    Many,
}

fn record_nonce(seen: &mut BTreeMap<[u8; 32], Seen>, nonce: [u8; 32], origin: Digest32) {
    use alloc::collections::btree_map::Entry;
    match seen.entry(nonce) {
        Entry::Vacant(v) => {
            v.insert(Seen::One(origin));
        }
        Entry::Occupied(mut o) => {
            if let Seen::One(prev) = *o.get() {
                if prev != origin {
                    o.insert(Seen::Many);
                }
            }
        }
    }
}

fn is_repeat(seen: &BTreeMap<[u8; 32], Seen>, nonce: &[u8; 32], origin: Digest32) -> bool {
    match seen.get(nonce) {
        None => false,
        Some(Seen::One(prev)) => *prev != origin,
        Some(Seen::Many) => true,
    }
}

/// Compare `history` with the payment's own nonces, which `seen` holds.
/// Other nonces are not kept: a repeat between two earlier signatures says
/// nothing about this payment.
fn compare_history(seen: &mut BTreeMap<[u8; 32], Seen>, history: &[EarlierTx]) -> Earlier {
    let mut found = Earlier::default();
    let mut unconfirmed_left = seen.len() + EXTRA_UNCONFIRMED;
    for past in history {
        let mut spent = BTreeSet::new();
        // No block can hold a transaction that spends an output twice.
        let possible = past.tx.inputs.iter().all(|i| spent.insert(i.prevout));
        // BIP 341 signs every input's funding output, so one unknown output
        // leaves a P2TR signature unverifiable, except with ANYONECANPAY, which
        // signs only its own. An unknown one is filled with an empty output.
        let p2tr = |f: &&TxOut| script_kind(&f.script) == ScriptKind::P2tr;
        let all_known = past.funding.iter().all(Option::is_some);
        let spent: Vec<TxOut> = if possible && past.funding.iter().flatten().any(p2tr) {
            let empty = TxOut {
                value: 0,
                script: Vec::new(),
            };
            let known = |f: &Option<&TxOut>| f.map_or_else(|| empty.clone(), TxOut::clone);
            past.funding.iter().map(known).collect()
        } else {
            Vec::new()
        };
        for (n, (inp, f)) in past.tx.inputs.iter().zip(&past.funding).enumerate() {
            let Some(f) = f else {
                continue;
            };
            if !past.confirmed {
                // Hashing and verifying are the slow part, and a server can
                // invent any number of these: only a nonce of this payment
                // is worth it, and only so many times.
                let same =
                    claimed_nonce(&f.script, &inp.witness).is_some_and(|r| seen.contains_key(&r));
                if !same {
                    continue;
                }
                if !possible || unconfirmed_left == 0 {
                    found.unverified += 1;
                    continue;
                }
                unconfirmed_left -= 1;
            }
            let verified = match script_kind(&f.script) {
                _ if !possible => None,
                ScriptKind::P2wpkh => history_p2wpkh(past.tx, n, f, &inp.witness),
                ScriptKind::P2tr => history_p2tr(past.tx, n, &spent, all_known, &inp.witness),
                _ => None,
            };
            match verified {
                Some(_) if past.confirmed => found.compared += 1,
                Some(_) => {}
                None => found.unverified += 1,
            }
            if let Some((nonce, digest)) = verified {
                if seen.contains_key(&nonce) {
                    record_nonce(seen, nonce, digest);
                }
            }
        }
    }
    found
}

/// The nonce a witness claims, before anything is verified.
fn claimed_nonce(script: &[u8], w: &[Vec<u8>]) -> Option<[u8; 32]> {
    let sig = w.first()?;
    match script_kind(script) {
        ScriptKind::P2wpkh => scalar_bytes(strict_der(sig)?.0),
        ScriptKind::P2tr => sig.first_chunk::<32>().copied(),
        _ => None,
    }
}

/// Steps 2, 4 and 5 on the transaction that would be broadcast.
fn check_final(
    a: &Approved,
    t: &Tx,
    own: &[SignedNonce],
    history: Option<&[EarlierTx]>,
) -> SignedCheck {
    // Compared with scriptSigs cleared, so a scriptSig is reported as such below.
    let mut stripped = t.clone();
    for i in stripped.inputs.iter_mut() {
        i.script_sig.clear();
    }
    if stripped.serialize_no_witness() != a.tx.serialize_no_witness()
        || t.inputs.len() != a.funding.len()
    {
        return fail(SignedFinding::NotApproved);
    }
    let mut fs = Vec::new();
    let mut checked = Vec::with_capacity(t.inputs.len());
    for (n, (i, f)) in t.inputs.iter().zip(&a.funding).enumerate() {
        if !i.script_sig.is_empty() {
            fs.push(SignedFinding::ScriptSigNotEmpty(n));
        }
        let r = match script_kind(&f.script) {
            ScriptKind::P2wpkh => check_p2wpkh(t, n, f, &i.witness),
            ScriptKind::P2tr => check_p2tr(t, n, &a.funding, &i.witness),
            _ => Err(SignedFinding::UnsupportedScript(n)),
        };
        match r {
            Ok((nonce, digest)) => checked.push((n, nonce, digest)),
            Err(e) => fs.push(e),
        }
    }
    let mut seen = BTreeMap::new();
    for &(_, nonce, digest) in &checked {
        record_nonce(&mut seen, nonce, digest);
    }
    let earlier = history.map(|h| compare_history(&mut seen, h));
    for o in own {
        if seen.contains_key(&o.nonce) {
            record_nonce(&mut seen, o.nonce, o.digest);
        }
    }
    for &(n, nonce, digest) in &checked {
        if is_repeat(&seen, &nonce, digest) {
            fs.push(SignedFinding::RepeatedNonce(n));
        }
    }
    let funded: Amount = a.funding.iter().map(|o| o.value as Amount).sum();
    let paid: Amount = t.outputs.iter().map(|o| o.value as Amount).sum();
    // `from_parts` guarantees funded ≥ paid; check again rather than rely on it.
    let Some(fee) = funded.checked_sub(paid) else {
        return fail(SignedFinding::NotApproved);
    };
    if fee > a.fee_cap {
        fs.push(SignedFinding::FeeOverCap {
            fee,
            cap: a.fee_cap,
        });
    }
    let nonces = checked
        .iter()
        .map(|&(_, nonce, digest)| SignedNonce { nonce, digest })
        .collect();
    done(fs, t, earlier, nonces)
}

/// BIP 66 `IsValidSignatureEncoding`, on the signature with its sighash byte.
/// Returns the R and S integer bytes as encoded, including any 0x00 sign-padding byte.
pub fn strict_der(sig: &[u8]) -> Option<(&[u8], &[u8])> {
    if !(9..=73).contains(&sig.len()) {
        return None;
    }
    // 0x30, length, 0x02, length of R, R, 0x02, length of S, S, sighash byte.
    let (&[sequence, total, tag_r, len_r], rest) = sig.split_first_chunk::<4>()?;
    let (r, rest) = rest.split_at_checked(len_r as usize)?;
    let (&[tag_s, len_s], rest) = rest.split_first_chunk::<2>()?;
    let (s, [_sighash]) = rest.split_at_checked(len_s as usize)? else {
        return None;
    };
    let ok = sequence == 0x30
        && total as usize == sig.len() - 3
        && tag_r == 0x02
        && tag_s == 0x02
        && positive_minimal(r)
        && positive_minimal(s);
    ok.then_some((r, s))
}

/// A DER integer body that is nonempty, not negative and has no needless 0x00 padding.
fn positive_minimal(b: &[u8]) -> bool {
    match b {
        [] => false,
        [0, next, ..] => next & 0x80 != 0,
        [first, ..] => first & 0x80 == 0,
    }
}

/// A DER integer as 32 big-endian bytes, or `None` when it is wider.
fn scalar_bytes(b: &[u8]) -> Option<[u8; 32]> {
    let b = match b {
        [0, rest @ ..] if b.len() > 32 => rest,
        _ => b,
    };
    let pad = 32usize.checked_sub(b.len())?;
    let mut out = [0u8; 32];
    out.get_mut(pad..)?.copy_from_slice(b);
    Some(out)
}

fn check_p2wpkh(
    t: &Tx,
    n: usize,
    f: &TxOut,
    w: &[Vec<u8>],
) -> Result<([u8; 32], Digest32), SignedFinding> {
    let [sig_bytes, key] = w else {
        return Err(SignedFinding::WitnessShape(n));
    };
    let Some((r, s)) = strict_der(sig_bytes) else {
        return Err(SignedFinding::SignatureEncoding(n));
    };
    if sig_bytes.last() != Some(&0x01) {
        return Err(SignedFinding::SighashNotAll(n));
    }
    if key.len() != 33 || !matches!(key.first(), Some(0x02 | 0x03)) {
        return Err(SignedFinding::KeyNotCompressed(n));
    }
    let key_hash = hash160(key);
    if f.script.get(2..22) != Some(&key_hash[..]) {
        return Err(SignedFinding::KeyMismatch(n));
    }
    let bad = SignedFinding::BadSignature(n);
    let (r, s) = (
        scalar_bytes(r).ok_or(bad.clone())?,
        scalar_bytes(s).ok_or(bad.clone())?,
    );
    let sig = k256::ecdsa::Signature::from_scalars(r, s).map_err(|_| bad.clone())?;
    if bool::from(sig.s().is_high()) {
        return Err(SignedFinding::HighS(n));
    }
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| bad.clone())?;
    let digest = sighash::bip143(t, n, &sighash::p2wpkh_script_code(&key_hash), f.value, 1)
        .ok_or(bad.clone())?;
    vk.verify_prehash(&digest, &sig).map_err(|_| bad)?;
    Ok((r, digest))
}

fn check_p2tr(
    t: &Tx,
    n: usize,
    funding: &[TxOut],
    w: &[Vec<u8>],
) -> Result<([u8; 32], Digest32), SignedFinding> {
    let [sig] = w else {
        return Err(SignedFinding::WitnessShape(n));
    };
    let (rs, hash_type) = match sig.split_first_chunk::<64>() {
        Some((rs, [])) => (rs, 0x00),
        Some((rs, [0x01])) => (rs, 0x01),
        Some((_, [_])) => return Err(SignedFinding::SighashNotAll(n)),
        _ => return Err(SignedFinding::SignatureEncoding(n)),
    };
    let bad = SignedFinding::BadSignature(n);
    let digest = sighash::bip341(t, n, funding, hash_type).ok_or(bad.clone())?;
    let key = funding.get(n).and_then(|f| f.script.get(2..34));
    if key.is_some_and(|key| schnorr_verify(key, &digest, rs)) {
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&rs[..32]);
        Ok((nonce, digest))
    } else {
        Err(bad)
    }
}

/// An earlier signature that a block may hold. Consensus takes any sighash
/// byte and an uncompressed key here, although nodes relay neither.
fn history_p2wpkh(t: &Tx, n: usize, f: &TxOut, w: &[Vec<u8>]) -> Option<([u8; 32], Digest32)> {
    let [sig_bytes, key] = w else {
        return None;
    };
    let (r_der, s_der) = strict_der(sig_bytes)?;
    let hash_type = *sig_bytes.last()?;
    let key_hash = hash160(key);
    if f.script.get(2..22) != Some(&key_hash[..]) {
        return None;
    }
    let (r, s) = (scalar_bytes(r_der)?, scalar_bytes(s_der)?);
    let sig = k256::ecdsa::Signature::from_scalars(r, s).ok()?;
    // High S is valid in a block, and k256 verifies only low S.
    let sig = sig.normalize_s().unwrap_or(sig);
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(key).ok()?;
    let digest = sighash::bip143(
        t,
        n,
        &sighash::p2wpkh_script_code(&key_hash),
        f.value,
        hash_type as u32,
    )?;
    vk.verify_prehash(&digest, &sig).ok()?;
    Some((r, digest))
}

/// Whether input `n` of `t` carries a signature of the key behind `funding`, the
/// P2WPKH output it spends. Only the signer can make one, so the key is public
/// whoever shows `t`, in a block or not. A key without such a signature proves
/// nothing: whoever holds the account's extended public key can write one into a
/// transaction. `false` for any other script type.
pub fn signed_p2wpkh_spend(t: &Tx, n: usize, funding: &TxOut) -> bool {
    script_kind(&funding.script) == ScriptKind::P2wpkh
        && t.inputs
            .get(n)
            .is_some_and(|i| history_p2wpkh(t, n, funding, &i.witness).is_some())
}

/// `all_known` says whether `funding` holds every input's true output. Input
/// `n`'s own is always known.
fn history_p2tr(
    t: &Tx,
    n: usize,
    funding: &[TxOut],
    all_known: bool,
    w: &[Vec<u8>],
) -> Option<([u8; 32], Digest32)> {
    let [sig] = w else {
        return None;
    };
    let (rs, hash_type) = match sig.split_first_chunk::<64>()? {
        (rs, []) => (rs, 0x00),
        (rs, &[t @ (0x01..=0x03 | 0x81..=0x83)]) => (rs, t),
        _ => return None,
    };
    if !all_known && hash_type & 0x80 == 0 {
        return None;
    }
    let digest = sighash::bip341(t, n, funding, hash_type)?;
    if !schnorr_verify(funding.get(n)?.script.get(2..34)?, &digest, rs) {
        return None;
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&rs[..32]);
    Some((nonce, digest))
}

/// BIP 340 verification of a 64-byte signature over `msg` by x-only key `key`.
pub fn schnorr_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (
        k256::schnorr::VerifyingKey::from_bytes(key),
        k256::schnorr::Signature::try_from(sig),
    ) else {
        return false;
    };
    vk.verify_raw(msg, &sig).is_ok()
}

/// ECDSA verification of a 32-byte digest, with `sig` in strict DER (no
/// sighash byte) and `key` in SEC1 form. Low S is required.
pub fn ecdsa_verify(key: &[u8], digest: &[u8; 32], der: &[u8]) -> bool {
    let mut with_type = der.to_vec();
    with_type.push(0x01);
    let Some((r, s)) = strict_der(&with_type) else {
        return false;
    };
    let (Some(r), Some(s)) = (scalar_bytes(r), scalar_bytes(s)) else {
        return false;
    };
    let (Ok(sig), Ok(vk)) = (
        k256::ecdsa::Signature::from_scalars(r, s),
        k256::ecdsa::VerifyingKey::from_sec1_bytes(key),
    ) else {
        return false;
    };
    !bool::from(sig.s().is_high()) && vk.verify_prehash(digest, &sig).is_ok()
}

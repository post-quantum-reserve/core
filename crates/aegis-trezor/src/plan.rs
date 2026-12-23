//! The signing exchange's answers (brief §7): one immutable plan, and a reply
//! to each request that depends on the plan and that request only.

use aegis_check::address::{address, Network};
use aegis_check::bip32::Enrollment;
use aegis_check::relay::unsigned_tx;
use aegis_check::rules::{
    self, output_roles, owner_keys, Context, Decision, DerivedKey, OutPoint, OutputRole, Psbt,
    ScriptKind, TxOut, Txid,
};
use aegis_check::signed::{check_signed, Approved, SignedFinding};
use aegis_check::state::ShowQr;
use aegis_check::tx::{parse_tx, Tx};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::message::{self, TxRequest};
use crate::packet::Packet;
use crate::wire::Writer;

/// Why a payment cannot be sent to the device. Nothing was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The permission is for another transaction.
    NotConfirmed,
    /// The checker's decision is not MATCH.
    NotMatched(Decision),
    /// The enrolled account is not one a Trezor session supports.
    Account(crate::BadAccount),
    /// An input or change output is not the enrolled account's own derivation.
    NotDerived,
    /// A P2WPKH input whose previous transaction the caller did not give.
    MissingPrevTx(OutPoint),
    /// A previous transaction whose output is not the established funding.
    FundingMismatch(OutPoint),
    /// An output that has no address.
    NoAddress(usize),
    /// The request limit does not fit in 64 bits.
    TooLarge,
}

/// Why a TxRequest was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// More requests than this payment can need.
    TooMany,
    /// Types 4 to 7 (other coins, replacements, payment requests) or unknown.
    Type(u32),
    /// An input or output the transaction does not have.
    Index(u32),
    /// A previous transaction that is not one of the plan's.
    ForeignTx,
    /// A signature for an input that does not exist or already has one.
    Signature(u32),
    /// More transaction bytes than the approved transaction can have.
    TxTooLong,
    /// The device finished without a signature for every input.
    Unsigned,
    /// The collected bytes are not one complete transaction.
    Incomplete,
}

enum Out {
    /// A payee or the owner's own receive address, shown by the device.
    Address(String, u64),
    /// The owner's change.
    Change(Vec<u32>, u64),
}

/// Everything the device may ask for, fixed before SignTx is sent.
pub struct Plan {
    pub(crate) network: Network,
    pub(crate) account: Enrollment,
    approved: Approved,
    paths: Vec<Vec<u32>>,
    outputs: Vec<Out>,
    /// By txid in internal byte order, without witnesses.
    previous: BTreeMap<Txid, Tx>,
    max_requests: u64,
    max_tx: usize,
}

fn own(account: &Enrollment, k: &DerivedKey) -> bool {
    account.derive(k.chain, k.index).as_ref() == Ok(k)
}

impl Plan {
    /// Build the plan for `p`, which must MATCH under `ctx`. `permit` is what
    /// the state layer returns once the owner's Confirm is durably recorded,
    /// so the approval counts as exposed before the device hears of it.
    ///
    /// `prev_txs` are full previous transactions from the wallet's PSBT or the
    /// phone's chain source. One is used only if it hashes to an input's
    /// previous txid and holds the funding output the checker established.
    /// P2WPKH inputs must have one. A device does not ask for them when every
    /// input is P2TR, so there they are optional.
    pub fn new(
        permit: ShowQr,
        ctx: &Context,
        p: &Psbt,
        account: &Enrollment,
        network: Network,
        prev_txs: &[Tx],
    ) -> Result<Plan, PlanError> {
        if permit.txid != p.txid || unsigned_tx(p).txid() != p.txid {
            return Err(PlanError::NotConfirmed);
        }
        crate::session::supported(account, network).map_err(PlanError::Account)?;
        let approved = Approved::new(ctx, p).map_err(PlanError::NotMatched)?;
        let owned = owner_keys(&ctx.account);
        let mut paths = Vec::with_capacity(p.inputs.len());
        for f in approved.funding() {
            let k = *owned
                .get(f.script.as_slice())
                .filter(|k| own(account, k))
                .ok_or(PlanError::NotDerived)?;
            paths.push(k.origin.path.clone());
        }
        let mut outputs = Vec::with_capacity(p.outputs.len());
        for (n, (o, role)) in p.outputs.iter().zip(output_roles(ctx, p)).enumerate() {
            let TxOut { value, script } = &o.txout;
            outputs.push(match role {
                OutputRole::Change(k) if own(account, &k) => Out::Change(k.origin.path, *value),
                OutputRole::Change(_) | OutputRole::Unknown => return Err(PlanError::NotDerived),
                OutputRole::Payee(_) | OutputRole::SelfOut(_) => Out::Address(
                    address(network, script).ok_or(PlanError::NoAddress(n))?,
                    *value,
                ),
            });
        }
        let wanted: BTreeSet<Txid> = approved
            .tx()
            .inputs
            .iter()
            .map(|i| i.prevout.txid)
            .collect();
        let mut previous: BTreeMap<Txid, Tx> = BTreeMap::new();
        for t in prev_txs {
            let id = t.txid();
            if wanted.contains(&id) {
                previous.entry(id).or_insert_with(|| {
                    let mut t = t.clone();
                    t.inputs.iter_mut().for_each(|i| i.witness.clear());
                    t
                });
            }
        }
        let mut parts = 0u64;
        for (i, f) in approved.tx().inputs.iter().zip(approved.funding()) {
            match previous.get(&i.prevout.txid) {
                Some(t) if t.outputs.get(i.prevout.vout as usize) != Some(f) => {
                    return Err(PlanError::FundingMismatch(i.prevout));
                }
                Some(t) => {
                    parts = (t.inputs.len() as u64)
                        .checked_add(t.outputs.len() as u64)
                        .and_then(|n| n.checked_add(1))
                        .and_then(|n| n.checked_add(parts))
                        .ok_or(PlanError::TooLarge)?;
                }
                None if account.kind == ScriptKind::P2tr => {}
                None => return Err(PlanError::MissingPrevTx(i.prevout)),
            }
        }
        // §7: 16 + 8 × (inputs + outputs) + 4 × P.
        let max_requests = (p.inputs.len() as u64)
            .checked_add(p.outputs.len() as u64)
            .and_then(|n| n.checked_mul(8))
            .and_then(|n| n.checked_add(parts.checked_mul(4)?))
            .and_then(|n| n.checked_add(16))
            .ok_or(PlanError::TooLarge)?;
        // The unsigned size, 2 bytes of marker and flag, 110 per witness.
        let max_tx = p
            .inputs
            .len()
            .checked_mul(110)
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(approved.tx().serialize_no_witness().len()))
            .ok_or(PlanError::TooLarge)?;
        Ok(Plan {
            network,
            account: account.clone(),
            approved,
            paths,
            outputs,
            previous,
            max_requests,
            max_tx,
        })
    }

    pub(crate) fn sign_tx(&self) -> Vec<Packet> {
        let t = self.approved.tx();
        message::sign_tx(
            self.network,
            t.outputs.len(),
            t.inputs.len(),
            t.version,
            t.locktime,
        )
    }

    /// The reply to one request. It reads nothing but the plan and `r`.
    fn reply(&self, r: &TxRequest) -> Result<Vec<Packet>, RequestError> {
        let part = match &r.prev_txid {
            Some(id) => self.previous_part(r, id)?,
            None => self.own_part(r)?,
        };
        Ok(message::tx_ack(&part))
    }

    fn own_part(&self, r: &TxRequest) -> Result<Vec<u8>, RequestError> {
        let (t, kind) = (self.approved.tx(), self.account.kind);
        let part = Writer::default();
        match r.kind {
            0 => {
                let n = at(r, t.inputs.len())?;
                let i = &t.inputs[n];
                let w = Writer::default()
                    .path(1, &self.paths[n])
                    .bytes(2, &displayed(&i.prevout.txid))
                    .int(3, u64::from(i.prevout.vout))
                    .int(5, u64::from(i.sequence))
                    .int(6, message::spend_type(kind))
                    .int(8, self.approved.funding()[n].value);
                Ok(part.bytes(2, &w.done()).done())
            }
            1 => {
                let w = match &self.outputs[at(r, self.outputs.len())?] {
                    Out::Address(a, v) => Writer::default()
                        .bytes(1, a.as_bytes())
                        .int(3, *v)
                        .int(4, 0),
                    Out::Change(path, v) => Writer::default()
                        .path(2, path)
                        .int(3, *v)
                        .int(4, message::change_type(kind)),
                };
                Ok(part.bytes(5, &w.done()).done())
            }
            // Type 2 always names a previous transaction (`tx_request`).
            k => Err(RequestError::Type(k)),
        }
    }

    fn previous_part(&self, r: &TxRequest, id: &[u8]) -> Result<Vec<u8>, RequestError> {
        let part = Writer::default();
        if r.kind > 2 {
            return Err(RequestError::Type(r.kind));
        }
        let mut txid: Txid = id.try_into().map_err(|_| RequestError::ForeignTx)?;
        txid.reverse();
        let t = self.previous.get(&txid).ok_or(RequestError::ForeignTx)?;
        Ok(match r.kind {
            0 => {
                let i = &t.inputs[at(r, t.inputs.len())?];
                let w = Writer::default()
                    .bytes(2, &displayed(&i.prevout.txid))
                    .int(3, u64::from(i.prevout.vout))
                    .bytes(4, &i.script_sig)
                    .int(5, u64::from(i.sequence));
                part.bytes(2, &w.done()).done()
            }
            1 => {
                let o = &t.outputs[at(r, t.outputs.len())?];
                let w = Writer::default().int(1, o.value).bytes(2, &o.script);
                part.bytes(3, &w.done()).done()
            }
            _ => part
                .int(1, u64::from(t.version))
                .int(4, u64::from(t.locktime))
                .int(6, t.inputs.len() as u64)
                .int(7, t.outputs.len() as u64)
                .done(),
        })
    }
}

fn displayed(id: &Txid) -> Txid {
    let mut d = *id;
    d.reverse();
    d
}

/// The requested index, below `len`.
fn at(r: &TxRequest, len: usize) -> Result<usize, RequestError> {
    // `tx_request` refuses types 0 and 1 without an index.
    let n = r.index.unwrap_or(u32::MAX);
    if (n as usize) < len {
        Ok(n as usize)
    } else {
        Err(RequestError::Index(n))
    }
}

/// One signing exchange over a plan.
pub(crate) struct Signing {
    pub plan: Plan,
    requests: u64,
    signed: Vec<bool>,
    tx: Vec<u8>,
}

pub(crate) enum Answer {
    Send(Vec<Packet>),
    /// The device has finished. The transaction passed every §5.4 check.
    Signed(Vec<u8>),
    /// The device has finished with something that did not.
    Rejected(Vec<SignedFinding>),
    /// The device has finished too early.
    Unfinished(RequestError),
}

impl Signing {
    pub fn new(plan: Plan) -> Signing {
        Signing {
            requests: 0,
            signed: alloc::vec![false; plan.paths.len()],
            tx: Vec::new(),
            plan,
        }
    }

    pub fn answer(&mut self, r: &TxRequest) -> Result<Answer, RequestError> {
        if self.requests >= self.plan.max_requests {
            return Err(RequestError::TooMany);
        }
        self.requests += 1;
        if let Some(n) = r.signed {
            match usize::try_from(n).ok().and_then(|i| self.signed.get_mut(i)) {
                Some(done) if !*done => *done = true,
                _ => return Err(RequestError::Signature(n)),
            }
        }
        if r.chunk.len() > self.plan.max_tx - self.tx.len() {
            return Err(RequestError::TxTooLong);
        }
        self.tx.extend_from_slice(&r.chunk);
        if r.kind == 3 {
            return Ok(self.finish());
        }
        self.plan.reply(r).map(Answer::Send)
    }

    fn finish(&self) -> Answer {
        if self.signed.contains(&false) {
            return Answer::Unfinished(RequestError::Unsigned);
        }
        // `check_signed` also reads PSBTs. A Trezor returns a transaction.
        if parse_tx(&self.tx, true).is_err() {
            return Answer::Unfinished(RequestError::Incomplete);
        }
        let c = check_signed(&self.plan.approved, &self.tx);
        match (c.decision, c.tx) {
            (rules::Decision::Matched, Some(tx)) => Answer::Signed(tx),
            _ => Answer::Rejected(c.findings),
        }
    }
}

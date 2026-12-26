import AegisChecker.RulesSpec
import AegisChecker.ApprovalSpec
import AegisChecker.AccountingSpec

/-!
# Aegis phone verifier: persistence decoding, auth boundary, and rollback vault

Models `crates/aegis-jni/src/codec.rs`, `crates/aegis-jni/src/app.rs`
(`Commit::commit`), and `aegis/android/.../Vault.kt` (two-phase `PENDING` /
`COMMIT` publication, file-rollback `FROZEN` latch, and authenticated fresh-chain
recovery).

These are proofs about this model. What it leaves out:

* Cancel-only. The decoder returns it, but `stepOp` never reads it: the app itself
  refuses to release such an approval.
* JSON parsing, hex and PSBT decoding. `RawApprovalEntry` and `RawExtraEntry`
  are the fields after parsing, and a stored transaction is represented by its txid.
* The seal and signature themselves. A digest stands for the whole sealed file,
  and `authed` for a verified signature from the owner-authenticated key.
* The last backup check and the addresses whose key is known to be public (§4.6), which
  the ledger also stores.
* Keystore failures, several leftover markers at once, and the in-process copy of
  the latest marker. The Kotlin code has no differential replay against this model.
-/
namespace Aegis.Persistence

open Aegis.Checker
open Aegis.Approval
open Aegis.Accounting

/-! ## 1. Strict ledger decoding (versions 1 to 3), exposure pairing, and `cancel_only` -/

inductive StoredIntent where
  | none
  | valid (i : Intended)
  | unavailable
  deriving DecidableEq, Repr

structure RawApprovalEntry where
  txid : Txid
  confirmedAt : Nat
  debit : Nat
  paid : List Paid
  reserved : List Bytes
  inputs : List OutPoint
  statusName : String
  voidedFlag : Option Bool
  minedFlag : Option Bool
  hold : Option HoldRecord
  releaseAt : Nat
  intent : StoredIntent

structure RawExtraEntry where
  txid : Txid
  psbtTxid : Option Txid
  relayTxid : Option Txid
  approvedTxid : Option Txid
  /-- Outputs of the stored PSBT, which an intended script must match. -/
  psbtOutputs : List TxOut
  deriving DecidableEq, Repr

structure RawLedgerDoc where
  version : Nat
  approvals : List RawApprovalEntry
  spent : List Txid
  /-- Receive scripts given out, oldest first. Only version 3 has the field. -/
  givenOut : Option (List Bytes) := none
  extras : List RawExtraEntry

structure DecodedExtra where
  txid : Txid
  exposed : Bool
  cancelOnly : Bool
  deriving DecidableEq, Repr

structure DecodedLedger where
  approvals : List ApprovalRecord
  spent : List Txid
  givenOut : List Bytes := []
  extras : List DecodedExtra

def parseStatus (ver : Nat) (name : String)
    (voidedFlag minedFlag : Option Bool) : Except String Status :=
  if ver == 1 then
    match name, voidedFlag, minedFlag with
    | "held", some false, some false => .ok .held
    | "released", some false, some false => .ok .released
    | "released", some true, some false => .ok .voided
    | "released", some false, some true => .ok .mined
    | _, _, _ => .error "invalid v1 status/flag combination"
  else if ver == 2 || ver == 3 then
    if voidedFlag.isSome || minedFlag.isSome then
      .error "approvals after v1 forbid voided/mined flags"
    else
      match name with
      | "held" => .ok .held
      | "released" => .ok .released
      | "voided" => .ok .voided
      | "mined" => .ok .mined
      | "on_chain" => if ver == 3 then .ok .onChain else .error "unknown status"
      | "cancelled" => if ver == 3 then .ok .cancelled else .error "unknown status"
      | _ => .error "unknown status"
  else
    .error "unsupported ledger version"

def verifyExposure (txid : Txid) (st : Status) (hold : Option HoldRecord)
    (x : RawExtraEntry) : Except String Bool :=
  let unexposed := x.relayTxid.isNone && x.approvedTxid.isNone
  let fullValid := x.relayTxid == some txid && x.approvedTxid == some txid
  match st with
  | .held | .onChain | .cancelled =>
    if hold.isSome && unexposed then .ok false
    else .error "inconsistent held approval"
  | .released | .voided =>
    if fullValid then .ok true
    else .error "incomplete or mismatched exposure record"
  | .mined =>
    if unexposed then .ok false
    else if fullValid then .ok true
    else .error "partial exposure on mined approval"

/-- The stored instruction still describes this approval: its one payment has the
instruction's payee and amount, and a requested script is one of the stored
PSBT's outputs with that amount. -/
def intentMatches (r : RawApprovalEntry) (x : RawExtraEntry) (i : Intended) : Bool :=
  r.paid.map (fun q => (q.payee, q.amount)) == [(i.payee, i.amount)] &&
    match i.script with
    | none => true
    | some s => x.psbtOutputs.any (fun o => o.script == s && o.value == i.amount)

def decodePair (ver : Nat) (r : RawApprovalEntry) (x : RawExtraEntry) :
    Except String (ApprovalRecord × DecodedExtra) := do
  if r.txid != x.txid then
    throw "mismatched approval/extra txid"
  if x.psbtTxid != some r.txid then
    throw "stored PSBT missing or txid mismatch"
  if let some h := r.hold then
    if h.txid != r.txid || h.confirmedAt != r.confirmedAt then
      throw "inconsistent hold identity"
  let status ← parseStatus ver r.statusName r.voidedFlag r.minedFlag
  let exposed ← verifyExposure r.txid status r.hold x
  let (intended, cancelOnly) ← match r.intent with
    | .none => pure (none, false)
    | .valid i =>
      if intentMatches r x i then pure (some i, false)
      else if !exposed then pure (none, true)
      else throw "inconsistent instruction on exposed approval"
    | .unavailable =>
      if !exposed then pure (none, true)
      else throw "unreadable instruction on exposed approval"
  let recOut : ApprovalRecord :=
    { txid := r.txid
      confirmedAt := r.confirmedAt
      debit := r.debit
      paid := r.paid
      reserved := r.reserved
      inputs := r.inputs
      status := status
      hold := r.hold
      releaseAt := r.releaseAt
      intended := intended }
  let extOut : DecodedExtra := { txid := r.txid, exposed := exposed, cancelOnly := cancelOnly }
  pure (recOut, extOut)

def hasNoDupBytes : List Bytes → Bool
  | [] => true
  | t :: ts => !ts.contains t && hasNoDupBytes ts

/-- Version 3 must have the list of scripts given out, and older versions must not. -/
def decodeGivenOut (ver : Nat) (listed : Option (List Bytes)) : Except String (List Bytes) :=
  match listed with
  | some l =>
    if ver != 3 then .error "given_out needs ledger version 3"
    else if !hasNoDupBytes l then .error "duplicate given_out script"
    else .ok l
  | none => if ver == 3 then .error "missing given_out" else .ok []

/-- Pure mirror of `crates/aegis-jni/src/codec.rs::ledger_decode`. -/
def decodeLedger (doc : RawLedgerDoc) : Except String DecodedLedger := do
  if doc.version != 1 && doc.version != 2 && doc.version != 3 then
    throw "unsupported document version"
  if doc.approvals.length != doc.extras.length then
    throw "missing or extra approval data"
  let pairs ← (doc.approvals.zip doc.extras).mapM (fun (r, x) => decodePair doc.version r x)
  let approvals := pairs.map Prod.fst
  let extras := pairs.map Prod.snd
  let liveIds := approvals.map ApprovalRecord.txid
  if !hasNoDupBytes liveIds then
    throw "duplicate approval txid"
  if !hasNoDupBytes doc.spent then
    throw "duplicate spent txid"
  if doc.spent.any (fun t => liveIds.contains t) then
    throw "txid is both an approval and spent"
  let givenOut ← decodeGivenOut doc.version doc.givenOut
  pure { approvals, spent := doc.spent, givenOut, extras }

/-! ## 2. Unauthenticated ledger-write config prefix (`Commit::commit`) -/

structure EnrollRecord where
  descriptor : String
  network : String
  deriving DecidableEq, Repr

structure ConfigSnapshot where
  enroll : Option EnrollRecord
  payees : List PayeeEntry
  rules : Rules
  window : PerChain Nat
  pending : List (Nat × Setting)

def ConfigSnapshot.ofState (enroll : Option EnrollRecord) (st : State) : ConfigSnapshot :=
  { enroll := enroll
    payees := st.payees
    rules := st.rules
    window := st.window
    pending := st.pending }

def configEq (a b : ConfigSnapshot) : Bool :=
  a.enroll == b.enroll && a.payees == b.payees && rulesEq a.rules b.rules &&
  a.window == b.window && a.pending == b.pending

def ConfigSnapshot.toBaseState (c : ConfigSnapshot) : State :=
  { (State.init c.rules) with
    payees := c.payees
    window := c.window
    pending := c.pending }

/-- Mirror of `Commit::commit` (`crates/aegis-jni/src/app.rs:96-119`). -/
def configUnchanged (saved : ConfigSnapshot) (enroll : Option EnrollRecord)
    (st : State) (ruleNow : Nat) : Bool :=
  let cand := ConfigSnapshot.ofState enroll st
  let base := saved.toBaseState
  let checkpoints := (saved.pending.map Prod.fst) ++ [ruleNow]
  saved.enroll == enroll &&
    (configEq cand saved ||
      checkpoints.any (fun t =>
        configEq cand (ConfigSnapshot.ofState enroll (base.settled { phone := t, mtp := t }))))

/-! ## 3. Two-phase `PENDING` / `COMMIT` / `FROZEN` Vault state machine -/

structure Marker where
  gen : Nat
  digest : Bytes
  deriving DecidableEq, Repr

structure ChainMeta where
  mtp : Nat
  syncedAt : Nat
  deriving DecidableEq, Repr

def freshChain (c : ChainMeta) (now : Nat) : Bool :=
  decide (0 < c.mtp ∧ c.mtp ≤ c.syncedAt ∧ c.syncedAt ≤ now ∧ now ≤ c.syncedAt + 3600)

inductive SealCut where
  | afterSealKey
  | afterPendingBeforeFile
  | afterFileBeforeCommit
  | complete
  deriving DecidableEq, Repr

structure VaultState where
  sealKeyExists : Bool
  committed : Option Marker
  pending : Option Marker
  diskDigest : Option Bytes
  frozen : Bool
  reimported : Option ChainMeta
  deriving DecidableEq, Repr

inductive VaultAction where
  | openOrCheck
  | seal (newDigest : Bytes) (cut : SealCut)
  | importChain (c : ChainMeta)
  | recover (authed : Bool) (now : Nat) (reopenOk : Bool)
  deriving DecidableEq, Repr

inductive VaultResult where
  | cleanInstall
  | ready (gen : Nat) (digest : Bytes)
  | wrotePartial
  | froze
  | imported
  | recovered (gen : Nat) (digest : Bytes)
  | refused
  deriving DecidableEq, Repr

def resolvePending (v : VaultState) : VaultState :=
  match v.pending with
  | none => v
  | some pm =>
    let nextGen := (v.committed.map Marker.gen).getD 0 + 1
    if pm.gen == nextGen && v.diskDigest == some pm.digest then
      { v with committed := some pm, pending := none }
    else
      { v with pending := none }

def checkedVault (v0 : VaultState) : VaultState × VaultResult :=
  let v := resolvePending v0
  if v.frozen then
    (v, .froze)
  else
    match v.committed with
    | none =>
      if v.diskDigest.isSome then
        ({ v with frozen := true, reimported := none }, .froze)
      else
        (v, .cleanInstall)
    | some cm =>
      if v.diskDigest == some cm.digest then
        (v, .ready cm.gen cm.digest)
      else
        ({ v with frozen := true, reimported := none }, .froze)

def vaultStep (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .openOrCheck => checkedVault v0
  | .importChain c =>
    -- `ChainStore.put` asks `vault.ready()`, which may itself freeze.
    let v := (checkedVault v0).1
    ({ v with reimported := if v.frozen then some c else none }, .imported)
  | .seal newDigest cut =>
    let (v, res) := checkedVault v0
    match res with
    | .froze | .refused => (v, .froze)
    | _ =>
      let nextGen := (v.committed.map Marker.gen).getD 0 + 1
      let nextMarker : Marker := { gen := nextGen, digest := newDigest }
      match cut with
      | .afterSealKey =>
        ({ v with sealKeyExists := true }, .wrotePartial)
      | .afterPendingBeforeFile =>
        ({ v with sealKeyExists := true, pending := some nextMarker }, .wrotePartial)
      | .afterFileBeforeCommit =>
        ({ v with sealKeyExists := true, pending := some nextMarker,
                  diskDigest := some newDigest }, .wrotePartial)
      | .complete =>
        ({ v with sealKeyExists := true, committed := some nextMarker,
                  pending := none, diskDigest := some newDigest },
         .ready nextGen newDigest)
  | .recover authed now reopenOk =>
    let v := (checkedVault v0).1
    if !v.frozen || !authed || !reopenOk then
      (v, .refused)
    else
      match v.committed, v.diskDigest, v.reimported with
      | some cm, some disk, some chain =>
        if disk == cm.digest && freshChain chain now then
          ({ v with frozen := false, reimported := none }, .recovered cm.gen cm.digest)
        else
          (v, .refused)
      | _, _, _ => (v, .refused)

/-! ## Locked statements proved in `PersistenceProofs.lean` -/

/-- The instruction `i` describes the stored payment: its only payee and amount,
and a requested script is an output of the stored PSBT with that amount. -/
def Describes (r : RawApprovalEntry) (x : RawExtraEntry) (i : Intended) : Prop :=
  r.paid.map (fun q => (q.payee, q.amount)) = [(i.payee, i.amount)] ∧
  ∀ s, i.script = some s → ∃ o ∈ x.psbtOutputs, o.script = s ∧ o.value = i.amount

/-- The decoded pair `a`, `e` says what the stored pair `r`, `x` does. -/
def StoredPairDecodes (ver : Nat) (r : RawApprovalEntry) (x : RawExtraEntry)
    (a : ApprovalRecord) (e : DecodedExtra) : Prop :=
  x.txid = r.txid ∧ x.psbtTxid = some r.txid ∧
  a.txid = r.txid ∧ a.confirmedAt = r.confirmedAt ∧ a.debit = r.debit ∧ a.paid = r.paid ∧
  a.reserved = r.reserved ∧ a.inputs = r.inputs ∧ a.hold = r.hold ∧ a.releaseAt = r.releaseAt ∧
  parseStatus ver r.statusName r.voidedFlag r.minedFlag = .ok a.status ∧
  (e.exposed = true → x.relayTxid = some r.txid ∧ x.approvedTxid = some r.txid) ∧
  (e.exposed = false → x.relayTxid = none ∧ x.approvedTxid = none) ∧
  (∀ i, a.intended = some i →
    r.intent = .valid i ∧ Describes r x i ∧ e.cancelOnly = false) ∧
  (a.intended = none → e.cancelOnly = false → r.intent = .none) ∧
  (e.cancelOnly = true →
    r.intent ≠ .none ∧ ∀ i, r.intent = .valid i → ¬ Describes r x i)

/-- A ledger that decodes keeps every approval and tombstone of the document, in
order, and gives a well-formed approval list (`State.WF`). A held record, or one
that was held until it was cancelled or found on chain, was never shown, a released or voided one was shown in full, and only a record that
was never shown may fall back to cancel-only. A version 3 ledger keeps its list of
receive scripts given out, without repeats; an older one must not have it. The last clause ties each decoded
pair to its stored one: every accounting field is unchanged, `exposed` says
whether the Relay PSBT and approved transaction are both stored for this txid or
both absent, and an instruction that cannot be used gives cancel-only, never "no
instruction". -/
def LedgerDecodingStrictnessFor (dec : RawLedgerDoc → Except String DecodedLedger) : Prop :=
  ∀ doc out, dec doc = .ok out →
    (doc.version = 1 ∨ doc.version = 2 ∨ doc.version = 3) ∧
    (doc.version ≠ 1 → ∀ r ∈ doc.approvals, r.voidedFlag = none ∧ r.minedFlag = none) ∧
    out.approvals.map ApprovalRecord.txid = doc.approvals.map RawApprovalEntry.txid ∧
    out.spent = doc.spent ∧
    (out.approvals.map ApprovalRecord.txid).Nodup ∧
    out.spent.Nodup ∧
    (∀ a ∈ out.approvals, a.txid ∉ out.spent) ∧
    out.approvals.length = out.extras.length ∧
    (∀ pair ∈ out.approvals.zip out.extras,
      pair.1.txid = pair.2.txid ∧
      ((pair.1.status = .held ∨ pair.1.status = .onChain ∨ pair.1.status = .cancelled) →
        pair.2.exposed = false ∧
        ∃ h, pair.1.hold = some h ∧ h.txid = pair.1.txid ∧
          h.confirmedAt = pair.1.confirmedAt) ∧
      ((pair.1.status = .released ∨ pair.1.status = .voided) →
        pair.2.exposed = true ∧ pair.2.cancelOnly = false) ∧
      (pair.2.cancelOnly = true →
        pair.2.exposed = false ∧ pair.1.status ≠ .released ∧ pair.1.status ≠ .voided)) ∧
    doc.approvals.length = doc.extras.length ∧
    ((doc.version = 3 ∧ doc.givenOut = some out.givenOut) ∨
      (doc.version ≠ 3 ∧ doc.givenOut = none ∧ out.givenOut = [])) ∧
    out.givenOut.Nodup ∧
    (∀ q ∈ (doc.approvals.zip doc.extras).zip (out.approvals.zip out.extras),
      StoredPairDecodes doc.version q.1.1 q.1.2 q.2.1 q.2.2)

def LedgerDecodingStrictnessStmt : Prop := LedgerDecodingStrictnessFor decodeLedger

/-- A write needs no owner authentication exactly when the config is the saved one,
or the saved one with the pending loosenings due at some checkpoint settled.
Those loosenings were authenticated when they were scheduled. -/
def UnauthenticatedCommitPrefixFor
    (unchanged : ConfigSnapshot → Option EnrollRecord → State → Nat → Bool) : Prop :=
  (∀ saved st, ConfigSnapshot.ofState saved.enroll st = saved →
    ∀ ruleNow, unchanged saved saved.enroll st ruleNow = true) ∧
  (∀ saved t s ruleNow, (t, s) ∈ saved.pending →
    unchanged saved saved.enroll
      (saved.toBaseState.settled { phone := t, mtp := t }) ruleNow = true) ∧
  (∀ saved enroll st ruleNow, saved.pending = [] →
    unchanged saved enroll st ruleNow = true →
      enroll = saved.enroll ∧
      st.payees = saved.payees ∧
      st.window = saved.window ∧
      rulesEq st.rules saved.rules = true ∧
      st.pending = []) ∧
  (∀ saved enroll st ruleNow, unchanged saved enroll st ruleNow = true →
    enroll = saved.enroll ∧
    (ConfigSnapshot.ofState enroll st = saved ∨
      ∃ t ∈ saved.pending.map Prod.fst ++ [ruleNow],
        ConfigSnapshot.ofState enroll st =
          ConfigSnapshot.ofState enroll (saved.toBaseState.settled { phone := t, mtp := t })))

def UnauthenticatedCommitPrefixStmt : Prop := UnauthenticatedCommitPrefixFor configUnchanged

/-- The vault once it has been checked: any pending marker is resolved, and an
unfrozen vault whose file does not match the committed digest freezes and forgets
any chain imported before. The committed marker and the file never change here. -/
def opened (v : VaultState) : VaultState :=
  let r := resolvePending v
  if r.frozen = false ∧ r.diskDigest ≠ r.committed.map Marker.digest then
    { r with frozen := true, reimported := none }
  else r

/-- The complete next state and answer of each vault action. Nothing but a
finished save, or a pending marker that names the file on disk, changes the
committed marker, and only a chain imported while frozen is kept. -/
def VaultEffect (v : VaultState) (act : VaultAction) (v' : VaultState) (res : VaultResult) : Prop :=
  let o := opened v
  match act with
  | .openOrCheck =>
    v' = o ∧ res = (if o.frozen then .froze else
      match o.committed with | none => .cleanInstall | some cm => .ready cm.gen cm.digest)
  | .importChain c =>
    v' = { o with reimported := if o.frozen then some c else none } ∧ res = .imported
  | .seal d cut =>
    if o.frozen then v' = o ∧ res = .froze
    else
      let m : Marker := { gen := (o.committed.map Marker.gen).getD 0 + 1, digest := d }
      match cut with
      | .afterSealKey => v' = { o with sealKeyExists := true } ∧ res = .wrotePartial
      | .afterPendingBeforeFile =>
        v' = { o with sealKeyExists := true, pending := some m } ∧ res = .wrotePartial
      | .afterFileBeforeCommit =>
        v' = { o with sealKeyExists := true, pending := some m, diskDigest := some d } ∧
          res = .wrotePartial
      | .complete =>
        v' = { o with sealKeyExists := true, committed := some m, diskDigest := some d } ∧
          res = .ready m.gen d
  | .recover authed now reopenOk =>
    let ok (cm : Marker) : Prop :=
      authed = true ∧ reopenOk = true ∧ o.frozen = true ∧ o.committed = some cm ∧
        o.diskDigest = some cm.digest ∧ ∃ c, o.reimported = some c ∧ freshChain c now = true
    (∃ cm, ok cm ∧ v' = { o with frozen := false, reimported := none } ∧
      res = .recovered cm.gen cm.digest) ∨
    ((∀ cm, ¬ ok cm) ∧ v' = o ∧ res = .refused)

/-- A crash after the seal key alone is still a clean install, a write that
landed is ready on the next open with or without its commit marker, and one that
did not land leaves the old file in use. Once any pending marker is resolved,
opening is ready only on an unfrozen vault whose file matches the committed
digest and is a clean install only with neither; a file that does not match
freezes. A frozen vault stays frozen and is never written, until an
authenticated recovery of that exact file with chain data imported while frozen.
Opening adopts only a marker for the next generation that names the file on disk,
so an old marker cannot bring back an older file. The last clause gives the
complete next state of every action (`VaultEffect`). -/
def TwoPhaseVaultCrashAndRollbackFor
    (vstep : VaultState → VaultAction → VaultState × VaultResult) : Prop :=
  (∀ d, (vstep (vstep { sealKeyExists := false, committed := none, pending := none,
                        diskDigest := none, frozen := false, reimported := none }
                (.seal d .afterSealKey)).1 .openOrCheck).2 = .cleanInstall) ∧
  (∀ v d cut, v.frozen = false → v.pending = none →
    (match v.committed with | some cm => v.diskDigest = some cm.digest | none => v.diskDigest = none) →
    let v1 := (vstep v (.seal d cut)).1
    ((cut = .afterFileBeforeCommit ∨ cut = .complete) →
      (vstep v1 .openOrCheck).2 = .ready ((v.committed.map Marker.gen).getD 0 + 1) d) ∧
    ((cut = .afterSealKey ∨ cut = .afterPendingBeforeFile) → v.diskDigest ≠ some d →
      (vstep v1 .openOrCheck).2 = (vstep v .openOrCheck).2)) ∧
  (∀ v, (resolvePending v).diskDigest ≠ (resolvePending v).committed.map Marker.digest →
    (vstep v .openOrCheck).1.frozen = true ∧ (vstep v .openOrCheck).2 = .froze) ∧
  (∀ v act v' res, v.frozen = true → vstep v act = (v', res) → v'.frozen = false →
    ∃ now cm chain,
      act = .recover true now true ∧
      (resolvePending v).committed = some cm ∧
      (resolvePending v).diskDigest = some cm.digest ∧
      v.reimported = some chain ∧
      freshChain chain now = true) ∧
  (∀ v g d, (vstep v .openOrCheck).2 = .ready g d →
    v.frozen = false ∧ (resolvePending v).committed = some ⟨g, d⟩ ∧ v.diskDigest = some d) ∧
  (∀ v, (vstep v .openOrCheck).2 = .cleanInstall →
    v.frozen = false ∧ (resolvePending v).committed = none ∧ v.diskDigest = none) ∧
  (∀ v, v.frozen = true → (vstep v .openOrCheck).2 = .froze) ∧
  (∀ v d cut, (vstep v .openOrCheck).2 = .froze →
    (vstep v (.seal d cut)).2 = .froze ∧
    (vstep v (.seal d cut)).1.frozen = true ∧
    (vstep v (.seal d cut)).1.diskDigest = v.diskDigest) ∧
  (∀ v, (vstep v .openOrCheck).1.committed ≠ v.committed →
    ∃ pm, v.pending = some pm ∧ pm.gen = (v.committed.map Marker.gen).getD 0 + 1 ∧
      v.diskDigest = some pm.digest ∧ (vstep v .openOrCheck).1.committed = some pm) ∧
  (∀ v act, VaultEffect v act (vstep v act).1 (vstep v act).2)

def TwoPhaseVaultCrashAndRollbackStmt : Prop := TwoPhaseVaultCrashAndRollbackFor vaultStep

end Aegis.Persistence

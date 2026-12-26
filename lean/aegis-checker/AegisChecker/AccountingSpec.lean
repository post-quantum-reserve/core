import AegisChecker.RulesSpec
import AegisChecker.ApprovalSpec

/-!
# Aegis phone verifier: multi-transaction accounting, holds, and store atomicity

Models `tally` (`crates/aegis-check/src/rules.rs`) and `State`
(`crates/aegis-check/src/state.rs`) over exact `Nat` amounts and timestamps.

These are proofs about this model, not about the Rust code. The replay of
`vectors/aegis_lifecycle_traces.json` compares the two on the listed traces only.
Known differences: Rust times are `u64` and stored sums saturate, where `Nat`
is unbounded, and a store failure here carries no error value. Left out: the list
of receive addresses given out (`State::give_out`), which no operation here reads.
-/
namespace Aegis.Accounting

open Aegis.Checker
open Aegis.Approval

abbrev Txid := Bytes

def loosenDelay : Nat := day
def month : Nat := 30 * day
def releaseConfirmations : Nat := 6
def maxWindow : Nat := 1000

def listMax? : List Nat → Option Nat
  | [] => none
  | x :: xs => some (xs.foldl max x)

def listMin? : List Nat → Option Nat
  | [] => none
  | x :: xs => some (xs.foldl min x)

/-! ## Payee book, settings, and `tally` (§4.2, §4.3, §5.2, §5.3) -/

inductive Method where
  | scanned
  | typedAndConfirmed
  deriving DecidableEq, Repr

structure PayeeAddress where
  script : Bytes
  addedAt : Nat
  method : Method
  deriving DecidableEq, Repr

structure PayeeEntry where
  name : String
  addresses : List PayeeAddress
  coolingOff : Nat
  cap : Option Nat
  dayCap : Option Nat
  monthCap : Option Nat
  deriving DecidableEq, Repr

/-- Update the first payee entry matching `name` (`State::entry_mut` in Rust). -/
def updateFirstPayee (n : String) (f : PayeeEntry → PayeeEntry) :
    List PayeeEntry → List PayeeEntry
  | [] => []
  | e :: es => if e.name == n then f e :: es else e :: updateFirstPayee n f es

/-- Cooling-off starts at the newest address paid by `p`, or the earliest
enrolled address if none is paid (`crates/aegis-check/src/state.rs:79-96`). -/
def PayeeEntry.forTx (e : PayeeEntry) (p : Psbt) : Payee :=
  let paidTimes := (e.addresses.filter (fun a =>
    p.outputs.any (fun o => o.txout.script == a.script))).map PayeeAddress.addedAt
  let firstTime := listMin? (e.addresses.map PayeeAddress.addedAt)
  let enrolled := ((listMax? paidTimes).orElse (fun _ => firstTime)).getD 0
  { name := e.name
    scripts := e.addresses.map PayeeAddress.script
    enrolledAt := enrolled
    coolingOff := e.coolingOff
    cap := e.cap
    dayCap := e.dayCap
    monthCap := e.monthCap }

structure PerChain (α : Type) where
  external : α
  internal : α
  deriving DecidableEq, Repr

def PerChain.get {α : Type} (w : PerChain α) : Chain → α
  | .external => w.external
  | .internal => w.internal

inductive Setting where
  | feeRateCap (v : Nat)
  | feeCap (v : Nat)
  | paymentCap (v : Nat)
  | dayCap (v : Nat)
  | monthCap (v : Nat)
  | allowRbf (v : Bool)
  | window (c : Chain) (v : Nat)
  | payeeCap (name : String) (v : Option Nat)
  | payeeDayCap (name : String) (v : Option Nat)
  | payeeMonthCap (name : String) (v : Option Nat)
  | coolingOff (name : String) (v : Nat)
  deriving DecidableEq, Repr

def Setting.payee? : Setting → Option String
  | .payeeCap n _ | .payeeDayCap n _ | .payeeMonthCap n _ | .coolingOff n _ => some n
  | _ => none

def Setting.sameTarget : Setting → Setting → Bool
  | .feeRateCap _, .feeRateCap _ => true
  | .feeCap _, .feeCap _ => true
  | .paymentCap _, .paymentCap _ => true
  | .dayCap _, .dayCap _ => true
  | .monthCap _, .monthCap _ => true
  | .allowRbf _, .allowRbf _ => true
  | .window a _, .window b _ => a == b
  | .payeeCap a _, .payeeCap b _ => a == b
  | .payeeDayCap a _, .payeeDayCap b _ => a == b
  | .payeeMonthCap a _, .payeeMonthCap b _ => a == b
  | .coolingOff a _, .coolingOff b _ => a == b
  | _, _ => false

def optLooser : Option Nat → Option Nat → Bool
  | some _, none => true
  | some o, some n => decide (o < n)
  | none, _ => false

structure Tally where
  debit : Nat
  paid : List Paid
  ownerScripts : List Bytes
  deriving DecidableEq, Repr

/-- Every output of `p` that pays a payee, in order. -/
def payeeOutputs (ctx : Context) (p : Psbt) : List Paid :=
  p.outputs.filterMap (fun o => (payeeOf ctx o.txout.script).map (fun e =>
    { payee := e.name, script := o.txout.script, amount := o.txout.value }))

/-- Lean mirror of `crates/aegis-check/src/rules.rs::tally`. -/
def tally (ctx : Context) (p : Psbt) : Option Tally := do
  let fs ← fundingAll ctx p
  let inSum := sumValues fs
  let outSum := sumValues (p.outputs.map Output.txout)
  if inSum ≤ maxMoney ∧ outSum ≤ inSum then
    let debit := if ownerOnly ctx p then 0 else inSum - ownerReturn ctx p
    let paid := payeeOutputs ctx p
    let ownerScripts := (p.outputs.filter (fun o =>
      isChange ctx p o || isSelf ctx p o)).map (fun o => o.txout.script)
    some { debit, paid, ownerScripts }
  else
    none

/-! ## Persistent `State` and `Store` transitions -/

structure ApprovalRecord where
  txid : Txid
  confirmedAt : Nat
  debit : Nat
  paid : List Paid
  reserved : List Bytes
  inputs : List OutPoint
  status : Status
  hold : Option HoldRecord
  releaseAt : Nat
  intended : Option Intended

structure State where
  payees : List PayeeEntry
  rules : Rules
  window : PerChain Nat
  pending : List (Nat × Setting)
  approvals : List ApprovalRecord
  spent : List Txid

structure External where
  now : Nat
  account : Account
  chain : ChainState
  intended : Option Intended

def External.clocks (ext : External) : Clocks :=
  { phone := ext.now, mtp := ext.chain.mtp }

def rulesEq (a b : Rules) : Bool :=
  a.feeRateCap == b.feeRateCap && a.feeCap == b.feeCap &&
  a.paymentCap == b.paymentCap && a.dayCap == b.dayCap &&
  a.monthCap == b.monthCap && a.allowRbf == b.allowRbf

def holdEq : Option HoldRecord → Option HoldRecord → Bool
  | none, none => true
  | some a, some b =>
    a.txid == b.txid && a.confirmedAt == b.confirmedAt &&
    a.tipAtConfirm == b.tipAtConfirm && a.caps == b.caps
  | _, _ => false

def recordEq (a b : ApprovalRecord) : Bool :=
  a.txid == b.txid && a.confirmedAt == b.confirmedAt && a.debit == b.debit &&
  a.paid == b.paid && a.reserved == b.reserved && a.inputs == b.inputs &&
  a.status == b.status && holdEq a.hold b.hold &&
  a.releaseAt == b.releaseAt && a.intended == b.intended

def listEqBy {α : Type} (eq : α → α → Bool) : List α → List α → Bool
  | [], [] => true
  | x :: xs, y :: ys => eq x y && listEqBy eq xs ys
  | _, _ => false

def stateEq (a b : State) : Bool :=
  a.payees == b.payees && rulesEq a.rules b.rules && a.window == b.window &&
  a.pending == b.pending && listEqBy recordEq a.approvals b.approvals &&
  a.spent == b.spent

def capKind? : Finding → Option CapKind
  | .payeeCapExceeded n => some (.payee n)
  | .payeeDayCapExceeded n => some (.payeeDay n)
  | .payeeMonthCapExceeded n => some (.payeeMonth n)
  | .paymentCapExceeded _ => some .payment
  | .dayCapExceeded _ => some .day
  | .monthCapExceeded _ => some .month
  | _ => none

def coolingEndForPaid (ctx : Context) (paid : List Paid) : Nat :=
  let ends := (ctx.payees.filter (fun e =>
    paid.any (fun q => q.payee == e.name))).map (fun e =>
      e.enrolledAt + max e.coolingOff day)
  (listMax? ends).getD 0

def applyEventRecords (txid : Txid) (ev : Event) :
    List ApprovalRecord → List ApprovalRecord × Bool × Bool
  | [] => ([], false, false)
  | a :: rest =>
    let (rest', applied, tomb) := applyEventRecords txid ev rest
    if a.txid != txid then
      (a :: rest', applied, tomb)
    else
      match step a.status ev with
      | none => (a :: rest', applied, tomb)
      | some (.stay s) => ({ a with status := s } :: rest', true, tomb)
      | some .drop => (rest', true, tomb)
      | some .tombstone => (rest', true, true)

namespace State

def init (r : Rules) : State :=
  { payees := []
    rules := r
    window := { external := 20, internal := 20 }
    pending := []
    approvals := []
    spent := [] }

/-- The approval for `txid`. A cancelled one is none: the payment may be confirmed
again, as if for the first time. -/
def approval? (st : State) (txid : Txid) : Option ApprovalRecord :=
  st.approvals.find? (fun a => a.txid == txid && a.status != .cancelled)

def looser (st : State) (s : Setting) : Bool :=
  let r := st.rules
  let entry? := s.payee?.bind (fun n => st.payees.find? (fun e => e.name == n))
  match s with
  | .feeRateCap v => decide (r.feeRateCap < v)
  | .feeCap v => decide (r.feeCap < v)
  | .paymentCap v => decide (r.paymentCap < v)
  | .dayCap v => decide (r.dayCap < v)
  | .monthCap v => decide (r.monthCap < v)
  | .allowRbf v => v && !r.allowRbf
  | .window c v => decide (st.window.get c < v)
  | .payeeCap _ v => match entry? with | some e => optLooser e.cap v | none => false
  | .payeeDayCap _ v => match entry? with | some e => optLooser e.dayCap v | none => false
  | .payeeMonthCap _ v => match entry? with | some e => optLooser e.monthCap v | none => false
  | .coolingOff _ v => match entry? with | some e => decide (v < e.coolingOff) | none => false

def applySetting (st : State) (s : Setting) : State :=
  match s with
  | .feeRateCap v => { st with rules := { st.rules with feeRateCap := v } }
  | .feeCap v => { st with rules := { st.rules with feeCap := v } }
  | .paymentCap v => { st with rules := { st.rules with paymentCap := v } }
  | .dayCap v => { st with rules := { st.rules with dayCap := v } }
  | .monthCap v => { st with rules := { st.rules with monthCap := v } }
  | .allowRbf v => { st with rules := { st.rules with allowRbf := v } }
  | .window .external v => { st with window := { st.window with external := v } }
  | .window .internal v => { st with window := { st.window with internal := v } }
  | .payeeCap n v =>
    { st with payees := updateFirstPayee n (fun e => { e with cap := v }) st.payees }
  | .payeeDayCap n v =>
    { st with payees := updateFirstPayee n (fun e => { e with dayCap := v }) st.payees }
  | .payeeMonthCap n v =>
    { st with payees := updateFirstPayee n (fun e => { e with monthCap := v }) st.payees }
  | .coolingOff n v =>
    { st with payees := updateFirstPayee n (fun e => { e with coolingOff := v }) st.payees }

/-- Settle every loosening whose effective timestamp has passed on `clocks.rule`. -/
def settled (st : State) (clocks : Clocks) : State :=
  let rt := clocks.rule
  let due := st.pending.filter (fun (t, _) => rt.reached t)
  let later := st.pending.filter (fun (t, _) => !rt.reached t)
  due.foldl (fun acc (_, s) => acc.applySetting s) { st with pending := later }

/-- Apply `ev` through `Aegis.Approval.step` to every record matching `txid`. -/
def applyEvent (st : State) (txid : Txid) (ev : Event) : State × Bool :=
  let (approvals', applied, tomb) := applyEventRecords txid ev st.approvals
  let spent' := if tomb && !st.spent.contains txid then st.spent ++ [txid] else st.spent
  ({ st with approvals := approvals', spent := spent' }, applied)

/-- Build the `RulesSpec.Context` for `p` from settled state and `ext`. -/
def context (st : State) (ext : External) (p : Psbt) : Context :=
  let s := st.settled ext.clocks
  let account : Account := { ext.account with window := s.window.get }
  let reserved : List (Bytes × Bytes) :=
    (s.approvals.filter (fun a => a.status.counted)).flatMap
      (fun a => a.reserved.map (fun sc => (sc, a.txid)))
  let chain : ChainState := { ext.chain with reserved := reserved }
  { now := ext.now
    account := account
    payees := s.payees.map (fun e => e.forTx p)
    rules := s.rules
    history := s.approvals.map (fun a =>
      { txid := a.txid
        time := a.confirmedAt
        debit := a.debit
        voided := !a.status.counted
        paid := a.paid })
    chain := chain
    intended := match s.approval? p.txid with
      | some a => a.intended
      | none => ext.intended
    hold := match s.approval? p.txid with
      | some a => if a.status.settled then none else a.hold
      | none => none }

def releaseTime (st : State) (ctx : Context) (txid : Txid) : Nat :=
  match st.approval? txid with
  | none => 0
  | some a =>
    let capped := match a.hold with | some h => !h.caps.isEmpty | none => false
    let capTime := if capped then a.confirmedAt + day else 0
    max capTime (coolingEndForPaid ctx a.paid)

/-- Structural well-formedness preserved across all `State` operations. -/
def WF (st : State) : Prop :=
  (st.approvals.map ApprovalRecord.txid).Nodup ∧
  st.spent.Nodup ∧
  (∀ a ∈ st.approvals, a.txid ∉ st.spent) ∧
  (∀ a ∈ st.approvals, a.status = .held →
    ∃ h, a.hold = some h ∧ h.txid = a.txid ∧ h.confirmedAt = a.confirmedAt)

end State

/-! ## Operations, store outcomes, and `stepOp` -/

inductive StoreResult where
  | commitOk
  | commitErr
  deriving DecidableEq, Repr

inductive StateError where
  | storeErr
  | notApprovable (d : Decision) (fs : List Finding)
  | notHeld
  | spent
  | changed
  | tooEarly (releaseAt : Nat)
  | unknownPayee
  | duplicateName
  | scriptInUse
  | ownScript
  | nonStandardScript
  | coolingOffTooShort
  | windowTooLarge
  | clockAhead
  deriving DecidableEq, Repr

inductive Op where
  | confirm (ext : External) (p : Psbt)
  | release (ext : External) (p : Psbt)
  | cancel (txid : Txid)
  | observeSpends (spends : List (OutPoint × Txid × Nat)) (clocks : Clocks)
  | setRule (s : Setting) (clocks : Clocks)
  | addPayee (account : Account) (name : String) (script : Bytes)
      (method : Method) (coolingOff : Nat) (clocks : Clocks)
  | addAddress (account : Account) (name : String) (script : Bytes)
      (method : Method) (clocks : Clocks)
  | removePayee (name : String)

inductive Outcome where
  | showQr (txid : Txid)
  | held (txid : Txid) (releaseAt : Nat)
  | ok
  | cancelled (txids : List Txid)
  | effectiveAt (atTime : Nat)
  | err (e : StateError)
  deriving DecidableEq, Repr

def commitWith (store : StoreResult) (prev next : State) (out : Outcome) : State × Outcome :=
  match store with
  | .commitOk => (next, out)
  | .commitErr => (prev, .err .storeErr)

def sameIntent (st : State) (txid : Txid) (intended : Option Intended) : Bool :=
  match st.approval? txid with
  | some a => intended.isNone || intended == a.intended
  | none => true

def sameTally (st : State) (ctx : Context) (p : Psbt) : Except StateError Unit :=
  match st.approval? p.txid with
  | none => .error .notHeld
  | some a =>
    match tally ctx p with
    | some t =>
      if t.debit == a.debit && t.paid == a.paid && t.ownerScripts == a.reserved then
        .ok ()
      else
        .error .changed
    | none => .error .changed

def checkNewScript (st : State) (account : Account) (script : Bytes) : Option StateError :=
  let acc : Account := { account with window := st.window.get }
  if !(scriptKind script).standard then
    some .nonStandardScript
  else if (locate acc script).isSome then
    some .ownScript
  else if st.payees.any (fun e => e.addresses.any (fun a => a.script == script)) then
    some .scriptInUse
  else
    none

def finishSetRule (store : StoreResult) (st : State) (s : Setting) (clocks : Clocks) :
    State × Outcome :=
  let next0 := st.settled clocks
  let nextBase : State :=
    { next0 with pending := next0.pending.filter (fun (_, p) => !p.sameTarget s) }
  if nextBase.looser s then
    match clocks.date? with
    | none => (st, .err .clockAhead)
    | some d =>
      let atTime := d.after loosenDelay
      commitWith store st { nextBase with pending := nextBase.pending ++ [(atTime, s)] }
        (.effectiveAt atTime)
  else
    commitWith store st (nextBase.applySetting s) (.effectiveAt clocks.phone)

/-- Pure transition model of `crates/aegis-check/src/state.rs`. -/
def stepOp (store : StoreResult) (st : State) (op : Op) : State × Outcome :=
  match op with
  | .confirm ext p =>
    let clocks := ext.clocks
    let tip := ext.chain.tip
    let existing := st.approval? p.txid
    if st.spent.contains p.txid ||
        (match existing with | some a => a.status.settled | none => false) then
      (st, .err .spent)
    else if !sameIntent st p.txid ext.intended then
      (st, .err .changed)
    else
      let intended := ext.intended
      let ctx := st.context ext p
      match existing with
      | some a =>
        if a.status == .held then
          match sameTally st ctx p with
          | .ok () => (st, .held p.txid (st.releaseTime ctx p.txid))
          | .error e => (st, .err e)
        else
          let fs := findings ctx p
          let d := verdict fs
          if d != .matched then
            (st, .err (.notApprovable d fs))
          else
            match sameTally st ctx p with
            | .ok () => (st, .showQr p.txid)
            | .error e => (st, .err e)
      | none =>
        let fs := findings ctx p
        let d := verdict fs
        match initial d with
        | none => (st, .err (.notApprovable d fs))
        | some status =>
          match clocks.date? with
          | none => (st, .err .clockAhead)
          | some start =>
            match tally ctx p with
            | none => (st, .err (.notApprovable .hold []))
            | some t =>
              let caps := (fs.filterMap capKind?).filterMap (fun k =>
                (capLimit ctx k).map (fun l => (k, l)))
              let capRelease := if caps.isEmpty then 0 else start.after day
              let isHeld := status == .held
              let relAt := max capRelease (coolingEndForPaid ctx t.paid)
              let next0 := st.settled clocks
              let recNew : ApprovalRecord :=
                { txid := p.txid
                  confirmedAt := start.val
                  debit := t.debit
                  paid := t.paid
                  reserved := t.ownerScripts
                  inputs := p.inputs.map Input.prevout
                  status := status
                  hold := if isHeld then
                    some { txid := p.txid
                           confirmedAt := start.val
                           tipAtConfirm := tip
                           caps := caps }
                  else none
                  releaseAt := relAt
                  intended := intended }
              -- A cancelled record of the same payment gives way to the new one.
              let next := { next0 with
                approvals := next0.approvals.filter (fun a => a.txid != p.txid) ++ [recNew] }
              let out := if isHeld then .held p.txid relAt else .showQr p.txid
              commitWith store st next out

  | .release ext p =>
    let clocks := ext.clocks
    match st.approval? p.txid with
    | none => (st, .err .notHeld)
    | some a =>
      if (step a.status .release).isNone then
        (st, .err .notHeld)
      else if !sameIntent st p.txid ext.intended then
        (st, .err .changed)
      else
        let ctx := st.context ext p
        let relAt := st.releaseTime ctx p.txid
        let fs := findings ctx p
        let d := verdict fs
        if d == .reject || d == .hold then
          (st, .err (.notApprovable d fs))
        else
          match sameTally st ctx p with
          | .error e => (st, .err e)
          | .ok () =>
            if !clocks.rule.reached relAt then
              let laterNow := max ext.now relAt
              let laterMtp := max ext.chain.mtp relAt
              let laterSync := max ext.chain.syncedAt laterNow
              let laterExt : External :=
                { ext with
                  now := laterNow
                  chain := { ext.chain with mtp := laterMtp, syncedAt := laterSync } }
              let thenCtx := st.context laterExt p
              if d == .matched || verdict (findings thenCtx p) == .matched then
                (st, .err (.tooEarly relAt))
              else
                (st, .err (.notApprovable d fs))
            else if d != .matched then
              (st, .err (.notApprovable d fs))
            else
              let (next, applied) := (st.settled clocks).applyEvent p.txid .release
              if !applied then (st, .err .notHeld)
              else commitWith store st next (.showQr p.txid)

  | .cancel txid =>
    let (next, applied) := st.applyEvent txid .cancel
    if !applied then (st, .err .notHeld)
    else commitWith store st next .ok

  | .observeSpends spends clocks =>
    let rt := clocks.rule
    let next0 := st.settled clocks
    let events : List (Txid × Event) := next0.approvals.flatMap (fun a =>
      let deep (o : OutPoint) (n : Nat) : Bool :=
        decide (releaseConfirmations ≤ n) && a.inputs.contains o
      let own := spends.any (fun (o, byTx, n) => deep o n && byTx == a.txid)
      let other := spends.any (fun (o, byTx, n) => deep o n && byTx != a.txid)
      let inBlock := spends.any (fun (o, byTx, n) =>
        decide (1 ≤ n) && a.inputs.contains o && byTx == a.txid)
      let spendEv := if own then [(a.txid, Event.spentBySelf)]
        else if other then [(a.txid, Event.spentByOther)]
        else if inBlock then [(a.txid, Event.inBlock)]
        else []
      let expEv := if rt.reached (a.confirmedAt + month) then [(a.txid, Event.expire)] else []
      spendEv ++ expEv)
    let next := events.foldl (fun acc (t, ev) => (acc.applyEvent t ev).1) next0
    if stateEq next st then (st, .ok)
    else commitWith store st next .ok

  | .setRule s clocks =>
    match s.payee? with
    | some n =>
      if !st.payees.any (fun e => e.name == n) then
        (st, .err .unknownPayee)
      else
        match s with
        | .coolingOff _ v =>
          if v < day then (st, .err .coolingOffTooShort)
          else finishSetRule store st s clocks
        | _ => finishSetRule store st s clocks
    | none =>
      match s with
      | .window _ v =>
        if maxWindow < v then (st, .err .windowTooLarge)
        else finishSetRule store st s clocks
      | _ => finishSetRule store st s clocks

  | .addPayee account name script method coolingOff clocks =>
    if coolingOff < day then
      (st, .err .coolingOffTooShort)
    else if st.payees.any (fun e => e.name == name) then
      (st, .err .duplicateName)
    else
      let next0 := st.settled clocks
      match checkNewScript next0 account script with
      | some e => (st, .err e)
      | none =>
        match clocks.date? with
        | none => (st, .err .clockAhead)
        | some d =>
          let entry : PayeeEntry :=
            { name := name
              addresses := [{ script := script, addedAt := d.val, method := method }]
              coolingOff := coolingOff
              cap := none, dayCap := none, monthCap := none }
          commitWith store st { next0 with payees := next0.payees ++ [entry] } .ok

  | .addAddress account name script method clocks =>
    let next0 := st.settled clocks
    match checkNewScript next0 account script with
    | some e => (st, .err e)
    | none =>
      if !next0.payees.any (fun e => e.name == name) then
        (st, .err .unknownPayee)
      else
        match clocks.date? with
        | none => (st, .err .clockAhead)
        | some d =>
          let addr : PayeeAddress := { script := script, addedAt := d.val, method := method }
          let payees' := updateFirstPayee name
            (fun e => { e with addresses := e.addresses ++ [addr] }) next0.payees
          commitWith store st { next0 with payees := payees' } .ok

  | .removePayee name =>
    let remaining := st.payees.filter (fun e => e.name != name)
    if remaining.length == st.payees.length then
      (st, .err .unknownPayee)
    else
      let pending' := st.pending.filter (fun (_, s) => s.payee? != some name)
      let cancelled := (st.approvals.filter (fun a =>
        (step a.status .cancel).isSome && a.paid.any (fun q => q.payee == name))).map
          ApprovalRecord.txid
      let nextBase : State := { st with payees := remaining, pending := pending' }
      let next := cancelled.foldl (fun acc t => (acc.applyEvent t .cancel).1) nextBase
      commitWith store st next (.cancelled cancelled)

/-! ## Locked statements proved in `AccountingProofs.lean` -/

abbrev Runner := StoreResult → State → Op → State × Outcome

/-- Store failures never mutate `State` and never authorize a new approval or a
hold release; every transition preserves `State.WF` and tombstones forever. With
a failing store an operation either reports the failure or had nothing to save,
and then answers as it would with a working one. -/
def StoreAtomicityAndInvariantsFor (run : Runner) : Prop :=
  (∀ st op, (run .commitErr st op).1 = st) ∧
  (∀ st op txid, (run .commitErr st op).2 = .showQr txid →
    ∃ a ∈ st.approvals, a.txid = txid ∧ a.status = .released) ∧
  (∀ st op txid r, (run .commitErr st op).2 = .held txid r →
    ∃ a ∈ st.approvals, a.txid = txid ∧ a.status = .held) ∧
  (∀ store st op, st.WF → (run store st op).1.WF) ∧
  (∀ store st op t, t ∈ st.spent → t ∈ (run store st op).1.spent) ∧
  (∀ st op, run .commitErr st op = (st, .err .storeErr) ∨
    (run .commitErr st op = run .commitOk st op ∧ (run .commitOk st op).1 = st))

def StoreAtomicityAndInvariantsStmt : Prop := StoreAtomicityAndInvariantsFor stepOp

/-- Permission to show a signing QR (`Outcome.showQr`) implies the rules
returned `MATCH`, the txid was neither settled nor tombstoned, and a live
`Released` record with its debit and change/self reservations is in `st'`. -/
def ShowQrSoundnessFor (run : Runner) : Prop :=
  ∀ store st op st' txid, st.WF → run store st op = (st', .showQr txid) →
    txid ∉ st.spent ∧
    (∀ a ∈ st.approvals, a.txid = txid → a.status.settled = false) ∧
    (∃ ext p, (op = .confirm ext p ∨ op = .release ext p) ∧
      p.txid = txid ∧
      check (st.context ext p) p = .matched ∧
      ∃ a ∈ st'.approvals, a.txid = txid ∧ a.status = .released ∧
        ∃ t, tally (st.context ext p) p = some t ∧
          a.debit = t.debit ∧ a.paid = t.paid ∧ a.reserved = t.ownerScripts)

def ShowQrSoundnessStmt : Prop := ShowQrSoundnessFor stepOp

/-- Confirming a new `WAIT` never shows a QR, and when it starts a hold the new
`Held` record carries this transaction's debit, payee amounts and owner scripts.
`release` shows a QR only on `MATCH` once both clocks have passed `releaseTime`,
and never answers "too early" for a payment the rules now `REJECT` or `HOLD`. -/
def WaitHoldAndPrecedenceFor (run : Runner) : Prop :=
  (∀ store st ext p st' out, st.WF → st.approval? p.txid = none →
    check (st.context ext p) p = .wait →
    run store st (.confirm ext p) = (st', out) →
      (∀ t, out ≠ .showQr t) ∧
      (∀ t r, out = .held t r →
        store = .commitOk ∧ t = p.txid ∧ (ext.clocks.date?).isSome ∧
        ∃ a ∈ st'.approvals, a.txid = p.txid ∧ a.status = .held ∧ a.hold.isSome ∧
          ∃ tl, tally (st.context ext p) p = some tl ∧
            a.debit = tl.debit ∧ a.paid = tl.paid ∧ a.reserved = tl.ownerScripts)) ∧
  (∀ store st ext p st' txid, st.WF →
    run store st (.release ext p) = (st', .showQr txid) →
      (ext.clocks.rule).reached (st.releaseTime (st.context ext p) txid) = true ∧
      check (st.context ext p) p = .matched) ∧
  (∀ store st ext p r,
    (check (st.context ext p) p = .reject ∨ check (st.context ext p) p = .hold) →
    (run store st (.release ext p)).2 ≠ .err (.tooEarly r))

def WaitHoldAndPrecedenceStmt : Prop := WaitHoldAndPrecedenceFor stepOp

/-- `spends` has `a`'s own transaction in a block, at any depth. -/
def inBlock (spends : List (OutPoint × Txid × Nat)) (a : ApprovalRecord) : Bool :=
  spends.any (fun (o, byTx, n) => decide (1 ≤ n) && a.inputs.contains o && byTx == a.txid)

/-- Reconfirmation never double-counts a txid, a shallow spend changes only the
status of an approval whose own transaction it is, and a rule loosening changes nothing now: it is scheduled 24 hours
after the later clock, and refused when that clock cannot be dated.
`ProtectionsStmt` says what counts as a loosening and that it waits until it is
due on both clocks. -/
def RollingAccountingAndLooseningFor (run : Runner) : Prop :=
  (∀ store st ext p, (st.approval? p.txid).isSome →
    ((run store st (.confirm ext p)).1.approvals.filter (fun a => a.txid == p.txid)).length ≤
      (st.approvals.filter (fun a => a.txid == p.txid)).length) ∧
  (∀ st spends clocks,
    (∀ entry ∈ spends, entry.2.2 < releaseConfirmations) →
    (∀ a ∈ st.approvals, inBlock spends a = false) →
    (∀ a ∈ (st.settled clocks).approvals, clocks.rule.reached (a.confirmedAt + month) = false) →
    (run .commitOk st (.observeSpends spends clocks)).1.approvals.map ApprovalRecord.status =
      (st.settled clocks).approvals.map ApprovalRecord.status) ∧
  (∀ st s clocks st' atTime,
    (st.settled clocks).looser s = true →
    run .commitOk st (.setRule s clocks) = (st', .effectiveAt atTime) →
      st'.rules = (st.settled clocks).rules ∧
      st'.window = (st.settled clocks).window ∧
      st'.payees = (st.settled clocks).payees ∧
      (atTime, s) ∈ st'.pending ∧
      ∃ d, clocks.date? = some d ∧ atTime = d.after loosenDelay)

def RollingAccountingAndLooseningStmt : Prop := RollingAccountingAndLooseningFor stepOp

/-- `spends` has a transaction at the release depth (§5.6) that takes one of
`a`'s inputs: `a`'s own when `own`, another one otherwise. -/
def deeplySpent (spends : List (OutPoint × Txid × Nat)) (a : ApprovalRecord) (own : Bool) : Bool :=
  spends.any (fun (o, byTx, n) =>
    decide (releaseConfirmations ≤ n) && a.inputs.contains o && (byTx == a.txid) == own)

/-- The status of `a` after `spends` are observed, or `none` if they end it. Its
own confirmation wins over a conflict. A conflict voids a payment that was shown
and ends any other. A payment that was not shown is on chain from its first
confirmation, also if it was cancelled. -/
def statusAfter (spends : List (OutPoint × Txid × Nat)) (a : ApprovalRecord) : Option Status :=
  if deeplySpent spends a true then some .mined
  else if deeplySpent spends a false then
    match a.status with
    | .held | .cancelled | .onChain => none
    | .released | .voided => some .voided
    | .mined => some .mined
  else if inBlock spends a then
    match a.status with
    | .held | .cancelled | .onChain => some .onChain
    | .released => some .released
    | .voided => some .voided
    | .mined => some .mined
  else some a.status

/-- What an approval becomes after `spends` are observed at `rt`, or `none` once
it leaves the list: a settled or cancelled one does a month after it was confirmed. -/
def observed (spends : List (OutPoint × Txid × Nat)) (rt : RuleTime) (a : ApprovalRecord) :
    Option ApprovalRecord :=
  match statusAfter spends a with
  | none => none
  | some s =>
    if (s.settled || s == .cancelled) && rt.reached (a.confirmedAt + month) then none
    else some { a with status := s }

/-- Whether `a` leaves the list as a tombstone. A cancelled payment whose window
ended is only forgotten: it was never shown, so it may be confirmed again. -/
def entombed (spends : List (OutPoint × Txid × Nat)) (rt : RuleTime) (a : ApprovalRecord) : Bool :=
  (observed spends rt a).isNone && statusAfter spends a != some .cancelled

/-- `a` records exactly what `p` pays and reserves under `ctx`. -/
def Records (ctx : Context) (p : Psbt) (a : ApprovalRecord) : Prop :=
  ∃ t, tally ctx p = some t ∧
    a.debit = t.debit ∧ a.paid = t.paid ∧ a.reserved = t.ownerScripts

/-- The record a first Confirm of `p` adds: dated by the later clock, with this
transaction's debit, payee amounts, owner scripts and inputs. A held one lists
every exceeded cap with its limit, and its release time is at least a day after
that date whenever a cap was exceeded. -/
def NewRecord (st : State) (ext : External) (p : Psbt) (a : ApprovalRecord) : Prop :=
  ∃ d t caps, ext.clocks.date? = some d ∧
    tally (st.context ext p) p = some t ∧
    (∀ k l, (k, l) ∈ caps ↔
      (∃ f ∈ findings (st.context ext p) p, capKind? f = some k) ∧
        capLimit (st.context ext p) k = some l) ∧
    initial (check (st.context ext p) p) = some a.status ∧
    a.txid = p.txid ∧ a.confirmedAt = d.val ∧
    a.debit = t.debit ∧ a.paid = t.paid ∧ a.reserved = t.ownerScripts ∧
    a.inputs = p.inputs.map Input.prevout ∧ a.intended = ext.intended ∧
    a.hold = (if a.status = .held then
      some { txid := p.txid, confirmedAt := d.val, tipAtConfirm := ext.chain.tip, caps := caps }
      else none) ∧
    a.releaseAt = max (if caps = [] then 0 else d.val + day)
      (coolingEndForPaid (st.context ext p) t.paid)

/-- `s` names a payee that is enrolled, and keeps the limits on a cooling-off
period and an address window. -/
def Setting.Allowed (st : State) (s : Setting) : Prop :=
  (∀ n, s.payee? = some n → ∃ e ∈ st.payees, e.name = n) ∧
  (∀ n v, s = .coolingOff n v → day ≤ v) ∧
  (∀ c v, s = .window c v → v ≤ maxWindow)

/-- The whole effect of an operation that is not refused. Each case gives the
complete next state, so anything it does not mention is unchanged: the other
approvals, the tombstones, and the settled payees, rules, windows and pending
changes. An approval made for one instruction is never shown for another, nor one
recorded with other amounts. A setting that breaks a limit or names an unknown payee,
and a new address for or removal of an unknown payee, have no effect to give, so they
must be refused. -/
def Effect (st : State) (op : Op) (st' : State) (out : Outcome) : Prop :=
  match op with
  | .confirm ext p =>
    match st.approval? p.txid with
    | some a =>
      st' = st ∧ Records (st.context ext p) p a ∧
        (ext.intended = none ∨ ext.intended = a.intended) ∧
        ((a.status = .held ∧
            out = .held p.txid (st.releaseTime (st.context ext p) p.txid)) ∨
          (a.status = .released ∧ out = .showQr p.txid))
    | none =>
      ∃ a, NewRecord st ext p a ∧
        st' = { st.settled ext.clocks with
          approvals := st.approvals.filter (fun b => b.txid != p.txid) ++ [a] } ∧
        out = (if a.status = .held then .held p.txid a.releaseAt else .showQr p.txid)
  | .release ext p =>
    out = .showQr p.txid ∧
    (∃ a ∈ st.approvals, a.txid = p.txid ∧ a.status = .held ∧
      Records (st.context ext p) p a ∧
      (ext.intended = none ∨ ext.intended = a.intended)) ∧
    st' = { st.settled ext.clocks with
      approvals := st.approvals.map (fun a =>
        if a.txid = p.txid then { a with status := .released } else a) }
  | .cancel txid =>
    out = .ok ∧
    (∃ a ∈ st.approvals, a.txid = txid ∧ a.status = .held) ∧
    st' = { st with approvals := st.approvals.map (fun a =>
      if a.txid = txid then { a with status := .cancelled } else a) }
  | .observeSpends spends clocks =>
    out = .ok ∧
    st' = { st.settled clocks with
      approvals := st.approvals.filterMap (observed spends clocks.rule)
      spent := st.spent ++
        (st.approvals.filter (entombed spends clocks.rule)).map ApprovalRecord.txid }
  | .setRule s clocks =>
    s.Allowed st ∧
    let now := st.settled clocks
    let base : State := { now with pending := now.pending.filter (fun q => !q.2.sameTarget s) }
    if now.looser s then
      ∃ d, clocks.date? = some d ∧ out = .effectiveAt (d.val + day) ∧
        st' = { base with pending := base.pending ++ [(d.val + day, s)] }
    else
      out = .effectiveAt clocks.phone ∧ st' = base.applySetting s
  | .addPayee account name script method coolingOff clocks =>
    out = .ok ∧ day ≤ coolingOff ∧ (∀ e ∈ st.payees, e.name ≠ name) ∧
    checkNewScript (st.settled clocks) account script = none ∧
    ∃ d, clocks.date? = some d ∧
      st' = { st.settled clocks with
        payees := (st.settled clocks).payees ++
          [{ name := name
             addresses := [{ script := script, addedAt := d.val, method := method }]
             coolingOff := coolingOff
             cap := none, dayCap := none, monthCap := none }] }
  | .addAddress account name script method clocks =>
    out = .ok ∧ (∃ e ∈ (st.settled clocks).payees, e.name = name) ∧
    checkNewScript (st.settled clocks) account script = none ∧
    ∃ d, clocks.date? = some d ∧
      st' = { st.settled clocks with
        payees := updateFirstPayee name
          (fun e => { e with addresses := e.addresses ++
            [{ script := script, addedAt := d.val, method := method }] })
          (st.settled clocks).payees }
  | .removePayee name =>
    let ends (a : ApprovalRecord) : Bool :=
      a.status == .held && a.paid.any (fun q => q.payee == name)
    (∃ e ∈ st.payees, e.name = name) ∧
    out = .cancelled ((st.approvals.filter ends).map ApprovalRecord.txid) ∧
    st' = { st with
      payees := st.payees.filter (fun e => e.name != name)
      pending := st.pending.filter (fun q => q.2.payee? != some name)
      approvals := st.approvals.map (fun a =>
        if ends a then { a with status := .cancelled } else a) }

/-- A refused operation changes nothing, and any other has exactly the effect
`Effect` gives. So a new approval is dated by the later clock and keeps every
earlier one but a cancelled record of the same payment, Cancel ends only a held
approval and keeps its record, and no operation changes a
rule, window or payee that it does not name, apart from settling due changes.
The operations that make things safer are not refused: Cancel of a held
approval, removing an enrolled payee, recording spends, and an allowed rule
change that is not a loosening. -/
def OperationEffectsFor (run : Runner) : Prop :=
  (∀ st op st' out, st.WF → run .commitOk st op = (st', out) →
    (∃ e, out = .err e ∧ st' = st) ∨ Effect st op st' out) ∧
  (∀ st a, st.WF → a ∈ st.approvals → a.status = .held →
    (run .commitOk st (.cancel a.txid)).2 = .ok) ∧
  (∀ st e, st.WF → e ∈ st.payees →
    ∃ ts, (run .commitOk st (.removePayee e.name)).2 = .cancelled ts) ∧
  (∀ st spends clocks, st.WF → (run .commitOk st (.observeSpends spends clocks)).2 = .ok) ∧
  (∀ st s clocks, st.WF → s.Allowed st → (st.settled clocks).looser s = false →
    (run .commitOk st (.setRule s clocks)).2 = .effectiveAt clocks.phone)

def OperationEffectsStmt : Prop := OperationEffectsFor stepOp

/-- `op` cancels the held approval `a`: by name, or with the payee it pays. -/
def Cancels (op : Op) (a : ApprovalRecord) : Prop :=
  a.status = .held ∧
    (op = .cancel a.txid ∨ ∃ q ∈ a.paid, op = .removePayee q.payee)

/-- `op` ends `a`'s place in the limits for a reason other than a cancellation:
another transaction provably spent one of its coins, or its 30 days are over. -/
def EndsCounting (op : Op) (a : ApprovalRecord) : Prop :=
  ∃ spends clocks, op = .observeSpends spends clocks ∧
    ((deeplySpent spends a true = false ∧ deeplySpent spends a false = true) ∨
      clocks.rule.reached (a.confirmedAt + month) = true)

/-- Nothing but the owner's cancellation before release, a proven conflict or the
end of its 30 days takes an approval out of the limits, and a cancelled one that is
seen in a block is back in them, with the same date and amounts, whatever became of
its payee. So a payment on chain always counts: `op` either ends the counting of `a`
(`EndsCounting`), or confirms the cancelled payment anew, or leaves a record of it
that counts if `a` did and was not cancelled now, and if `op` shows it in a block. -/
def OnChainCountsFor (run : Runner) : Prop :=
  ∀ store st op a, st.WF → a ∈ st.approvals →
    EndsCounting op a ∨
    (a.status = .cancelled ∧ ∃ ext p, op = .confirm ext p ∧ p.txid = a.txid ∧
      ∃ b ∈ (run store st op).1.approvals, b.txid = a.txid ∧ b.status.counted = true) ∨
    ∃ b ∈ (run store st op).1.approvals,
      b.txid = a.txid ∧ b.confirmedAt = a.confirmedAt ∧ b.debit = a.debit ∧ b.paid = a.paid ∧
      b.inputs = a.inputs ∧
      (a.status.counted = true → b.status.counted = true ∨ (Cancels op a ∧ b.status = .cancelled)) ∧
      (a.status = .cancelled → b.status = .cancelled ∨ b.status.counted = true) ∧
      (∀ spends clocks, store = .commitOk → op = .observeSpends spends clocks →
        inBlock spends a = true → a.status ≠ .voided → b.status.counted = true)

def OnChainCountsStmt : Prop := OnChainCountsFor stepOp

/-- `a` is a limit at least as strict as `b`, where `none` is no limit. -/
def LimitWithin (a b : Option Nat) : Prop := ∀ l, b = some l → ∃ k, a = some k ∧ k ≤ l

/-- No rule, window or payee limit in `a` is looser than in `b`. -/
def State.LimitsWithin (a b : State) : Prop :=
  a.rules.feeRateCap ≤ b.rules.feeRateCap ∧ a.rules.feeCap ≤ b.rules.feeCap ∧
  a.rules.paymentCap ≤ b.rules.paymentCap ∧ a.rules.dayCap ≤ b.rules.dayCap ∧
  a.rules.monthCap ≤ b.rules.monthCap ∧
  (a.rules.allowRbf = true → b.rules.allowRbf = true) ∧
  a.window.external ≤ b.window.external ∧ a.window.internal ≤ b.window.internal ∧
  ∀ n e, a.payees.find? (fun x => x.name == n) = some e →
    ∃ old, b.payees.find? (fun x => x.name == n) = some old ∧
      LimitWithin e.cap old.cap ∧ LimitWithin e.dayCap old.dayCap ∧
      LimitWithin e.monthCap old.monthCap ∧ old.coolingOff ≤ e.coolingOff

/-- The one thing a setting changes. -/
inductive Target where
  | feeRateCap | feeCap | paymentCap | dayCap | monthCap | allowRbf
  | window (c : Chain)
  | payeeCap (name : String) | payeeDayCap (name : String) | payeeMonthCap (name : String)
  | coolingOff (name : String)
  deriving DecidableEq

def Setting.target : Setting → Target
  | .feeRateCap _ => .feeRateCap
  | .feeCap _ => .feeCap
  | .paymentCap _ => .paymentCap
  | .dayCap _ => .dayCap
  | .monthCap _ => .monthCap
  | .allowRbf _ => .allowRbf
  | .window c _ => .window c
  | .payeeCap n _ => .payeeCap n
  | .payeeDayCap n _ => .payeeDayCap n
  | .payeeMonthCap n _ => .payeeMonthCap n
  | .coolingOff n _ => .coolingOff n

/-- The functions that `stepOp` and the statements above both use, so that a
statement about a runner alone would not notice if one of them were wrong. -/
structure Protections where
  settled : State → Clocks → State
  looser : State → Setting → Bool
  sameTarget : Setting → Setting → Bool
  capKind : Finding → Option CapKind
  context : State → External → Psbt → Context
  tally : Context → Psbt → Option Tally
  releaseTime : State → Context → Txid → Nat
  newScript : State → Account → Bytes → Option StateError

/-- Pending changes are taken in order: one that is due on the rules' clock is
applied, and one that is not stays pending and changes nothing. -/
def SettlesOnlyDue (settled : State → Clocks → State) : Prop :=
  (∀ st clocks, st.pending = [] → settled st clocks = st) ∧
  (∀ st clocks t s rest, st.pending = (t, s) :: rest → clocks.rule.reached t = true →
    settled st clocks = settled (({ st with pending := rest } : State).applySetting s) clocks) ∧
  (∀ st clocks t s rest, st.pending = (t, s) :: rest → clocks.rule.reached t = false →
    let later := settled { st with pending := rest } clocks
    settled st clocks = { later with pending := (t, s) :: later.pending })

/-- The finding that cap `k` is exceeded. -/
def exceeds : CapKind → Finding → Prop
  | .payee n, f => f = .payeeCapExceeded n
  | .payeeDay n, f => f = .payeeDayCapExceeded n
  | .payeeMonth n, f => f = .payeeMonthCapExceeded n
  | .payment, f => ∃ v, f = .paymentCapExceeded v
  | .day, f => ∃ v, f = .dayCapExceeded v
  | .month, f => ∃ v, f = .monthCapExceeded v

/-- What the rules see for `p`: the settled rules, windows and payees, every
approval in the rolling totals unless it is voided or cancelled, and its reserved
scripts. A
payee keeps its caps, and its cooling-off runs from the newest address `p` pays,
or from its first address when `p` pays none. A stored approval that was not cancelled brings its own
instruction, and its hold record until it is settled on chain. -/
def ContextFaithful (context : State → External → Psbt → Context) : Prop :=
  ∀ (st : State) ext p,
    let c := context st ext p
    let now := st.settled ext.clocks
    c.now = ext.now ∧ c.rules = now.rules ∧
    c.account = { ext.account with window := now.window.get } ∧
    c.chain = { ext.chain with reserved := c.chain.reserved } ∧
    (∀ sc t, (sc, t) ∈ c.chain.reserved ↔
      ∃ a ∈ st.approvals, a.txid = t ∧ a.status ≠ .voided ∧ a.status ≠ .cancelled ∧
        sc ∈ a.reserved) ∧
    c.history = st.approvals.map (fun a =>
      { txid := a.txid, time := a.confirmedAt, debit := a.debit
        voided := decide (a.status = .voided ∨ a.status = .cancelled), paid := a.paid }) ∧
    c.payees.length = now.payees.length ∧
    (∀ q ∈ now.payees.zip c.payees,
      let paid (a : PayeeAddress) : Prop := ∃ o ∈ p.outputs, o.txout.script = a.script
      q.2.name = q.1.name ∧ q.2.scripts = q.1.addresses.map PayeeAddress.script ∧
      q.2.cap = q.1.cap ∧ q.2.dayCap = q.1.dayCap ∧ q.2.monthCap = q.1.monthCap ∧
      q.2.coolingOff = q.1.coolingOff ∧
      (∀ a ∈ q.1.addresses, paid a → a.addedAt ≤ q.2.enrolledAt) ∧
      ((∃ a ∈ q.1.addresses, paid a) →
        ∃ a ∈ q.1.addresses, paid a ∧ a.addedAt = q.2.enrolledAt) ∧
      ((∀ a ∈ q.1.addresses, ¬ paid a) → q.1.addresses ≠ [] →
        (∃ a ∈ q.1.addresses, a.addedAt = q.2.enrolledAt) ∧
          ∀ a ∈ q.1.addresses, q.2.enrolledAt ≤ a.addedAt)) ∧
    ((∀ a ∈ st.approvals, a.txid = p.txid → a.status = .cancelled) →
      c.intended = ext.intended ∧ c.hold = none) ∧
    (st.WF → ∀ a ∈ st.approvals, a.txid = p.txid → a.status ≠ .cancelled →
      c.intended = a.intended ∧
      c.hold = if a.status = .held ∨ a.status = .released then a.hold else none)

/-- The amounts recorded for `p`: it debits what its inputs hold less what comes
back to the owner, or nothing when every output does. Every output that pays a
payee is listed in order, with its script, its amount and the name of a payee
that has the script, and every output that comes back is reserved. -/
def TallyFaithful (tally : Context → Psbt → Option Tally) : Prop :=
  ∀ ctx p t, tally ctx p = some t →
    ∃ fs, fundingAll ctx p = some fs ∧
      sumValues fs ≤ maxMoney ∧ sumValues (p.outputs.map Output.txout) ≤ sumValues fs ∧
      t.debit = (if ownerOnly ctx p then 0 else sumValues fs - ownerReturn ctx p) ∧
      t.paid.map (fun q => (q.script, q.amount)) =
        (p.outputs.filter (fun o =>
          ctx.payees.any (fun e => e.scripts.contains o.txout.script))).map
          (fun o => (o.txout.script, o.txout.value)) ∧
      (∀ q ∈ t.paid, ∃ e ∈ ctx.payees, e.name = q.payee ∧ q.script ∈ e.scripts) ∧
      (∀ sc, sc ∈ t.ownerScripts ↔
        ∃ o ∈ p.outputs, (isChange ctx p o || isSelf ctx p o) = true ∧ o.txout.script = sc)

/-- What the shared functions guarantee: only due changes take effect. A setting
is a loosening exactly when it leaves some limit looser than before, and a new
setting replaces a pending one exactly when both change the same thing. Each cap
finding names its cap. The rules see every approval that still counts, and the
recorded amounts are this payment's. A hold is over only a day after Confirm when
a cap was exceeded, and after the cooling-off, at least a day, of every payee it
pays. An address enrolls only if it is a standard payment type, not the owner's and
not enrolled yet. -/
def ProtectionsFor (f : Protections) : Prop :=
  SettlesOnlyDue f.settled ∧
  (∀ st s, f.looser st s = false ↔ (st.applySetting s).LimitsWithin st) ∧
  (∀ s u, f.sameTarget s u = true ↔ s.target = u.target) ∧
  (∀ x k, f.capKind x = some k ↔ exceeds k x) ∧
  ContextFaithful f.context ∧
  TallyFaithful f.tally ∧
  (∀ (st : State) ctx a, st.WF → a ∈ st.approvals → a.status ≠ .cancelled → ∀ t,
    f.releaseTime st ctx a.txid ≤ t ↔
      ((∃ h, a.hold = some h ∧ h.caps ≠ []) → a.confirmedAt + day ≤ t) ∧
      ∀ e ∈ ctx.payees, (∃ q ∈ a.paid, q.payee = e.name) →
        e.enrolledAt + max e.coolingOff day ≤ t) ∧
  (∀ (st : State) acc script, f.newScript st acc script = none ↔
    (scriptKind script).standard = true ∧
    locate { acc with window := st.window.get } script = none ∧
    ∀ e ∈ st.payees, ∀ a ∈ e.addresses, a.script ≠ script)

/-- The functions `stepOp` uses. -/
def protections : Protections :=
  { settled := State.settled, looser := State.looser
    sameTarget := Setting.sameTarget, capKind := capKind?
    context := State.context, tally := tally, releaseTime := State.releaseTime
    newScript := checkNewScript }

def ProtectionsStmt : Prop := ProtectionsFor protections

end Aegis.Accounting

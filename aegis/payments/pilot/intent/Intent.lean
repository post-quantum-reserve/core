import Reference

namespace Aegis.Intent

-- Fixed-width fields after profile and address decoding. The network is external evidence.
structure Destination where
  network : BitVec 256
  script : BitVec 176
  amount : BitVec 64
  deriving DecidableEq

structure Instruction where
  target : Destination
  feeCap : BitVec 64
  debitCap : BitVec 64

inductive Change where
  | absent
  | owned (value : BitVec 64)
  | unverified (value : BitVec 64)
  | disowned (value : BitVec 64)
  deriving DecidableEq

def Change.value : Change → Nat
  | .absent => 0
  | .owned c | .unverified c | .disowned c => c.toNat

def Change.known : Change → Bool
  | .absent | .owned _ => true
  | _ => false

structure Facts where
  observed : Destination
  funding : Option (BitVec 64)
  change : Change
  independent : Bool

inductive Verdict where
  | reject | unknown | matches
  deriving DecidableEq

structure Accounting where
  fee : Option Nat
  debit : Option Nat
  invalid : Bool
  deriving DecidableEq

def account (x : Facts) : Accounting :=
  match x.funding with
  | none => ⟨none, none, false⟩
  | some i =>
    let total := x.observed.amount.toNat + x.change.value
    if total > i.toNat then ⟨none, none, true⟩ else
    ⟨some (i.toNat - total),
     if x.change.known then some (i.toNat - x.change.value) else none, false⟩

def exceeds (cap : BitVec 64) (n : Option Nat) : Bool :=
  n.any (fun v => decide (cap.toNat < v))

structure Report where
  amounts : Accounting
  wrongNetwork : Bool
  wrongScript : Bool
  wrongAmount : Bool
  wrongOwner : Bool
  overFee : Bool
  overDebit : Bool
  missingIntent : Bool
  missingFunding : Bool
  missingOwnership : Bool
  deriving DecidableEq

def inspect (a : Instruction) (x : Facts) : Report :=
  let m := account x
  { amounts := m
    wrongNetwork := decide (a.target.network ≠ x.observed.network)
    wrongScript := decide (a.target.script ≠ x.observed.script)
    wrongAmount := decide (a.target.amount ≠ x.observed.amount)
    wrongOwner := match x.change with | .disowned _ => true | _ => false
    overFee := exceeds a.feeCap m.fee
    overDebit := exceeds a.debitCap m.debit
    missingIntent := !x.independent
    missingFunding := x.funding.isNone
    missingOwnership := match x.change with | .unverified _ => true | _ => false }

def Report.verdict (r : Report) : Verdict :=
  if r.wrongScript || r.wrongNetwork || r.wrongAmount || r.wrongOwner ||
      r.amounts.invalid || r.overFee || r.overDebit then .reject
  else if r.missingIntent || r.missingFunding || r.missingOwnership then .unknown
  else .matches

-- Independent specification uses addition and inclusive bounds.
def Satisfies (a : Instruction) (x : Facts) : Prop :=
  a.target = x.observed ∧ x.independent = true ∧ x.change.known = true ∧
  ∃ i fee, x.funding = some i ∧
    x.observed.amount.toNat + x.change.value + fee = i.toNat ∧
    fee ≤ a.feeCap.toNat ∧ x.observed.amount.toNat + fee ≤ a.debitCap.toNat

theorem match_iff (a : Instruction) (x : Facts) :
    (inspect a x).verdict = .matches ↔ Satisfies a x := by
  rcases a with ⟨⟨n,s,p⟩,f,d⟩
  rcases x with ⟨⟨n',s',p'⟩,i,c,b⟩
  cases i <;> cases c <;>
    simp [Report.verdict, inspect, account, exceeds, Satisfies, Change.known,
      Change.value, Option.any] <;> try grind

def replace (x : Facts) (s : BitVec 176) : Facts :=
  { x with observed := { x.observed with script := s } }

theorem substitution (a : Instruction) (x : Facts) (s : BitVec 176)
    (h : a.target.script ≠ s) :
    inspect a (replace x s) = { inspect a x with wrongScript := true } ∧
    (inspect a (replace x s)).verdict = .reject := by
  constructor
  · rcases x with ⟨⟨n,t,p⟩,i,c,b⟩
    cases i <;> simp [inspect, replace, account, h] <;> grind
  · simp [Report.verdict, inspect, replace, h]

theorem provenance (a : Instruction) (x : Facts) (h : x.independent = false) :
    (inspect a x).verdict ≠ .matches := by
  rw [Ne, match_iff]
  simp [Satisfies, h]

theorem partial_info (a : Instruction) (y : Destination) (i c : BitVec 64) (b : Bool)
    (ok : y.amount.toNat + c.toNat ≤ i.toNat) :
    let r := inspect a ⟨y, some i, .unverified c, b⟩
    r.amounts = ⟨some (i.toNat - (y.amount.toNat + c.toNat)), none, false⟩ ∧
    r.missingOwnership = true ∧ r.verdict ≠ .matches ∧
    (r.overFee = true ↔ i.toNat - (y.amount.toNat + c.toNat) > a.feeCap.toNat) ∧
    (r.overFee = true → r.verdict = .reject) := by
  simp [inspect, account, Change.value, Change.known, Nat.not_lt.mpr ok, exceeds,
    Report.verdict, Option.any] <;> grind

theorem guard_iff (a : Instruction) (y : Destination) (i c : BitVec 64) (b : Bool) :
    (inspect a ⟨y, some i, .owned c, b⟩).verdict = .matches ↔
    a.target = y ∧ b = true ∧
      PaymentGuard.status i.toNat y.amount.toNat c.toNat a.feeCap.toNat a.debitCap.toNat = 0 := by
  rw [match_iff]
  simp [Satisfies, Change.known, Change.value, PaymentGuard.status]
  intro _ _
  constructor
  · grind
  · intro h
    refine ⟨i.toNat - (y.amount.toNat + c.toNat),?_⟩
    grind

end Aegis.Intent

#print axioms Aegis.Intent.match_iff
#print axioms Aegis.Intent.substitution
#print axioms Aegis.Intent.provenance
#print axioms Aegis.Intent.partial_info

namespace Aegis.Intent

-- Any deterministic reader receiving the same observation in the two worlds must
-- fail in at least one. The owner changes only the intended script.
theorem intent_required {α : Type} (view : Instruction → Facts → α) (reader : α → Verdict)
    (a : Instruction) (x : Facts) (s : BitVec 176) (good : Satisfies a x)
    (diff : s ≠ a.target.script)
    (same : view a x = view { a with target := { a.target with script := s } } x) :
    let alt := { a with target := { a.target with script := s } }
    (inspect a x).verdict = .matches ∧ (inspect alt x).verdict = .reject ∧
    (reader (view a x) ≠ (inspect a x).verdict ∨ reader (view alt x) ≠ (inspect alt x).verdict) := by
  have eq := (match_iff a x).mpr good
  have ne : s ≠ x.observed.script := by rw [← good.1]; exact diff
  have bad : (inspect { a with target := { a.target with script := s } } x).verdict = .reject := by
    simp [Report.verdict, inspect, ne]
  exact ⟨eq,bad,by rw [eq,bad,same]; grind⟩

#print axioms intent_required
end Aegis.Intent

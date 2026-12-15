import Receipt

namespace Aegis.Wire
open Intent

-- Semantic contract before device-specific address, derivation-path or protobuf encoding.
-- Version 2, one input, final sequence and locktime 0 are fixed by the profile.
structure Plan where
  network : BitVec 256
  prevIdWire : Bytes
  prevIndex : Nat
  inputSats : BitVec 64
  recipient : Output
  change : Option Output
  deriving DecidableEq

def Plan.tx (p : Plan) : Tx := ⟨p.prevIdWire,p.prevIndex,p.recipient,p.change⟩

def prepare (a : Instruction) (e : Evidence) (bs : Bytes) : Option Plan := do
  let t ← decode bs
  let i ← e.funding
  let .report r := review a e bs | none
  if r.verdict = .matches then
    some ⟨e.network,t.txidWire,t.index,i,t.first,t.second⟩
  else none

theorem plan_iff (a : Instruction) (e : Evidence) (bs : Bytes) (p : Plan) :
    prepare a e bs = some p ↔
    valid p.tx = true ∧ encode p.tx = bs ∧ p.network = e.network ∧
    e.funding = some p.inputSats ∧ p.prevIdWire = e.allowedId ∧
    p.prevIndex = e.allowedIndex ∧ Satisfies a (facts e p.tx) := by
  constructor
  · intro hp
    cases hd : decode bs with
    | none => simp [prepare,hd] at hp
    | some t =>
      cases hf : e.funding with
      | none => simp [prepare,hd,hf] at hp
      | some i =>
        have ok := (exact_bytes bs t).mp hd
        by_cases allow : t.txidWire = e.allowedId ∧ t.index = e.allowedIndex
        · by_cases pass : (inspect a (facts e t)).verdict = .matches
          · simp [prepare,review,hd,hf,allow,pass] at hp
            rw [← allow.1, ← allow.2] at hp
            subst p
            exact ⟨ok.1,ok.2,rfl,rfl,allow.1,allow.2,(match_iff _ _).mp pass⟩
          · simp [prepare,review,hd,hf,allow,pass] at hp
        · simp [prepare,review,hd,hf,allow] at hp
  · rintro ⟨v,enc,net,fund,id,idx,sat⟩
    have allow : p.tx.txidWire = e.allowedId ∧ p.tx.index = e.allowedIndex := ⟨id,idx⟩
    simp [prepare, review, (exact_bytes bs p.tx).mpr ⟨v,enc⟩, fund, allow,
      (match_iff a (facts e p.tx)).mpr sat, ← net]
    rw [← id, ← idx]
    rfl

theorem binding (a : Instruction) (e : Evidence) (one two : Bytes) (p : Plan)
    (x : prepare a e one = some p) (y : prepare a e two = some p) : one = two :=
  ((plan_iff _ _ _ _).mp x).2.1.symm.trans ((plan_iff _ _ _ _).mp y).2.1

theorem verified_change (a : Instruction) (e : Evidence) (bs : Bytes) (p : Plan)
    (h : prepare a e bs = some p) (q : Output) (hq : p.change = some q) :
    e.ownership (script q) = some true := by
  have good := ((plan_iff _ _ _ _).mp h).2.2.2.2.2.2.2.2.1
  cases ho : e.ownership (script q) with
  | none => simp [facts, Plan.tx, hq, retained, ho, Change.known] at good
  | some b => cases b <;> simp_all [facts, Plan.tx, retained, Change.known]

#print axioms plan_iff
#print axioms binding
#print axioms verified_change

-- Current-transaction requests only. These are semantic records, not TxAck messages.
inductive Query where
  | metadata
  | input (index : Nat)
  | output (index : Nat)

inductive Answer where
  | metadata (network : BitVec 256) (version inputs outputs locktime : Nat)
  | input (idWire : Bytes) (index : Nat) (amount : BitVec 64) (sequence : Nat)
  | recipient (amount : Nat) (lockingScript : BitVec 176)
  | change (amount : Nat) (lockingScript : BitVec 176)
  deriving DecidableEq

def answer (p : Plan) : Query → Option Answer
  | .metadata => some (.metadata p.network 2 1 (if p.change.isSome then 2 else 1) 0)
  | .input 0 => some (.input p.prevIdWire p.prevIndex p.inputSats 4294967295)
  | .output 0 => some (.recipient p.recipient.sats (script p.recipient))
  | .output 1 => p.change.map fun q => .change q.sats (script q)
  | _ => none

theorem recipient_answer (a : Instruction) (e : Evidence) (bs : Bytes) (p : Plan)
    (h : prepare a e bs = some p) :
    answer p (.output 0) = some (.recipient a.target.amount.toNat a.target.script) ∧
    a.target.amount.toNat = readLE ((bs.drop 47).take 8) ∧
    a.target.script.toNat = readLE ((bs.drop 56).take 22).reverse := by
  obtain ⟨v,enc,_,_,_,_,sat⟩ := (plan_iff _ _ _ _).mp h
  have ok := (exact_bytes bs p.tx).mpr ⟨v,enc⟩
  rw [sat.1]
  have amt := amount_exact p.tx v
  exact ⟨by change some (Answer.recipient p.tx.first.sats (script p.tx.first)) =
              some (.recipient (BitVec.ofNat 64 p.tx.first.sats).toNat (script p.tx.first))
            rw [amt],
         amt.trans (positions bs p.tx ok).2.2.1,script_bytes bs p.tx ok⟩

#print axioms recipient_answer
end Aegis.Wire

import Wire
import Intent

namespace Aegis.Wire
open Intent

-- External premises for this review. The funding evidence is for the allowed outpoint only.
structure Evidence where
  network : BitVec 256
  allowedId : Bytes
  allowedIndex : Nat
  funding : Option (BitVec 64)
  ownership : BitVec 176 → Option Bool
  independent : Bool

def retained (e : Evidence) : Option Output → Change
  | none => .absent
  | some q =>
    let v := BitVec.ofNat 64 q.sats
    match e.ownership (script q) with
    | none => .unverified v
    | some true => .owned v
    | some false => .disowned v

def facts (e : Evidence) (t : Tx) : Facts :=
  ⟨⟨e.network, script t.first, BitVec.ofNat 64 t.first.sats⟩,
   e.funding, retained e t.second, e.independent⟩

inductive Result where
  | unsupported
  | wrongOutpoint
  | report (r : Report)
  deriving DecidableEq

def review (a : Instruction) (e : Evidence) (bs : Bytes) : Result :=
  match decode bs with
  | none => .unsupported
  | some t =>
    if t.txidWire = e.allowedId ∧ t.index = e.allowedIndex then
      .report (inspect a (facts e t))
    else .wrongOutpoint

theorem report_iff (a : Instruction) (e : Evidence) (bs : Bytes) (r : Report) :
    review a e bs = .report r ↔
      ∃ t, valid t = true ∧ encode t = bs ∧ t.txidWire = e.allowedId ∧
        t.index = e.allowedIndex ∧ inspect a (facts e t) = r := by
  constructor
  · intro h
    unfold review at h
    split at h
    · contradiction
    · rename_i t ht
      split at h
      · rename_i good
        have d := (exact_bytes bs t).mp ht
        exact ⟨t,d.1,d.2,good.1,good.2,Result.report.inj h⟩
      · contradiction
  · rintro ⟨t,v,enc,id,idx,rfl⟩
    simp [review, (exact_bytes bs t).mpr ⟨v,enc⟩, id, idx]

theorem amount_exact (t : Tx) (v : valid t = true) :
    (BitVec.ofNat 64 t.first.sats).toNat = t.first.sats := by
  have h := (of_decide_eq_true (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp v).1).2).2.1
  unfold limit at h
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]

theorem match_bytes (a : Instruction) (e : Evidence) (bs : Bytes) (r : Report)
    (h : review a e bs = .report r) (pass : r.verdict = .matches) :
    e.independent = true ∧ a.target.network = e.network ∧
    e.allowedId = (bs.drop 5).take 32 ∧ e.allowedIndex = readLE ((bs.drop 37).take 4) ∧
    a.target.amount.toNat = readLE ((bs.drop 47).take 8) ∧
    a.target.script.toNat = readLE ((bs.drop 56).take 22).reverse := by
  obtain ⟨t,v,enc,id,idx,rfl⟩ := (report_iff a e bs r).mp h
  have ok := (exact_bytes bs t).mpr ⟨v,enc⟩
  have pos := positions bs t ok
  have good := (match_iff a (facts e t)).mp pass
  rw [good.1, ← id, ← idx]
  exact ⟨good.2.1, rfl, pos.1, pos.2.1, (amount_exact t v).trans pos.2.2.1, script_bytes bs t ok⟩

theorem reject_script (a : Instruction) (e : Evidence) (bs : Bytes) (r : Report)
    (h : review a e bs = .report r)
    (diff : a.target.script.toNat ≠ readLE ((bs.drop 56).take 22).reverse) :
    r.wrongScript = true ∧ r.verdict = .reject := by
  obtain ⟨t,v,enc,_,_,rfl⟩ := (report_iff a e bs r).mp h
  rw [← script_bytes bs t ((exact_bytes bs t).mpr ⟨v,enc⟩)] at diff
  have ne : a.target.script ≠ script t.first := fun eq => diff (congrArg BitVec.toNat eq)
  simp [Report.verdict, inspect, facts, ne]

#print axioms report_iff
#print axioms match_bytes
#print axioms reject_script
end Aegis.Wire

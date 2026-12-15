import Handoff

namespace Aegis.Wire
open Intent

theorem output_unique (p q : Output) (hp : p.valid = true) (hq : q.valid = true)
    (amount : p.sats = q.sats) (same : script p = script q) : p = q := by
  have pk := (of_decide_eq_true hp).2.2
  have qk := (of_decide_eq_true hq).2.2
  have h := congrArg BitVec.toNat same
  simp only [script, BitVec.toNat_ofNat] at h
  rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)] at h
  have k : p.keyHash = q.keyHash := by omega
  cases p; cases q; simp_all

theorem change_unique (p q : Plan) (hp : valid p.tx = true) (hq : valid q.tx = true)
    (same : answer p (.output 1) = answer q (.output 1)) : p.change = q.change := by
  cases cp : p.change <;> cases cq : q.change <;>
    simp [answer,cp,cq] at same
  · rfl
  · simp only [valid,Plan.tx,cp,cq,Bool.and_eq_true] at hp hq
    exact congrArg some (output_unique _ _ hp.2.1 hq.2.1 same.1 same.2)

-- Only the current-transaction projection is modeled. Even the evidence and instruction
-- may differ between the two reviews. Agreement reconstructs the same unsigned bytes.
theorem agreement (a b : Instruction) (e f : Evidence) (x y : Bytes) (p q : Plan)
    (hx : prepare a e x = some p) (hy : prepare b f y = some q)
    (header : answer p .metadata = answer q .metadata)
    (input : answer p (.input 0) = answer q (.input 0))
    (pay : answer p (.output 0) = answer q (.output 0))
    (change : answer p (.output 1) = answer q (.output 1)) :
    p = q ∧ x = y := by
  have left := (plan_iff _ _ _ _).mp hx
  have right := (plan_iff _ _ _ _).mp hy
  have ch := change_unique _ _ left.1 right.1 change
  simp only [answer, Option.some.injEq, Answer.recipient.injEq] at pay
  have out : p.recipient = q.recipient :=
    output_unique _ _ (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp left.1).1).2
      (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp right.1).1).2 pay.1 pay.2
  simp [answer] at header input
  have eq : p = q := by
    cases p; cases q; simp_all only
  exact ⟨eq,left.2.1.symm.trans (by rw [eq]; exact right.2.1)⟩

#print axioms agreement
end Aegis.Wire

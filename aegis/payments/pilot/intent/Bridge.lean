import Intent
import Upgrade

namespace Aegis.Intent
open PaymentGuard Arm64

-- Existential traces in each model. The equivalence describes the same returned word.
theorem bridge (prog : CpuProgram) (a : Instruction) (y : Destination) (i c : W) (b : Bool) :
    ∃ r, (∃ n, n ≤ 10 ∧ Returns prog (start i y.amount c a.feeCap a.debitCap) n r) ∧
      Upgrade.Returns prog (Upgrade.start i y.amount c a.feeCap a.debitCap) 14 r ∧
      ((inspect a ⟨y, some i, .owned c, b⟩).verdict = .matches ↔
        a.target = y ∧ b = true ∧ r = 0) :=
  ⟨_, guarded prog i y.amount c a.feeCap a.debitCap,
      Upgrade.guarded prog i y.amount c a.feeCap a.debitCap, guard_iff a y i c b⟩

-- Same arguments and two equal zero results, but different recipient judgments.
theorem separation (prog : CpuProgram) (a : Instruction) (i c : W) (s : BitVec 176)
    (h : a.target.script ≠ s)
    (ok : status i.toNat a.target.amount.toNat c.toNat a.feeCap.toNat a.debitCap.toNat = 0) :
    let x : Facts := ⟨a.target, some i, .owned c, true⟩
    (∃ n, n ≤ 10 ∧ Returns prog (start i a.target.amount c a.feeCap a.debitCap) n 0) ∧
    Upgrade.Returns prog (Upgrade.start i a.target.amount c a.feeCap a.debitCap) 14 0 ∧
    (inspect a x).verdict = .matches ∧
    (inspect a (replace x s)).verdict = .reject := by
  let x : Facts := ⟨a.target, some i, .owned c, true⟩
  have g := guarded prog i a.target.amount c a.feeCap a.debitCap
  have u := Upgrade.guarded prog i a.target.amount c a.feeCap a.debitCap
  rw [ok] at g u
  exact ⟨g,u,(guard_iff a a.target i c true).mpr ⟨rfl,rfl,ok⟩,(substitution a x s h).2⟩

#print axioms bridge
#print axioms separation
end Aegis.Intent

namespace Aegis.Intent
open PaymentGuard Arm64

-- Only established absence permits representing retention by zero here.
theorem no_change (prog : CpuProgram) (a : Instruction) (y : Destination) (i : W) (b : Bool) :
    ∃ r, (∃ n, n ≤ 10 ∧ Returns prog (start i y.amount 0 a.feeCap a.debitCap) n r) ∧
      Upgrade.Returns prog (Upgrade.start i y.amount 0 a.feeCap a.debitCap) 14 r ∧
      ((inspect a ⟨y, some i, .absent, b⟩).verdict = .matches ↔
        a.target = y ∧ b = true ∧ r = 0) := by
  exact bridge prog a y i 0 b

#print axioms no_change
end Aegis.Intent

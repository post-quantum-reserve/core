import Upgrade

namespace PaymentGuard
open Arm64

def strict (i p c f d : Nat) : Nat :=
  if p + c > i then 4 else
  let fee := i - (p + c)
  (if fee < f then 0 else 1) + (if p + fee < d then 0 else 2)

theorem equality : status 200000 50000 149000 1000 51000 = 0 ∧
    strict 200000 50000 149000 1000 51000 = 3 := by decide +kernel

def Both (prog : CpuProgram) (i p c f d : W) (r : Nat) : Prop :=
  (∃ n, n ≤ 10 ∧ Returns prog (start i p c f d) n r) ∧
  Upgrade.Returns prog (Upgrade.start i p c f d) 14 r

theorem both (prog : CpuProgram) (i p c f d : W) (r : Nat)
    (h : status i.toNat p.toNat c.toNat f.toNat d.toNat = r) :
    Both prog i p c f d r := by
  subst r
  exact ⟨guarded prog i p c f d, Upgrade.guarded prog i p c f d⟩

theorem witnesses (prog : CpuProgram) :
    Both prog 200000 50000 149000 1000 51000 0 ∧
    Both prog 200000 50000 149000 999 51000 1 ∧
    Both prog 200000 50000 149000 1000 50999 2 ∧
    Both prog 200000 50000 149000 999 50999 3 ∧
    Both prog 1 0 2 0 0 4 ∧
    Both prog 18446744073709551615 18446744073709551615 1 0 0 4 := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply both <;> decide +kernel

#print axioms witnesses
end PaymentGuard

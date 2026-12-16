import Std

namespace Aegis
def guarded (i p c f d : UInt64) : Option (UInt64 × UInt64 × Bool × Bool) :=
  if c > i then none else
  let debit := i - c
  if p > debit then none else
  let fee := debit - p
  some (fee, debit, decide (fee ≤ f), decide (debit ≤ d))

def reference (i p c f d : Nat) : Option (Nat × Nat × Bool × Bool) :=
  if p + c > i then none else
  let fee := i - (p + c)
  let debit := p + fee
  some (fee, debit, decide (fee ≤ f), decide (debit ≤ d))

theorem exact (i p c f d : UInt64) :
    (guarded i p c f d).map (fun (a,b,x,y) => (a.toNat,b.toNat,x,y)) =
    reference i.toNat p.toNat c.toNat f.toNat d.toNat := by
  unfold guarded reference
  dsimp
  simp only [GT.gt, UInt64.lt_iff_toNat_lt]
  split
  · rw [ite_eq_left (by omega)]
    rfl
  · have h1 : (i - c).toNat = i.toNat - c.toNat :=
      UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega))
    split
    · rw [ite_eq_left (by omega)]
      rfl
    · rw [ite_eq_right (by omega)]
      have h2 : (i - c - p).toNat = i.toNat - (p.toNat + c.toNat) := by
        rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega))]
        omega
      have h3 : (i - c).toNat = p.toNat + (i.toNat - (p.toNat + c.toNat)) := by omega
      simp only [Option.map_some, UInt64.le_iff_toNat_le, h2, h3]
#print axioms exact

-- Literal outcomes prevent the implementation and reference drifting together.
theorem boundaries :
    reference 200000 50000 149000 1000 51000 = some (1000,51000,true,true) ∧
    reference 200000 50000 149000 999 50999 = some (1000,51000,false,false) ∧
    guarded 200000 50000 149000 1000 51000 = some (1000,51000,true,true) ∧
    guarded 200000 50000 149000 999 51000 = some (1000,51000,false,true) ∧
    guarded 200000 50000 149000 1000 50999 = some (1000,51000,true,false) ∧
    guarded 200000 50000 149000 999 50999 = some (1000,51000,false,false) ∧
    guarded 18446744073709551615 9223372036854775808 9223372036854775807 0 9223372036854775808 =
      some (0,9223372036854775808,true,true) ∧
    guarded 18446744073709551615 9223372036854775808 9223372036854775808 0 0 = none := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> decide +kernel

#print axioms boundaries
end Aegis

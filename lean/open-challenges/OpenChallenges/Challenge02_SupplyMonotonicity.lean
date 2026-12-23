import MonetaryInvariants

namespace OpenChallenges

/--
Challenge 02 (Tier T1 — Est. ~20k tokens):
Prove that `MonetaryInvariants.cumulativeBlockSupply` is monotonically non-decreasing with block height.
The definition now sums the Testnet v0 schedule (#126). It summed a 210,000-block halving when this
was solved in #15; the signature and proof are unchanged.
Do NOT modify the theorem signature; replace `sorry` with a complete proof using only standard axioms.
-/
theorem cumulative_block_supply_mono (h1 h2 : Nat) (hLe : h1 ≤ h2) :
    MonetaryInvariants.cumulativeBlockSupply h1 ≤
    MonetaryInvariants.cumulativeBlockSupply h2 := by
  induction h2 with
  | zero =>
    have hEq : h1 = 0 := Nat.eq_zero_of_le_zero hLe
    subst hEq
    exact Nat.le_refl 0
  | succ k ih =>
    cases Nat.eq_or_lt_of_le hLe with
    | inl hEq =>
      subst hEq
      exact Nat.le_refl _
    | inr hLt =>
      have hMk : h1 ≤ k := Nat.le_of_lt_succ hLt
      exact Nat.le_trans (ih hMk) (Nat.le_add_right _ _)

end OpenChallenges

import MonetaryInvariants

namespace OpenChallenges

/--
Challenge 02 (Tier T1 — Est. ~20k tokens):
Prove that `MonetaryInvariants.cumulativeBlockSupply` is monotonically non-decreasing with block height.
Do NOT modify the theorem signature; replace `sorry` with a complete proof using only standard axioms.
-/
theorem cumulative_block_supply_mono (h1 h2 : Nat) (hLe : h1 ≤ h2) :
    MonetaryInvariants.cumulativeBlockSupply h1 ≤
    MonetaryInvariants.cumulativeBlockSupply h2 := by
  induction h2 with
  | zero =>
    have h10 : h1 = 0 := Nat.eq_zero_of_le_zero hLe
    simp [h10]
  | succ n ih =>
    rcases Nat.eq_or_lt_of_le hLe with rfl | hlt
    · exact Nat.le_refl _
    · have h1n : h1 ≤ n := Nat.lt_succ_iff.mp hlt
      have hmono := ih h1n
      have hstep : MonetaryInvariants.cumulativeBlockSupply (n + 1) =
          MonetaryInvariants.cumulativeBlockSupply n +
            MonetaryInvariants.blockSubsidy n := rfl
      omega

end OpenChallenges

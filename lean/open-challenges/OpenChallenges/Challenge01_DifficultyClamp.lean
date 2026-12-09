namespace OpenChallenges

/-- Bitcoin-style 2-week difficulty retarget window in seconds. -/
def targetTimespan : Nat := 1209600

/-- Clamps an observed retarget timespan to `[targetTimespan / 4, targetTimespan * 4]`. -/
def clampTimespan (actual : Nat) : Nat :=
  if actual < targetTimespan / 4 then
    targetTimespan / 4
  else if actual > targetTimespan * 4 then
    targetTimespan * 4
  else
    actual

/--
Challenge 01 (Tier T1 — Est. ~15k tokens):
Prove that `clampTimespan` always bounds the retarget window within a 4x factor of `targetTimespan`.
Do NOT modify the theorem signature; replace `sorry` with a complete proof using only standard axioms.
-/
theorem difficulty_clamp_bounds (actual : Nat) :
    targetTimespan / 4 ≤ clampTimespan actual ∧
    clampTimespan actual ≤ targetTimespan * 4 := by
  unfold clampTimespan targetTimespan
  by_cases h1 : actual < 1209600 / 4
  · rw [if_pos h1]; omega
  · rw [if_neg h1]
    by_cases h2 : actual > 1209600 * 4
    · rw [if_pos h2]; omega
    · rw [if_neg h2]; omega

end OpenChallenges

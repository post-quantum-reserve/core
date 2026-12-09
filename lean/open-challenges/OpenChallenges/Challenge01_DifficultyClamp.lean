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
  dsimp [clampTimespan]
  split_ifs with h1 h2
  · exact ⟨Nat.le_refl _, by decide⟩
  · exact ⟨by decide, Nat.le_refl _⟩
  · exact ⟨Nat.le_of_not_lt h1, Nat.le_of_not_lt h2⟩

end OpenChallenges

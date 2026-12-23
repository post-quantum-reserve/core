import MonetaryInvariants.EmissionSpec

namespace MonetaryInvariants

private theorem divisor_pos (h : Nat) : 0 < h + FRONTIER_PERIOD_BLOCKS :=
  Nat.add_pos_right h (by decide)

/-- The two halves of the floor: `S(h) · (h + K) ≤ C · h < (S(h) + 1) · (h + K)`. -/
private theorem supply_bounds (h : Nat) :
    scheduledSupplyAfter h * (h + FRONTIER_PERIOD_BLOCKS) ≤ MAX_SUPPLY_CAP * h ∧
    MAX_SUPPLY_CAP * h < (scheduledSupplyAfter h + 1) * (h + FRONTIER_PERIOD_BLOCKS) :=
  ⟨Nat.div_mul_le_self _ _, by
    rw [Nat.mul_comm (scheduledSupplyAfter h + 1)]
    exact Nat.lt_mul_div_succ (MAX_SUPPLY_CAP * h) (divisor_pos h)⟩

/-- `QuotientCheckStmt`. -/
theorem quotient_check : QuotientCheckStmt := by
  intro h q
  constructor
  · rintro ⟨hLo, hHi⟩
    exact Nat.le_antisymm
      ((Nat.le_div_iff_mul_le (divisor_pos h)).mpr hLo)
      (Nat.le_of_lt_succ ((Nat.div_lt_iff_lt_mul (divisor_pos h)).mpr hHi))
  · rintro rfl
    exact supply_bounds h

/-- `GenesisZeroStmt`. -/
theorem genesis_zero : GenesisZeroStmt := by
  unfold GenesisZeroStmt
  decide

/-- `SupplyStrictCapStmt`. -/
theorem supply_strict_cap : SupplyStrictCapStmt := by
  intro h
  refine (Nat.div_lt_iff_lt_mul (divisor_pos h)).mpr ?_
  exact Nat.mul_lt_mul_of_pos_left (Nat.lt_add_of_pos_right (by decide)) (by decide)

/-- `SupplyMonotoneStmt`. -/
theorem supply_monotone : SupplyMonotoneStmt := by
  intro h₁ h₂ hLe
  refine (Nat.le_div_iff_mul_le (divisor_pos h₂)).mpr ?_
  -- `S(h₁) ≤ C` turns the bound at `h₁` into the bound at `h₂ = h₁ + d`.
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hLe
  have hLo := (supply_bounds h₁).1
  have hCap := Nat.mul_le_mul_right d (Nat.le_of_lt (supply_strict_cap h₁))
  have hSplit : scheduledSupplyAfter h₁ * (h₁ + d + FRONTIER_PERIOD_BLOCKS) =
      scheduledSupplyAfter h₁ * (h₁ + FRONTIER_PERIOD_BLOCKS) + scheduledSupplyAfter h₁ * d := by
    rw [← Nat.mul_add]; congr 1; omega
  rw [hSplit, Nat.mul_add MAX_SUPPLY_CAP]
  exact Nat.add_le_add hLo hCap

/-- `SupplyTelescopesStmt`. -/
theorem supply_telescopes : SupplyTelescopesStmt := by
  intro h
  induction h with
  | zero => decide
  | succ k ih =>
    simp only [cumulativeBlockSupply, subsidyAtHeight, ih]
    exact Nat.add_sub_cancel' (supply_monotone k (k + 1) (Nat.le_succ k))

/-- `subsidy + S(h) = S(h + 1)`, without truncated subtraction. -/
private theorem subsidy_add (h : Nat) :
    subsidyAtHeight (h + 1) + scheduledSupplyAfter h = scheduledSupplyAfter (h + 1) :=
  Nat.sub_add_cancel (supply_monotone h (h + 1) (Nat.le_succ h))

/-- With `m = h + K`, the exact unrounded subsidy of block `h + 1` is `C · K / (m · (m + 1))`.
Flooring moves the paid subsidy by less than one atom either way. -/
private theorem subsidy_window (h : Nat) :
    subsidyAtHeight (h + 1) * ((h + FRONTIER_PERIOD_BLOCKS) * (h + 1 + FRONTIER_PERIOD_BLOCKS)) <
      MAX_SUPPLY_CAP * FRONTIER_PERIOD_BLOCKS +
        (h + FRONTIER_PERIOD_BLOCKS) * (h + 1 + FRONTIER_PERIOD_BLOCKS) ∧
    MAX_SUPPLY_CAP * FRONTIER_PERIOD_BLOCKS <
      (subsidyAtHeight (h + 1) + 1) *
        ((h + FRONTIER_PERIOD_BLOCKS) * (h + 1 + FRONTIER_PERIOD_BLOCKS)) := by
  obtain ⟨hLo, hHi⟩ := supply_bounds h
  obtain ⟨hLo', hHi'⟩ := supply_bounds (h + 1)
  rw [← subsidy_add h] at hLo' hHi'
  generalize subsidyAtHeight (h + 1) = s at *
  generalize scheduledSupplyAfter h = a at *
  generalize MAX_SUPPLY_CAP = C at *
  generalize FRONTIER_PERIOD_BLOCKS = K at *
  have hn : 0 < h + 1 + K := by omega
  have hm : 0 < h + K := by
    rcases Nat.eq_zero_or_pos (h + K) with h0 | h0
    · simp [h0] at hHi
    · exact h0
  have e1 := Nat.mul_le_mul_right (h + K) hLo'
  have e2 := Nat.mul_lt_mul_of_pos_right hHi hn
  have e3 := Nat.mul_le_mul_right (h + 1 + K) hLo
  have e4 := Nat.mul_lt_mul_of_pos_right hHi' hm
  constructor <;> grind

/-- `SubsidyAlmostAntitoneStmt`. -/
theorem subsidy_almost_antitone : SubsidyAlmostAntitoneStmt := by
  intro h₁ h₂ hPos hLe
  obtain ⟨a, rfl⟩ : ∃ a, h₁ = a + 1 := ⟨h₁ - 1, by omega⟩
  obtain ⟨b, rfl⟩ : ∃ b, h₂ = b + 1 := ⟨h₂ - 1, by omega⟩
  have hA := (subsidy_window a).2
  have hB := (subsidy_window b).1
  have hD : (a + FRONTIER_PERIOD_BLOCKS) * (a + 1 + FRONTIER_PERIOD_BLOCKS) ≤
      (b + FRONTIER_PERIOD_BLOCKS) * (b + 1 + FRONTIER_PERIOD_BLOCKS) :=
    Nat.mul_le_mul (by omega) (by omega)
  generalize (a + FRONTIER_PERIOD_BLOCKS) * (a + 1 + FRONTIER_PERIOD_BLOCKS) = p at *
  generalize (b + FRONTIER_PERIOD_BLOCKS) * (b + 1 + FRONTIER_PERIOD_BLOCKS) = q at *
  -- `(s_b − 1) · q < C · K < (s_a + 1) · p ≤ (s_a + 1) · q`.
  have hC := Nat.lt_of_lt_of_le hA (Nat.mul_le_mul_left (subsidyAtHeight (a + 1) + 1) hD)
  have hMul : subsidyAtHeight (b + 1) * q < (subsidyAtHeight (a + 1) + 2) * q := by
    have : (subsidyAtHeight (a + 1) + 2) * q = (subsidyAtHeight (a + 1) + 1) * q + q := by
      rw [← Nat.succ_mul]
    omega
  have := Nat.lt_of_mul_lt_mul_right hMul
  omega

/-- `DyadicMilestonesStmt`. -/
theorem dyadic_milestones : DyadicMilestonesStmt := by
  have hAll : ∀ n : Fin 15, 1 ≤ n.val →
      scheduledSupplyAfter (FRONTIER_PERIOD_BLOCKS * (2 ^ n.val - 1)) =
        MAX_SUPPLY_CAP - MAX_SUPPLY_CAP / 2 ^ n.val := by decide
  intro n hLo hHi
  exact hAll ⟨n, by omega⟩ hLo

/-- `S` is constant between two heights where it takes the same value. -/
private theorem supply_constant {lo hi v h : Nat} (hLoVal : scheduledSupplyAfter lo = v)
    (hHiVal : scheduledSupplyAfter hi = v) (hLo : lo ≤ h) (hHi : h ≤ hi) :
    scheduledSupplyAfter h = v :=
  Nat.le_antisymm (hHiVal ▸ supply_monotone h hi hHi) (hLoVal ▸ supply_monotone lo h hLo)

private theorem subsidy_zero_of_supply_eq {lo h v : Nat} (hLt : lo < h)
    (hConst : ∀ k, lo ≤ k → k ≤ h → scheduledSupplyAfter k = v) : subsidyAtHeight h = 0 := by
  obtain ⟨k, rfl⟩ : ∃ k, h = k + 1 := ⟨h - 1, by omega⟩
  simp only [subsidyAtHeight]
  rw [hConst (k + 1) (by omega) (Nat.le_refl _), hConst k (by omega) (by omega), Nat.sub_self]

/-- `U64PlateauStmt`. -/
theorem u64_plateau : U64PlateauStmt := by
  have hFlat : ∀ h : Nat, FINAL_POSITIVE_U64_HEIGHT ≤ h → h ≤ U64_MAX →
      scheduledSupplyAfter h = MAX_SUPPLY_CAP - 300 := fun h hLo hHi =>
    supply_constant (lo := FINAL_POSITIVE_U64_HEIGHT) (hi := U64_MAX)
      (by decide) (by decide) hLo hHi
  exact ⟨by decide, hFlat, fun h hLt hHi =>
    subsidy_zero_of_supply_eq hLt fun k hk hkh => hFlat k hk (Nat.le_trans hkh hHi)⟩

/-- `FinalPlateauStmt`. -/
theorem final_plateau : FinalPlateauStmt := by
  have hFlat : ∀ h : Nat, FINAL_POSITIVE_HEIGHT ≤ h →
      scheduledSupplyAfter h = MAX_SUPPLY_CAP - 1 := by
    intro h hLo
    have hAt : scheduledSupplyAfter FINAL_POSITIVE_HEIGHT = MAX_SUPPLY_CAP - 1 := by decide
    have hGe := supply_monotone _ _ hLo
    have hLt := supply_strict_cap h
    omega
  exact ⟨by decide, hFlat, fun h hLt =>
    subsidy_zero_of_supply_eq hLt fun k hk _ => hFlat k hk⟩

/-- `IntermediateWidthStmt`. -/
theorem intermediate_width : IntermediateWidthStmt := by
  intro h hLe
  simp only [MAX_SUPPLY_CAP, FRONTIER_PERIOD_BLOCKS, U64_MAX] at *
  omega

/-! ## Refutations (L-261216-qzii)

Each shows that a nearby, plausible claim is false, so the locked statement it
sits beside rules something out. -/

/-- The schedule moved one block earlier would pay a subsidy at genesis. -/
theorem shifted_schedule_pays_genesis : scheduledSupplyAfter (0 + 1) ≠ 0 := by decide

/-- The cap less one atom is reached, so the strict cap cannot be tightened. -/
theorem strict_cap_is_tight : ¬ ∀ h : Nat, scheduledSupplyAfter h < MAX_SUPPLY_CAP - 1 :=
  fun hAll => absurd (hAll FINAL_POSITIVE_HEIGHT) (by decide)

/-- Supply can stand still: the schedule is not strictly increasing. -/
theorem supply_not_strictly_monotone :
    ¬ ∀ h₁ h₂ : Nat, h₁ < h₂ → scheduledSupplyAfter h₁ < scheduledSupplyAfter h₂ :=
  fun hAll => absurd (hAll 74311696404 74311696405 (by decide)) (by decide)

/-- A sum that skips block 1 misses the schedule. -/
theorem telescoping_needs_first_block :
    ¬ ∀ h : Nat, cumulativeBlockSupply h = scheduledSupplyAfter h - subsidyAtHeight 1 :=
  fun hAll => absurd (hAll 1) (by decide)

/-- The first one-atom bump: the subsidy is not non-increasing. -/
theorem subsidy_not_antitone :
    ¬ ∀ h₁ h₂ : Nat, 1 ≤ h₁ → h₁ ≤ h₂ → subsidyAtHeight h₂ ≤ subsidyAtHeight h₁ :=
  fun hAll => absurd (hAll 19736006 19736007 (by decide) (by decide)) (by decide)

/-- `1 ≤ h₁` is needed: genesis pays nothing and block 1 does. -/
theorem almost_antitone_needs_positive_height :
    ¬ ∀ h₁ h₂ : Nat, h₁ ≤ h₂ → subsidyAtHeight h₂ ≤ subsidyAtHeight h₁ + 1 :=
  fun hAll => absurd (hAll 0 1 (by decide)) (by decide)

/-- The exact milestones stop at `n = 14`. -/
theorem dyadic_fails_at_fifteen :
    scheduledSupplyAfter (FRONTIER_PERIOD_BLOCKS * (2 ^ 15 - 1)) ≠
      MAX_SUPPLY_CAP - MAX_SUPPLY_CAP / 2 ^ 15 := by decide

/-- Zero subsidies do not start the plateau: the first zero after genesis is followed
by a positive subsidy. -/
theorem zero_subsidy_is_not_final :
    subsidyAtHeight 74311696405 = 0 ∧ subsidyAtHeight 74311696406 = 1 := by decide

/-- The `u64` plateau starts at `H` and no earlier. -/
theorem u64_plateau_starts_at_final_height :
    scheduledSupplyAfter (FINAL_POSITIVE_U64_HEIGHT - 1) ≠ MAX_SUPPLY_CAP - 300 := by decide

/-- The `u64` plateau is not the final one: one more atom is paid past `u64`. -/
theorem u64_plateau_needs_bound :
    ¬ ∀ h : Nat, FINAL_POSITIVE_U64_HEIGHT < h → subsidyAtHeight h = 0 :=
  fun hAll => absurd (hAll FINAL_POSITIVE_HEIGHT (by decide)) (by decide)

/-- The final plateau starts at `(C − 1) · K` and no earlier. -/
theorem final_plateau_starts_at_final_height :
    scheduledSupplyAfter (FINAL_POSITIVE_HEIGHT - 1) ≠ MAX_SUPPLY_CAP - 1 := by decide

/-- `⌊(C · h + 128) / (h + K)⌋` agrees with all 21 anchors of wave 2 §5, in supply and in
subsidy, but pays one atom a block early at `h = 6,253` (#142). The quotient check rejects it. -/
theorem quotient_check_rejects_offset_schedule :
    ¬ ∀ h : Nat, MAX_SUPPLY_CAP * h <
        ((MAX_SUPPLY_CAP * h + 128) / (h + FRONTIER_PERIOD_BLOCKS) + 1) *
          (h + FRONTIER_PERIOD_BLOCKS) ∧
      (MAX_SUPPLY_CAP * h + 128) / (h + FRONTIER_PERIOD_BLOCKS) *
        (h + FRONTIER_PERIOD_BLOCKS) ≤ MAX_SUPPLY_CAP * h :=
  fun hAll => absurd (hAll 6253) (by decide)

/-- `u64` is too narrow for either intermediate at the largest height. -/
theorem u64_intermediates_overflow :
    U64_MAX < MAX_SUPPLY_CAP * U64_MAX ∧ U64_MAX < U64_MAX + FRONTIER_PERIOD_BLOCKS := by decide

end MonetaryInvariants

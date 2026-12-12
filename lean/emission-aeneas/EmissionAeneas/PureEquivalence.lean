import EmissionAeneas.PureModel

/-!
# Pure models = spec, and the spec's three locked statements

Each pure model from `EmissionAeneas.PureModel` is proved equal to its
counterpart in `MonetaryInvariants.EmissionSpec` for every input. The
spec's three locked statements (zero subsidy after epoch 33, epoch supply
cap, block supply cap) are then proved for the spec definitions; the cap
proofs use the geometric bound `2 * epochSubsidy (e + 1) ≤ epochSubsidy e`,
which gives `cumulativeEpochSupply n ≤ 2 * halvingInterval * initialSubsidy
= maxSupplyCap` exactly.
-/

namespace EmissionAeneas

open MonetaryInvariants

/-- The Rust guard `epoch >= 33` and the spec's division agree: for
`epoch ≥ 33`, `2 ^ epoch > initialSubsidy`, so the spec's division is `0`. -/
theorem epochSubsidyRust_eq (e : Nat) : epochSubsidyRust e = epochSubsidy e := by
  unfold epochSubsidyRust epochSubsidy terminalHalvingEpoch initialSubsidy
  by_cases h : e >= 33
  · rw [ite_eq_left h]
    exact (Nat.div_eq_of_lt (by
      calc 5000000000 < 2 ^ 33 := by decide
        _ ≤ 2 ^ e := by
          obtain ⟨k, rfl⟩ : ∃ k, e = 33 + k := ⟨e - 33, by omega⟩
          rw [Nat.pow_add]
          have hpos : 1 ≤ 2 ^ k := by
            induction k with
            | zero => decide
            | succ k ih => rw [Nat.pow_succ]; omega
          calc (2 : Nat) ^ 33 = 2 ^ 33 * 1 := (Nat.mul_one _).symm
            _ ≤ 2 ^ 33 * 2 ^ k :=
              Nat.mul_le_mul (Nat.le_refl _) hpos)).symm
  · rw [ite_eq_right h]

theorem blockSubsidyRust_eq (h : Nat) : blockSubsidyRust h = blockSubsidy h := by
  unfold blockSubsidyRust blockSubsidy
  rw [epochSubsidyRust_eq]

/-- The capped Rust loop equals the spec's uncapped recursion: terms past
epoch 33 vanish, so capping the sum at 33 changes nothing. -/
theorem cumulativeEpochSupplyRust_eq (n : Nat) :
    cumulativeEpochSupplyRust n = cumulativeEpochSupply n := by
  have hFold : ∀ k : Nat,
      (List.range k).foldl (fun total e => total + halvingInterval * epochSubsidyRust e) 0
        = cumulativeEpochSupply k := by
    intro k
    induction k with
    | zero => rfl
    | succ k ih =>
      rw [List.range_succ, List.foldl_append]
      simp only [List.foldl_cons, List.foldl_nil]
      rw [ih, epochSubsidyRust_eq]
      rfl
  unfold cumulativeEpochSupplyRust
  by_cases hn : n ≤ terminalHalvingEpoch
  · have hmin : Nat.min n terminalHalvingEpoch = n := Nat.min_eq_left hn
    rw [hmin, hFold]
  · have hcap : Nat.min n terminalHalvingEpoch = terminalHalvingEpoch :=
      Nat.min_eq_right (by omega)
    rw [hcap, hFold]
    have hZero : ∀ k, cumulativeEpochSupply (terminalHalvingEpoch + k)
        = cumulativeEpochSupply terminalHalvingEpoch := by
      intro k
      induction k with
      | zero => rfl
      | succ k ih =>
        have h1 : cumulativeEpochSupply (terminalHalvingEpoch + (k + 1))
            = cumulativeEpochSupply (terminalHalvingEpoch + k)
              + halvingInterval * epochSubsidy (terminalHalvingEpoch + k) := rfl
        have h2 : epochSubsidy (terminalHalvingEpoch + k) = 0 := by
          rw [← epochSubsidyRust_eq]
          unfold epochSubsidyRust
          rw [ite_eq_left (by unfold terminalHalvingEpoch; omega)]
        rw [h1, h2, ih]
        simp
    have hn' : n = terminalHalvingEpoch + (n - terminalHalvingEpoch) := by omega
    conv => rhs; rw [hn']
    exact (hZero (n - terminalHalvingEpoch)).symm

/-- The spec's per-block recursion equals the Rust closed form. -/
theorem cumulativeBlockSupply_eq_formula (h : Nat) :
    cumulativeBlockSupply h
      = cumulativeEpochSupply (h / halvingInterval)
        + (h % halvingInterval) * epochSubsidy (h / halvingInterval) := by
  induction h with
  | zero => rfl
  | succ n ih =>
    have hI : halvingInterval = 210000 := rfl
    have hstep : cumulativeBlockSupply (n + 1)
        = cumulativeBlockSupply n + blockSubsidy n := rfl
    rw [hstep, ih]
    unfold blockSubsidy
    by_cases hr : n % halvingInterval + 1 < halvingInterval
    · have hdiv : (n + 1) / halvingInterval = n / halvingInterval := by
        rw [hI] at hr ⊢; omega
      have hmod : (n + 1) % halvingInterval = n % halvingInterval + 1 := by
        rw [hI] at hr ⊢; omega
      rw [hdiv, hmod, Nat.add_mul, Nat.one_mul]
      omega
    · have hmodn : n % halvingInterval + 1 = halvingInterval := by
        have hlt : n % halvingInterval < halvingInterval := by
          rw [hI]; exact Nat.mod_lt n (by decide)
        omega
      have hdiv : (n + 1) / halvingInterval = n / halvingInterval + 1 := by
        rw [hI] at hmodn ⊢; omega
      have hmod : (n + 1) % halvingInterval = 0 := by
        rw [hI] at hmodn ⊢; omega
      rw [hdiv, hmod]
      have hEpochSucc : cumulativeEpochSupply (n / halvingInterval + 1)
          = cumulativeEpochSupply (n / halvingInterval)
            + halvingInterval * epochSubsidy (n / halvingInterval) := rfl
      rw [hEpochSucc]
      have hE : halvingInterval * epochSubsidy (n / halvingInterval)
          = n % halvingInterval * epochSubsidy (n / halvingInterval)
            + epochSubsidy (n / halvingInterval) := by
        calc halvingInterval * epochSubsidy (n / halvingInterval)
            = (n % halvingInterval + 1) * epochSubsidy (n / halvingInterval) := by
              rw [hmodn]
          _ = n % halvingInterval * epochSubsidy (n / halvingInterval)
              + epochSubsidy (n / halvingInterval) := by
              rw [Nat.add_mul, Nat.one_mul]
      simp only [Nat.zero_mul, Nat.add_zero]
      omega

theorem cumulativeBlockSupplyRust_eq (h : Nat) :
    cumulativeBlockSupplyRust h = cumulativeBlockSupply h := by
  unfold cumulativeBlockSupplyRust
  rw [cumulativeEpochSupplyRust_eq, epochSubsidyRust_eq,
    cumulativeBlockSupply_eq_formula]

/-- Every epoch subsidy is at most the initial subsidy. -/
theorem epochSubsidy_le (e : Nat) : epochSubsidy e ≤ initialSubsidy := by
  unfold epochSubsidy
  exact Nat.div_le_self _ _

theorem epochSubsidyRust_le (e : Nat) : epochSubsidyRust e ≤ initialSubsidy := by
  rw [epochSubsidyRust_eq]
  exact epochSubsidy_le e

/-- Spec Statement 1: after 33 halvings the subsidy is strictly zero. -/
theorem epochSubsidy_zero_after_33 (e : Nat) (he : 33 ≤ e) :
    epochSubsidy e = 0 := by
  rw [← epochSubsidyRust_eq]
  unfold epochSubsidyRust terminalHalvingEpoch
  rw [ite_eq_left he]

/-- The halving step at least halves the subsidy:
`epochSubsidy (e + 1) = epochSubsidy e / 2`. -/
theorem epochSubsidy_succ (e : Nat) :
    epochSubsidy (e + 1) = epochSubsidy e / 2 := by
  unfold epochSubsidy
  rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul]

/-- Geometric invariant: the partial sum plus twice the next epoch's
contribution never exceeds twice the first epoch's contribution. -/
theorem cumulativeEpochSupply_add_two_mul_le (n : Nat) :
    cumulativeEpochSupply n + 2 * (halvingInterval * epochSubsidy n)
      ≤ 2 * (halvingInterval * initialSubsidy) := by
  induction n with
  | zero =>
    simp only [cumulativeEpochSupply]
    have h0 : epochSubsidy 0 = initialSubsidy := by
      unfold epochSubsidy
      simp
    rw [h0]
    omega
  | succ n ih =>
    have hstep : cumulativeEpochSupply (n + 1)
        = cumulativeEpochSupply n + halvingInterval * epochSubsidy n := rfl
    have hhalf : 2 * epochSubsidy (n + 1) ≤ epochSubsidy n := by
      rw [epochSubsidy_succ]
      omega
    have hterm : 2 * (halvingInterval * epochSubsidy (n + 1))
        ≤ halvingInterval * epochSubsidy n := by
      have h := Nat.mul_le_mul (Nat.le_refl halvingInterval) hhalf
      calc 2 * (halvingInterval * epochSubsidy (n + 1))
          = halvingInterval * (2 * epochSubsidy (n + 1)) := by
            rw [← Nat.mul_assoc, Nat.mul_comm 2 halvingInterval, Nat.mul_assoc]
        _ ≤ halvingInterval * epochSubsidy n := h
    rw [hstep]
    omega

/-- Spec Statement 2: epoch supply never exceeds the cap.
`2 * halvingInterval * initialSubsidy = 210000 * 2 * 5000000000
= 2100000000000000 = maxSupplyCap`. -/
theorem cumulativeEpochSupply_le_cap (n : Nat) :
    cumulativeEpochSupply n ≤ maxSupplyCap := by
  have h := cumulativeEpochSupply_add_two_mul_le n
  have hcap : 2 * (halvingInterval * initialSubsidy) = maxSupplyCap := by
    unfold halvingInterval initialSubsidy maxSupplyCap
    decide
  omega

/-- Spec Statement 3: block supply never exceeds the cap. -/
theorem cumulativeBlockSupply_le_cap (h : Nat) :
    cumulativeBlockSupply h ≤ maxSupplyCap := by
  rw [cumulativeBlockSupply_eq_formula]
  have hinv := cumulativeEpochSupply_add_two_mul_le (h / halvingInterval)
  have hrem : (h % halvingInterval) * epochSubsidy (h / halvingInterval)
      ≤ halvingInterval * epochSubsidy (h / halvingInterval) := by
    apply Nat.mul_le_mul _ (Nat.le_refl _)
    have hlt : h % halvingInterval < halvingInterval := by
      unfold halvingInterval; exact Nat.mod_lt h (by decide)
    omega
  have hcap : 2 * (halvingInterval * initialSubsidy) = maxSupplyCap := by
    unfold halvingInterval initialSubsidy maxSupplyCap
    decide
  omega

/-- The numeric envelope behind overflow-freedom: 34 maximal epoch terms
still fit in `u64`. -/
theorem envelope_lt : 34 * (halvingInterval * initialSubsidy) < 2 ^ 64 := by
  unfold halvingInterval initialSubsidy
  decide

/-- No `u64` overflow is possible in the Rust cumulative supply: the total
is bounded by 34 maximal epoch terms. -/
theorem cumulativeBlockSupplyRust_lt_u64 (h : Nat) :
    cumulativeBlockSupplyRust h < 2 ^ 64 := by
  rw [cumulativeBlockSupplyRust_eq, cumulativeBlockSupply_eq_formula]
  have hCumBound : ∀ n, cumulativeEpochSupply n
      ≤ n * (halvingInterval * initialSubsidy) := by
    intro n
    induction n with
    | zero => exact Nat.le_refl _
    | succ n ih =>
      have hstep : cumulativeEpochSupply (n + 1)
          = cumulativeEpochSupply n + halvingInterval * epochSubsidy n := rfl
      rw [hstep]
      have hterm : halvingInterval * epochSubsidy n
          ≤ halvingInterval * initialSubsidy :=
        Nat.mul_le_mul (Nat.le_refl _) (epochSubsidy_le n)
      have hsucc : (n + 1) * (halvingInterval * initialSubsidy)
          = n * (halvingInterval * initialSubsidy)
            + halvingInterval * initialSubsidy := by
        rw [Nat.add_mul, Nat.one_mul]
      omega
  have h33 : cumulativeEpochSupply 33 ≤ 33 * (halvingInterval * initialSubsidy) :=
    hCumBound 33
  have hrem : (h % halvingInterval) * epochSubsidy (h / halvingInterval)
      ≤ halvingInterval * initialSubsidy := by
    apply Nat.mul_le_mul
    · have hlt : h % halvingInterval < halvingInterval := by
        unfold halvingInterval; exact Nat.mod_lt h (by decide)
      omega
    · exact epochSubsidy_le _
  have htail : ∀ k, cumulativeEpochSupply (33 + k) = cumulativeEpochSupply 33 := by
    intro k
    induction k with
    | zero => rfl
    | succ k ih =>
      have h1 : cumulativeEpochSupply (33 + (k + 1))
          = cumulativeEpochSupply (33 + k)
            + halvingInterval * epochSubsidy (33 + k) := rfl
      have h2 : epochSubsidy (33 + k) = 0 := epochSubsidy_zero_after_33 _ (by omega)
      rw [h1, h2, ih]
      simp
  have hEpochTotal : cumulativeEpochSupply (h / halvingInterval)
      ≤ 33 * (halvingInterval * initialSubsidy) := by
    by_cases hq33 : h / halvingInterval ≤ 33
    · have hmono : ∀ a b, a ≤ b → cumulativeEpochSupply a ≤ cumulativeEpochSupply b := by
        intro a b hab
        obtain ⟨k, rfl⟩ : ∃ k, b = a + k := ⟨b - a, by omega⟩
        induction k with
        | zero => simp
        | succ k ih =>
          have h1 : cumulativeEpochSupply (a + (k + 1))
              = cumulativeEpochSupply (a + k)
                + halvingInterval * epochSubsidy (a + k) := rfl
          rw [h1]
          omega
      exact Nat.le_trans (hmono _ 33 hq33) h33
    · have hsplit : h / halvingInterval = 33 + (h / halvingInterval - 33) := by omega
      rw [hsplit, htail]
      exact h33
  have hfinal : cumulativeEpochSupply (h / halvingInterval)
      + (h % halvingInterval) * epochSubsidy (h / halvingInterval)
      ≤ 34 * (halvingInterval * initialSubsidy) := by omega
  have hnum := envelope_lt
  omega

end EmissionAeneas

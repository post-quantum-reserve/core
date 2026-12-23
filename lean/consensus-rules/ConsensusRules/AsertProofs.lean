/-
AsertProofs.lean

Proofs of the statements locked in `AsertSpec.lean`, plus non-vacuity
witnesses and refutations of strengthened candidates (`L-261216-qzii`).

Proof outline:

* ASERT: the unclamped value `asertRaw` is monotone in drift, proved one
  second at a time. Inside a half-life window this is monotonicity of the
  polynomial; across a window boundary it uses `asertPoly 65535 ≤ 2 × 2¹⁶`, so
  the value before the boundary is at most twice the anchor shifted by `q`,
  which is the anchor shifted by `q + 1`. `asertPoly 0 = 2¹⁶` exactly gives the
  fixed point and the exact half-life doubling.
* Compact encoding: `byteLen` is characterised by
  `256^(s−1) ≤ t < 256^s`. `compress t` is then split on `s ≤ 3` versus
  `s ≥ 4` and on the sign-bit branch, and each case computes the expansion and
  shows the re-compression lands on the same encoding. `t ≤ 2²⁵²` bounds the
  exponent by 32.
* Timestamps: `mtp11` at height `i + 6` reads one of the six previous
  timestamps, which is how seven equal timestamps are excluded.
-/

import ConsensusRules.AsertSpec

namespace ConsensusRules

/-! ## Small helpers -/

theorem ite_true_of {α : Type} {c : Prop} [Decidable c] (h : c) (a b : α) :
    (if c then a else b) = a := by
  split
  · rfl
  · contradiction

theorem ite_false_of {α : Type} {c : Prop} [Decidable c] (h : ¬c) (a b : α) :
    (if c then a else b) = b := by
  split
  · contradiction
  · rfl

/-! ## Clamp -/

theorem clamp_ge (x : Nat) : MIN_TARGET ≤ clampTarget x := Nat.le_max_left _ _

theorem clamp_le (x : Nat) : clampTarget x ≤ MAX_TARGET := by
  unfold clampTarget MIN_TARGET
  exact Nat.max_le.mpr ⟨Nat.one_le_two_pow, Nat.min_le_left _ _⟩

theorem clamp_of_range {x : Nat} (h1 : MIN_TARGET ≤ x) (h2 : x ≤ MAX_TARGET) :
    clampTarget x = x := by
  unfold clampTarget
  rw [Nat.min_eq_right h2, Nat.max_eq_right h1]

theorem clamp_mono {x y : Nat} (h : x ≤ y) : clampTarget x ≤ clampTarget y := by
  unfold clampTarget
  generalize MAX_TARGET = M
  generalize MIN_TARGET = m
  omega

theorem asert_range : AsertRangeStmt := fun _ _ _ => ⟨clamp_ge _, clamp_le _⟩

/-! ## ASERT as a function of drift -/

/-- The unclamped ASERT value as a function of `drift`. -/
def asertRaw (anchor : Nat) (d : Int) : Nat :=
  shiftBy (anchor * asertPoly ((Int.emod d (ASERT_HALF_LIFE_SECS : Int)).toNat * ASERT_RADIX /
      ASERT_HALF_LIFE_SECS) / ASERT_RADIX) (Int.ediv d (ASERT_HALF_LIFE_SECS : Int))

theorem asert_eq_raw (anchor hd : Nat) (td : Int) :
    asertNextTarget anchor hd td =
      clampTarget (asertRaw anchor (td - (hd : Int) * (TARGET_SPACING_SECS : Int))) := rfl

theorem asertPoly_zero : asertPoly 0 = ASERT_RADIX := by decide

theorem asertPoly_mono {a b : Nat} (h : a ≤ b) : asertPoly a ≤ asertPoly b := by
  unfold asertPoly
  apply Nat.add_le_add_left
  apply Nat.div_le_div_right
  have h2 : a ^ 2 ≤ b ^ 2 := Nat.pow_le_pow_left h 2
  have h3 : a ^ 3 ≤ b ^ 3 := Nat.pow_le_pow_left h 3
  have := Nat.mul_le_mul_left 195766423245049 h
  have := Nat.mul_le_mul_left 971821376 h2
  have := Nat.mul_le_mul_left 5127 h3
  omega

theorem shiftBy_eq (x : Nat) (q : Int) :
    shiftBy x q = if 0 ≤ q then x * 2 ^ q.toNat else x / 2 ^ (-q).toNat := by
  unfold shiftBy
  rw [Nat.shiftLeft_eq, Nat.shiftRight_eq_div_pow]

theorem shiftBy_mono {x y : Nat} (q : Int) (h : x ≤ y) : shiftBy x q ≤ shiftBy y q := by
  rw [shiftBy_eq, shiftBy_eq]
  split
  · exact Nat.mul_le_mul_right _ h
  · exact Nat.div_le_div_right h

/-- Crossing a half-life boundary: a value at most `2a` shifted by `q` is at most
`a` shifted by `q + 1`. -/
theorem shiftBy_double {x a : Nat} (q : Int) (h : x ≤ 2 * a) :
    shiftBy x q ≤ shiftBy a (q + 1) := by
  rw [shiftBy_eq, shiftBy_eq]
  by_cases hq : 0 ≤ q
  · rw [ite_true_of hq, ite_true_of (by omega)]
    have : (q + 1).toNat = q.toNat + 1 := by omega
    rw [this, Nat.pow_succ]
    calc x * 2 ^ q.toNat ≤ 2 * a * 2 ^ q.toNat := Nat.mul_le_mul_right _ h
      _ = a * (2 ^ q.toNat * 2) := by rw [Nat.mul_comm 2 a, Nat.mul_assoc, Nat.mul_comm 2]
  · rw [ite_false_of hq]
    by_cases hq1 : q = -1
    · subst hq1
      rw [ite_true_of (by decide : (0 : Int) ≤ -1 + 1)]
      show x / 2 ^ 1 ≤ a * 2 ^ 0
      omega
    · rw [ite_false_of (by omega)]
      have hm : (-q).toNat = (-(q + 1)).toNat + 1 := by omega
      rw [hm, Nat.pow_succ, ← Nat.div_div_eq_div_mul, Nat.div_div_eq_div_mul,
        Nat.mul_comm, ← Nat.div_div_eq_div_mul]
      apply Nat.div_le_div_right
      omega

/-- Division facts for the drift. -/
theorem drift_split (d : Int) :
    let H : Int := (ASERT_HALF_LIFE_SECS : Int)
    Int.emod d H + H * Int.ediv d H = d ∧ 0 ≤ Int.emod d H ∧ Int.emod d H < H := by
  intro H
  have hH : 0 < H := by decide
  exact (Int.ediv_emod_unique hH).mp ⟨rfl, rfl⟩

theorem asertRaw_step (anchor : Nat) (d : Int) : asertRaw anchor d ≤ asertRaw anchor (d + 1) := by
  obtain ⟨hsum, hlo, hhi⟩ := drift_split d
  have hH : (0 : Int) < (ASERT_HALF_LIFE_SECS : Int) := by decide
  unfold asertRaw
  generalize hq : Int.ediv d (ASERT_HALF_LIFE_SECS : Int) = q at hsum
  generalize hr : Int.emod d (ASERT_HALF_LIFE_SECS : Int) = r at hsum hlo hhi
  by_cases hlast : r + 1 < (ASERT_HALF_LIFE_SECS : Int)
  · -- same half-life window
    have hu := (Int.ediv_emod_unique (a := d + 1) (r := r + 1) (q := q) hH).mpr
      ⟨by omega, by omega, hlast⟩
    change Int.ediv (d + 1) _ = q ∧ Int.emod (d + 1) _ = r + 1 at hu
    rw [hu.1, hu.2]
    apply shiftBy_mono
    apply Nat.div_le_div_right
    apply Nat.mul_le_mul_left
    apply asertPoly_mono
    apply Nat.div_le_div_right
    apply Nat.mul_le_mul_right
    omega
  · -- crossing into the next window
    have hrH : r = (ASERT_HALF_LIFE_SECS : Int) - 1 := by omega
    have hmul : (ASERT_HALF_LIFE_SECS : Int) * (q + 1) =
        (ASERT_HALF_LIFE_SECS : Int) * q + (ASERT_HALF_LIFE_SECS : Int) := by
      rw [Int.mul_add, Int.mul_one]
    have hu := (Int.ediv_emod_unique (a := d + 1) (r := 0) (q := q + 1) hH).mpr
      ⟨by omega, by omega, hH⟩
    change Int.ediv (d + 1) _ = q + 1 ∧ Int.emod (d + 1) _ = 0 at hu
    rw [hu.1, hu.2, hrH]
    have hpoly : asertPoly (((ASERT_HALF_LIFE_SECS : Int) - 1).toNat * ASERT_RADIX /
        ASERT_HALF_LIFE_SECS) ≤ 2 * ASERT_RADIX := by decide
    have hz : asertPoly ((0 : Int).toNat * ASERT_RADIX / ASERT_HALF_LIFE_SECS) = ASERT_RADIX := by
      decide
    rw [hz, Nat.mul_div_cancel _ (by decide : 0 < ASERT_RADIX)]
    apply shiftBy_double
    calc anchor * asertPoly _ / ASERT_RADIX ≤ anchor * (2 * ASERT_RADIX) / ASERT_RADIX :=
          Nat.div_le_div_right (Nat.mul_le_mul_left _ hpoly)
      _ = 2 * anchor := by
          rw [← Nat.mul_assoc, Nat.mul_comm anchor 2,
            Nat.mul_div_cancel _ (by decide : 0 < ASERT_RADIX)]

theorem asertRaw_mono (anchor : Nat) {d₁ d₂ : Int} (h : d₁ ≤ d₂) :
    asertRaw anchor d₁ ≤ asertRaw anchor d₂ := by
  obtain ⟨n, hn⟩ := Int.eq_ofNat_of_zero_le (Int.sub_nonneg_of_le h)
  have : d₂ = d₁ + n := by omega
  subst this
  clear h hn
  induction n with
  | zero => simp
  | succ k ih =>
    exact Nat.le_trans ih (by
      have := asertRaw_step anchor (d₁ + k)
      rwa [show d₁ + ((k + 1 : Nat) : Int) = d₁ + k + 1 by omega])

theorem asert_time_monotone : AsertTimeMonotoneStmt := by
  intro anchor hd t₁ t₂ h
  rw [asert_eq_raw, asert_eq_raw]
  exact clamp_mono (asertRaw_mono anchor (by omega))

theorem asert_height_antitone : AsertHeightAntitoneStmt := by
  intro anchor h₁ h₂ td h
  rw [asert_eq_raw, asert_eq_raw]
  apply clamp_mono
  apply asertRaw_mono
  have : (h₁ : Int) ≤ h₂ := by omega
  have : (h₁ : Int) * (TARGET_SPACING_SECS : Int) ≤ (h₂ : Int) * (TARGET_SPACING_SECS : Int) :=
    Int.mul_le_mul_of_nonneg_right this (by decide)
  omega

/-- Exact half-life multiples: `asertRaw` at drift `j × H`. -/
theorem asertRaw_halflife (anchor : Nat) (q : Int) :
    asertRaw anchor ((ASERT_HALF_LIFE_SECS : Int) * q) = shiftBy anchor q := by
  have hH : (0 : Int) < (ASERT_HALF_LIFE_SECS : Int) := by decide
  have hu := (Int.ediv_emod_unique (a := (ASERT_HALF_LIFE_SECS : Int) * q) (r := 0) (q := q) hH).mpr
    ⟨by omega, by omega, hH⟩
  unfold asertRaw
  change Int.ediv _ _ = q ∧ Int.emod _ _ = 0 at hu
  rw [hu.1, hu.2]
  have hz : asertPoly ((0 : Int).toNat * ASERT_RADIX / ASERT_HALF_LIFE_SECS) = ASERT_RADIX := by
    decide
  rw [hz, Nat.mul_div_cancel _ (by decide : 0 < ASERT_RADIX)]

theorem asert_half_life : AsertHalfLifeStmt := by
  intro anchor hd j
  constructor
  · rw [asert_eq_raw]
    have : (hd : Int) * (TARGET_SPACING_SECS : Int) + (j : Int) * (ASERT_HALF_LIFE_SECS : Int) -
        (hd : Int) * (TARGET_SPACING_SECS : Int) = (ASERT_HALF_LIFE_SECS : Int) * (j : Int) := by
      rw [Int.mul_comm (ASERT_HALF_LIFE_SECS : Int) (j : Int)]; omega
    rw [this, asertRaw_halflife]
    rw [shiftBy_eq]
    rw [ite_true_of (by omega)]
    rfl
  · rw [asert_eq_raw]
    have : (hd : Int) * (TARGET_SPACING_SECS : Int) - (j : Int) * (ASERT_HALF_LIFE_SECS : Int) -
        (hd : Int) * (TARGET_SPACING_SECS : Int) = (ASERT_HALF_LIFE_SECS : Int) * (-(j : Int)) := by
      rw [Int.mul_neg, Int.mul_comm (ASERT_HALF_LIFE_SECS : Int) (j : Int)]; omega
    rw [this, asertRaw_halflife]
    rw [shiftBy_eq]
    by_cases hj : j = 0
    · subst hj
      simp
    · rw [ite_false_of (by omega)]
      simp

theorem asert_schedule_fixed_point : AsertScheduleFixedPointStmt := by
  intro anchor hd h1 h2
  have := (asert_half_life anchor hd 0).1
  simp only [Int.natCast_zero, Int.zero_mul, Int.add_zero, Nat.pow_zero, Nat.mul_one] at this
  rw [this, clamp_of_range h1 h2]

/-! ## Timestamps -/

theorem getD_take_of_lt {l : List Nat} {m n : Nat} (h : m < n) :
    (l.take n).getD m 0 = l.getD m 0 := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_take_of_lt h]

/-- Unpack `timestampsValid` at one index `i ≥ 1`. -/
theorem timestampsValid_at {ts : List Nat} (hv : timestampsValid ts = true) {i : Nat}
    (hi : 1 ≤ i) (hlt : i < ts.length) :
    ts.getD (i - 1) 0 ≤ ts.getD i 0 ∧
      ts.getD (i - min i 11 + min i 11 / 2) 0 < ts.getD i 0 := by
  unfold timestampsValid at hv
  simp only [Bool.and_eq_true, List.all_eq_true, List.mem_range] at hv
  have h := hv.2 i hlt
  simp only [Bool.or_eq_true, beq_iff_eq] at h
  rcases h with h | h
  · omega
  unfold timestampValid parentTimestamp mtp11 at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.length_take] at h
  have hmin : min i ts.length = i := Nat.min_eq_left (Nat.le_of_lt hlt)
  rw [hmin] at h
  obtain ⟨⟨⟨_, h1⟩, h2⟩, _⟩ := h
  rw [getD_take_of_lt (by omega)] at h1 h2
  exact ⟨h1, h2⟩

theorem timestamps_monotone : TimestampsMonotoneStmt := by
  intro ts hv i j hij hj
  obtain ⟨n, rfl⟩ := Nat.exists_eq_add_of_le hij
  induction n with
  | zero => exact Nat.le_refl _
  | succ k ih =>
    have := (timestampsValid_at hv (i := i + (k + 1)) (by omega) hj).1
    rw [show i + (k + 1) - 1 = i + k by omega] at this
    exact Nat.le_trans (ih (by omega) (by omega)) this

theorem template_timestamp_valid : TemplateTimestampValidStmt := by
  intro ts lc hne hle
  unfold timestampValid templateTimestamp at *
  have : ts.isEmpty = false := by
    cases ts with
    | nil => exact absurd rfl hne
    | cons _ _ => rfl
  simp only [this, Bool.not_false, Bool.true_and, Bool.and_eq_true, decide_eq_true_eq]
  refine ⟨⟨?_, ?_⟩, hle⟩ <;> omega

theorem no_seven_equal_timestamps : NoSevenEqualTimestampsStmt := by
  intro ts hv i hlen heq
  have h := (timestampsValid_at hv (i := i + 6) (by omega) (by omega)).2
  have hidx : ∃ j, j < 7 ∧ i + 6 - min (i + 6) 11 + min (i + 6) 11 / 2 = i + j :=
    ⟨i + 6 - min (i + 6) 11 + min (i + 6) 11 / 2 - i, by omega, by omega⟩
  obtain ⟨j, hj, hji⟩ := hidx
  rw [hji, heq j hj, heq 6 (by omega)] at h
  exact Nat.lt_irrefl _ h

theorem timestamps_iff : TimestampsIffStmt := by
  intro ts
  unfold timestampsValid
  simp only [Bool.and_eq_true, List.all_eq_true, List.mem_range, decide_eq_true_eq,
    Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true', List.isEmpty_eq_false_iff]
  constructor
  · rintro ⟨⟨hne, h0⟩, hall⟩
    refine ⟨hne, h0, fun i hi hlt => ?_⟩
    have h := (hall i hlt).resolve_left (by omega)
    unfold timestampValid parentTimestamp mtp11 at h
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.length_take,
      Nat.min_eq_left (Nat.le_of_lt hlt)] at h
    obtain ⟨⟨⟨_, h1⟩, h2⟩, h3⟩ := h
    rw [getD_take_of_lt (by omega)] at h1 h2
    exact ⟨h1, h2, h3⟩
  · rintro ⟨hne, h0, hall⟩
    refine ⟨⟨hne, h0⟩, fun i hlt => ?_⟩
    by_cases hi : i = 0
    · exact Or.inl hi
    obtain ⟨h1, h2, h3⟩ := hall i (by omega) hlt
    refine Or.inr ?_
    unfold timestampValid parentTimestamp mtp11
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.length_take,
      Nat.min_eq_left (Nat.le_of_lt hlt), Bool.not_eq_true', List.isEmpty_eq_false_iff]
    rw [getD_take_of_lt (by omega), getD_take_of_lt (by omega)]
    refine ⟨⟨⟨?_, h1⟩, h2⟩, h3⟩
    intro hnil
    have := congrArg List.length hnil
    simp only [List.length_take, List.length_nil] at this
    omega

theorem template_timestamp_least : TemplateTimestampLeastStmt := by
  intro ts lc
  unfold templateTimestamp
  refine ⟨by omega, fun t hlc ht => ?_⟩
  unfold timestampValid at ht
  simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
  obtain ⟨⟨⟨_, h1⟩, h2⟩, _⟩ := ht
  omega

/-! ## Compact encoding -/

theorem byteLenFuel_zero (f : Nat) : byteLenFuel f 0 = 0 := by
  cases f <;> rfl

theorem byteLenFuel_spec : ∀ f t, 0 < t → t ≤ f →
    1 ≤ byteLenFuel f t ∧ 256 ^ (byteLenFuel f t - 1) ≤ t ∧ t < 256 ^ byteLenFuel f t
  | 0, t, h0, hf => absurd hf (by omega)
  | f + 1, t, h0, hf => by
    have hne : t ≠ 0 := by omega
    simp only [byteLenFuel, hne, ite_false]
    by_cases hz : t / 256 = 0
    · rw [hz, byteLenFuel_zero]
      refine ⟨by omega, by simp; omega, by simp; omega⟩
    · have ih := byteLenFuel_spec f (t / 256) (by omega) (by omega)
      obtain ⟨hb1, hlo, hhi⟩ := ih
      generalize byteLenFuel f (t / 256) = b at hb1 hlo hhi ⊢
      refine ⟨by omega, ?_, ?_⟩
      · rw [Nat.add_sub_cancel]
        have : b = b - 1 + 1 := by omega
        rw [this, Nat.pow_succ]
        rw [Nat.le_div_iff_mul_le (by decide)] at hlo
        exact hlo
      · rw [Nat.pow_succ]
        exact (Nat.div_lt_iff_lt_mul (by decide)).mp hhi

theorem byteLen_spec {t : Nat} (h : 0 < t) :
    1 ≤ byteLen t ∧ 256 ^ (byteLen t - 1) ≤ t ∧ t < 256 ^ byteLen t :=
  byteLenFuel_spec t t h (Nat.le_refl t)

theorem byteLen_unique {t k : Nat} (hk : 1 ≤ k) (hlo : 256 ^ (k - 1) ≤ t) (hhi : t < 256 ^ k) :
    byteLen t = k := by
  obtain ⟨hs, slo, shi⟩ := byteLen_spec (Nat.lt_of_lt_of_le (Nat.pow_pos (by decide)) hlo)
  generalize byteLen t = s at *
  by_cases hlt : s < k
  · have := Nat.pow_le_pow_right (by decide : 0 < 256) (show s ≤ k - 1 by omega)
    omega
  · by_cases hgt : k < s
    · have := Nat.pow_le_pow_right (by decide : 0 < 256) (show k ≤ s - 1 by omega)
      omega
    · omega

theorem compress_eq {t k : Nat} (hk : 1 ≤ k) (hlo : 256 ^ (k - 1) ≤ t) (hhi : t < 256 ^ k) :
    compress t =
      (if (if k ≤ 3 then t * 256 ^ (3 - k) else t / 256 ^ (k - 3)) < 2 ^ 23 then
        (if k ≤ 3 then t * 256 ^ (3 - k) else t / 256 ^ (k - 3)) + k * 2 ^ 24
      else (if k ≤ 3 then t * 256 ^ (3 - k) else t / 256 ^ (k - 3)) / 256 + (k + 1) * 2 ^ 24) := by
  unfold compress
  rw [byteLen_unique hk hlo hhi]

theorem fields_mk {m e : Nat} (hm : m < 2 ^ 24) :
    nbitsExp (m + e * 2 ^ 24) = e ∧ nbitsMant (m + e * 2 ^ 24) = m := by
  unfold nbitsExp nbitsMant
  constructor
  · rw [Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt hm, Nat.zero_add]
  · rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hm]

theorem expand_mk {m e : Nat} (hm : m < 2 ^ 23) :
    expand (m + e * 2 ^ 24) = if e ≤ 3 then m / 256 ^ (3 - e) else m * 256 ^ (e - 3) := by
  obtain ⟨he, hmt⟩ := fields_mk (e := e) (show m < 2 ^ 24 by omega)
  unfold expand
  rw [he, hmt, Nat.mod_eq_of_lt hm]

/-- Bookkeeping: an encoding `m + e × 2²⁴` with the field bounds and a
round trip is canonical. -/
theorem canonical_mk {m e : Nat} (he1 : 1 ≤ e) (he2 : e ≤ 32) (hm1 : 1 ≤ m) (hm2 : m < 2 ^ 23)
    (hrt : compress (expand (m + e * 2 ^ 24)) = m + e * 2 ^ 24)
    (hmax : expand (m + e * 2 ^ 24) ≤ MAX_TARGET) :
    canonicalNBits (m + e * 2 ^ 24) = true := by
  obtain ⟨hE, hM⟩ := fields_mk (e := e) (show m < 2 ^ 24 by omega)
  unfold canonicalNBits
  simp only [hE, hM, hrt, hmax, Bool.and_eq_true, decide_eq_true_eq, and_true]
  omega

theorem pow256_split {a b c : Nat} (h : a = b + c) : 256 ^ a = 256 ^ b * 256 ^ c := by
  rw [h, Nat.pow_add]

theorem compress_main {t : Nat} (h1 : 1 ≤ t) (h2 : t ≤ MAX_TARGET) :
    ∃ m e, compress t = m + e * 2 ^ 24 ∧ 1 ≤ e ∧ e ≤ 32 ∧ 1 ≤ m ∧ m < 2 ^ 23 ∧
      expand (compress t) ≤ t ∧ compress (expand (compress t)) = compress t := by
  obtain ⟨hs1, hlo, hhi⟩ := byteLen_spec (show 0 < t by omega)
  generalize hs : byteLen t = s at hs1 hlo hhi
  have hs32 : s ≤ 32 := by
    by_cases h : s ≤ 32
    · exact h
    · have := Nat.pow_le_pow_right (by decide : 0 < 256) (show 32 ≤ s - 1 by omega)
      have : MAX_TARGET < 256 ^ 32 := by decide
      omega
  have hceq := compress_eq hs1 hlo hhi
  by_cases hsmall : s ≤ 3
  · -- small targets: `c = t × 256^(3-s)`
    rw [ite_true_of hsmall] at hceq
    have hP : 256 ^ (s - 1) * 256 ^ (3 - s) = 2 ^ 16 := by
      rw [← Nat.pow_add, show s - 1 + (3 - s) = 2 by omega]
    have hP' : 256 ^ s * 256 ^ (3 - s) = 2 ^ 24 := by
      rw [← Nat.pow_add, show s + (3 - s) = 3 by omega]
    have hPpos : 0 < 256 ^ (3 - s) := Nat.pow_pos (by decide)
    have hclo : 2 ^ 16 ≤ t * 256 ^ (3 - s) := hP ▸ Nat.mul_le_mul_right _ hlo
    have hchi : t * 256 ^ (3 - s) < 2 ^ 24 := hP' ▸ Nat.mul_lt_mul_of_pos_right hhi hPpos
    by_cases hA : t * 256 ^ (3 - s) < 2 ^ 23
    · rw [ite_true_of hA] at hceq
      have hexp : expand (compress t) = t := by
        rw [hceq, expand_mk hA, ite_true_of hsmall, Nat.mul_div_cancel _ hPpos]
      refine ⟨_, s, hceq, hs1, hs32, by omega, hA, by omega, by rw [hexp]⟩
    · rw [ite_false_of hA] at hceq
      have hm : t * 256 ^ (3 - s) / 256 < 2 ^ 23 := by omega
      by_cases hs3 : s = 3
      · subst hs3
        simp only [Nat.sub_self, Nat.pow_zero, Nat.mul_one] at hceq hclo hchi hA hm
        have hexp : expand (compress t) = t / 256 * 256 := by
          rw [hceq, expand_mk hm, ite_false_of (by decide)]
        refine ⟨_, 4, hceq, by decide, by decide, by omega, hm, ?_, ?_⟩
        · rw [hexp]; exact Nat.div_mul_le_self _ _
        · rw [hexp, compress_eq (k := 3) (by decide) (by simp; omega) (by simp; omega), hceq]
          simp only [ite_true_of (show 3 ≤ 3 by decide), Nat.sub_self, Nat.pow_zero, Nat.mul_one]
          rw [ite_false_of (by omega), Nat.mul_div_cancel _ (by decide)]
      · have hs2 : s ≤ 2 := by omega
        have hexp : expand (compress t) = t := by
          rw [hceq, expand_mk hm, ite_true_of (show s + 1 ≤ 3 by omega), Nat.div_div_eq_div_mul,
            ← Nat.pow_succ', show (3 - (s + 1)).succ = 3 - s by omega, Nat.mul_div_cancel _ hPpos]
        refine ⟨_, s + 1, hceq, by omega, by omega, by omega, hm, by omega, by rw [hexp]⟩
  · -- large targets: `c = t / 256^(s-3)`
    rw [ite_false_of hsmall] at hceq
    have hPpos : 0 < 256 ^ (s - 3) := Nat.pow_pos (by decide)
    have hlo' : 2 ^ 16 * 256 ^ (s - 3) ≤ t := by
      rw [pow256_split (show s - 1 = 2 + (s - 3) by omega)] at hlo; exact hlo
    have hhi' : t < 2 ^ 24 * 256 ^ (s - 3) := by
      rw [pow256_split (show s = 3 + (s - 3) by omega)] at hhi; exact hhi
    have hclo : 2 ^ 16 ≤ t / 256 ^ (s - 3) := (Nat.le_div_iff_mul_le hPpos).mpr hlo'
    have hchi : t / 256 ^ (s - 3) < 2 ^ 24 := (Nat.div_lt_iff_lt_mul hPpos).mpr hhi'
    -- any `v` with `2¹⁶ × P ≤ v < 2²⁴ × P` has byte length `s`
    have hcomp : ∀ v, 2 ^ 16 * 256 ^ (s - 3) ≤ v → v < 2 ^ 24 * 256 ^ (s - 3) →
        compress v = (if v / 256 ^ (s - 3) < 2 ^ 23 then v / 256 ^ (s - 3) + s * 2 ^ 24
          else v / 256 ^ (s - 3) / 256 + (s + 1) * 2 ^ 24) := by
      intro v hv1 hv2
      rw [compress_eq (k := s) hs1
        (by rw [pow256_split (show s - 1 = 2 + (s - 3) by omega)]; exact hv1)
        (by rw [pow256_split (show s = 3 + (s - 3) by omega)]; exact hv2),
        ite_false_of hsmall]
    by_cases hA : t / 256 ^ (s - 3) < 2 ^ 23
    · rw [ite_true_of hA] at hceq
      have hexp : expand (compress t) = t / 256 ^ (s - 3) * 256 ^ (s - 3) := by
        rw [hceq, expand_mk hA, ite_false_of hsmall]
      refine ⟨_, s, hceq, hs1, hs32, by omega, hA, ?_, ?_⟩
      · rw [hexp]; exact Nat.div_mul_le_self _ _
      · rw [hexp, hcomp _ (Nat.mul_le_mul_right _ hclo)
          (Nat.mul_lt_mul_of_pos_right hchi hPpos), Nat.mul_div_cancel _ hPpos,
          ite_true_of hA, hceq]
    · rw [ite_false_of hA] at hceq
      have hs31 : s ≤ 31 := by
        by_cases h : s = 32
        · subst h
          have : t / 256 ^ (32 - 3) ≤ MAX_TARGET / 256 ^ (32 - 3) := Nat.div_le_div_right h2
          have : MAX_TARGET / 256 ^ (32 - 3) < 2 ^ 23 := by decide
          omega
        · omega
      have hm : t / 256 ^ (s - 3) / 256 < 2 ^ 23 := by omega
      generalize hc : t / 256 ^ (s - 3) = c at hceq hclo hchi hA hm
      have hexp : expand (compress t) = c / 256 * 256 * 256 ^ (s - 3) := by
        rw [hceq, expand_mk hm, ite_false_of (show ¬ s + 1 ≤ 3 by omega),
          show s + 1 - 3 = (s - 3) + 1 by omega, Nat.pow_succ', Nat.mul_assoc]
      have hv : c / 256 * 256 * 256 ^ (s - 3) / 256 ^ (s - 3) = c / 256 * 256 :=
        Nat.mul_div_cancel _ hPpos
      have hcle : c / 256 * 256 ≤ c := Nat.div_mul_le_self _ _
      have hcge : 2 ^ 23 ≤ c / 256 * 256 := by omega
      refine ⟨_, s + 1, hceq, by omega, by omega, by omega, hm, ?_, ?_⟩
      · rw [hexp, ← hc]
        calc t / 256 ^ (s - 3) / 256 * 256 * 256 ^ (s - 3)
            ≤ t / 256 ^ (s - 3) * 256 ^ (s - 3) := Nat.mul_le_mul_right _ (hc ▸ hcle)
          _ ≤ t := Nat.div_mul_le_self _ _
      · rw [hexp, hcomp _ (Nat.mul_le_mul_right _ (by omega))
          (Nat.mul_lt_mul_of_pos_right (by omega) hPpos), hv, ite_false_of (by omega),
          Nat.mul_div_cancel _ (by decide), hceq]

theorem compress_canonical_base {t : Nat} (h1 : MIN_TARGET ≤ t) (h2 : t ≤ MAX_TARGET) :
    canonicalNBits (compress t) = true ∧ expand (compress t) ≤ t := by
  obtain ⟨m, e, hc, he1, he2, hm1, hm2, hle, hrt⟩ := compress_main h1 h2
  refine ⟨?_, hle⟩
  rw [hc] at hle hrt ⊢
  exact canonical_mk he1 he2 hm1 hm2 hrt (Nat.le_trans hle h2)

/-! ### Floor optimality

`expand ∘ compress` truncates `t` to a multiple of a granularity `G` (a power of
256). Every `w` in the window `[u, u + G)` around `u = expand (compress t)` is
truncated with the same `G`, so a canonical `v` (which `expand ∘ compress` fixes)
cannot lie strictly between `u` and `t`. -/

/-- `compress` for byte length `s ≥ 4`, written with `P = 256^(s−3)`. -/
theorem compress_large {s w : Nat} (hs : 4 ≤ s) (hv1 : 2 ^ 16 * 256 ^ (s - 3) ≤ w)
    (hv2 : w < 2 ^ 24 * 256 ^ (s - 3)) :
    compress w = (if w / 256 ^ (s - 3) < 2 ^ 23 then w / 256 ^ (s - 3) + s * 2 ^ 24
      else w / 256 ^ (s - 3) / 256 + (s + 1) * 2 ^ 24) := by
  rw [compress_eq (k := s) (by omega)
    (by rw [pow256_split (show s - 1 = 2 + (s - 3) by omega)]; exact hv1)
    (by rw [pow256_split (show s = 3 + (s - 3) by omega)]; exact hv2),
    ite_false_of (show ¬ s ≤ 3 by omega)]

theorem ec_large_A {s w : Nat} (hs : 4 ≤ s) (hv1 : 2 ^ 16 * 256 ^ (s - 3) ≤ w)
    (hA : w / 256 ^ (s - 3) < 2 ^ 23) :
    expand (compress w) = w / 256 ^ (s - 3) * 256 ^ (s - 3) := by
  have hP : 0 < 256 ^ (s - 3) := Nat.pow_pos (by decide)
  have hv2 : w < 2 ^ 24 * 256 ^ (s - 3) := by
    have := (Nat.div_lt_iff_lt_mul hP).mp (show w / 256 ^ (s - 3) < 2 ^ 24 by omega)
    exact this
  rw [compress_large hs hv1 hv2, ite_true_of hA, expand_mk hA, ite_false_of (by omega)]

theorem ec_large_B {s w : Nat} (hs : 4 ≤ s) (hv2 : w < 2 ^ 24 * 256 ^ (s - 3))
    (hB : 2 ^ 23 ≤ w / 256 ^ (s - 3)) :
    expand (compress w) = w / (256 * 256 ^ (s - 3)) * (256 * 256 ^ (s - 3)) := by
  have hP : 0 < 256 ^ (s - 3) := Nat.pow_pos (by decide)
  have hlt : w / 256 ^ (s - 3) < 2 ^ 24 := (Nat.div_lt_iff_lt_mul hP).mpr hv2
  have hv1 : 2 ^ 16 * 256 ^ (s - 3) ≤ w := (Nat.le_div_iff_mul_le hP).mp (by omega)
  have hm : w / 256 ^ (s - 3) / 256 < 2 ^ 23 := by omega
  rw [compress_large hs hv1 hv2, ite_false_of (by omega), expand_mk hm,
    ite_false_of (show ¬ s + 1 ≤ 3 by omega), show s + 1 - 3 = (s - 3) + 1 by omega,
    Nat.pow_succ', Nat.div_div_eq_div_mul, Nat.mul_comm (256 ^ (s - 3)) 256]

theorem ec_s3_B {w : Nat} (h1 : 2 ^ 23 ≤ w) (h2 : w < 2 ^ 24) :
    expand (compress w) = w / 256 * 256 := by
  have hm : w / 256 < 2 ^ 23 := by omega
  rw [compress_eq (k := 3) (by decide) (by simp; omega) (by simp; omega)]
  simp only [ite_true_of (show 3 ≤ 3 by decide), Nat.sub_self, Nat.pow_zero, Nat.mul_one]
  rw [ite_false_of (by omega), expand_mk hm, ite_false_of (by decide)]

/-- `expand ∘ compress` fixes every canonical target. -/
theorem ec_canonical {n : Nat} (h : canonicalNBits n = true) :
    expand (compress (expand n)) = expand n := by
  unfold canonicalNBits at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rw [h.1.2]

theorem compress_floor_opt {t : Nat} (h1 : MIN_TARGET ≤ t) {n : Nat}
    (hn : canonicalNBits n = true) (hv : expand n ≤ t) :
    expand n ≤ expand (compress t) := by
  have hfix := ec_canonical hn
  generalize expand n = v at hfix hv
  obtain ⟨hs1, hlo, hhi⟩ := byteLen_spec (show 0 < t by unfold MIN_TARGET at h1; omega)
  generalize hs : byteLen t = s at hs1 hlo hhi
  have hceq := compress_eq hs1 hlo hhi
  by_cases hsmall : s ≤ 3
  · rw [ite_true_of hsmall] at hceq
    have hP : 256 ^ (s - 1) * 256 ^ (3 - s) = 2 ^ 16 := by
      rw [← Nat.pow_add, show s - 1 + (3 - s) = 2 by omega]
    have hP' : 256 ^ s * 256 ^ (3 - s) = 2 ^ 24 := by
      rw [← Nat.pow_add, show s + (3 - s) = 3 by omega]
    have hPpos : 0 < 256 ^ (3 - s) := Nat.pow_pos (by decide)
    have hclo : 2 ^ 16 ≤ t * 256 ^ (3 - s) := hP ▸ Nat.mul_le_mul_right _ hlo
    have hchi : t * 256 ^ (3 - s) < 2 ^ 24 := hP' ▸ Nat.mul_lt_mul_of_pos_right hhi hPpos
    by_cases hA : t * 256 ^ (3 - s) < 2 ^ 23
    · -- exact: `expand (compress t) = t`
      rw [ite_true_of hA] at hceq
      rw [hceq, expand_mk hA, ite_true_of hsmall, Nat.mul_div_cancel _ hPpos]
      exact hv
    · rw [ite_false_of hA] at hceq
      have hm : t * 256 ^ (3 - s) / 256 < 2 ^ 23 := by omega
      by_cases hs3 : s = 3
      · subst hs3
        simp only [Nat.sub_self, Nat.pow_zero, Nat.mul_one] at hA hchi
        rw [ec_s3_B (by omega) hchi]
        by_cases hgt : t / 256 * 256 < v
        · have hv' := ec_s3_B (w := v) (by omega) (by omega)
          omega
        · omega
      · rw [hceq, expand_mk hm, ite_true_of (show s + 1 ≤ 3 by omega), Nat.div_div_eq_div_mul,
          ← Nat.pow_succ', show (3 - (s + 1)).succ = 3 - s by omega, Nat.mul_div_cancel _ hPpos]
        exact hv
  · have hs4 : 4 ≤ s := by omega
    have hPpos : 0 < 256 ^ (s - 3) := Nat.pow_pos (by decide)
    have hlo' : 2 ^ 16 * 256 ^ (s - 3) ≤ t := by
      rw [pow256_split (show s - 1 = 2 + (s - 3) by omega)] at hlo; exact hlo
    have hhi' : t < 2 ^ 24 * 256 ^ (s - 3) := by
      rw [pow256_split (show s = 3 + (s - 3) by omega)] at hhi; exact hhi
    generalize hPdef : 256 ^ (s - 3) = P at hPpos hlo' hhi'
    by_cases hA : t / P < 2 ^ 23
    · have hu := ec_large_A hs4 (hPdef ▸ hlo') (hPdef ▸ hA)
      rw [hPdef] at hu
      rw [hu]
      by_cases hgt : t / P * P < v
      · -- `v` lies in the window `(c × P, (c + 1) × P)` with `c = t / P`
        have hc : v / P = t / P := Nat.div_eq_of_lt_le (Nat.le_of_lt hgt)
          (Nat.lt_of_le_of_lt hv (Nat.mul_comm P _ ▸ Nat.lt_mul_div_succ t hPpos))
        have hvlo : 2 ^ 16 * P ≤ v := by
          have : 2 ^ 16 ≤ t / P := (Nat.le_div_iff_mul_le hPpos).mpr hlo'
          have := Nat.mul_le_mul_right P this
          omega
        have hv' := ec_large_A hs4 (hPdef ▸ hvlo) (by rw [hPdef, hc]; exact hA)
        rw [hPdef, hc] at hv'
        omega
      · omega
    · have hB : 2 ^ 23 ≤ t / P := by omega
      have hu := ec_large_B hs4 (hPdef ▸ hhi') (hPdef ▸ hB)
      rw [hPdef] at hu
      rw [hu]
      have hG : 0 < 256 * P := Nat.mul_pos (by decide) hPpos
      by_cases hgt : t / (256 * P) * (256 * P) < v
      · have hc : v / (256 * P) = t / (256 * P) := Nat.div_eq_of_lt_le (Nat.le_of_lt hgt)
          (Nat.lt_of_le_of_lt hv (Nat.mul_comm (256 * P) _ ▸ Nat.lt_mul_div_succ t hG))
        -- `v / P` and `t / P` share their quotient by 256, so `v` is in branch B too
        have hcP : v / P / 256 = t / P / 256 := by
          rw [Nat.div_div_eq_div_mul, Nat.div_div_eq_div_mul, Nat.mul_comm P 256]; exact hc
        have hvB : 2 ^ 23 ≤ v / P := by omega
        have hv2 : v < 2 ^ 24 * P := Nat.lt_of_le_of_lt hv hhi'
        have hv' := ec_large_B hs4 (hPdef ▸ hv2) (hPdef ▸ hvB)
        rw [hPdef, hc] at hv'
        omega
      · omega

theorem compress_canonical : CompressCanonicalStmt := by
  intro t h1 h2
  obtain ⟨hc, hle⟩ := compress_canonical_base h1 h2
  exact ⟨hc, hle, fun n hn hv => compress_floor_opt h1 hn hv⟩

theorem compress_monotone : CompressMonotoneStmt := by
  intro t₁ t₂ h1 h12 h2
  obtain ⟨hc, hle⟩ := compress_canonical_base h1 (Nat.le_trans h12 h2)
  exact compress_floor_opt (Nat.le_trans h1 h12) hc (Nat.le_trans hle h12)

theorem canonical_roundtrip {n : Nat} (h : canonicalNBits n = true) : compress (expand n) = n := by
  unfold canonicalNBits at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1.2

theorem canonical_injective : CanonicalInjectiveStmt := by
  intro n₁ n₂ h₁ h₂ he
  rw [← canonical_roundtrip h₁, ← canonical_roundtrip h₂, he]

theorem compress_zero : compress 0 = 0 := by decide

theorem expand_canonical_range : ExpandCanonicalRangeStmt := by
  intro n h
  have hrt := canonical_roundtrip h
  unfold canonicalNBits at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  refine ⟨?_, h.2⟩
  unfold MIN_TARGET
  by_cases h0 : expand n = 0
  · rw [h0, compress_zero] at hrt
    have := h.1.1.1.1.1.2
    rw [← hrt] at this
    exact absurd this (by decide)
  · omega

theorem expected_nbits_canonical : ExpectedNBitsCanonicalStmt := by
  intro g gt pt h
  obtain ⟨h1, h2⟩ := asert_range (expand g) (h - 1) ((pt : Int) - (gt : Int))
  exact (compress_canonical_base h1 h2).1

theorem nbits_valid : NBitsValidStmt := by
  intro g gt pt h n
  exact (Bool.and_eq_true_iff).trans (and_congr decide_eq_true_iff decide_eq_true_iff)


/-! ## Non-vacuity (`L-261216-qzii`)

For each locked statement: its hypotheses are satisfiable on a case that reaches
the interesting branch, and a stronger candidate (a hypothesis dropped, or the
clamp removed) is false. -/

/-- A history of 11 strictly increasing timestamps followed by 6 equal ones. -/
def sixEqualHistory : List Nat := List.range 11 ++ List.replicate 6 11

-- Compact encoding: boundary encodings and the §3.3 rejected examples.
example : canonicalNBits MIN_NBITS = true ∧ expand MIN_NBITS = 1 := by decide +kernel
example : canonicalNBits MAX_NBITS = true ∧ expand MAX_NBITS = MAX_TARGET := by decide +kernel
example : canonicalNBits 0x20100001 = false := by decide +kernel
example : canonicalNBits 0x207fffff = false := by decide +kernel
example : canonicalNBits 0x01012345 = false := by decide +kernel
example : compress 1 = MIN_NBITS ∧ compress MAX_TARGET = MAX_NBITS := by decide +kernel

/-- Truncation is reached: `2²⁴ + 1` compresses to an encoding of `2²⁴`. -/
example : canonicalNBits (compress (2 ^ 24 + 1)) = true ∧
    expand (compress (2 ^ 24 + 1)) = 2 ^ 24 := by decide +kernel

/-- `CompressCanonicalStmt` needs the range: `0` and `2²⁵³` have no canonical
encoding. -/
theorem compress_needs_range_low : canonicalNBits (compress 0) = false := by decide +kernel
theorem compress_needs_range_high : canonicalNBits (compress (2 ^ 253)) = false := by
  decide +kernel

/-- `CompressCanonicalStmt` cannot claim equality. -/
theorem compress_not_exact :
    ¬ ∀ t, MIN_TARGET ≤ t → t ≤ MAX_TARGET → expand (compress t) = t := by
  intro h
  exact absurd (h (2 ^ 24 + 1) (by decide) (by decide)) (by decide +kernel)

/-- Floor optimality is reached with a non-trivial canonical `n`. -/
example : canonicalNBits (compress (2 ^ 24)) = true ∧ expand (compress (2 ^ 24)) ≤ 2 ^ 24 + 1 ∧
    expand (compress (2 ^ 24)) = expand (compress (2 ^ 24 + 1)) := by decide +kernel

/-- Floor optimality needs `expand n ≤ t`. -/
theorem floor_opt_needs_bound :
    ¬ ∀ n, canonicalNBits n = true → expand n ≤ expand (compress 1) := by
  intro h
  exact absurd (h MAX_NBITS (by decide +kernel)) (by decide +kernel)

/-- `CompressMonotoneStmt` needs `t₁ ≤ t₂`. -/
theorem compress_monotone_needs_order :
    ¬ ∀ t₁ t₂, MIN_TARGET ≤ t₁ → t₂ ≤ MAX_TARGET → MIN_TARGET ≤ t₂ →
      expand (compress t₁) ≤ expand (compress t₂) := by
  intro h
  exact absurd (h 2 1 (by decide) (by decide) (by decide)) (by decide +kernel)

/-- The required `n_bits` of the first block after genesis `G-0`
(`n_bits = MAX_NBITS`, timestamp 0) is `MAX_NBITS` again when the parent is
genesis itself. -/
example : nBitsValid MAX_NBITS 0 0 1 MAX_NBITS = true := by decide +kernel

/-- Without the clamp the ASERT value leaves `[1, 2²⁵²]` in both directions. -/
theorem asert_raw_exceeds_max :
    MAX_TARGET < asertRaw MAX_TARGET (ASERT_HALF_LIFE_SECS : Int) := by decide +kernel
theorem asert_raw_below_min : asertRaw 1 (-(ASERT_HALF_LIFE_SECS : Int)) < MIN_TARGET := by
  decide +kernel

/-- `AsertScheduleFixedPointStmt` needs `anchor ≤ MAX_TARGET`. -/
theorem fixed_point_needs_range : asertNextTarget (2 ^ 253) 0 0 ≠ 2 ^ 253 := by decide +kernel

/-- `AsertHalfLifeStmt` reaches its unclamped branch, and the clamp is needed. -/
example : asertNextTarget (2 ^ 200) 5 (600 + 3 * 172800) = 2 ^ 203 := by decide +kernel
example : asertNextTarget (2 ^ 200) 5 (600 - 3 * 172800) = 2 ^ 197 := by decide +kernel
theorem half_life_needs_clamp :
    ¬ ∀ anchor (j : Nat), asertNextTarget anchor 0 ((j : Int) * (ASERT_HALF_LIFE_SECS : Int)) =
      anchor * 2 ^ j := by
  intro h
  exact absurd (h MAX_TARGET 1) (by decide +kernel)

/-- Between half-life multiples the polynomial moves the target strictly. -/
example : asertNextTarget (2 ^ 200) 0 0 < asertNextTarget (2 ^ 200) 0 86400 ∧
    asertNextTarget (2 ^ 200) 0 86400 < asertNextTarget (2 ^ 200) 0 172800 := by decide +kernel

/-- `AsertTimeMonotoneStmt` needs `t₁ ≤ t₂`. -/
theorem time_monotone_needs_order :
    ¬ ∀ (t₁ t₂ : Int), asertNextTarget (2 ^ 200) 0 t₁ ≤ asertNextTarget (2 ^ 200) 0 t₂ := by
  intro h
  exact absurd (h 172800 0) (by decide +kernel)

/-- `AsertHeightAntitoneStmt` needs `h₁ ≤ h₂`. -/
theorem height_antitone_needs_order :
    ¬ ∀ (h₁ h₂ : Nat), asertNextTarget (2 ^ 200) h₂ 0 ≤ asertNextTarget (2 ^ 200) h₁ 0 := by
  intro h
  exact absurd (h 1440 0) (by decide +kernel)

/-- Timestamps: the history with six equal timestamps is valid, so the bound
in `NoSevenEqualTimestampsStmt` is tight, and a "no six equal" variant is false. -/
theorem six_equal_valid : timestampsValid sixEqualHistory = true := by decide +kernel

theorem six_equal_possible :
    ¬ ∀ ts, timestampsValid ts = true → ∀ i, i + 6 ≤ ts.length →
      ¬ ∀ j, j < 6 → ts.getD (i + j) 0 = ts.getD i 0 := by
  intro h
  exact h sixEqualHistory six_equal_valid 11 (by decide) (by decide)

example : timestampsValid (sixEqualHistory ++ [11]) = false := by decide +kernel
example : timestampsValid (sixEqualHistory ++ [12]) = true := by decide +kernel
example : timestampsValid [0, 1, 1] = false := by decide +kernel
example : timestampsValid [0, 1, 2, 2^40] = true := by decide +kernel
example : timestampsValid [0, 1, 2, 2^40 + 1] = false := by decide +kernel

/-- `TimestampsMonotoneStmt` needs validity. -/
theorem monotone_needs_validity : ¬ ∀ ts : List Nat, ts ≠ [] → ts.getD 0 0 ≤ ts.getD 1 0 := by
  intro h
  exact absurd (h [1, 0] (by simp)) (by decide)

/-- `TemplateTimestampValidStmt` needs the ceiling hypothesis. -/
theorem template_needs_ceiling :
    ¬ ∀ ts localClock, ts ≠ [] → timestampValid ts (templateTimestamp ts localClock) = true := by
  intro h
  exact absurd (h [2 ^ 40] 0 (by simp)) (by decide +kernel)

example : templateTimestamp sixEqualHistory 0 = 12 ∧
    timestampValid sixEqualHistory (templateTimestamp sixEqualHistory 0) = true := by
  decide +kernel

-- Genesis: the ceiling is inclusive, and the empty history is not one.
example : timestampsValid [2 ^ 40] = true ∧ timestampsValid [2 ^ 40 + 1] = false ∧
    timestampsValid [] = false := by decide +kernel

/-- `TemplateTimestampLeastStmt` is about timestamps at or after the clock only:
with the clock ahead, an earlier timestamp is valid too. -/
theorem template_least_needs_clock :
    ¬ ∀ ts localClock t, timestampValid ts t = true → templateTimestamp ts localClock ≤ t := by
  intro h
  exact absurd (h [0] 5 1 (by decide +kernel)) (by decide +kernel)

/-! ### A wrong candidate fails each locked statement

G2 (`Axioms.lean`) requires one `¬ XFor broken` per locked `XStmt`. Each `broken`
is a plausible bug: a missing check, a missing clamp or the wrong sign. -/

/-- ASERT without the final clamp. -/
def unclampedNext (anchor heightDelta : Nat) (timeDelta : Int) : Nat :=
  asertRaw anchor (timeDelta - (heightDelta : Int) * (TARGET_SPACING_SECS : Int))

/-- A bare `u32` check in place of `canonicalNBits`. -/
def anyU32 (n : Nat) : Bool := decide (n < 2 ^ 32)

/-- A history check that only refuses the empty list. -/
def anyHistory (ts : List Nat) : Bool := !ts.isEmpty

/-- A `u32` alone does not bound the target: `0x207f_ffff` expands above `2²⁵²`. -/
theorem any_u32_fails_expand_range : ¬ ExpandCanonicalRangeFor anyU32 := by
  intro h
  exact absurd (h 0x207fffff (by decide)).2 (by decide +kernel)

/-- `0x0101_2345` and `0x0101_0000` both expand to `1`. -/
theorem any_u32_fails_injective : ¬ CanonicalInjectiveFor anyU32 := by
  intro h
  exact absurd (h 0x01012345 0x01010000 (by decide) (by decide) (by decide +kernel))
    (by decide)

/-- Always encoding `1` is canonical and never rounds up, but it is not the
greatest canonical target. -/
theorem constant_fails_compress_canonical : ¬ CompressCanonicalFor (fun _ => MIN_NBITS) := by
  intro h
  exact absurd ((h MAX_TARGET (by decide) (by decide)).2.2 MAX_NBITS (by decide +kernel)
    (by decide +kernel)) (by decide +kernel)

/-- Keeping the low three bytes instead of the top three is not monotone. -/
theorem low_bytes_fail_compress_monotone :
    ¬ CompressMonotoneFor (fun t => compress (t % 2 ^ 24)) := by
  intro h
  exact absurd (h 1 (2 ^ 24) (by decide) (by decide) (by decide)) (by decide +kernel)

/-- Without the clamp a long gap needs a target with no canonical encoding. -/
theorem unclamped_fails_expected_nbits :
    ¬ ExpectedNBitsCanonicalFor (fun genesisNBits genesisTs parentTs h =>
      unclampedNext (expand genesisNBits) (h - 1) ((parentTs : Int) - (genesisTs : Int))) := by
  intro h
  exact absurd (h MAX_NBITS 0 172800 1) (by decide +kernel)

/-- Checking only the encoding lets a miner choose any difficulty. -/
theorem any_canonical_fails_nbits_valid :
    ¬ NBitsValidFor (fun _ _ _ h n => decide (1 ≤ h) && canonicalNBits n) := by
  intro h
  exact absurd ((h MAX_NBITS 0 0 1 MIN_NBITS).1 (by decide +kernel)).2 (by decide +kernel)

theorem unclamped_fails_range : ¬ AsertRangeFor unclampedNext := by
  intro h
  exact absurd (h MAX_TARGET 0 172800).2 (by decide +kernel)

/-- Ignoring the height delta moves the target on schedule. -/
theorem no_height_fails_fixed_point :
    ¬ AsertScheduleFixedPointFor (fun anchor _ td => asertNextTarget anchor 0 td) := by
  intro h
  exact absurd (h (2 ^ 200) 1440 (by decide) (by decide)) (by decide +kernel)

theorem unclamped_fails_half_life : ¬ AsertHalfLifeFor unclampedNext := by
  intro h
  exact absurd (h MAX_TARGET 0 1).1 (by decide +kernel)

/-- The wrong sign on the elapsed time inverts the adjustment (#41). -/
theorem negated_time_fails_time_monotone :
    ¬ AsertTimeMonotoneFor (fun anchor hd td => asertNextTarget anchor hd (-td)) := by
  intro h
  exact absurd (h (2 ^ 200) 0 0 172800 (by decide)) (by decide +kernel)

/-- The wrong sign on the scheduled time makes extra blocks easier. -/
theorem added_height_fails_height_antitone :
    ¬ AsertHeightAntitoneFor (fun anchor hd td =>
      asertNextTarget anchor 0 (td + (hd : Int) * (TARGET_SPACING_SECS : Int))) := by
  intro h
  exact absurd (h (2 ^ 200) 0 1440 0 (by decide)) (by decide +kernel)

theorem any_history_fails_timestamps_monotone : ¬ TimestampsMonotoneFor anyHistory := by
  intro h
  exact absurd (h [1, 0] (by decide) 0 1 (by decide) (by decide)) (by decide)

/-- Using the local clock alone ignores the ancestors. -/
theorem local_clock_fails_template : ¬ TemplateTimestampValidFor (fun _ clock => clock) := by
  intro h
  exact absurd (h [5] 0 (by simp) (by decide)) (by decide +kernel)

/-- Without the `mtp11` rule a history may repeat one timestamp for ever. -/
theorem no_mtp_fails_no_seven_equal :
    ¬ NoSevenEqualTimestampsFor (fun ts => !ts.isEmpty &&
      (List.range ts.length).all fun i => decide (ts.getD (i - 1) 0 ≤ ts.getD i 0)) := by
  intro h
  exact h (List.replicate 7 0) (by decide +kernel) 0 (by decide) (by decide)

/-- Checking only the later timestamps lets genesis exceed the ceiling. -/
theorem no_genesis_ceiling_fails_timestamps_iff :
    ¬ TimestampsIffFor (fun ts => !ts.isEmpty &&
      (List.range ts.length).all fun i =>
        i == 0 || timestampValid (ts.take i) (ts.getD i 0)) := by
  intro h
  exact absurd ((h [2 ^ 40 + 1]).mp (by decide +kernel)).2.1 (by decide +kernel)

/-- A template that ignores the local clock can be behind it. -/
theorem no_clock_fails_template_least :
    ¬ TemplateTimestampLeastFor (fun ts _ => max (parentTimestamp ts) (mtp11 ts + 1)) := by
  intro h
  exact absurd (h [0] 5).1 (by decide +kernel)

end ConsensusRules

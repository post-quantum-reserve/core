import RulesAeneas.DivRem

/-! The right shift and the comparison in `u256.rs`. -/

open Aeneas Aeneas.Std Result ControlFlow
open core_types

namespace RulesAeneas

theorem toNat_getElem (x : u256.U256) {i : Nat} (hi : i < 4) :
    (x.val[i]'(by rw [len]; exact hi)).val = toNat x / 2 ^ (64 * i) % 2 ^ 64 :=
  limb_eq x.val i _

theorem top_step (N i : Nat) :
    N / 2 ^ (64 * i) = N / 2 ^ (64 * (i + 1)) * 2 ^ 64 + N / 2 ^ (64 * i) % 2 ^ 64 := by
  rw [Nat.mul_add 64 i 1, Nat.pow_add, ← Nat.div_div_eq_div_mul]
  have := Nat.div_add_mod (N / 2 ^ (64 * i)) (2 ^ 64)
  omega

/-- What one limb of a right shift does to the running equation. -/
theorem shr_carry {O c P T S X hi c' : Nat} (h : O * 2 ^ 64 + c * (P * 2 ^ 64) = T * (P * 2 ^ 64 * S))
    (hw : hi * 2 ^ 64 + c' = X * S) :
    (O + P * (hi + c)) * 2 ^ 64 + c' * P = (T * 2 ^ 64 + X) * (P * S) := by
  calc (O + P * (hi + c)) * 2 ^ 64 + c' * P
      = (O * 2 ^ 64 + c * (P * 2 ^ 64)) + P * (hi * 2 ^ 64 + c') := by ring
    _ = _ := by rw [h, hw]; ring

@[step]
theorem shr_spec (x : u256.U256) (n : Std.U32) :
    u256.U256.shr x n ⦃ y => toNat y = toNat x / 2 ^ n.val ⦄ := by
  have hx256 := toNat_lt x
  unfold u256.U256.shr
  step as ⟨w, hw⟩
  step as ⟨l, hl⟩
  step as ⟨b, hb⟩
  have hl' : l.val = n.val / 64 := by rw [hl, U32.cast_Usize_val_eq, hw]
  have hn : 64 * l.val + b.val = n.val := by omega
  have hb64 : b.val < 64 := by omega
  have hrep : toNat (Array.repeat 4#usize 0#u64) = 0 := by simp [toNat, limbs, Array.repeat]
  have loop_spec : u256.U256.shr_loop ⟨{ start := l, «end» := 4#usize }⟩ x l b
      (Array.repeat 4#usize 0#u64) 0#u64 ⦃ y => toNat y = toNat x / 2 ^ n.val ⦄ := by
    unfold u256.U256.shr_loop
    by_cases hbig : 4 ≤ l.val
    · apply loop.spec_decr_nat (measure := fun _ => 0)
        (inv := fun s => s = (⟨{ start := l, «end» := 4#usize }⟩, x,
          Array.repeat 4#usize 0#u64, 0#u64))
      · rintro _ rfl
        unfold u256.U256.shr_loop.body
        step as ⟨o, it', ho⟩
        rw [ite_eq_right (by simpa using hbig)] at ho
        obtain ⟨rfl, rfl⟩ := ho
        refine (WP.spec_ok _).mpr ?_
        have : 2 ^ 256 ≤ 2 ^ n.val := Nat.pow_le_pow_right (by decide) (by omega)
        exact hrep.trans (Nat.div_eq_of_lt (by omega)).symm
      · rfl
    · have hS : (2:Nat) ^ 64 = 2 ^ (64 - b.val) * 2 ^ b.val := by
        rw [← Nat.pow_add]; congr 1; omega
      generalize hSd : 2 ^ (64 - b.val) = S at *
      have hB : 0 < 2 ^ b.val := Nat.pow_pos (by decide)
      apply loop.spec_decr_nat
        (measure := fun (s : core.iter.adapters.rev.Rev (core.ops.range.Range Std.Usize) ×
          u256.U256 × Array Std.U64 4#usize × Std.U64) => s.1.iter.end.val)
        (inv := fun s => s.1.iter.start = l ∧ l.val ≤ s.1.iter.end.val ∧ s.1.iter.end.val ≤ 4 ∧
          s.2.1 = x ∧ S ∣ s.2.2.2.val ∧ 2 ^ (64 * (s.1.iter.end.val - l.val)) ∣ toNat s.2.2.1 ∧
          toNat s.2.2.1 * 2 ^ 64 + s.2.2.2.val * 2 ^ (64 * (s.1.iter.end.val - l.val)) =
            toNat x / 2 ^ (64 * s.1.iter.end.val) * (2 ^ (64 * (s.1.iter.end.val - l.val)) * S))
      · rintro ⟨⟨s, e⟩, x', out, c⟩ ⟨rfl, hle, h4, rfl, hc, hdvd, hinv⟩
        simp only at *
        unfold u256.U256.shr_loop.body
        step as ⟨o, it', ho⟩
        have hc64 : c.val < 2 ^ 64 := by have := c.hBounds; simpa using this
        by_cases hi : s.val < e.val
        · rw [ite_eq_left hi] at ho
          obtain ⟨i, rfl, hie, hst, hend⟩ := ho
          simp only
          rw [← hie, show i.val + 1 - s.val = (i.val - s.val) + 1 by omega] at hinv hdvd
          have hX := toNat_getElem x' (i := i.val) (by omega)
          step as ⟨i1, hi1⟩
          rw [← hi1] at hX
          have hX64 : i1.val < 2 ^ 64 := by have := i1.hBounds; simpa using this
          step as ⟨i2, hi2⟩
          have e2 : i2.val = i1.val := by rw [hi2, U64.cast_U128_val_eq]
          step as ⟨i3, hi3⟩
          have e3 : i3.val = i1.val * 2 ^ 64 := by
            rw [hi3, e2, Nat.shiftLeft_eq, U128.size_eq]
            exact Nat.mod_eq_of_lt (by omega)
          step as ⟨wide, hwd⟩
          have ew : wide.val = i1.val * S := by
            rw [hwd, Nat.shiftRight_eq_div_pow, e3, hS, ← Nat.mul_assoc, Nat.mul_div_cancel _ hB]
          have hwS : wide.val < 2 ^ 64 * S := by
            rw [ew]; exact Nat.mul_lt_mul_of_pos_right hX64 (hSd ▸ Nat.pow_pos (by decide))
          step as ⟨i4, hi4⟩
          rw [Nat.shiftRight_eq_div_pow] at hi4
          have hS64 : S ≤ 2 ^ 64 := by rw [← hSd]; exact Nat.pow_le_pow_right (by decide) (by omega)
          have h4S : i4.val < S := by rw [hi4]; exact Nat.div_lt_of_lt_mul hwS
          step as ⟨i5, hi5⟩
          have e5 : i5.val = i4.val := by
            rw [hi5, UScalar.cast_val_eq]
            exact Nat.mod_eq_of_lt (by simp only [UScalarTy.U64_numBits_eq]; omega)
          have hroom : c.val + S ≤ 2 ^ 64 := by
            obtain ⟨u, hu⟩ := hc
            rw [hu, hS] at hc64
            have hu' := Nat.lt_of_mul_lt_mul_left hc64
            rw [hu, hS, ← Nat.mul_succ]
            exact Nat.mul_le_mul_left _ hu'
          step as ⟨i6, hi6⟩
          step as ⟨i7, hi7⟩
          step as ⟨a, ha⟩
          step as ⟨c', hc'⟩
          have ec : c'.val = wide.val % 2 ^ 64 := by rw [hc', UScalar.cast_val_eq]; rfl
          have hold : (out.val[i7.val]'(by scalar_tac)).val = 0 := by
            rw [toNat_getElem out (by omega), hi7]
            obtain ⟨u, hu⟩ := hdvd
            rw [hu, Nat.mul_add 64 _ 1, Nat.pow_add, Nat.mul_assoc,
              Nat.mul_div_cancel_left _ (Nat.pow_pos (by decide))]
            exact Nat.mul_mod_right _ _
          have hset := toNat_set (x := out) (i := i7) (v := i6) (by omega) rfl
          rw [← ha, hold, Nat.mul_zero, Nat.add_zero, hi6, e5, hi7] at hset
          rw [Nat.mul_add 64 _ 1, Nat.pow_add] at hinv hdvd
          refine ⟨hst, by rw [hend]; omega, by rw [hend]; omega, ?_, ?_, ?_, by rw [hend]; omega⟩
          · rw [ec, ew, Nat.dvd_mod_iff ⟨_, hS⟩]; exact Nat.dvd_mul_left _ _
          · rw [hend, hset]
            exact Nat.dvd_add (Nat.dvd_trans (Nat.dvd_mul_right _ _) hdvd) (Nat.dvd_mul_right _ _)
          · rw [hend, hset, top_step, ← hX]
            refine shr_carry hinv ?_
            rw [hi4, ec, ← ew, Nat.mul_comm]
            exact Nat.div_add_mod _ _
        · rw [ite_eq_right hi] at ho
          obtain ⟨rfl, rfl⟩ := ho
          have : e.val = s.val := by omega
          simp only [this, Nat.sub_self, Nat.mul_zero, Nat.pow_zero, Nat.mul_one, Nat.one_mul] at hinv
          refine (WP.spec_ok _).mpr ?_
          rw [← hn, Nat.pow_add, ← Nat.div_div_eq_div_mul,
            ← Nat.mul_div_mul_right _ _ (hSd ▸ Nat.pow_pos (by decide) : 0 < S), ← hinv,
            Nat.mul_comm (2 ^ b.val), ← hS]
          omega
      · refine ⟨rfl, Nat.le_of_not_le hbig, Nat.le_refl _, rfl, ⟨0, rfl⟩, by rw [hrep]; exact Nat.dvd_zero _, ?_⟩
        rw [hrep, show (UScalar.val 4#usize) = 4 from rfl, Nat.div_eq_of_lt hx256]
        simp
  step as ⟨it, hit⟩
  have : it = ⟨{ start := l, «end» := 4#usize }⟩ := by cases it; simp_all
  subst this
  step*

theorem cmp_top {a b x y : Nat} (P : Nat) (h : a / P / 2 ^ 64 = b / P / 2 ^ 64)
    (hx : x = a / P % 2 ^ 64) (hy : y = b / P % 2 ^ 64) (hne : x ≠ y) :
    compare x y = compare a b := by
  rcases Nat.lt_or_gt_of_ne hne with hlt | hlt
  · have : a < b := by
      refine Nat.lt_of_not_le fun hle => ?_
      have := Nat.div_le_div_right (c := P) hle
      omega
    rw [Nat.compare_eq_lt.mpr hlt, Nat.compare_eq_lt.mpr this]
  · have : b < a := by
      refine Nat.lt_of_not_le fun hle => ?_
      have := Nat.div_le_div_right (c := P) hle
      omega
    rw [Nat.compare_eq_gt.mpr hlt, Nat.compare_eq_gt.mpr this]

@[step]
theorem cmp_limbs_spec (a b : u256.U256) :
    u256.cmp_limbs a b ⦃ o => o = compare (toNat a) (toNat b) ⦄ := by
  have ha := toNat_lt a
  have hb := toNat_lt b
  have loop_spec : u256.cmp_limbs_loop ⟨{ start := 0#usize, «end» := 4#usize }⟩ a b
      ⦃ o => o = compare (toNat a) (toNat b) ⦄ := by
    unfold u256.cmp_limbs_loop
    apply loop.spec_decr_nat
      (measure := fun (s : core.iter.adapters.rev.Rev (core.ops.range.Range Std.Usize)) =>
        s.iter.end.val)
      (inv := fun s => s.iter.start = 0#usize ∧ s.iter.end.val ≤ 4 ∧
        toNat a / 2 ^ (64 * s.iter.end.val) = toNat b / 2 ^ (64 * s.iter.end.val))
    · rintro ⟨⟨s, e⟩⟩ ⟨rfl, h4, hinv⟩
      simp only at *
      unfold u256.cmp_limbs_loop.body
      step as ⟨o, it', ho⟩
      by_cases h : e.val = 0
      · rw [ite_eq_right (by simp [h])] at ho
        obtain ⟨rfl, rfl⟩ := ho
        simp only [h, Nat.mul_zero, Nat.pow_zero, Nat.div_one] at hinv
        exact (WP.spec_ok _).mpr (Nat.compare_eq_eq.mpr hinv).symm
      · rw [ite_eq_left (Nat.pos_of_ne_zero h)] at ho
        obtain ⟨i, rfl, hie, hst, hend⟩ := ho
        simp only
        have hx := toNat_getElem a (i := i.val) (by omega)
        have hy := toNat_getElem b (i := i.val) (by omega)
        step as ⟨x, hx'⟩
        step as ⟨y, hy'⟩
        rw [← hx'] at hx
        rw [← hy'] at hy
        rw [← hie] at hinv
        by_cases hne : x = y
        · subst hne
          simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
          refine (WP.spec_ok _).mpr ⟨hst, by rw [hend]; omega, ?_, by rw [hend]; omega⟩
          rw [hend, top_step, top_step (toNat b), hinv, ← hx, ← hy]
        · simp only [bne_iff_ne, ne_eq, hne, not_false_eq_true, ↓reduceIte, lift]
          refine WP.spec_bind (Pₘ := fun o => o = compare x.val y.val) ((WP.spec_ok _).mpr rfl) ?_
          rintro _ rfl
          refine (WP.spec_ok _).mpr ?_
          simp only
          rw [Nat.mul_add 64 _ 1, Nat.pow_add, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul] at hinv
          rw [← cmp_top _ hinv hx hy (fun h => hne (UScalar.eq_of_val_eq h))]
    · refine ⟨rfl, Nat.le_refl _, ?_⟩
      rw [show (UScalar.val 4#usize) = 4 from rfl, Nat.div_eq_of_lt ha, Nat.div_eq_of_lt hb]
  unfold u256.cmp_limbs
  step as ⟨it, hit⟩
  have : it = ⟨{ start := 0#usize, «end» := 4#usize }⟩ := by cases it; simp_all
  subst this
  exact loop_spec

@[step]
theorem partial_cmp_spec (a b : u256.U256) :
    u256.U256.Insts.CoreCmpPartialOrdU256.partial_cmp a b
      ⦃ o => o = some (compare (toNat a) (toNat b)) ⦄ := by
  unfold u256.U256.Insts.CoreCmpPartialOrdU256.partial_cmp u256.U256.Insts.CoreCmpOrd.cmp
  step as ⟨o, ho⟩
  rw [ho]

@[step]
theorem le_spec (a b : u256.U256) :
    core.cmp.PartialOrd.le.trait_default u256.U256.Insts.CoreCmpPartialOrdU256 a b
      ⦃ r => (r = true) ↔ toNat a ≤ toNat b ⦄ := by
  unfold core.cmp.PartialOrd.le.trait_default core.cmp.PartialOrd.le.default core.cmp.PartialOrd.le_body
  simp only
  step as ⟨o, ho⟩
  subst ho
  rcases Nat.lt_trichotomy (toNat a) (toNat b) with h | h | h
  · simp [Nat.compare_eq_lt.mpr h]; omega
  · simp [Nat.compare_eq_eq.mpr h]; omega
  · simp [Nat.compare_eq_gt.mpr h]; omega

@[step]
theorem ge_spec (a b : u256.U256) :
    core.cmp.PartialOrd.ge.trait_default u256.U256.Insts.CoreCmpPartialOrdU256 a b
      ⦃ r => (r = true) ↔ toNat b ≤ toNat a ⦄ := by
  unfold core.cmp.PartialOrd.ge.trait_default core.cmp.PartialOrd.ge.default core.cmp.PartialOrd.ge_body
  simp only
  step as ⟨o, ho⟩
  subst ho
  rcases Nat.lt_trichotomy (toNat a) (toNat b) with h | h | h
  · simp [Nat.compare_eq_lt.mpr h]; omega
  · simp [Nat.compare_eq_eq.mpr h]; omega
  · simp [Nat.compare_eq_gt.mpr h]; omega

end RulesAeneas

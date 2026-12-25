import RulesAeneas.Limbs

/-! The loops of `u256.rs` that `div_rem` uses, and the division itself. -/

open Aeneas Aeneas.Std Result ControlFlow
open core_types

namespace RulesAeneas

@[step]
theorem rev_range_next (it : core.iter.adapters.rev.Rev (core.ops.range.Range Std.Usize)) :
    core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator.next
      (core.ops.range.Range.Insts.DoubleEndedIterator core.iter.range.StepUsize) it
    ⦃ o it' =>
      if it.iter.start.val < it.iter.end.val then
        ∃ k : Std.Usize, o = some k ∧ k.val + 1 = it.iter.end.val ∧
          it'.iter.start = it.iter.start ∧ it'.iter.end = k
      else o = none ∧ it' = it ⦄ := by
  obtain ⟨s, e⟩ := it
  have hlt : core.iter.range.StepUsize.partialOrdInst.lt s e = ok (decide (s.val < e.val)) := rfl
  simp only [core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator.next,
    core.ops.range.Range.Insts.CoreIterTraitsDoubleEndedIterator.next_back, hlt]
  by_cases h : s.val < e.val
  · have hb : core.iter.range.Step.backward_checked core.iter.range.StepUsize e 1#usize =
        ok (some (UScalar.ofNatCore (e.val - 1) (by have := e.hBounds; omega))) := by
      simp only [core.iter.range.StepUsize, core.iter.range.UScalarStep,
        core.iter.range.UScalarStep.backward_checked]
      rw [dite_eq_left (by simp; omega)]
      rfl
    simp [h, hb]
    omega
  · simp [h]

/-- What one limb of a subtraction loop does to the running equation. -/
theorem sub_carry {P o b a bw x y d bw' : Nat} (h : o + b = a + bw * P)
    (hd : d + y + bw = x + bw' * 2 ^ 64) :
    (o + P * d) + (b + P * y) = (a + P * x) + bw' * (P * 2 ^ 64) := by
  have := congrArg (P * ·) hd
  simp only [Nat.mul_add] at this
  rw [Nat.mul_comm P bw] at this
  rw [Nat.mul_left_comm bw' P]
  omega

theorem limbs_take_set {l : List Std.U64} {i : Nat} (v : Std.U64) (h : i < l.length) :
    limbs ((l.set i v).take (i + 1)) = limbs (l.take i) + 2 ^ (64 * i) * v.val := by
  rw [limbs_take_succ _ i (by simpa using h)]
  simp [List.take_set_of_le]

@[step]
theorem checked_sub_spec (a b : u256.U256) :
    u256.U256.checked_sub a b ⦃ o =>
      match o with
      | some c => toNat b ≤ toNat a ∧ toNat c = toNat a - toNat b
      | none => toNat a < toNat b ⦄ := by
  unfold u256.U256.checked_sub u256.U256.checked_sub_loop
  have loop_spec : ∀ out0 : Array Std.U64 4#usize,
      loop (fun (iter1, self1, other1, out1, borrow1) =>
        u256.U256.checked_sub_loop.body iter1 self1 other1 out1 borrow1)
        (({ start := 0#usize, «end» := 4#usize } : core.ops.range.Range Std.Usize), a, b, out0, 0#u128)
      ⦃ out bw => bw.val ≤ 1 ∧ toNat out + toNat b = toNat a + bw.val * 2 ^ 256 ⦄ := by
    intro out0
    apply loop.spec_decr_nat
      (measure := fun (s : core.ops.range.Range Std.Usize × u256.U256 × u256.U256 ×
        Array Std.U64 4#usize × Std.U128) => 4 - s.1.start.val)
      (inv := fun s => s.1.start.val ≤ 4 ∧ s.1.end = 4#usize ∧ s.2.1 = a ∧ s.2.2.1 = b ∧
        s.2.2.2.2.val ≤ 1 ∧
        limbs (s.2.2.2.1.val.take s.1.start.val) + limbs (b.val.take s.1.start.val) =
          limbs (a.val.take s.1.start.val) + s.2.2.2.2.val * 2 ^ (64 * s.1.start.val))
    · rintro ⟨⟨i, e⟩, x, y, out, bw⟩ ⟨h4, he, rfl, rfl, hb, hinv⟩
      simp only at *
      subst he
      unfold u256.U256.checked_sub_loop.body
      step as ⟨o, it', ho, hend⟩
      by_cases hi : i.val < 4
      · rw [ite_eq_left (by simpa using hi)] at ho
        obtain ⟨rfl, hs⟩ := ho
        have hx := (x.val[i.val]'(by scalar_tac)).hBounds
        have hy := (y.val[i.val]'(by scalar_tac)).hBounds
        simp only
        step*
        refine ⟨by omega, by simp [hend], by omega, ?_, by omega⟩
        rw [hs, limbs_take_succ x.val i.val (by scalar_tac), limbs_take_succ y.val i.val (by scalar_tac),
          Nat.mul_add 64, Nat.pow_add]
        simp only [a_post, Array.set_val_eq]
        rw [limbs_take_set _ (by scalar_tac)]
        apply sub_carry hinv
        have e1 : i1.val = 2 ^ 64 := by rw [i1_post, U128.size_eq]; norm_num
        have e3 : i3.val = i2.val := by rw [i3_post]; simp
        have e6 : i6.val = i5.val := by rw [i6_post]; simp
        have e8 : i8.val = diff.val % 2 ^ 64 := by rw [i8_post, UScalar.cast_val_eq]; rfl
        have e9 : i9.val = diff.val / 2 ^ 64 := by rw [i9_post, Nat.shiftRight_eq_div_pow]
        rw [i2_post] at e3
        rw [i5_post] at e6
        simp only [UScalarTy.U64_numBits_eq] at hx hy
        omega
      · rw [ite_eq_right (by simpa using hi)] at ho
        obtain ⟨rfl, hs⟩ := ho
        have h4' : i.val = 4 := by omega
        simp only [h4'] at hinv
        rw [List.take_of_length_le (by scalar_tac), List.take_of_length_le (by scalar_tac), List.take_of_length_le (by scalar_tac)] at hinv
        simpa [toNat, hb] using hinv
    · simp [limbs]
  have hb := toNat_lt b
  have ha := toNat_lt a
  step*
  · have := toNat_lt out1
    simp_all
    omega
  · have : borrow.val ≠ 0 := by scalar_tac
    have := toNat_lt out1
    have : borrow.val = 1 := by omega
    simp_all
    omega

/-- What one limb of a left shift does to the running equation. -/
theorem shl_carry {P o c L x d c' B : Nat} (h : o + c * P = L * B)
    (hd : d + c' * 2 ^ 64 = x * 2 ^ b + c) (hP : P * 2 ^ b = Q * B) : 
    (o + P * d) + c' * (P * 2 ^ 64) = (L + Q * x) * B := by
  calc o + P * d + c' * (P * 2 ^ 64) = o + P * (d + c' * 2 ^ 64) := by ring
    _ = o + P * (x * 2 ^ b + c) := by rw [hd]
    _ = (o + c * P) + P * 2 ^ b * x := by ring
    _ = L * B + Q * B * x := by rw [h, hP]
    _ = _ := by ring

/-- The low limb of a shifted limb has room for the bits carried in. -/
theorem carry_room {X c b : Nat} (hb : b < 64) (hc : c < 2 ^ b) :
    X * 2 ^ b % 2 ^ 64 + c < 2 ^ 64 := by
  have h : (2:Nat) ^ 64 = 2 ^ (64 - b) * 2 ^ b := by rw [← Nat.pow_add]; congr 1; omega
  have hlt := Nat.mod_lt X (Nat.pow_pos (n := 64 - b) (by decide : 0 < 2))
  rw [h, Nat.mul_mod_mul_right]
  have := Nat.mul_le_mul_right (2 ^ b) hlt
  rw [Nat.succ_mul] at this
  omega

theorem toNat_split (x : u256.U256) {k : Nat} (hk : k ≤ 4) :
    ∃ z, toNat x = limbs (x.val.take k) + 2 ^ (64 * k) * z := by
  refine ⟨limbs (x.val.drop k), ?_⟩
  have : ∀ (l : List Std.U64) (k : Nat), k ≤ l.length →
      limbs l = limbs (l.take k) + 2 ^ (64 * k) * limbs (l.drop k) := by
    intro l k
    induction k generalizing l with
    | zero => simp [limbs]
    | succ k ih =>
      intro h
      cases l with
      | nil => simp at h
      | cons a t =>
        have := ih t (by simpa using h)
        rw [List.take_succ_cons, List.drop_succ_cons, limbs, limbs, this, Nat.mul_add 64, Nat.pow_add]
        ring
  exact this _ _ (by scalar_tac)

@[step]
theorem shl_spec (x : u256.U256) (n : Std.U32) :
    u256.U256.shl x n ⦃ y => toNat y = toNat x * 2 ^ n.val % 2 ^ 256 ⦄ := by
  unfold u256.U256.shl u256.U256.shl_loop
  step as ⟨w, hw⟩
  step as ⟨l, hl⟩
  step as ⟨b, hb⟩
  have hl' : l.val = n.val / 64 := by rw [hl, U32.cast_Usize_val_eq, hw]
  have loop_spec : 
      loop (fun (iter1, self1, out1, carry1) => u256.U256.shl_loop.body l b iter1 self1 out1 carry1)
        (({ start := l, «end» := 4#usize } : core.ops.range.Range Std.Usize), x,
          Array.repeat 4#usize 0#u64, 0#u64)
      ⦃ y => toNat y = toNat x * 2 ^ n.val % 2 ^ 256 ⦄ := by
    by_cases hbig : 4 ≤ l.val
    · apply loop.spec_decr_nat (measure := fun _ => 0)
        (inv := fun s => s = (({ start := l, «end» := 4#usize } : core.ops.range.Range Std.Usize), x,
          Array.repeat 4#usize 0#u64, 0#u64))
      · rintro _ rfl
        unfold u256.U256.shl_loop.body
        step as ⟨o, it', ho, hend⟩
        rw [ite_eq_right (by simpa using hbig)] at ho
        obtain ⟨rfl, hs⟩ := ho
        have e : n.val = 256 + (n.val - 256) := by omega
        have hz : toNat x * 2 ^ n.val % 2 ^ 256 = 0 := by
          rw [e, Nat.pow_add, Nat.mul_left_comm, Nat.mul_mod_right]
        exact (WP.spec_ok _).mpr (by simp only [hz]; simp [toNat, limbs, Array.repeat])
      · rfl
    · apply loop.spec_decr_nat
        (measure := fun (s : core.ops.range.Range Std.Usize × u256.U256 ×
          Array Std.U64 4#usize × Std.U64) => 4 - s.1.start.val)
        (inv := fun s => l.val ≤ s.1.start.val ∧ s.1.start.val ≤ 4 ∧ s.1.end = 4#usize ∧ s.2.1 = x ∧
          s.2.2.2.val < 2 ^ b.val ∧
          limbs (s.2.2.1.val.take s.1.start.val) + s.2.2.2.val * 2 ^ (64 * s.1.start.val) =
            limbs (x.val.take (s.1.start.val - l.val)) * 2 ^ n.val)
      · rintro ⟨⟨i, e⟩, x', out, c⟩ ⟨hli, h4, he, rfl, hc, hinv⟩
        simp only at *
        subst he
        unfold u256.U256.shl_loop.body
        step as ⟨o, it', ho, hend⟩
        by_cases hi : i.val < 4
        · rw [ite_eq_left (by simpa using hi)] at ho
          obtain ⟨rfl, hs⟩ := ho
          simp only
          have hx := (x'.val[i.val - l.val]'(by scalar_tac)).hBounds
          simp only [UScalarTy.U64_numBits_eq] at hx
          have hb64 : b.val < 64 := by omega
          have hfit : (x'.val[i.val - l.val]'(by scalar_tac)).val * 2 ^ b.val < 2 ^ 64 * 2 ^ b.val :=
            Nat.mul_lt_mul_of_pos_right hx (Nat.pow_pos (by decide))
          have hpow : 2 ^ b.val ≤ 2 ^ 63 := Nat.pow_le_pow_right (by decide) (by omega)
          step as ⟨i1, hi1⟩
          step as ⟨i2, hi2⟩
          step as ⟨i3, hi3⟩
          step as ⟨wide, hw1⟩
          have e : wide.val = (x'.val[i.val - l.val]'(by scalar_tac)).val * 2 ^ b.val := by
            rw [hw1, hi3, U64.cast_U128_val_eq, hi2, Nat.shiftLeft_eq, U128.size_eq]
            simp only [hi1]
            exact Nat.mod_eq_of_lt (by omega)
          obtain ⟨X, hX⟩ : ∃ X, X = (x'.val[i.val - l.val]'(by scalar_tac)).val := ⟨_, rfl⟩
          rw [← hX] at hx hfit e
          step as ⟨i4, hi4⟩
          have e4 : i4.val = X * 2 ^ b.val % 2 ^ 64 := by rw [hi4, UScalar.cast_val_eq, e]; rfl
          have := carry_room (X := X) hb64 hc
          step as ⟨i5, hi5⟩
          step as ⟨a, ha⟩
          step as ⟨i6, hi6⟩
          have e6 : i6.val = X * 2 ^ b.val / 2 ^ 64 := by rw [hi6, Nat.shiftRight_eq_div_pow, e]
          have h6 : i6.val < 2 ^ b.val := by
            rw [e6]; exact Nat.div_lt_of_lt_mul hfit
          step as ⟨c', hc'⟩
          have ec : c'.val = X * 2 ^ b.val / 2 ^ 64 := by
            rw [hc', UScalar.cast_val_eq, e6]
            exact Nat.mod_eq_of_lt (by simp only [UScalarTy.U64_numBits_eq]; omega)
          refine ⟨by omega, by omega, hend, by omega, ?_, by omega⟩
          rw [hs, show i.val + 1 - l.val = (i.val - l.val) + 1 by omega,
            limbs_take_succ x'.val _ (by scalar_tac), ← hX, Nat.mul_add 64 i.val, Nat.pow_add]
          simp only [ha, Array.set_val_eq]
          rw [limbs_take_set _ (by scalar_tac)]
          refine shl_carry (b := b.val) hinv (by omega) ?_
          rw [← Nat.pow_add, ← Nat.pow_add]
          congr 1
          omega
        · rw [ite_eq_right (by simpa using hi)] at ho
          obtain ⟨rfl, hs⟩ := ho
          have h4' : i.val = 4 := by omega
          simp only [h4'] at hinv
          rw [List.take_of_length_le (by scalar_tac)] at hinv
          obtain ⟨z, hz⟩ := toNat_split x' (k := 4 - l.val) (by omega)
          have hp : 2 ^ (64 * (4 - l.val)) * 2 ^ n.val = 2 ^ 256 * 2 ^ b.val := by
            rw [← Nat.pow_add, ← Nat.pow_add]; congr 1; omega
          have : toNat x' * 2 ^ n.val = toNat out + 2 ^ 256 * (c.val + 2 ^ b.val * z) := by
            calc toNat x' * 2 ^ n.val
                = limbs (x'.val.take (4 - l.val)) * 2 ^ n.val +
                    2 ^ (64 * (4 - l.val)) * 2 ^ n.val * z := by rw [hz]; ring
              _ = limbs out.val + c.val * 2 ^ (64 * 4) + 2 ^ 256 * 2 ^ b.val * z := by rw [hp, hinv]
              _ = _ := by simp only [toNat]; ring
          have he : toNat x' * 2 ^ n.val % 2 ^ 256 = toNat out := by
            rw [this, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (toNat_lt out)]
          exact (WP.spec_ok _).mpr he.symm
      · have : l.val = 0 ∨ l.val = 1 ∨ l.val = 2 ∨ l.val = 3 := by omega
        refine ⟨Nat.le_refl _, by simp only; omega, rfl, rfl, by simp, ?_⟩
        rcases this with h | h | h | h <;> simp [h, limbs, Array.repeat]
  step*

theorem limbs_inj : ∀ {l m : List Std.U64}, l.length = m.length → limbs l = limbs m → l = m
  | [], [], _, _ => rfl
  | a :: s, b :: t, hl, h => by
    have ha : a.val < 2 ^ 64 := by scalar_tac
    have hb : b.val < 2 ^ 64 := by scalar_tac
    simp only [limbs] at h
    rw [limbs_inj (l := s) (m := t) (by simpa using hl) (by omega), UScalar.eq_of_val_eq (i := a) (j := b) (by omega)]

theorem len (x : u256.U256) : x.val.length = 4 := by scalar_tac

theorem toNat_inj {a b : u256.U256} (h : toNat a = toNat b) : a = b :=
  (Aeneas.Std.Array.eq_iff _ _).mpr (limbs_inj (l := a.val) (m := b.val) ((len a).trans (len b).symm) h)

theorem allM_eq : ∀ l m : List Std.U64, l.length = m.length →
    List.allM (fun (x, y) => do let b ← core.cmp.PartialEqU64.ne x y; ok (¬ b)) (List.zip l m)
      = ok (decide (l = m))
  | [], [], _ => by simp [pure]
  | a :: s, b :: t, h => by
    have ih := allM_eq s t (by simpa using h)
    simp only [List.zip_cons_cons, List.allM, ih]
    by_cases e : a = b
    · simp [core.cmp.impls.PartialEqU64.ne, e]
    · simp [core.cmp.impls.PartialEqU64.ne, e, pure]

@[step]
theorem eq_spec (a b : u256.U256) :
    u256.U256.Insts.CoreCmpPartialEqU256.eq a b ⦃ r => (r = true) ↔ toNat a = toNat b ⦄ := by
  unfold u256.U256.Insts.CoreCmpPartialEqU256.eq core.array.equality.PartialEqArray.eq
  rw [ite_eq_left (by scalar_tac)]
  erw [allM_eq a.val b.val ((len a).trans (len b).symm)]
  refine (WP.spec_ok _).mpr ?_
  rw [decide_eq_true_iff]
  exact ⟨fun h => by rw [toNat, h]; rfl, fun h => by rw [toNat_inj h]⟩

theorem toNat_set {x : u256.U256} {i : Std.Usize} {v old : Std.U64} (h : i.val < 4)
    (ho : old = x.val[i.val]'(by scalar_tac)) :
    toNat (x.set i v) + 2 ^ (64 * i.val) * old.val = toNat x + 2 ^ (64 * i.val) * v.val := by
  subst ho
  simpa [toNat, Array.set_val_eq] using limbs_set x.val i.val v (by scalar_tac)

/-- One pass of long division: `q` and `r` divide the bits of `n` above `k`; afterwards they
divide the bits from `k` up. -/
@[step]
theorem div_step_spec (n d : u256.U256) (k : Std.Usize) (q r : u256.U256) (hk : k.val < 256)
    (hd : 0 < toNat d) (hq : toNat q = 2 ^ (k.val + 1) * (toNat n / 2 ^ (k.val + 1) / toNat d))
    (hr : toNat r = toNat n / 2 ^ (k.val + 1) % toNat d) :
    u256.U256.div_step n d k q r ⦃ q' r' =>
      toNat q' = 2 ^ k.val * (toNat n / 2 ^ k.val / toNat d) ∧
      toNat r' = toNat n / 2 ^ k.val % toNat d ⦄ := by
  have hn := toNat_lt n
  have hhalf := shift_half (toNat n) k.val
  have hM : toNat n / 2 ^ k.val ≤ toNat n := Nat.div_le_self _ _
  have hstep := div_step_nat (n := toNat n / 2 ^ (k.val + 1)) (b := toNat n / 2 ^ k.val % 2) hd
    (Nat.mod_lt _ (by decide))
  rw [← hhalf, ← hr] at hstep
  have hrM : toNat r ≤ toNat n / 2 ^ (k.val + 1) := by rw [hr]; exact Nat.mod_le _ _
  unfold u256.U256.div_step
  step as ⟨limb, hlimb⟩
  step as ⟨bit, hbit⟩
  have hkk : 64 * limb.val + bit.val = k.val := by omega
  step as ⟨r1, hr1⟩
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  step as ⟨i3, hi3⟩
  have e2 : i2.val = toNat n / 2 ^ k.val % 2 := by
    have := limb_eq n.val limb.val (by rw [len]; omega)
    rw [← hi] at this
    rw [hi2, UScalar.val_and, hi1, Nat.shiftRight_eq_div_pow, this]
    rw [show (UScalar.val 1#u64) = 1 from rfl, Nat.and_one_is_mod, ← toNat, limb_bit _ _ _ (by omega), hkk]
  have e1 : toNat r1 = 2 * toNat r := by
    rw [hr1]; omega
  have e3 : i3.val = 2 * toNat r % 2 ^ 64 := by
    have := limb_eq r1.val 0 (by rw [len]; omega)
    rw [← toNat, e1] at this
    simpa [hi3] using this
  step as ⟨i4, hi4⟩
  step as ⟨a, ha⟩
  have ea : toNat a = 2 * toNat r + toNat n / 2 ^ k.val % 2 := by
    have := toNat_set (x := r1) (i := 0#usize) (v := i4) (old := i3) (by simp) (by simpa using hi3)
    rw [← ha] at this
    simp at this
    omega
  rw [← ea] at hstep
  step as ⟨o, ho⟩
  cases o with
  | none =>
    simp only at ho ⊢
    rw [ite_eq_right (by omega)] at hstep
    refine (WP.spec_ok _).mpr ⟨?_, by omega⟩
    rw [hstep.1, hq, Nat.pow_succ, Nat.mul_assoc]
  | some r' =>
    simp only at ho ⊢
    rw [ite_eq_left ho.1] at hstep
    step as ⟨i5, hi5⟩
    step as ⟨i6, hi6⟩
    have e5 : i5.val = 2 ^ bit.val := by
      rw [hi5, Nat.shiftLeft_eq, U64.size_eq, Nat.one_mul]
      have : 2 ^ bit.val < 2 ^ 64 := Nat.pow_lt_pow_right (by decide) (by omega)
      exact Nat.mod_eq_of_lt this
    have hdvd : 2 ^ (bit.val + 1) ∣ i6.val := by
      rw [hi6, limb_eq q.val limb.val (by rw [len]; omega), ← toNat]
      exact limb_dvd (by omega) (hkk ▸ hq ▸ Nat.dvd_mul_right _ _)
    have h6 : i6.val < 2 ^ 64 := by have := i6.hBounds; simpa using this
    have := limb_room h6 (by omega) hdvd
    step as ⟨i7, hi7⟩
    step as ⟨q', hq'⟩
    have := toNat_set (x := q) (i := limb) (v := i7) (old := i6) (by omega) hi6
    rw [← hq', hi7, e5, Nat.mul_add, ← Nat.pow_add, hkk, hq] at this
    refine ⟨?_, by omega⟩
    rw [hstep.1, Nat.mul_add, ← Nat.mul_assoc, ← Nat.pow_succ, Nat.succ_eq_add_one]
    omega

theorem toNat_zero : toNat u256.U256.ZERO = 0 := by
  unfold u256.U256.ZERO; simp [toNat, limbs, Array.repeat]

theorem div_rem_spec (n d : u256.U256) :
    u256.U256.div_rem n d ⦃ o =>
      o.map (fun p => (toNat p.1, toNat p.2)) =
        if toNat d = 0 then none else some (toNat n / toNat d, toNat n % toNat d) ⦄ := by
  unfold u256.U256.div_rem
  step as ⟨b, hb⟩
  rw [toNat_zero] at hb
  by_cases h0 : toNat d = 0
  · simp [hb.mpr h0, h0]
  have : b = false := by simpa [h0] using hb
  subst this
  simp only [Bool.false_eq_true, ↓reduceIte, core.iter.traits.iterator.Iterator.rev.trait_default, h0]
  have loop_spec : u256.U256.div_rem_loop ⟨{ start := 0#usize, «end» := 256#usize }⟩ n d
      u256.U256.ZERO u256.U256.ZERO ⦃ q r => toNat q = toNat n / toNat d ∧ toNat r = toNat n % toNat d ⦄ := by
    unfold u256.U256.div_rem_loop
    apply loop.spec_decr_nat
      (measure := fun (s : core.iter.adapters.rev.Rev (core.ops.range.Range Std.Usize) ×
        u256.U256 × u256.U256) => s.1.iter.end.val)
      (inv := fun s => s.1.iter.start = 0#usize ∧ s.1.iter.end.val ≤ 256 ∧
        toNat s.2.1 = 2 ^ s.1.iter.end.val * (toNat n / 2 ^ s.1.iter.end.val / toNat d) ∧
        toNat s.2.2 = toNat n / 2 ^ s.1.iter.end.val % toNat d)
    · rintro ⟨⟨s, e⟩, q, r⟩ ⟨rfl, he, hq, hr⟩
      simp only at *
      unfold u256.U256.div_rem_loop.body
      step as ⟨o, it', ho⟩
      by_cases h : e.val = 0
      · rw [ite_eq_right (by simp [h])] at ho
        obtain ⟨rfl, rfl⟩ := ho
        simp only [h, Nat.pow_zero, Nat.div_one, Nat.one_mul] at hq hr
        exact (WP.spec_ok _).mpr ⟨hq, hr⟩
      · rw [ite_eq_left (Nat.pos_of_ne_zero h)] at ho
        obtain ⟨k, rfl, hk, hs, hend⟩ := ho
        simp only
        rw [← hk] at hq hr
        step as ⟨q', r', hq', hr'⟩
        refine ⟨hs, ?_, ?_, ?_, ?_⟩ <;> rw [hend] <;> first | assumption | omega
    · have := toNat_lt n
      refine ⟨rfl, Nat.le_refl _, ?_, ?_⟩ <;>
        rw [show (UScalar.val 256#usize) = 256 from rfl, Nat.div_eq_of_lt this, toNat_zero] <;> simp
  step as ⟨it, hit⟩
  have : it = ⟨{ start := 0#usize, «end» := 256#usize }⟩ := by cases it; simp_all
  subst this
  step as ⟨q, r, hq, hr⟩
  rw [Option.map_some, hq, hr]

end RulesAeneas

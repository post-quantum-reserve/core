import RulesAeneas.Shr
import RulesAeneas.BeBytes
import RulesAeneas.NBitsMath

/-! `compress` and `expand` in `asert.rs` are the locked `compress` and `expand`. -/

open Aeneas Aeneas.Std Result ControlFlow
open core_types

namespace RulesAeneas

@[step]
theorem compress_loop_spec (p : Std.Array Std.U8 34#usize) :
    asert.compress_loop p 0#usize ⦃ i => i.val ≤ 32 ∧ (∀ j, j < i.val → (p.val[j]!).val = 0) ∧
      (i.val < 32 → (p.val[i.val]!).val ≠ 0) ⦄ := by
  unfold asert.compress_loop
  apply loop.spec_decr_nat (measure := fun (i : Std.Usize) => 32 - i.val)
    (inv := fun i => i.val ≤ 32 ∧ ∀ j, j < i.val → (p.val[j]!).val = 0)
  · rintro i ⟨h32, hz⟩
    unfold asert.compress_loop.body
    by_cases h : i.val < 32
    · rw [ite_eq_left (by simpa using h)]
      step as ⟨x, hx⟩
      have hx' : p.val[i.val]! = x := by rw [getElem!_pos _ _ (by simp; omega), hx]
      by_cases h0 : x = 0#u8
      · rw [ite_eq_left h0]
        step as ⟨i2, hi2⟩
        refine ⟨by omega, fun j hj => ?_, by omega⟩
        by_cases hji : j = i.val
        · rw [hji, hx', h0]; rfl
        · exact hz j (by omega)
      · rw [ite_eq_right h0]
        refine (WP.spec_ok _).mpr ⟨h32, hz, fun _ hv => h0 (UScalar.eq_of_val_eq ?_)⟩
        rw [← hx', hv]; rfl
    · rw [ite_eq_right (by simpa using h)]
      exact (WP.spec_ok _).mpr ⟨h32, hz, fun h' => absurd h' h⟩
  · exact ⟨by simp, fun j hj => absurd hj (by simp)⟩

@[step]
theorem compress_spec (x : u256.U256) :
    asert.compress x ⦃ r => r.val = WireCodec.compress (toNat x) ⦄ := by
  have ht : toNat x < 256 ^ 32 := by
    rw [show (256:Nat) ^ 32 = 2 ^ 256 by norm_num]; exact toNat_lt x
  unfold asert.compress
  simp only [lift]
  step as ⟨s, back, hs, hsl, hback⟩
  step as ⟨a, ha⟩
  step as ⟨s2, hs2⟩
  have hp : ∀ j, j < 34 → ((back s2).val[j]!).val =
      if j < 32 then toNat x / 256 ^ (31 - j) % 256 else 0 := by
    intro j hj
    rw [hback, hs2]
    have hl : a.to_slice.val.length = 32 := by simp
    by_cases h : j < 32
    · rw [ite_eq_left h, ← ha j h]
      rw [List.getElem!_setSlice!_middle _ _ _ _ ⟨Nat.zero_le _, by simp; omega⟩]
      simp
    · rw [ite_eq_right h, List.getElem!_setSlice!_suffix _ _ _ _ (by simp; omega)]
      rcases (by omega : j = 32 ∨ j = 33) with rfl | rfl <;> simp [Array.repeat]
  generalize back s2 = p at *
  step as ⟨i, hi, hz, hnz⟩
  have htop := lt_of_top_zero ht i.val hi (fun j hj => by
    have := hp j (by omega); rw [hz j hj, ite_eq_left (by omega)] at this; exact this.symm)
  by_cases h32 : i.val = 32
  · rw [ite_eq_left (UScalar.eq_of_val_eq h32)]
    refine (WP.spec_ok _).mpr ?_
    rw [h32] at htop
    have : toNat x = 0 := by simpa using htop
    rw [this]; decide
  · rw [ite_eq_right (fun h => h32 (by rw [h]; rfl))]
    have hnz := hnz (by omega)
    step as ⟨k, hk⟩
    step as ⟨b0, hb0⟩
    step as ⟨i3, hi3⟩
    step as ⟨b1, hb1⟩
    step as ⟨i5, hi5⟩
    step as ⟨b2, hb2⟩
    have hget : ∀ (j : Nat) (hj : j < 34), (p.val[j]'(by scalar_tac)) = p.val[j]! :=
      fun j hj => (getElem!_pos _ _ _).symm
    rw [hget _ (by omega)] at hb0 hb1 hb2
    have h0 := hp i.val (by omega)
    have h1 := hp i3.val (by omega)
    have h2 := hp i5.val (by omega)
    rw [← hb0] at h0 hnz
    rw [← hb1] at h1
    rw [← hb2] at h2
    rw [ite_eq_left (by omega), show 31 - i.val = (32 - i.val) - 1 by omega] at h0
    have h1' : b1.val = if 2 ≤ 32 - i.val then toNat x / 256 ^ (32 - i.val - 2) % 256 else 0 := by
      rw [h1, show 31 - i3.val = 32 - i.val - 2 by omega]
      by_cases h : i3.val < 32
      · rw [ite_eq_left h, ite_eq_left (by omega)]
      · rw [ite_eq_right h, ite_eq_right (by omega)]
    have h2' : b2.val = if 3 ≤ 32 - i.val then toNat x / 256 ^ (32 - i.val - 3) % 256 else 0 := by
      rw [h2, show 31 - i5.val = 32 - i.val - 3 by omega]
      by_cases h : i5.val < 32
      · rw [ite_eq_left h, ite_eq_left (by omega)]
      · rw [ite_eq_right h, ite_eq_right (by omega)]
    have hc := compress_bytes (by omega) htop h0 hnz h1' h2'
    have hk8 : (UScalar.cast UScalarTy.U8 k).val = 32 - i.val := by
      rw [UScalar.cast_val_eq, hk]
      exact Nat.mod_eq_of_lt (by simp only [UScalarTy.U8_numBits_eq]; omega)
    generalize UScalar.cast UScalarTy.U8 k = k8 at *
    step as ⟨c0, hc0⟩
    step as ⟨c1, hc1⟩
    step as ⟨c2, hc2⟩
    obtain rfl : c0 = b0 := hc0
    obtain rfl : c1 = b1 := hc1
    obtain rfl : c2 = b2 := hc2
    rw [hc]
    by_cases hlt : c0.val < 128
    · rw [ite_eq_left (by simpa using hlt), ite_eq_left hlt]
      refine (WP.spec_ok _).mpr ?_
      rw [u32_from_be_bytes, hk8]
    · rw [ite_eq_right (by simpa using hlt), ite_eq_right hlt]
      step as ⟨k', hk'⟩
      rw [u32_from_be_bytes, hk', hk8]
      simp

@[step]
theorem max_target : asert.MAX_TARGET ⦃ m => toNat m = WireCodec.MAX_TARGET ⦄ := by
  unfold asert.MAX_TARGET
  step as ⟨i, hi⟩
  simp [toNat, limbs, Array.make, hi, WireCodec.MAX_TARGET, U64.size_eq]

@[step]
theorem expand_spec (n : Std.U32) :
    asert.expand n ⦃ o => o.map toNat =
      if WireCodec.canonicalNBits n.val then some (WireCodec.expand n.val) else none ⦄ := by
  have hn : n.val < 2 ^ 32 := by scalar_tac
  have hcan := canonical_iff hn
  unfold asert.expand
  step as ⟨e, he⟩
  rw [Nat.shiftRight_eq_div_pow] at he
  by_cases h32 : 32 < e.val
  · rw [ite_eq_left (by simpa using h32), ite_eq_right (by rw [hcan]; omega)]
    exact (WP.spec_ok _).mpr rfl
  rw [ite_eq_right (by simpa using h32)]
  step as ⟨i, hi⟩
  step as ⟨sh, hsh⟩
  step as ⟨i1, hi1⟩
  have e1 : i1.val = n.val % 2 ^ 23 := by
    rw [hi1, UScalar.val_and]
    exact Nat.and_two_pow_sub_one_eq_mod n.val 23
  have e2 := core.convert.num.FromU64U32.from_val_eq i1
  simp only [lift]
  step as ⟨mant, hm⟩
  have em : mant.val = n.val % 2 ^ 23 * 2 ^ 40 := by
    rw [hm, e2, e1, Nat.shiftLeft_eq, U64.size_eq]
    exact Nat.mod_eq_of_lt (by omega)
  step as ⟨t, ht⟩
  have et : toNat t = WireCodec.expand n.val := by
    rw [ht, hsh, hi, he, ← expand_shift (by omega)]
    congr 1
    simp [toNat, limbs, Array.make, em]
    omega
  step as ⟨b, hb⟩
  rw [et, show toNat asert.MIN_TARGET = 1 by
    unfold asert.MIN_TARGET u256.U256.ONE; simp [toNat, limbs, Array.make]] at hb
  by_cases hb' : b = true
  swap
  · rw [ite_eq_right hb', ite_eq_right (by rw [hcan]; rw [hb] at hb'; omega)]
    exact (WP.spec_ok _).mpr rfl
  rw [ite_eq_left hb']
  step as ⟨u, hu'⟩
  step as ⟨b1, hb1⟩
  rw [et, hu'] at hb1
  by_cases hb1' : b1 = true
  swap
  · rw [ite_eq_right hb1', ite_eq_right (by rw [hcan]; rw [hb1] at hb1'; omega)]
    exact (WP.spec_ok _).mpr rfl
  rw [ite_eq_left hb1']
  step as ⟨i3, hi3⟩
  rw [et] at hi3
  by_cases heq : i3 = n
  · rw [ite_eq_left heq, ite_eq_left (hcan.mpr ⟨by omega, hb.mp hb', hb1.mp hb1', by rw [← hi3, heq]⟩)]
    exact (WP.spec_ok _).mpr (by rw [Option.map_some, et])
  · rw [ite_eq_right heq, ite_eq_right (by
      rw [hcan]; rintro ⟨-, -, -, h⟩; exact heq (UScalar.eq_of_val_eq (hi3.trans h)))]
    exact (WP.spec_ok _).mpr rfl

end RulesAeneas

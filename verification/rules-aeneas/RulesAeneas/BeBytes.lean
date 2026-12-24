import RulesAeneas.DivRem
import RulesAeneas.BytesMath

/-! `to_be_bytes` in `u256.rs`: byte `j` is digit `31 - j` in base 256. -/

open Aeneas Aeneas.Std Result ControlFlow
open core_types

namespace RulesAeneas

theorem get_set {l : List Std.U8} {i j : Nat} (v : Std.U8) (hi : i < l.length) :
    (l.set i v)[j]! = if i = j then v else l[j]! := by
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_set]
  split <;> simp_all

theorem limb_byte (t i s : Nat) (hi : i < 4) (hs : s < 8) :
    t / 2 ^ (64 * (3 - i)) % 2 ^ 64 / 256 ^ (7 - s) % 256 = t / 256 ^ (31 - (8 * i + s)) % 256 := by
  have h8 : ∀ k, (256:Nat) ^ k = 2 ^ (8 * k) := fun k => by rw [Nat.pow_mul]
  rw [h8, h8, show 8 * (31 - (8 * i + s)) = 64 * (3 - i) + 8 * (7 - s) by omega, Nat.pow_add,
    ← Nat.div_div_eq_div_mul]
  generalize t / 2 ^ (64 * (3 - i)) = M
  have h : (2:Nat) ^ 64 = 2 ^ (8 * (7 - s)) * 2 ^ (64 - 8 * (7 - s)) := by
    rw [← Nat.pow_add]; congr 1; omega
  rw [h, Nat.mod_mul_right_div_self, Nat.mod_mod_of_dvd]
  exact (Nat.pow_dvd_pow 2 (show 8 ≤ 64 - 8 * (7 - s) by omega) : 2 ^ 8 ∣ _)

@[step]
theorem to_be_bytes_inner (out : Std.Array Std.U8 32#usize) (i : Std.Usize)
    (limb : Std.Array Std.U8 8#usize) (hi : i.val < 4) :
    u256.U256.to_be_bytes_loop0_loop0 { start := 0#usize, «end» := 8#usize } out i limb
    ⦃ out' => ∀ j, j < 32 → out'.val[j]! =
        if 8 * i.val ≤ j ∧ j < 8 * i.val + 8 then limb.val[j - 8 * i.val]! else out.val[j]! ⦄ := by
  unfold u256.U256.to_be_bytes_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (s : core.ops.range.Range Std.Usize × Std.Array Std.U8 32#usize) =>
      8 - s.1.start.val)
    (inv := fun s => s.1.end = 8#usize ∧ s.1.start.val ≤ 8 ∧ ∀ j, j < 32 → s.2.val[j]! =
      if 8 * i.val ≤ j ∧ j < 8 * i.val + s.1.start.val then limb.val[j - 8 * i.val]!
      else out.val[j]!)
  · rintro ⟨⟨s, e⟩, o⟩ ⟨rfl, h8, hinv⟩
    simp only at *
    unfold u256.U256.to_be_bytes_loop0_loop0.body
    step as ⟨opt, it', ho, hend⟩
    by_cases h : s.val < 8
    · rw [ite_eq_left (by simpa using h)] at ho
      obtain ⟨rfl, hs⟩ := ho
      simp only
      step as ⟨i1, hi1⟩
      step as ⟨i2, hi2⟩
      step as ⟨i3, hi3⟩
      step as ⟨a, ha⟩
      refine ⟨hend, by omega, ?_, by omega⟩
      intro j hj
      have := hinv j hj
      rw [ha, Array.set_val_eq, hs, get_set _ (by simp; omega)]
      by_cases hji : j = i3.val
      · subst hji
        rw [ite_eq_left rfl, ite_eq_left (by omega), hi1, getElem!_pos _ _ (by simp; omega)]
        congr 1; omega
      · rw [ite_eq_right (Ne.symm hji), this]
        by_cases hc : 8 * i.val ≤ j ∧ j < 8 * i.val + s.val
        · rw [ite_eq_left hc, ite_eq_left (by omega)]
        · rw [ite_eq_right hc, ite_eq_right (by omega)]
    · rw [ite_eq_right (by simpa using h)] at ho
      obtain ⟨rfl, hs⟩ := ho
      have : s.val = 8 := by omega
      rw [this] at hinv
      exact (WP.spec_ok _).mpr hinv
  · refine ⟨rfl, by simp, fun j hj => ?_⟩
    rw [ite_eq_right (by simp)]

@[step]
theorem to_be_bytes_spec (x : u256.U256) :
    u256.U256.to_be_bytes x
    ⦃ out => ∀ j, j < 32 → (out.val[j]!).val = toNat x / 256 ^ (31 - j) % 256 ⦄ := by
  unfold u256.U256.to_be_bytes u256.U256.to_be_bytes_loop0
  apply loop.spec_decr_nat
    (measure := fun (s : core.ops.range.Range Std.Usize × u256.U256 × Std.Array Std.U8 32#usize) =>
      4 - s.1.start.val)
    (inv := fun s => s.1.end = 4#usize ∧ s.1.start.val ≤ 4 ∧ s.2.1 = x ∧
      ∀ j, j < 8 * s.1.start.val → (s.2.2.val[j]!).val = toNat x / 256 ^ (31 - j) % 256)
  · rintro ⟨⟨s, e⟩, x', o⟩ ⟨rfl, h4, rfl, hinv⟩
    simp only at *
    unfold u256.U256.to_be_bytes_loop0.body
    step as ⟨opt, it', ho, hend⟩
    by_cases h : s.val < 4
    · rw [ite_eq_left (by simpa using h)] at ho
      obtain ⟨rfl, hs⟩ := ho
      simp only
      step as ⟨i1, hi1⟩
      step as ⟨i2, hi2⟩
      have h2 := limb_eq x'.val i1.val (by rw [len]; omega)
      rw [← hi2, ← toNat, show i1.val = 3 - s.val by omega] at h2
      simp only [lift]
      step as ⟨o', ho'⟩
      refine ⟨hend, by omega, ?_, by omega⟩
      intro j hj
      rw [ho' j (by omega)]
      by_cases hc : 8 * s.val ≤ j
      · rw [ite_eq_left (by omega), u64_to_be_bytes _ _ (by omega), h2, limb_byte _ _ _ h (by omega)]
        congr 3; omega
      · rw [ite_eq_right (by omega)]
        exact hinv j (by omega)
    · rw [ite_eq_right (by simpa using h)] at ho
      obtain ⟨rfl, hs⟩ := ho
      have : s.val = 4 := by omega
      rw [this] at hinv
      exact (WP.spec_ok _).mpr hinv
  · exact ⟨rfl, by simp, rfl, fun j hj => absurd hj (by simp)⟩

end RulesAeneas

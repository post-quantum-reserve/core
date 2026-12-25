import RulesAeneas.Bytes

/-! The library's conversions between integers and bytes, as arithmetic. -/

open Aeneas Aeneas.Std

namespace RulesAeneas

theorem toLEBytes_getElem! : ∀ (i : Nat) {w : Nat} (v : BitVec w),
    (v.toLEBytes[i]!).toNat = v.toNat / 256 ^ i % 256 := by
  intro i
  induction i with
  | zero =>
    intro w v
    unfold BitVec.toLEBytes
    split
    · simp
    · obtain rfl : w = 0 := by omega
      rw [BitVec.eq_nil v]; simp; rfl
  | succ i ih =>
    intro w v
    unfold BitVec.toLEBytes
    split
    · have hv := v.isLt
      have hd : v.toNat / 256 < 2 ^ (w - 8) := by
        by_cases h8 : 8 ≤ w
        · apply Nat.div_lt_of_lt_mul
          rw [show (256:Nat) = 2 ^ 8 from rfl, ← Nat.pow_add, show 8 + (w - 8) = w by omega]
          exact hv
        · have : 2 ^ w ≤ 2 ^ 8 := Nat.pow_le_pow_right (by decide) (by omega)
          rw [Nat.div_eq_of_lt (by omega)]
          exact Nat.pow_pos (by decide)
      rw [List.getElem!_cons_succ, ih, BitVec.toNat_setWidth, BitVec.toNat_ushiftRight,
        Nat.shiftRight_eq_div_pow, show (2:Nat) ^ 8 = 256 from rfl, Nat.mod_eq_of_lt hd,
        Nat.pow_succ', Nat.div_div_eq_div_mul]
    · obtain rfl : w = 0 := by omega
      rw [BitVec.eq_nil v]; simp; rfl

/-- The number that little-endian bytes stand for. -/
def leVal : List (BitVec 8) → Nat
  | [] => 0
  | b :: l => b.toNat + 256 * leVal l

theorem leVal_lt : ∀ l, leVal l < 2 ^ (8 * l.length)
  | [] => by simp [leVal]
  | b :: l => by
    have := leVal_lt l
    have hb := b.isLt
    rw [List.length_cons, Nat.mul_add, Nat.pow_add, leVal]
    generalize 2 ^ (8 * l.length) = P at *
    omega

theorem fromLEBytes_toNat : ∀ l : List (BitVec 8), (BitVec.fromLEBytes l).toNat = leVal l
  | [] => by simp [BitVec.fromLEBytes, leVal]
  | b :: l => by
    have ih := fromLEBytes_toNat l
    have hl := leVal_lt l
    have hb := b.isLt
    have e : 2 ^ (8 * (b :: l).length) = 2 ^ (8 * l.length) * 256 := by
      rw [List.length_cons, Nat.mul_add, Nat.pow_add]
    unfold BitVec.fromLEBytes
    rw [BitVec.toNat_or, BitVec.toNat_shiftLeft, BitVec.toNat_setWidth, BitVec.toNat_setWidth, ih,
      e, Nat.shiftLeft_eq, leVal]
    generalize hP : 2 ^ (8 * l.length) = P at *
    have : 0 < P := by omega
    rw [Nat.mod_eq_of_lt (a := b.toNat) (by omega), Nat.mod_eq_of_lt (a := leVal l) (by omega),
      Nat.mod_eq_of_lt (by omega), Nat.or_comm, Nat.mul_comm, ← Nat.two_pow_add_eq_or_of_lt hb]
    omega

/-- Byte `j` of the big-endian bytes of a `u64`. -/
theorem u64_to_be_bytes (x : Std.U64) (j : Nat) (hj : j < 8) :
    ((core.num.U64.to_be_bytes x).val[j]!).val = x.val / 256 ^ (7 - j) % 256 := by
  have hl : x.bv.toLEBytes.length = 8 := by simp
  have := toLEBytes_getElem! (7 - j) x.bv
  rw [getElem!_pos _ _ (by omega)] at this
  rw [getElem!_pos _ _ (by simp; omega)]
  simp only [core.num.U64.to_be_bytes, Array.from_val, List.getElem_map, BitVec.toBEBytes, List.getElem_reverse, hl]
  exact this

theorem u32_from_be_bytes (a b c d : Std.U8) :
    (core.num.U32.from_be_bytes (Array.make 4#usize [a, b, c, d])).val =
      a.val * 2 ^ 24 + b.val * 65536 + c.val * 256 + d.val := by
  have := fromLEBytes_toNat [d.bv, c.bv, b.bv, a.bv]
  simp only [leVal] at this
  have h : (core.num.U32.from_be_bytes (Array.make 4#usize [a, b, c, d])).val =
      (BitVec.fromLEBytes [d.bv, c.bv, b.bv, a.bv]).toNat := rfl
  rw [h, this]
  have ha : a.val = BitVec.toNat (w := 8) a.bv := rfl
  have hb : b.val = BitVec.toNat (w := 8) b.bv := rfl
  have hc : c.val = BitVec.toNat (w := 8) c.bv := rfl
  have hd : d.val = BitVec.toNat (w := 8) d.bv := rfl
  rw [ha, hb, hc, hd]
  omega

end RulesAeneas

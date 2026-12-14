import Mersenne31.Mersenne31Spec

namespace Mersenne31

private theorem p_pos : 0 < P := by decide

private theorem two_pow_31_eq : 2 ^ 31 = P + 1 := by decide

/-- Bitwise mask `x &&& (2^n - 1)` equals `x % 2^n` in core Lean 4 without external libraries. -/
theorem and_two_pow_sub_one_eq_mod (x n : Nat) : x &&& (2 ^ n - 1) = x % (2 ^ n) := by
  apply Nat.eq_of_testBit_eq
  intro i
  simp

theorem reduceStep_eq_mod_add_div (x : Nat) :
    reduceStep x = x % (2 ^ 31) + x / (2 ^ 31) := by
  unfold reduceStep P
  rw [and_two_pow_sub_one_eq_mod x 31, Nat.shiftRight_eq_div_pow x 31]

/-- Verified Theorem 1: Single bit-shift fold `(x & P) + (x >> 31)` preserves residue mod `P` for all `x : Nat`. -/
theorem reduceStep_mod : ReduceStepModStmt := by
  intro x
  rw [reduceStep_eq_mod_add_div]
  have hDecomp : (P + 1) * (x / 2 ^ 31) + x % 2 ^ 31 = x := by
    rw [← two_pow_31_eq]
    exact Nat.div_add_mod x (2 ^ 31)
  have hExpand : x = P * (x / 2 ^ 31) + (x % 2 ^ 31 + x / 2 ^ 31) := by
    have h1 : (P + 1) * (x / 2 ^ 31) + x % 2 ^ 31 = P * (x / 2 ^ 31) + (x / 2 ^ 31) + x % 2 ^ 31 := by
      rw [Nat.add_mul, Nat.one_mul]
    omega
  conv => rhs; rw [hExpand]
  rw [Nat.add_comm (P * (x / 2 ^ 31)) _, Nat.add_mul_mod_self_left]

private theorem reduceStep_bound_62 {x : Nat} (hx : x < 2 ^ 62) :
    reduceStep x ≤ 2 * P := by
  rw [reduceStep_eq_mod_add_div]
  unfold P at *
  omega

private theorem reduceStep_second_bound {s1 : Nat} (hs1 : s1 ≤ 2 * P) :
    reduceStep s1 < 2 * P := by
  rw [reduceStep_eq_mod_add_div]
  unfold P at *
  omega

/-- Verified Theorem 2: Fast bit-shift reduction equals `Nat.mod x (2^31 - 1)` for all `x < 2^62`. -/
theorem fastReduce_eq_mod : FastReduceEqModStmt := by
  intro x hx
  have hs1 : reduceStep x ≤ 2 * P := reduceStep_bound_62 hx
  have hs2 : reduceStep (reduceStep x) < 2 * P := reduceStep_second_bound hs1
  have hMod : (reduceStep (reduceStep x)) % P = x % P := by
    rw [reduceStep_mod, reduceStep_mod]
  unfold fastReduce
  dsimp only
  by_cases hGe : P ≤ reduceStep (reduceStep x)
  · rw [ite_eq_left hGe, ← hMod]
    have hSubLt : reduceStep (reduceStep x) - P < P := by omega
    have hEq : reduceStep (reduceStep x) = (reduceStep (reduceStep x) - P) + P := by omega
    conv => rhs; rw [hEq]
    rw [Nat.add_mod_right, Nat.mod_eq_of_lt hSubLt]
  · rw [ite_eq_right hGe, ← hMod]
    have hLt : reduceStep (reduceStep x) < P := by omega
    exact (Nat.mod_eq_of_lt hLt).symm

/-- Verified Theorem 3: Fast bit-shift reduction is closed in `[0, P)` for all `x < 2^62`. -/
theorem fastReduce_closure : FastReduceClosureStmt := by
  intro x hx
  rw [fastReduce_eq_mod x hx]
  exact Nat.mod_lt x p_pos

theorem add_eq_mod {a b : Nat} (ha : a < P) (hb : b < P) :
    add a b = (a + b) % P := by
  unfold add
  dsimp only
  by_cases hGe : P ≤ a + b
  · rw [ite_eq_left hGe]
    have hSubLt : a + b - P < P := by omega
    have hEq : a + b = (a + b - P) + P := by omega
    conv => rhs; rw [hEq]
    rw [Nat.add_mod_right, Nat.mod_eq_of_lt hSubLt]
  · rw [ite_eq_right hGe]
    have hLt : a + b < P := by omega
    exact (Nat.mod_eq_of_lt hLt).symm

theorem mul_eq_mod {a b : Nat} (ha : a < P) (hb : b < P) :
    mul a b = (a * b) % P := by
  unfold mul
  have haLe : a ≤ P := Nat.le_of_lt ha
  have hbLe : b ≤ P := Nat.le_of_lt hb
  have h1 : a * b ≤ a * P := Nat.mul_le_mul_left a hbLe
  have h2 : a * P ≤ P * P := Nat.mul_le_mul_right P haLe
  have h3 : P * P < 2 ^ 62 := by decide
  have hProd : a * b < 2 ^ 62 := Nat.lt_of_le_of_lt (Nat.le_trans h1 h2) h3
  exact fastReduce_eq_mod (a * b) hProd

theorem sub_closure {a b : Nat} (ha : a < P) (hb : b < P) :
    sub a b < P := by
  unfold sub
  by_cases hLe : b ≤ a
  · rw [ite_eq_left hLe]; omega
  · rw [ite_eq_right hLe]; omega

theorem neg_closure {a : Nat} (ha : a < P) :
    neg a < P := by
  unfold neg
  by_cases hZ : a = 0
  · rw [ite_eq_left hZ]; exact p_pos
  · rw [ite_eq_right hZ]; omega

private theorem add_mod_left_of_lt {x y : Nat} (hy : y < P) :
    (x % P + y) % P = (x + y) % P := by
  have hyMod : y = y % P := (Nat.mod_eq_of_lt hy).symm
  conv => lhs; arg 1; arg 2; rw [hyMod]
  rw [← Nat.add_mod]

private theorem add_mod_right_of_lt {x y : Nat} (hx : x < P) :
    (x + y % P) % P = (x + y) % P := by
  have hxMod : x = x % P := (Nat.mod_eq_of_lt hx).symm
  conv => lhs; arg 1; arg 1; rw [hxMod]
  rw [← Nat.add_mod]

private theorem mul_mod_left_of_lt {x y : Nat} (hy : y < P) :
    (x % P * y) % P = (x * y) % P := by
  have hyMod : y = y % P := (Nat.mod_eq_of_lt hy).symm
  conv => lhs; arg 1; arg 2; rw [hyMod]
  rw [← Nat.mul_mod]

private theorem mul_mod_right_of_lt {x y : Nat} (hx : x < P) :
    (x * (y % P)) % P = (x * y) % P := by
  have hxMod : x = x % P := (Nat.mod_eq_of_lt hx).symm
  conv => lhs; arg 1; arg 1; rw [hxMod]
  rw [← Nat.mul_mod]

/-- Verified Theorem 4: Closure of `add`, `sub`, `neg`, and `mul` on `< P`. -/
theorem field_closure : FieldClosureStmt := by
  intro a b ha hb
  refine ⟨?_, sub_closure ha hb, neg_closure ha, ?_⟩
  · rw [add_eq_mod ha hb]; exact Nat.mod_lt _ p_pos
  · rw [mul_eq_mod ha hb]; exact Nat.mod_lt _ p_pos

/-- Verified Theorem 5: Commutativity of `add` and `mul`. -/
theorem field_comm : FieldCommStmt := by
  intro a b ha hb
  refine ⟨?_, ?_⟩
  · rw [add_eq_mod ha hb, add_eq_mod hb ha, Nat.add_comm]
  · rw [mul_eq_mod ha hb, mul_eq_mod hb ha, Nat.mul_comm]

/-- Verified Theorem 6: Associativity of `add` and `mul`. -/
theorem field_assoc : FieldAssocStmt := by
  intro a b c ha hb hc
  have hab_add : add a b < P := (field_closure a b ha hb).1
  have hbc_add : add b c < P := (field_closure b c hb hc).1
  have hab_mul : mul a b < P := (field_closure a b ha hb).2.2.2
  have hbc_mul : mul b c < P := (field_closure b c hb hc).2.2.2
  refine ⟨?_, ?_⟩
  · rw [add_eq_mod hab_add hc, add_eq_mod ha hb, add_mod_left_of_lt hc]
    rw [add_eq_mod ha hbc_add, add_eq_mod hb hc, add_mod_right_of_lt ha]
    rw [Nat.add_assoc]
  · rw [mul_eq_mod hab_mul hc, mul_eq_mod ha hb, mul_mod_left_of_lt hc]
    rw [mul_eq_mod ha hbc_mul, mul_eq_mod hb hc, mul_mod_right_of_lt ha]
    rw [Nat.mul_assoc]

/-- Verified Theorem 7: Left and right distributivity of `mul` over `add`. -/
theorem field_distrib : FieldDistribStmt := by
  intro a b c ha hb hc
  have hbc_add : add b c < P := (field_closure b c hb hc).1
  have hab_add : add a b < P := (field_closure a b ha hb).1
  have hab_mul : mul a b < P := (field_closure a b ha hb).2.2.2
  have hac_mul : mul a c < P := (field_closure a c ha hc).2.2.2
  have hbc_mul : mul b c < P := (field_closure b c hb hc).2.2.2
  refine ⟨?_, ?_⟩
  · rw [mul_eq_mod ha hbc_add, add_eq_mod hb hc, mul_mod_right_of_lt ha]
    rw [add_eq_mod hab_mul hac_mul, mul_eq_mod ha hb, mul_eq_mod ha hc, ← Nat.add_mod]
    rw [Nat.left_distrib]
  · rw [mul_eq_mod hab_add hc, add_eq_mod ha hb, mul_mod_left_of_lt hc] 
    rw [add_eq_mod hac_mul hbc_mul, mul_eq_mod ha hc, mul_eq_mod hb hc, ← Nat.add_mod]
    rw [Nat.right_distrib]

/-- Verified Theorem 8: Additive/multiplicative identities, negation inverse, and subtraction laws. -/
theorem field_identity_inverse : FieldIdentityInverseStmt := by
  intro a b ha hb
  have h1 : 1 < P := by decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold add; dsimp only; rw [Nat.add_zero, ite_eq_right (by omega)]
  · unfold add; dsimp only; rw [Nat.zero_add, ite_eq_right (by omega)]
  · rw [mul_eq_mod ha h1, Nat.mul_one, Nat.mod_eq_of_lt ha]
  · rw [mul_eq_mod h1 ha, Nat.one_mul, Nat.mod_eq_of_lt ha]
  · unfold add neg
    by_cases hZ : a = 0
    · subst hZ; rfl
    · rw [ite_eq_right hZ]; dsimp only
      have hSum : a + (P - a) = P := by omega
      rw [hSum, ite_eq_left (Nat.le_refl P), Nat.sub_self]
  · unfold sub add neg
    by_cases hZ : b = 0
    · subst hZ; simp [Nat.not_le.mpr ha]
    · rw [ite_eq_right hZ]; dsimp only
      by_cases hLe : b ≤ a
      · rw [ite_eq_left hLe, ite_eq_left (by omega)]; omega
      · rw [ite_eq_right hLe, ite_eq_right (by omega)]; omega
  · unfold sub add
    by_cases hLe : b ≤ a
    · rw [ite_eq_left hLe]; dsimp only
      have hEq : a - b + b = a := by omega
      rw [hEq, ite_eq_right (by omega)]
    · rw [ite_eq_right hLe]; dsimp only
      rw [ite_eq_left (by omega)]; omega

end Mersenne31

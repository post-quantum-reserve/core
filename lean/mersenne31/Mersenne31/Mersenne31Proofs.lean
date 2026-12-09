import Mersenne31.Mersenne31Spec

namespace Mersenne31

private theorem and_two_pow_sub_one_eq_mod (x n : Nat) :
    x &&& (2 ^ n - 1) = x % 2 ^ n := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.testBit_two_pow_sub_one, Nat.testBit_mod_two_pow]
  cases decide (i < n) <;> cases x.testBit i <;> rfl

private theorem reduceStep_eq_div_mod (x : Nat) :
    reduceStep x = x % 2 ^ 31 + x / 2 ^ 31 := by
  unfold reduceStep P
  rw [and_two_pow_sub_one_eq_mod, Nat.shiftRight_eq_div_pow]

theorem reduceStep_mod_eq : ReduceStepModEqStmt := by
  intro x
  rw [reduceStep_eq_div_mod]
  let q := x / 2 ^ 31
  let r := x % 2 ^ 31
  have hdiv : x = (2 ^ 31) * q + r := (Nat.div_add_mod x (2 ^ 31)).symm
  have hmul : (2 ^ 31) * q = P * q + q := by
    have hpow : 2 ^ 31 = P + 1 := by decide
    rw [hpow, Nat.add_mul, Nat.one_mul]
  have hdecomp : x = P * q + (r + q) := by omega
  conv => rhs; rw [hdecomp]
  rw [Nat.mul_add_mod]

private theorem reduceStep_le_two_p (x : Nat) (hx : x < 2 ^ 62) :
    reduceStep x ≤ 2 * P := by
  rw [reduceStep_eq_div_mod]
  unfold P
  omega

private theorem reduceStep_le_p (x : Nat) (hx : x ≤ 2 * P) :
    reduceStep x ≤ P := by
  rw [reduceStep_eq_div_mod]
  unfold P at hx ⊢
  omega

theorem fastReduce_lt_p : FastReduceLtPStmt := by
  intro x hx
  unfold fastReduce
  dsimp only
  have hs1 : reduceStep x ≤ 2 * P := reduceStep_le_two_p x hx
  have hs2 : reduceStep (reduceStep x) ≤ P := reduceStep_le_p (reduceStep x) hs1
  unfold P at hs2 ⊢
  split <;> omega

theorem fastReduce_eq_mod : FastReduceEqModStmt := by
  intro x hx
  unfold fastReduce
  dsimp only
  have hs1 : reduceStep x ≤ 2 * P := reduceStep_le_two_p x hx
  have hs2 : reduceStep (reduceStep x) ≤ P := reduceStep_le_p (reduceStep x) hs1
  have hmod : reduceStep (reduceStep x) % P = x % P := by
    rw [reduceStep_mod_eq, reduceStep_mod_eq]
  rw [← hmod]
  unfold P at hs2 ⊢
  split <;> omega

private theorem mul_lt_pow62 (a b : Nat) (ha : a < P) (hb : b < P) : a * b < 2 ^ 62 := by
  have h1 : a * b ≤ P * P := Nat.mul_le_mul (Nat.le_of_lt ha) (Nat.le_of_lt hb)
  have h2 : P * P < 2 ^ 62 := by decide
  exact Nat.lt_of_le_of_lt h1 h2

theorem add_closure : AddClosureStmt := by
  intro a b ha hb
  unfold addRaw
  dsimp only
  unfold P at ha hb ⊢
  split <;> omega

theorem neg_closure : NegClosureStmt := by
  intro a ha
  unfold negRaw
  unfold P at ha ⊢
  split <;> omega

theorem sub_closure : SubClosureStmt := by
  intro a b ha hb
  unfold subRaw
  unfold P at ha hb ⊢
  split <;> omega

theorem mul_closure : MulClosureStmt := by
  intro a b ha hb
  unfold mulRaw
  exact fastReduce_lt_p (a * b) (mul_lt_pow62 a b ha hb)

theorem add_eq_mod : AddEqModStmt := by
  intro a b ha hb
  unfold addRaw
  dsimp only
  unfold P at ha hb ⊢
  split <;> omega

theorem mul_eq_mod : MulEqModStmt := by
  intro a b ha hb
  unfold mulRaw
  exact fastReduce_eq_mod (a * b) (mul_lt_pow62 a b ha hb)

theorem add_comm : AddCommStmt := by
  intro a b ha hb
  rw [add_eq_mod a b ha hb, add_eq_mod b a hb ha, Nat.add_comm]

theorem add_assoc : AddAssocStmt := by
  intro a b c ha hb hc
  have hab : addRaw a b < P := add_closure a b ha hb
  have hbc : addRaw b c < P := add_closure b c hb hc
  rw [add_eq_mod (addRaw a b) c hab hc, add_eq_mod a b ha hb]
  rw [add_eq_mod a (addRaw b c) ha hbc, add_eq_mod b c hb hc]
  rw [Nat.add_mod ((a + b) % P) c P, Nat.mod_mod, ← Nat.add_mod]
  rw [Nat.add_mod a ((b + c) % P) P, Nat.mod_mod, ← Nat.add_mod]
  rw [Nat.add_assoc]

theorem add_zero : AddZeroStmt := by
  intro a ha
  unfold addRaw
  dsimp only
  unfold P at ha ⊢
  split <;> omega

theorem add_neg_self : AddNegSelfStmt := by
  intro a ha
  unfold addRaw negRaw
  dsimp only
  unfold P at ha ⊢
  by_cases ha0 : a = 0
  · subst ha0
    decide
  · simp only [ha0, ↓reduceIte]
    split <;> omega

theorem sub_eq_add_neg : SubEqAddNegStmt := by
  intro a b ha hb
  unfold subRaw addRaw negRaw
  dsimp only
  unfold P at ha hb ⊢
  by_cases hb0 : b = 0
  · subst hb0
    rw [if_pos rfl]
    split <;> split <;> omega
  · simp only [hb0, ↓reduceIte]
    split <;> split <;> omega

theorem sub_add_cancel : SubAddCancelStmt := by
  intro a b ha hb
  unfold addRaw subRaw
  dsimp only
  unfold P at ha hb ⊢
  by_cases hab : a ≥ b
  · simp only [hab, ↓reduceIte]
    split <;> omega
  · simp only [hab, ↓reduceIte]
    split <;> omega

theorem mul_comm : MulCommStmt := by
  intro a b ha hb
  rw [mul_eq_mod a b ha hb, mul_eq_mod b a hb ha, Nat.mul_comm]

theorem mul_assoc : MulAssocStmt := by
  intro a b c ha hb hc
  have hab : mulRaw a b < P := mul_closure a b ha hb
  have hbc : mulRaw b c < P := mul_closure b c hb hc
  rw [mul_eq_mod (mulRaw a b) c hab hc, mul_eq_mod a b ha hb]
  rw [mul_eq_mod a (mulRaw b c) ha hbc, mul_eq_mod b c hb hc]
  rw [Nat.mul_mod ((a * b) % P) c P, Nat.mod_mod, ← Nat.mul_mod]
  rw [Nat.mul_mod a ((b * c) % P) P, Nat.mod_mod, ← Nat.mul_mod]
  rw [Nat.mul_assoc]

theorem mul_one : MulOneStmt := by
  intro a ha
  have h1 : 1 < P := by decide
  rw [mul_eq_mod a 1 ha h1, Nat.mul_one, Nat.mod_eq_of_lt ha]

theorem mul_zero : MulZeroStmt := by
  intro a ha
  have h0 : 0 < P := by decide
  rw [mul_eq_mod a 0 ha h0, Nat.mul_zero, Nat.zero_mod]

theorem left_distrib : LeftDistribStmt := by
  intro a b c ha hb hc
  have hbc : addRaw b c < P := add_closure b c hb hc
  have hab : mulRaw a b < P := mul_closure a b ha hb
  have hac : mulRaw a c < P := mul_closure a c ha hc
  rw [mul_eq_mod a (addRaw b c) ha hbc, add_eq_mod b c hb hc]
  rw [add_eq_mod (mulRaw a b) (mulRaw a c) hab hac]
  rw [mul_eq_mod a b ha hb, mul_eq_mod a c ha hc]
  rw [Nat.mul_mod a ((b + c) % P) P, Nat.mod_mod, ← Nat.mul_mod]
  rw [← Nat.add_mod, Nat.mul_add]

theorem right_distrib : RightDistribStmt := by
  intro a b c ha hb hc
  rw [mul_comm (addRaw a b) c (add_closure a b ha hb) hc]
  rw [left_distrib c a b hc ha hb]
  rw [mul_comm c a hc ha, mul_comm c b hc hb]

end Mersenne31

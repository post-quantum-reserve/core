import Mersenne31.Mersenne31Proofs

namespace Mersenne31

/--
  Three-fold Mersenne31 reduction, mirroring `crates/core-types/src/mersenne31.rs::fast_reduce`
  exactly for every 64-bit input. The third fold matters only above `2^62`, where the existing
  two-fold `fastReduce` is not stated to be exact.
-/
def fastReduce3 (x : Nat) : Nat :=
  let s1 := reduceStep x
  let s2 := reduceStep s1
  let s3 := reduceStep s2
  if P ≤ s3 then s3 - P else s3

/-- For `x < 2^64`, the first fold is at most `5P + 3`. -/
private theorem reduceStep_bound_64 {x : Nat} (hx : x < 2 ^ 64) :
    reduceStep x ≤ 5 * P + 3 := by
  rw [reduceStep_eq_mod_add_div]
  unfold P at *
  omega

/-- A value at most `5P + 3` is reduced by one fold to at most `P + 3`. -/
private theorem reduceStep_bound_5p3 {s1 : Nat} (hs1 : s1 ≤ 5 * P + 3) :
    reduceStep s1 ≤ P + 3 := by
  rw [reduceStep_eq_mod_add_div]
  unfold P at *
  omega

/-- A value at most `P + 3` is reduced by one fold to at most `P`. -/
private theorem reduceStep_bound_p3 {s2 : Nat} (hs2 : s2 ≤ P + 3) :
    reduceStep s2 ≤ P := by
  rw [reduceStep_eq_mod_add_div]
  unfold P at *
  omega

/--
  Exactness of the three-fold reduction for every 64-bit input:

  `fastReduce3 x = x % P` for all `x < 2^64`.
-/
theorem fastReduce3_eq_mod (x : Nat) (hx : x < 2 ^ 64) :
    fastReduce3 x = x % P := by
  have hs1 : reduceStep x ≤ 5 * P + 3 := reduceStep_bound_64 hx
  have hs2 : reduceStep (reduceStep x) ≤ P + 3 := reduceStep_bound_5p3 hs1
  have hs3 : reduceStep (reduceStep (reduceStep x)) ≤ P := reduceStep_bound_p3 hs2
  have hMod : reduceStep (reduceStep (reduceStep x)) % P = x % P := by
    rw [reduceStep_mod, reduceStep_mod, reduceStep_mod]
  unfold fastReduce3
  dsimp only
  by_cases hGe : P ≤ reduceStep (reduceStep (reduceStep x))
  · rw [ite_eq_left hGe]
    have hEqP : reduceStep (reduceStep (reduceStep x)) = P := by omega
    rw [hEqP, Nat.sub_self]
    rw [hEqP] at hMod
    rw [Nat.mod_self] at hMod
    exact hMod
  · rw [ite_eq_right hGe]
    have hLt : reduceStep (reduceStep (reduceStep x)) < P := by omega
    rw [Nat.mod_eq_of_lt hLt] at hMod
    exact hMod

/--
  The three-fold reduction agrees with the existing two-fold `fastReduce` on its proven
  domain `x < 2^62`, which explains why the existing vectors still match.
-/
theorem fastReduce3_eq_fastReduce (x : Nat) (hx : x < 2 ^ 62) :
    fastReduce3 x = fastReduce x := by
  rw [fastReduce3_eq_mod x (by omega), fastReduce_eq_mod x hx]

end Mersenne31

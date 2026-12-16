import Study.QuotientSpec
import Study.AccountingProofs
namespace Accounting

theorem exact_checker : ExactChecker := by
  intro h q
  rw [accepts, decide_eq_true_eq]
  constructor
  · rintro ⟨_, lo, hi⟩
    exact (Nat.div_eq_of_lt_le lo hi).symm
  · intro eq
    subst q
    have pos : 0 < h + period := by unfold period; omega
    exact ⟨scheduled_lt h, Nat.div_mul_le_self _ _,
      (Nat.div_lt_iff_lt_mul pos).mp (Nat.lt_succ_self _)⟩

theorem fits : Fits := by
  intro h q hh hq
  have lim : cap * (2^64 + period) < 2^128 := by decide
  have k : period < 2^64 := by decide
  have c : cap < 2^64 := by decide
  have bound : ∀ a b : Nat, a ≤ cap → b ≤ 2^64 + period → a*b < 2^128 :=
    fun _ _ x y => Nat.lt_of_le_of_lt (Nat.mul_le_mul x y) lim
  exact ⟨by omega, by omega, bound _ _ (by omega) (by omega),
    bound _ _ (by omega) (by omega), bound _ _ (by omega) (by omega)⟩

/-- A convenient corollary: if two checked cumulative amounts bracket one
    block, subtracting them yields exactly its subsidy. -/
theorem certified_subsidy (h q prev : Nat) (now : accepts h q = true)
    (prior : accepts (h-1) prev = true) : q - prev = subsidy h := by
  rw [(exact_checker _ _).mp now, (exact_checker _ _).mp prior]
  rfl

end Accounting

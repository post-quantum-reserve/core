import Study.AccountingSpec

namespace Accounting

theorem scheduled_lt (h : Nat) : scheduled h < cap := by
  have k : 0 < period := by decide
  have c : 0 < cap := by decide
  unfold scheduled
  exact (Nat.div_lt_iff_lt_mul (by omega)).mpr
    (Nat.mul_lt_mul_of_pos_left (by omega) c)

theorem scheduled_step (h : Nat) : scheduled h ≤ scheduled (h+1) := by
  have k : 0 < period := by decide
  have bound := Nat.le_of_lt (scheduled_lt h)
  have base : scheduled h * (h + period) ≤ cap * h :=
    Nat.div_mul_le_self _ _
  unfold scheduled at *
  apply (Nat.le_div_iff_mul_le (by omega)).mpr
  rw [show h + 1 + period = h + period + 1 by omega, Nat.mul_succ, Nat.mul_succ]
  exact Nat.add_le_add base bound

theorem adjacent (h : Nat) : scheduled h + subsidy (h+1) = scheduled (h+1) := by
  unfold subsidy
  rw [Nat.add_sub_cancel]
  have := scheduled_step h
  omega

theorem total_append (a b : List Nat) : total (a ++ b) = total a + total b := by
  induction a with
  | nil => simp [total]
  | cons x xs ih => simp [total, ih, Nat.add_assoc]

theorem total_perm {a b : List Nat} (p : a.Perm b) : total a = total b := by
  induction p with
  | nil => rfl
  | cons _ _ ih => simp [total, ih]
  | swap => simp only [total]; omega
  | trans _ _ ih ij => exact ih.trans ij

theorem moves_balance {a b f d} (p : Moves a b f d) :
    total b + f + d = total a := by
  induction p with
  | done => simp
  | spend remove balance _ ih =>
    have eq := total_perm remove
    rw [total_append] at ih eq
    omega

theorem accounting : ExactAccounting := by
  intro h live burned short hist
  induction hist with
  | genesis => rfl
  | @block n _ _ _ _ _ _ _ _ batch _ ih =>
    have eq := moves_balance batch
    have s := adjacent n
    rw [total_append]
    omega

theorem live_cap : LiveCap := by
  intro h live burned short hist
  have := accounting hist
  have := scheduled_lt h
  omega

/-- Different valid branches can have different balances at the same height.
    Both branches must account for the same scheduled total. -/
theorem branch_totals {h as bs a b c d}
    (p : History h as a b) (q : History h bs c d) :
    total as + a + b = total bs + c + d := (accounting p).trans (accounting q).symm

end Accounting

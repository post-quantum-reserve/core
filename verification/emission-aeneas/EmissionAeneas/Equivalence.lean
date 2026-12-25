import EmissionAeneas.Generated
import MonetaryInvariants.EmissionProofs

/-!
Proof that the Lean translation of `crates/core-types/src/emission.rs` (`Generated.lean`)
computes the functions in `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean`.
See `README.md` for what this does and does not show.
-/

open Aeneas Aeneas.Std Result
open core_types

namespace EmissionAeneas

/-- For every `u64` height the translated Rust succeeds (no overflow, no division by zero) and
returns the model's value. -/
@[step]
theorem scheduled_supply_after_spec (h : Std.U64) :
    emission.scheduled_supply_after h
      ⦃ r => r.val = MonetaryInvariants.scheduledSupplyAfter h.val ⦄ := by
  have hh : h.val ≤ MonetaryInvariants.U64_MAX := by
    simp only [MonetaryInvariants.U64_MAX]; scalar_tac
  obtain ⟨hMul, hAdd⟩ := MonetaryInvariants.intermediate_width h.val hh
  have hCap := MonetaryInvariants.supply_strict_cap h.val
  simp only [MonetaryInvariants.scheduledSupplyAfter, MonetaryInvariants.MAX_SUPPLY_CAP,
    MonetaryInvariants.FRONTIER_PERIOD_BLOCKS] at hMul hAdd hCap ⊢
  unfold emission.scheduled_supply_after
  simp only [emission.MAX_SUPPLY_CAP, emission.FRONTIER_PERIOD_BLOCKS]
  step*

/-- The same for the subsidy; the subtraction never underflows. -/
theorem subsidy_at_height_spec (h : Std.U64) :
    emission.subsidy_at_height h
      ⦃ r => r.val = MonetaryInvariants.subsidyAtHeight h.val ⦄ := by
  unfold emission.subsidy_at_height
  step as ⟨o, ho⟩
  split at ho
  · rename_i parent
    obtain ⟨hle, hval, -⟩ := ho
    have hsucc : h.val = parent.val + 1 := by scalar_tac
    have hmono := MonetaryInvariants.supply_monotone parent.val (parent.val + 1) (by omega)
    rw [hsucc]
    simp only [MonetaryInvariants.subsidyAtHeight]
    step as ⟨a, ha⟩
    step as ⟨b, hb⟩
    rw [hsucc] at ha
    step as ⟨r, hr⟩
    omega
  · have h0 : h.val = 0 := by scalar_tac
    simp [h0, MonetaryInvariants.subsidyAtHeight]

private theorem exists_ok {α : Type} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ r, m = ok r ∧ p r := by
  cases m using Result.cases with
  | ret r => exact ⟨r, rfl, by simpa using h⟩
  | vis e k => simp at h
  | div => simp at h

/-- For every `u64` height, both Rust functions return a value (they never panic or overflow)
and it is the value in `EmissionSpec`. Stated without Aeneas's specification notation. -/
def EmissionMatchesStmt : Prop :=
  ∀ h : Std.U64,
    (∃ r, emission.scheduled_supply_after h = ok r ∧
      r.val = MonetaryInvariants.scheduledSupplyAfter h.val) ∧
    (∃ r, emission.subsidy_at_height h = ok r ∧
      r.val = MonetaryInvariants.subsidyAtHeight h.val)

theorem emission_matches : EmissionMatchesStmt := fun h =>
  ⟨exists_ok (scheduled_supply_after_spec h), exists_ok (subsidy_at_height_spec h)⟩

end EmissionAeneas

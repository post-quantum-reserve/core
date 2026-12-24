import RulesAeneas.RustSpec
import MonetaryInvariants.EmissionProofs

/-!
`emission.rs` computes the locked schedule for every `u64` height: the product and the sum fit in
`u128`, the last cast loses nothing, and the subtraction never underflows.
-/

open Aeneas Aeneas.Std Result
open core_types

namespace RulesAeneas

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

end RulesAeneas

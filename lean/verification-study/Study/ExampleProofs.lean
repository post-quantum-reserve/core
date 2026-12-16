import Study.AccountingProofs
import Study.ChoiceProofs

namespace Accounting

/-- Witness for a nonempty history with a real underclaim, then 719 empty blocks. -/
theorem wait_blocks (k : Nat) : ∃ s, History (1+k) [50] 0 s := by
  induction k with
  | zero =>
    exact ⟨_, History.block (coinbase := [50]) History.genesis (Moves.done []) (by decide)⟩
  | succ k ih =>
    obtain ⟨s, hs⟩ := ih
    exact ⟨_, History.block (coinbase := []) hs (Moves.done [50]) (Nat.zero_le _)⟩

/-- At 721, two branches with the same parent: leave 50 alone or spend 50,
    returning 32, burning 17 and paying 1 in fees. The miner claims 1. -/
theorem two_histories :
    ∃ s t, History 721 [50] 0 s ∧ History 721 [1,32] 17 t ∧ s = t := by
  obtain ⟨short, parent⟩ := wait_blocks 719
  have a : History 721 [50] 0 (short + (subsidy 721 + 0 - 0)) :=
    History.block (coinbase := []) parent (Moves.done [50]) (Nat.zero_le _)
  have batch : Moves [50] [32] 1 17 :=
    Moves.spend (kept := []) (taken := [50]) (made := [32]) (fee := 1)
      (burn := 17) (List.Perm.refl _) (by decide) (Moves.done _)
  have b : History 721 [1,32] 17 (short + (subsidy 721 + 1 - 1)) :=
    History.block (coinbase := [1]) parent batch (by decide)
  exact ⟨_, _, a, b, by omega⟩

/-- The stronger equality that ignores burned value and unclaimed rewards is false. -/
theorem live_only_false :
    ¬ (∀ {h live burn short}, History h live burn short → total live = scheduled h) := by
  intro property
  obtain ⟨_, _, a, b, _⟩ := two_histories
  have eq := (property a).trans (property b).symm
  exact (by decide : total [50] ≠ total [1,32]) eq

/-- Exercise the adjacent-height example discussed in #142. -/
theorem offset_differs :
    (cap * 6253 + 128) / (6253 + period) = scheduled 6253 + 1 ∧
    (cap * 6254 + 128) / (6254 + period) = scheduled 6254 := by decide

end Accounting

namespace Choice

/-- Three competing offers, with no single input shared across all three. -/
theorem triangle :
    AtMostOnce [a,b,c] ∧
    (¬ ∃ i, i ∈ a.inputs ∧ i ∈ b.inputs ∧ i ∈ c.inputs) ∧
    Feasible [a,b,c] [a] ∧ Feasible [a,b,c] [b] ∧ Feasible [a,b,c] [c] := by
  refine ⟨(check_iff _).mp (by decide), ?_, ?_, ?_, ?_⟩
  · simp [a,b,c]
    <;> omega
  all_goals simp [Feasible]

/-- The extra offer d can coexist with a. Both carry the same job. -/
theorem independent_funding :
    Feasible [a,b,c,d] [a,d] ∧ ¬ AtMostOnce [a,b,c,d] := by
  constructor
  · simp [Feasible, Disjoint, a, d]
  · rw [← check_iff _]
    decide

end Choice

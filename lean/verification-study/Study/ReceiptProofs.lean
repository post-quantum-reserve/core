import Study.ReceiptSpec

namespace Receipt

theorem same_receipt :
    visible declined = visible cheaper ∧ best declined = 10100 ∧ best cheaper = 9900 ∧
    bestPaid declined = true ∧ bestPaid cheaper = false := by decide

/-- Some true = optimal, some false = suboptimal, none = unknown.
    Any decisive answer must be right in every world consistent with the view.
    This theorem is local to the stated receipt. -/
theorem must_abstain : MustAbstainStmt := by
  intro reader sound
  cases h : reader (visible declined) with
  | none => rfl
  | some ans =>
    have eq := (sound declined ans h).trans (sound cheaper ans h).symm
    exact False.elim ((by decide : bestPaid declined ≠ bestPaid cheaper) eq)

end Receipt

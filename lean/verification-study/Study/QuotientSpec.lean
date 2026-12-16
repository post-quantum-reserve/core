import Study.AccountingSpec
namespace Accounting

/-- Arithmetic description of a proposed small checker, using no division. -/
def accepts (h q : Nat) : Bool :=
  decide (q < cap ∧ q * (h + period) ≤ cap * h ∧ cap * h < (q+1) * (h + period))

def ExactChecker : Prop := ∀ h q, accepts h q = true ↔ q = scheduled h

/-- The q < cap check is performed before q+1. The height is widened first. -/
def Fits : Prop := ∀ h q : Nat, h < 2^64 → q < cap →
  h + period < 2^128 ∧ q + 1 < 2^64 ∧ cap*h < 2^128 ∧
  q * (h + period) < 2^128 ∧ (q+1) * (h + period) < 2^128

end Accounting

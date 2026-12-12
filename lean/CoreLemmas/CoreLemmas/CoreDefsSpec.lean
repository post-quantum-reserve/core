namespace CoreLemmas

/-- Recursive sum of natural-number monetary amounts (`G1` spec-locked definition). -/
def sumAmounts : List Nat → Nat
  | [] => 0
  | v :: vs => v + sumAmounts vs

/-- Pure list duplicate-freeness predicate without external library imports (`G1` spec-locked definition). -/
def noDuplicates : List Nat → Prop
  | [] => True
  | x :: xs => x ∉ xs ∧ noDuplicates xs

end CoreLemmas

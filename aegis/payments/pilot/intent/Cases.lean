import Intent
namespace Aegis.Intent

-- Synthetic identifiers. Two 22-byte scripts with fixed 00 14 prefix and different final byte.
def pay : Destination := ⟨1, (20 <<< 160) + 1, 50000⟩
def instruction : Instruction := ⟨pay, 1000, 51000⟩
def base : Facts := ⟨pay, some 200000, .owned 149000, true⟩
def other : BitVec 176 := (20 <<< 160) + 2

def check (x : Facts) (v : Verdict) (fee debit : Option Nat)
    (script ownerGap feeFail debitFail inputGap : Bool)
    (a : Instruction := instruction) : Prop :=
  let r := inspect a x
  r.verdict = v ∧
  r = ⟨⟨fee,debit,false⟩,false,script,false,false,feeFail,debitFail,false,inputGap,ownerGap⟩

theorem controls :
    check base .matches (some 1000) (some 51000) false false false false false ∧
    check { base with change := .owned 148999 } .reject (some 1001) (some 51001)
      false false true true false ∧
    check { base with change := .unverified 149000 } .unknown (some 1000) none
      false true false false false ∧
    check (replace base other) .reject (some 1000) (some 51000) true false false false false ∧
    check (replace { base with change := .unverified 149000 } other) .reject (some 1000) none
      true true false false false ∧
    check { base with funding := none } .unknown none none false false false false true ∧
    check { base with funding := some 51000, change := .absent } .matches (some 1000) (some 51000)
      false false false false false ∧
    check base .reject (some 1000) (some 51000) false false false true false
      { instruction with debitCap := 50999 } ∧
    check base .reject (some 1000) (some 51000) false false true false false
      { instruction with feeCap := 999 } := by
  unfold check
  decide +kernel

#print axioms controls
end Aegis.Intent

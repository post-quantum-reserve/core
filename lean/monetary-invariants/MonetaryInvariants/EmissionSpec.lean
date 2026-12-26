/-
EmissionSpec.lean

Spec-locked statements for the emission schedule in
`rfcs/specs/wave2-tier1-consensus.md` §5 (Testnet v0; the Mainnet parameters
stay open under #126).

Scope:

* All arithmetic is unbounded `Nat`. `IntermediateWidthStmt` gives the widths a
  `u128` implementation needs for every `u64` height. It does not prove that
  `crates/core-types/src/emission.rs` computes these functions:
  `verification/rules-aeneas` does, for the Lean translation of that file. CI
  also compares the two on the §5 anchors, and the Rust tests apply the
  `QuotientCheckStmt` inequality at further heights. Both are samples.
* Coinbase rules (`coinbase ≤ subsidy + fees`) belong to `SpendSpec` (#114).

This file imports nothing, so another package can state rules over
`subsidyAtHeight` without pulling in other modules.
Nothing in this file is a proof. Proofs live in `EmissionProofs.lean`.
-/

namespace MonetaryInvariants

/-! ## Constants -/

/-- `C`: hard supply cap in atoms (`21,000,000 × 10⁸`). -/
def MAX_SUPPLY_CAP : Nat := 2100000000000000

/-- `K`: ten nominal years of blocks at 120 s (`10 × 262,980`). Half the cap is
scheduled by this height. -/
def FRONTIER_PERIOD_BLOCKS : Nat := 2629800

/-- Largest height a `u64` can hold. -/
def U64_MAX : Nat := 2 ^ 64 - 1

/-- `H = (C / 300 − 1) · K`: height of the last positive subsidy within `u64`. -/
def FINAL_POSITIVE_U64_HEIGHT : Nat := 18408599999997370200

/-- `(C − 1) · K`: height of the last positive subsidy over all of `Nat`. -/
def FINAL_POSITIVE_HEIGHT : Nat := (MAX_SUPPLY_CAP - 1) * FRONTIER_PERIOD_BLOCKS

/-! ## Schedule -/

/-- Total atoms scheduled by blocks `0 .. h` inclusive: `⌊C · h / (h + K)⌋`. -/
def scheduledSupplyAfter (h : Nat) : Nat :=
  MAX_SUPPLY_CAP * h / (h + FRONTIER_PERIOD_BLOCKS)

/-- Atoms block `h` may create. Genesis pays nothing. -/
def subsidyAtHeight : Nat → Nat
  | 0 => 0
  | h + 1 => scheduledSupplyAfter (h + 1) - scheduledSupplyAfter h

/-- Block-by-block sum `∑_{i=1}^h subsidyAtHeight i`. -/
def cumulativeBlockSupply : Nat → Nat
  | 0 => 0
  | h + 1 => cumulativeBlockSupply h + subsidyAtHeight (h + 1)

/-! ## Locked statements -/

/-- Locked Statement 1: genesis has no supply and pays no subsidy. -/
def GenesisZeroStmt : Prop :=
  scheduledSupplyAfter 0 = 0 ∧ subsidyAtHeight 0 = 0

/-- Locked Statement 2: scheduled supply is strictly below the cap at every height. -/
def SupplyStrictCapStmt : Prop :=
  ∀ h : Nat, scheduledSupplyAfter h < MAX_SUPPLY_CAP

/-- Locked Statement 3: scheduled supply never decreases, so the subsidy
subtraction never underflows. -/
def SupplyMonotoneStmt : Prop :=
  ∀ h₁ h₂ : Nat, h₁ ≤ h₂ → scheduledSupplyAfter h₁ ≤ scheduledSupplyAfter h₂

/-- Locked Statement 4: the subsidies paid block by block add up to exactly the
scheduled supply. -/
def SupplyTelescopesStmt : Prop :=
  ∀ h : Nat, cumulativeBlockSupply h = scheduledSupplyAfter h

/-- Locked Statement 5: after genesis a later subsidy exceeds an earlier one by at
most one atom. Flooring makes a strictly non-increasing claim false. -/
def SubsidyAlmostAntitoneStmt : Prop :=
  ∀ h₁ h₂ : Nat, 1 ≤ h₁ → h₁ ≤ h₂ → subsidyAtHeight h₂ ≤ subsidyAtHeight h₁ + 1

/-- Locked Statement 6: exact milestones. After `K · (2ⁿ − 1)` blocks, all but
`C / 2ⁿ` is scheduled, for `n = 1 ..= 14`. -/
def DyadicMilestonesStmt : Prop :=
  ∀ n : Nat, 1 ≤ n → n ≤ 14 →
    scheduledSupplyAfter (FRONTIER_PERIOD_BLOCKS * (2 ^ n - 1)) =
      MAX_SUPPLY_CAP - MAX_SUPPLY_CAP / 2 ^ n

/-- Locked Statement 7: within `u64`, block `H` pays the last atom, leaving 300
atoms unscheduled, and every later height pays nothing. -/
def U64PlateauStmt : Prop :=
  subsidyAtHeight FINAL_POSITIVE_U64_HEIGHT = 1 ∧
  (∀ h : Nat, FINAL_POSITIVE_U64_HEIGHT ≤ h → h ≤ U64_MAX →
    scheduledSupplyAfter h = MAX_SUPPLY_CAP - 300) ∧
  ∀ h : Nat, FINAL_POSITIVE_U64_HEIGHT < h → h ≤ U64_MAX → subsidyAtHeight h = 0

/-- Locked Statement 8: over all heights, block `(C − 1) · K` pays the last atom,
leaving one atom unscheduled, and every later height pays nothing. -/
def FinalPlateauStmt : Prop :=
  subsidyAtHeight FINAL_POSITIVE_HEIGHT = 1 ∧
  (∀ h : Nat, FINAL_POSITIVE_HEIGHT ≤ h →
    scheduledSupplyAfter h = MAX_SUPPLY_CAP - 1) ∧
  ∀ h : Nat, FINAL_POSITIVE_HEIGHT < h → subsidyAtHeight h = 0

/-- Locked Statement 9: a division-free check that accepts exactly the scheduled
supply: `q · (h + K) ≤ C · h < (q + 1) · (h + K)`. -/
def QuotientCheckStmt : Prop :=
  ∀ h q : Nat,
    (q * (h + FRONTIER_PERIOD_BLOCKS) ≤ MAX_SUPPLY_CAP * h ∧
      MAX_SUPPLY_CAP * h < (q + 1) * (h + FRONTIER_PERIOD_BLOCKS)) ↔
    q = scheduledSupplyAfter h

/-- Locked Statement 10: for every `u64` height the product fits in 115 bits and the
divisor in 65 bits, so widening to `u128` first cannot overflow. -/
def IntermediateWidthStmt : Prop :=
  ∀ h : Nat, h ≤ U64_MAX →
    MAX_SUPPLY_CAP * h < 2 ^ 115 ∧ h + FRONTIER_PERIOD_BLOCKS < 2 ^ 65

end MonetaryInvariants

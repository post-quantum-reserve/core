import MonetaryInvariants.EmissionSpec

/-!
# Pure `Nat` models of the extracted emission functions

Pure counterparts of the four functions in
`EmissionAeneas.Generated` (the unmodified Charon+Aeneas extraction of
`crates/core-types/src/emission.rs`). Each model mirrors the Rust control
flow exactly: the `epoch >= 33` guard, the shift modelled as division by
`2 ^ epoch`, and the `while` loop as a fold over the capped epoch range.

`EmissionAeneas.PureEquivalence` proves these models equal the
spec-locked `MonetaryInvariants.EmissionSpec` definitions for all inputs,
and `EmissionAeneas.MonadicEquivalence` proves the extracted monadic
functions return these models' values without ever failing (no panic, no
`u64` overflow).
-/

namespace EmissionAeneas

open MonetaryInvariants

/-- Rust `TERMINAL_HALVING_EPOCH`. -/
def terminalHalvingEpoch : Nat := 33

/-- Pure model of Rust `epoch_subsidy`:
`if epoch >= TERMINAL_HALVING_EPOCH { 0 } else { INITIAL_SUBSIDY >> epoch }`.
The `>>` is modelled as division by `2 ^ epoch`, exact for `epoch < 64`
(the shift is only evaluated below epoch 33). -/
def epochSubsidyRust (epoch : Nat) : Nat :=
  if epoch >= terminalHalvingEpoch then 0 else initialSubsidy / (2 ^ epoch)

/-- Pure model of Rust `block_subsidy`:
`epoch_subsidy(height / HALVING_INTERVAL)`. -/
def blockSubsidyRust (height : Nat) : Nat :=
  epochSubsidyRust (height / halvingInterval)

/-- Pure model of the `while` loop in Rust `cumulative_epoch_supply`, as a
fold over the capped epoch range `0 .. min(epochs, TERMINAL_HALVING_EPOCH)`. -/
def cumulativeEpochSupplyRust (epochs : Nat) : Nat :=
  (List.range (Nat.min epochs terminalHalvingEpoch)).foldl
    (fun total e => total + halvingInterval * epochSubsidyRust e) 0

/-- Pure model of Rust `cumulative_block_supply`:
`cumulative_epoch_supply(height / HALVING_INTERVAL)
  + (height % HALVING_INTERVAL) * epoch_subsidy(height / HALVING_INTERVAL)`. -/
def cumulativeBlockSupplyRust (height : Nat) : Nat :=
  cumulativeEpochSupplyRust (height / halvingInterval)
    + (height % halvingInterval) * epochSubsidyRust (height / halvingInterval)

end EmissionAeneas

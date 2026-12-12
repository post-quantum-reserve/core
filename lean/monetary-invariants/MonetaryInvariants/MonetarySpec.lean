import CoreLemmas.CoreDefsSpec

namespace MonetaryInvariants

/-- Architecture-neutral value transition (spent inputs, deterministic block subsidy, newly created outputs). -/
structure ValueTransition where
  inputs : List Nat
  subsidy : Nat
  outputs : List Nat
  deriving Repr, DecidableEq

/-- Value conservation predicate: total outputs equal total inputs plus deterministic subsidy. -/
def ValidValueTransition (t : ValueTransition) : Prop :=
  CoreLemmas.sumAmounts t.outputs = CoreLemmas.sumAmounts t.inputs + t.subsidy

/-- Hard supply cap state transition across blocks. -/
structure SupplyState where
  supplyCap : Nat
  circulatingSupply : Nat
  nextBlockSubsidy : Nat
  deriving Repr, DecidableEq

/-- Valid emission predicate: next subsidy never pushes circulating supply past the hard cap. -/
def ValidEmissionStep (s : SupplyState) : Prop :=
  s.circulatingSupply + s.nextBlockSubsidy ≤ s.supplyCap

/-- Spend-set transition preventing double-spends across confirmed history. -/
structure SpendTransition where
  spentIds : List Nat
  newSpendIds : List Nat
  deriving Repr, DecidableEq

/-- Valid spend batch: no new spend ID was previously spent and no duplicates appear in the batch. -/
def ValidSpendBatch (st : SpendTransition) : Prop :=
  (∀ id, id ∈ st.newSpendIds → id ∉ st.spentIds) ∧
  CoreLemmas.noDuplicates st.newSpendIds

/-- Locked Constitutional Statement 1: `conservation_of_value`. -/
def ConservationOfValueStmt : Prop :=
  ∀ (t : ValueTransition),
    ValidValueTransition t →
    CoreLemmas.sumAmounts t.outputs ≤ CoreLemmas.sumAmounts t.inputs + t.subsidy ∧
    CoreLemmas.sumAmounts t.inputs + t.subsidy ≤ CoreLemmas.sumAmounts t.outputs

/-- Locked Constitutional Statement 2: `supply_cap_bound`. -/
def SupplyCapBoundStmt : Prop :=
  ∀ (s : SupplyState),
    ValidEmissionStep s →
    s.circulatingSupply ≤ s.supplyCap ∧
    s.circulatingSupply + s.nextBlockSubsidy ≤ s.supplyCap

/-- Locked Constitutional Statement 3: `no_double_spend`. -/
def NoDoubleSpendStmt : Prop :=
  ∀ (st : SpendTransition) (id : Nat),
    ValidSpendBatch st →
    id ∈ st.newSpendIds →
    id ∉ st.spentIds

end MonetaryInvariants

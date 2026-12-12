import MonetaryInvariants

-- Vero-style statement-type pinning: fail if any *Proofs.lean weakens or alters a locked SpecStmt.
example : MonetaryInvariants.ConservationOfValueStmt := MonetaryInvariants.conservation_of_value
example : MonetaryInvariants.SupplyCapBoundStmt := MonetaryInvariants.supply_cap_bound
example : MonetaryInvariants.NoDoubleSpendStmt := MonetaryInvariants.no_double_spend
example : MonetaryInvariants.EpochSubsidyZeroAfter33Stmt := MonetaryInvariants.epoch_subsidy_zero_after_33
example : MonetaryInvariants.CumulativeEpochSupplyLeCapStmt := MonetaryInvariants.cumulative_epoch_supply_le_cap
example : MonetaryInvariants.CumulativeBlockSupplyLeCapStmt := MonetaryInvariants.cumulative_block_supply_le_cap
example : MonetaryInvariants.MerkleCompletenessStmt := MonetaryInvariants.merkle_completeness
example : MonetaryInvariants.MerkleBindingSoundnessStmt := MonetaryInvariants.merkle_binding_soundness

#print axioms MonetaryInvariants.conservation_of_value
#print axioms MonetaryInvariants.supply_cap_bound
#print axioms MonetaryInvariants.no_double_spend
#print axioms MonetaryInvariants.epoch_subsidy_zero_after_33
#print axioms MonetaryInvariants.cumulative_epoch_supply_le_cap
#print axioms MonetaryInvariants.cumulative_block_supply_eq_partial
#print axioms MonetaryInvariants.cumulative_block_supply_le_cap
#print axioms MonetaryInvariants.merkle_completeness
#print axioms MonetaryInvariants.merkle_binding_soundness

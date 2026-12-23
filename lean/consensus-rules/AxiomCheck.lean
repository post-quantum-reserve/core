import ConsensusRules

#print axioms ConsensusRules.expand_canonical_range
#print axioms ConsensusRules.canonical_injective
#print axioms ConsensusRules.compress_canonical
#print axioms ConsensusRules.compress_monotone
#print axioms ConsensusRules.expected_nbits_canonical
#print axioms ConsensusRules.asert_range
#print axioms ConsensusRules.asert_schedule_fixed_point
#print axioms ConsensusRules.asert_half_life
#print axioms ConsensusRules.asert_time_monotone
#print axioms ConsensusRules.asert_height_antitone
#print axioms ConsensusRules.timestamps_monotone
#print axioms ConsensusRules.template_timestamp_valid
#print axioms ConsensusRules.no_seven_equal_timestamps
-- A wrong candidate fails each locked statement (required by Axioms.lean, L-261216-qzii)
#print axioms ConsensusRules.any_u32_fails_expand_range
#print axioms ConsensusRules.any_u32_fails_injective
#print axioms ConsensusRules.constant_fails_compress_canonical
#print axioms ConsensusRules.low_bytes_fail_compress_monotone
#print axioms ConsensusRules.unclamped_fails_expected_nbits
#print axioms ConsensusRules.unclamped_fails_range
#print axioms ConsensusRules.no_height_fails_fixed_point
#print axioms ConsensusRules.unclamped_fails_half_life
#print axioms ConsensusRules.negated_time_fails_time_monotone
#print axioms ConsensusRules.added_height_fails_height_antitone
#print axioms ConsensusRules.any_history_fails_timestamps_monotone
#print axioms ConsensusRules.local_clock_fails_template
#print axioms ConsensusRules.no_mtp_fails_no_seven_equal
-- Hypotheses are needed and reachable
#print axioms ConsensusRules.compress_needs_range_low
#print axioms ConsensusRules.compress_needs_range_high
#print axioms ConsensusRules.compress_not_exact
#print axioms ConsensusRules.floor_opt_needs_bound
#print axioms ConsensusRules.compress_monotone_needs_order
#print axioms ConsensusRules.asert_raw_exceeds_max
#print axioms ConsensusRules.asert_raw_below_min
#print axioms ConsensusRules.fixed_point_needs_range
#print axioms ConsensusRules.half_life_needs_clamp
#print axioms ConsensusRules.time_monotone_needs_order
#print axioms ConsensusRules.height_antitone_needs_order
#print axioms ConsensusRules.six_equal_valid
#print axioms ConsensusRules.six_equal_possible
#print axioms ConsensusRules.monotone_needs_validity
#print axioms ConsensusRules.template_needs_ceiling
-- Both packages define the same compact target
#print axioms ConsensusRules.wire_expand_eq
#print axioms ConsensusRules.wire_compress_eq
#print axioms ConsensusRules.wire_canonicalNBits_eq
-- SpendSpec
#print axioms ConsensusRules.Spend.spend_exact
#print axioms ConsensusRules.Spend.block_exact
#print axioms ConsensusRules.Spend.spend_conserves
#print axioms ConsensusRules.Spend.block_conserves
#print axioms ConsensusRules.Spend.chain_supply
#print axioms ConsensusRules.Spend.no_double_spend
#print axioms ConsensusRules.Spend.input_provenance
#print axioms ConsensusRules.Spend.created_fresh
#print axioms ConsensusRules.Spend.key_binding
#print axioms ConsensusRules.Spend.wrong_key_rejects
#print axioms ConsensusRules.Spend.cross_scheme_rejects
-- SpendSpec non-vacuity (L-261216-qzii)
#print axioms ConsensusRules.Spend.vectors_expected
#print axioms ConsensusRules.Spend.maturity_reached
#print axioms ConsensusRules.Spend.coinbase_checked_last
#print axioms ConsensusRules.Spend.txA_accepted
#print axioms ConsensusRules.Spend.cbEmpty_accepted
#print axioms ConsensusRules.Spend.spend_exact_nonvacuous
#print axioms ConsensusRules.Spend.block_exact_nonvacuous
#print axioms ConsensusRules.Spend.spend_conserves_nonvacuous
#print axioms ConsensusRules.Spend.block_conserves_nonvacuous
#print axioms ConsensusRules.Spend.chain_supply_nonvacuous
#print axioms ConsensusRules.Spend.no_double_spend_nonvacuous
#print axioms ConsensusRules.Spend.input_provenance_nonvacuous
#print axioms ConsensusRules.Spend.created_fresh_nonvacuous
#print axioms ConsensusRules.Spend.key_binding_nonvacuous
#print axioms ConsensusRules.Spend.wrong_key_rejects_nonvacuous
#print axioms ConsensusRules.Spend.cross_scheme_rejects_nonvacuous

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
-- WeightSpec (#114, #65)
#print axioms ConsensusRules.Weight.block_weight_exact
#print axioms ConsensusRules.Weight.weight_valid_iff
#print axioms ConsensusRules.Weight.wire_bound
#print axioms ConsensusRules.Weight.sig_inputs_bound
#print axioms ConsensusRules.Weight.loose_spendable_bound
#print axioms ConsensusRules.Weight.spendable_bound
#print axioms ConsensusRules.Weight.spendable_overflow
#print axioms ConsensusRules.Weight.boundary_blocks
#print axioms ConsensusRules.Weight.framed_loose_hypothesis
-- WeightSpec non-vacuity (L-261216-qzii)
#print axioms ConsensusRules.Weight.block_weight_exact_refutes
#print axioms ConsensusRules.Weight.limit_is_reached
#print axioms ConsensusRules.Weight.weight_valid_iff_refutes
#print axioms ConsensusRules.Weight.wire_bound_refutes
#print axioms ConsensusRules.Weight.sig_inputs_bound_refutes
#print axioms ConsensusRules.Weight.loose_spendable_bound_refutes
#print axioms ConsensusRules.Weight.loose_spendable_bound_needs_bytes
#print axioms ConsensusRules.Weight.loose_spendable_bound_reached
#print axioms ConsensusRules.Weight.spendable_bound_refutes
#print axioms ConsensusRules.Weight.spendable_bound_needs_framing
#print axioms ConsensusRules.Weight.spendable_overflow_refutes
#print axioms ConsensusRules.Weight.boundary_blocks_refutes

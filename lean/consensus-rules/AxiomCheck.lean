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
-- Non-vacuity refutations (L-261216-qzii)
#print axioms ConsensusRules.expand_range_needs_canonical
#print axioms ConsensusRules.injective_needs_canonical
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

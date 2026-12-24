import WireCodec

#print axioms WireCodec.lawful_stmt
#print axioms WireCodec.bijection_stmt
#print axioms WireCodec.layout_stmt
#print axioms WireCodec.lengths_stmt
#print axioms WireCodec.limits_stmt
#print axioms WireCodec.nbits_stmt
#print axioms WireCodec.merkle_tags_stmt
#print axioms WireCodec.hash_input_stmt
#print axioms WireCodec.primitives_stmt
#print axioms WireCodec.hash_layout_stmt
#print axioms WireCodec.identifiers_stmt
#print axioms WireCodec.domain_root_stmt
#print axioms WireCodec.wtxid_binds_stmt
#print axioms WireCodec.message_binds_stmt
#print axioms WireCodec.roots_bind_stmt
-- Non-vacuity refutations (L-261216-qzii)
#print axioms WireCodec.collision_irrefl
#print axioms WireCodec.hash_input_needs_tag
#print axioms WireCodec.wtxid_needs_collision
#print axioms WireCodec.message_needs_collision
#print axioms WireCodec.roots_need_collision
#print axioms WireCodec.loose_compactSize_not_lawful
#print axioms WireCodec.loose_scheme_not_lawful
#print axioms WireCodec.bijection_needs_lawful
#print axioms WireCodec.nbits_range_needs_canonical
-- A wrong definition that each locked predicate rejects
#print axioms WireCodec.loose_compactSize_fails_lawful
#print axioms WireCodec.trailing_bytes_fail_bijection
#print axioms WireCodec.swapped_txIn_fails_layout
#print axioms WireCodec.old_sighash_fails_lengths
#print axioms WireCodec.long_burn_fails_limits
#print axioms WireCodec.loose_witness_count_fails_limits
#print axioms WireCodec.uncapped_nbits_fails
#print axioms WireCodec.leaf_as_node_fails_merkle_tags
#print axioms WireCodec.shared_tag_fails_hash_input
#print axioms WireCodec.flat_root_fails_domain_root
#print axioms WireCodec.witness_only_fails_wtxid
#print axioms WireCodec.no_index_fails_message
#print axioms WireCodec.count_only_fails_roots
#print axioms WireCodec.big_endian_fails_primitives
#print axioms WireCodec.moved_tag_fails_hash_layout
#print axioms WireCodec.swapped_wtxid_fails_identifiers
#print axioms WireCodec.double_hash_fails_identifiers

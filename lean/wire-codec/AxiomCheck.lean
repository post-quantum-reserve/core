import WireCodec

#print axioms WireCodec.lawful_stmt
#print axioms WireCodec.bijection_stmt
#print axioms WireCodec.layout_stmt
#print axioms WireCodec.lengths_stmt
#print axioms WireCodec.nbits_stmt
#print axioms WireCodec.merkle_tags_stmt
#print axioms WireCodec.hash_input_stmt
#print axioms WireCodec.domain_root_stmt
#print axioms WireCodec.wtxid_binds_stmt
#print axioms WireCodec.message_binds_stmt
#print axioms WireCodec.roots_bind_stmt
-- Non-vacuity refutations (L-261216-qzii)
#print axioms WireCodec.collision_irrefl
#print axioms WireCodec.hash_input_needs_tag
#print axioms WireCodec.shared_tag_rejected
#print axioms WireCodec.wtxid_needs_collision
#print axioms WireCodec.message_needs_collision
#print axioms WireCodec.roots_need_collision
#print axioms WireCodec.loose_compactSize_not_lawful
#print axioms WireCodec.loose_scheme_not_lawful
#print axioms WireCodec.bijection_needs_lawful
#print axioms WireCodec.nbits_range_needs_canonical

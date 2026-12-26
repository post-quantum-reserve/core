import DomainMerkle

#print axioms DomainMerkle.completeness
#print axioms DomainMerkle.completeness_stmt
#print axioms DomainMerkle.binding
#print axioms DomainMerkle.binding_stmt
#print axioms DomainMerkle.soundness
#print axioms DomainMerkle.soundness_stmt
#print axioms DomainMerkle.verify_reject_of_ge
#print axioms DomainMerkle.padding_soundness
#print axioms DomainMerkle.padding_soundness_full
#print axioms DomainMerkle.padding_stmt
#print axioms DomainMerkle.pow2_depth_pred_lt
#print axioms DomainMerkle.singleton_locality
#print axioms DomainMerkle.cross_depth_soundness_stmt
#print axioms DomainMerkle.retaggedStmt_nodeTag_iff
#print axioms DomainMerkle.shallow_forgery_if_node_tag_is_leaf_tag
#print axioms DomainMerkle.deep_forgery_if_node_tag_is_leaf_tag
#print axioms DomainMerkle.cross_depth_fails_if_node_tag_is_leaf_tag
#print axioms DomainMerkle.cross_depth_hypotheses_reachable
-- A wrong candidate fails each locked statement (required by Axioms.lean, L-261216-qzii)
#print axioms DomainMerkle.off_by_one_fails_completeness
#print axioms DomainMerkle.accept_all_fails_soundness
#print axioms DomainMerkle.accept_all_fails_binding
#print axioms DomainMerkle.accept_all_fails_padding
#print axioms DomainMerkle.no_depth_check_fails_cross_depth

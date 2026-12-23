import Mersenne31

#print axioms Mersenne31.reduceStep_mod
#print axioms Mersenne31.fastReduce_eq_mod
#print axioms Mersenne31.fastReduce_closure
#print axioms Mersenne31.fastReduce3_eq_mod
#print axioms Mersenne31.fastReduce3_eq_fastReduce
#print axioms Mersenne31.field_closure
#print axioms Mersenne31.field_comm
#print axioms Mersenne31.field_assoc
#print axioms Mersenne31.field_distrib
#print axioms Mersenne31.field_identity_inverse
-- A wrong candidate fails each locked statement (required by Axioms.lean, L-261216-qzii)
#print axioms Mersenne31.low_bits_fail_reduce_step
#print axioms Mersenne31.no_final_sub_fails_eq_mod
#print axioms Mersenne31.no_final_sub_fails_closure
#print axioms Mersenne31.raw_add_fails_closure
#print axioms Mersenne31.sub_fails_comm
#print axioms Mersenne31.sub_fails_assoc
#print axioms Mersenne31.add_for_mul_fails_distrib
#print axioms Mersenne31.identity_neg_fails_inverse

import Mersenne31

-- Vero-style statement-type pinning: fail if any *Proofs.lean weakens or alters a locked SpecStmt.
example : Mersenne31.ReduceStepModStmt := Mersenne31.reduceStep_mod
example : Mersenne31.FastReduceEqModStmt := Mersenne31.fastReduce_eq_mod
example : Mersenne31.FastReduceClosureStmt := Mersenne31.fastReduce_closure
example : Mersenne31.FieldClosureStmt := Mersenne31.field_closure
example : Mersenne31.FieldCommStmt := Mersenne31.field_comm
example : Mersenne31.FieldAssocStmt := Mersenne31.field_assoc
example : Mersenne31.FieldDistribStmt := Mersenne31.field_distrib
example : Mersenne31.FieldIdentityInverseStmt := Mersenne31.field_identity_inverse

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

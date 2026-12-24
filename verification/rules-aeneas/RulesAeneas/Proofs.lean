import RulesAeneas.DivRem
import RulesAeneas.NBits
import RulesAeneas.Codec
import RulesAeneas.Merkle

/-! The proofs of the statements in `Statements.lean`. -/

namespace RulesAeneas

theorem div_rem_matches : DivRemMatchesStmt := fun n d => returns (div_rem_spec n d)

theorem compress_matches : CompressMatchesStmt := fun t => returns (compress_spec t)

theorem expand_matches : ExpandMatchesStmt := fun n => returns (expand_spec n)

theorem header_read_matches : HeaderReadMatchesStmt := fun r => returns (header_read_spec r)

theorem merkle_root_matches : MerkleRootMatchesStmt :=
  fun _ _ _ _ _ hh hr leaves => returns (merkle_root_spec hh hr leaves)

end RulesAeneas

import Lake
open Lake DSL

package «consensus-rules» where
  -- A misspelt type in a signature is an error, not a new implicit variable.
  leanOptions := #[⟨`autoImplicit, false⟩]

require «wire-codec» from "../wire-codec"
require «monetary-invariants» from "../monetary-invariants"

@[default_target]
lean_lib ConsensusRules

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

@[default_target]
lean_exe «export-chain-vectors» where
  root := `ExportChainVectors

@[default_target]
lean_exe «export-weight-vectors» where
  root := `ExportWeightVectors

@[default_target]
lean_exe «export-spend-vectors» where
  root := `ExportSpendVectors

@[default_target]
lean_exe «export-valid-block-vectors» where
  root := `ExportValidBlockVectors

import Lake
open Lake DSL

package «consensus-rules»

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

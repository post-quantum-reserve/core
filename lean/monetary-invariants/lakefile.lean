import Lake
open Lake DSL

package «monetary-invariants»

require CoreLemmas from "../CoreLemmas"

@[default_target]
lean_lib MonetaryInvariants

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

@[default_target]
lean_exe «export-emission-vectors» where
  root := `ExportEmissionVectors

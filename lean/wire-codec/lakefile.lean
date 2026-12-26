import Lake
open Lake DSL

package «wire-codec» where
  -- A misspelt type in a signature is an error, not a new implicit variable.
  leanOptions := #[⟨`autoImplicit, false⟩]

require «domain-merkle» from "../domain-merkle"

@[default_target]
lean_lib WireCodec

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

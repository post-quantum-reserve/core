import Lake
open Lake DSL

package «wire-codec»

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

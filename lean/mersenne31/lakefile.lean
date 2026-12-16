import Lake
open Lake DSL

package «mersenne31»

@[default_target]
lean_lib Mersenne31

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

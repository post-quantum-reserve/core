import Lake
open Lake DSL

package «verification-study»

@[default_target]
lean_lib Study where
  roots := #[`Study, `AxiomCheck]

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

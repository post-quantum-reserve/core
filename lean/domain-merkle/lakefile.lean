import Lake
open Lake DSL

package «domain-merkle»

@[default_target]
lean_lib DomainMerkle

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

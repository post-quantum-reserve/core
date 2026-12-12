import Lake
open Lake DSL

package «wire-codec»

@[default_target]
lean_lib WireCodec

@[default_target]
lean_exe axioms where
  root := `Axioms

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

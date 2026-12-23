import Lake
open Lake DSL

package «aegis-checker» where
  -- A misspelt type in a signature is an error, not a new implicit variable.
  leanOptions := #[⟨`autoImplicit, false⟩]

@[default_target]
lean_lib AegisChecker

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors

@[default_target]
lean_exe «export-inputs» where
  root := `ExportInputs

@[default_target]
lean_exe «export-lifecycle-traces» where
  root := `ExportLifecycleTraces

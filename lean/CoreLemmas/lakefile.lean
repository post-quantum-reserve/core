import Lake
open Lake DSL

package CoreLemmas where
  -- A misspelt type in a signature is an error, not a new implicit variable.
  leanOptions := #[⟨`autoImplicit, false⟩]

@[default_target]
lean_lib CoreLemmas

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

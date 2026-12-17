import Lake
open Lake DSL

package CoreLemmas

@[default_target]
lean_lib CoreLemmas

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

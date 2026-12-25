import Lake
open Lake DSL

package «slh-verify-aeneas»

-- The commit of the Aeneas release in `../rules-aeneas/install.sh`. Change both together.
require aeneas from git "https://github.com/AeneasVerif/aeneas" @
  "7d2dc3990a5947c7769da8ef5e16c028fc49b592" / "backends/lean"

@[default_target]
lean_lib SlhVerifyAeneas

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

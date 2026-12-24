import Lake
open Lake DSL

package «rules-aeneas»

-- The commit of the Aeneas release in `install.sh`. Change both together.
require aeneas from git "https://github.com/AeneasVerif/aeneas" @
  "7d2dc3990a5947c7769da8ef5e16c028fc49b592" / "backends/lean"

require «monetary-invariants» from "../../lean/monetary-invariants"

require «wire-codec» from "../../lean/wire-codec"

@[default_target]
lean_lib RulesAeneas

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

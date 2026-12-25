import Lake
open Lake DSL

package «emission-aeneas»

-- The commit of the Aeneas release in `install.sh`. Change both together.
require aeneas from git "https://github.com/AeneasVerif/aeneas" @
  "7d2dc3990a5947c7769da8ef5e16c028fc49b592" / "backends/lean"

require «monetary-invariants» from "../../lean/monetary-invariants"

@[default_target]
lean_lib EmissionAeneas

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

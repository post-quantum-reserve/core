import Lake
open Lake DSL

package «emission-aeneas»

-- The Aeneas Lean backend, pinned to the exact Aeneas commit whose
-- release tarball produced `EmissionAeneas/Generated.lean`
-- (release `nightly-2026.12.07-7d2dc39`; see README "Extraction record").
require aeneas from git "https://github.com/AeneasVerif/aeneas" @ "7d2dc3990a5947c7769da8ef5e16c028fc49b592" / "backends/lean"

require CoreLemmas from "../CoreLemmas"
require «monetary-invariants» from "../monetary-invariants"

@[default_target]
lean_lib EmissionAeneas

@[default_target]
lean_exe axioms where
  root := `Axioms

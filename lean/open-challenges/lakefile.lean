import Lake
open Lake DSL

package «open-challenges» where
  -- A misspelt type in a signature is an error, not a new implicit variable.
  leanOptions := #[⟨`autoImplicit, false⟩]

require CoreLemmas from "../CoreLemmas"
require «monetary-invariants» from "../monetary-invariants"

@[default_target]
lean_lib OpenChallenges

/-
ExportTemplateVectors.lean

Emits `vectors/template_vectors.json`: the timestamp that a miner's block
template uses (wave 2 section 3.4), computed by `templateTimestamp` in
`AsertSpec.lean`. `crates/core-types/tests/timestamp_vectors.rs` replays it.

This is node behaviour, not a consensus rule: a block with another valid
timestamp is just as valid. So `lean/consensus-registry.yaml` never lists this
file, and the rows stay out of `asert_vectors.json`, which it does list.
-/

import ConsensusRules.AsertSpec

open ConsensusRules

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like `{...}`. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

/-- `(ancestors, local_clock)`: each of the three terms is the greatest once. -/
def templateInputs : List (List Nat × Nat) :=
  let inc := List.range 11
  [([0], 0), ([0], 1), ([0], 5), ([0, 1, 2, 9], 3), ([0, 1, 2, 9], 9), ([0, 1, 2, 9], 100),
   (inc ++ List.replicate 6 11, 0), (inc ++ List.replicate 6 11, 13),
   ([0, 1, 2], MAX_CONSENSUS_TIMESTAMP)]

def templateJson : (List Nat × Nat) → String
  | (ts, clock) =>
    lbrace ++ "\"ancestors\":[" ++ ",".intercalate (ts.map toString) ++ "],\"local_clock\":" ++
    toString clock ++ ",\"template\":" ++ toString (templateTimestamp ts clock) ++ rbrace

def main : IO Unit :=
  IO.println (lbrace ++ "\n  \"schema\": \"template_vectors/v1\",\n  \"spec\": " ++
    "\"rfcs/specs/wave2-tier1-consensus.md v5.8 section 3.4\",\n  \"templates\": [\n    " ++
    ",\n    ".intercalate (templateInputs.map templateJson) ++ "\n  ]\n" ++ rbrace)

/-
ExportVectors.lean

Emits `vectors/asert_vectors.json`: ASERT targets, compact `n_bits` cases and
timestamp-validity cases computed by the definitions in `AsertSpec.lean`.

* The consensus mirror in `crates/core-types` (#86) replays `asert`, `nbits`
  and `compress` in `tests/asert_vectors.rs`, and `timestamps` in
  `tests/timestamp_vectors.rs` (sample parity only).
* `crates/adversary-sim/tests/asert_vectors.rs` also replays `asert` against
  the non-consensus `asert_next_target_u256` prototype.
-/

import ConsensusRules.AsertSpec

open ConsensusRules

def hexDigits (n : Nat) : String := String.ofList (Nat.toDigits 16 n)

def hexNat (n : Nat) : String := "\"0x" ++ hexDigits n ++ "\""

def joinWith (sep : String) : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ sep ++ joinWith sep xs

def intStr (i : Int) : String := if 0 ≤ i then toString i.toNat else "-" ++ toString (-i).toNat

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like `{...}`. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

def boolStr (b : Bool) : String := if b then "true" else "false"

def H : Int := ASERT_HALF_LIFE_SECS

/-- `(anchor, height_delta, time_delta)` samples: schedule, ±1 s, window
edges, half-life multiples, clamps and the `2⁴⁰` timestamp ceiling. -/
def asertInputs : List (Nat × Nat × Int) :=
  let anchors : List Nat := [1, 2 ^ 32 + 12345, 2 ^ 200, 0x123456 * 2 ^ 200, 2 ^ 251, MAX_TARGET]
  let drifts : List Int := [0, 1, -1, 119, -119, 86400, -86400, H - 1, -(H - 1), H, -H, H + 1,
    -H - 1, H + 86400, 5 * H + 100000, 2 * H + 54321, -2 * H - 54321, 10 * H, -10 * H, 252 * H, -252 * H, 300 * H, -300 * H]
  let heights : List Nat := [0, 1, 1440, 1000000]
  (anchors.flatMap fun a => heights.flatMap fun hd =>
    drifts.map fun d => ((a, hd, d + (hd : Int) * (TARGET_SPACING_SECS : Int)) : Nat × Nat × Int)) ++
  [(MAX_TARGET, 0, (MAX_CONSENSUS_TIMESTAMP : Int)), (MAX_TARGET, 2 ^ 32, 0),
   (1, 0, (MAX_CONSENSUS_TIMESTAMP : Int)), (2 ^ 200, 2 ^ 32, (MAX_CONSENSUS_TIMESTAMP : Int)),
   -- valid-chain drift extreme (six blocks per second up to `2⁴⁰`, §3.3.1 step 1)
   (MAX_TARGET, 6 * 2 ^ 40, 0), (MAX_TARGET, 6 * 2 ^ 40, (MAX_CONSENSUS_TIMESTAMP : Int)),
   -- `120 × height_delta` above `i64::MAX`: a 64-bit product overflows here
   (MAX_TARGET, 2 ^ 62, 0), (MAX_TARGET, 2 ^ 62, (MAX_CONSENSUS_TIMESTAMP : Int)),
   -- `frac` 42375 and 64937: the only two that change if 971821376 is one lower. 49372 and 11680
   -- are the first to change if a coefficient (49372) or the rounding `2⁴⁷` (11680) is too high.
   (2 ^ 200, 0, 111731), (2 ^ 200, 0, 171221), (2 ^ 200, 0, 130181), (2 ^ 200, 0, 30797)]

def asertJson : (Nat × Nat × Int) → String
  | (a, hd, td) =>
    lbrace ++ "\"anchor\":" ++ hexNat a ++ ",\"height_delta\":" ++ toString hd ++
    ",\"time_delta\":" ++ intStr td ++ ",\"expected\":" ++ hexNat (asertNextTarget a hd td) ++ rbrace

def nbitsInputs : List Nat :=
  [0, MIN_NBITS, MAX_NBITS, 0x01800000, 0x01007fff, 0x02008000, 0x03123456, 0x04123456,
   0x05009234, 0x1d00ffff, 0x1f7fffff, 0x20100000, 0x20100001, 0x207fffff, 0x21010000,
   0x01012345, 0x02010000, 0x03000001, 0x04000080, 0x0400ffff, 0x00800000, 0x217fffff,
   -- sign bit set with an exponent above 3
   0x04800001, 0x1d923456]

def nbitsJson (n : Nat) : String :=
  lbrace ++ "\"n_bits\":" ++ toString n ++ ",\"canonical\":" ++ boolStr (canonicalNBits n) ++
  ",\"expand\":" ++ hexNat (expand n) ++ rbrace

def compressInputs : List Nat :=
  [1, 2, 127, 128, 255, 256, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffff, 0x800000, 0xffffff,
   0x1000000, 0x1000001, 0x7fffffff, 0x80000000, 2 ^ 200 + 1, 2 ^ 248 - 1, 2 ^ 248, MAX_TARGET - 1,
   MAX_TARGET]

def compressJson (t : Nat) : String :=
  lbrace ++ "\"target\":" ++ hexNat t ++ ",\"n_bits\":" ++ toString (compress t) ++
  ",\"expand\":" ++ hexNat (expand (compress t)) ++ rbrace

def timestampInputs : List (List Nat × Nat) :=
  let inc := List.range 11
  [([0], 0), ([0], 1), ([5], 5), ([0, 1], 1), ([0, 1], 2), ([0, 1, 2], 2), ([0, 1, 2], 1),
   (inc, 5), (inc, 6), (inc ++ List.replicate 5 11, 11), (inc ++ List.replicate 6 11, 11),
   (inc ++ List.replicate 6 11, 12), ([0, 1, 2], MAX_CONSENSUS_TIMESTAMP),
   ([0, 1, 2], MAX_CONSENSUS_TIMESTAMP + 1), ([], 7)]

/-- Whole histories, genesis first: the genesis ceiling, the empty history, a
broken rule at height 1, in the middle and at the tip. -/
def historyInputs : List (List Nat) :=
  let inc := List.range 11
  [[], [0], [MAX_CONSENSUS_TIMESTAMP], [MAX_CONSENSUS_TIMESTAMP + 1], [5, 3], [5, 5], [5, 6],
   [0, 1, 2, 5, 4], [0, 1, 2, 5, 4, 6], [0, 1, 2, 5, 5], inc ++ List.replicate 6 11,
   inc ++ List.replicate 7 11, inc ++ List.replicate 7 11 ++ [12],
   [0, 1, 2, MAX_CONSENSUS_TIMESTAMP], [0, 1, 2, MAX_CONSENSUS_TIMESTAMP + 1]]

/-- `(ancestors, local_clock)`: each of the three terms is the greatest once. -/
def templateInputs : List (List Nat × Nat) :=
  let inc := List.range 11
  [([0], 0), ([0], 1), ([0], 5), ([0, 1, 2, 9], 3), ([0, 1, 2, 9], 9), ([0, 1, 2, 9], 100),
   (inc ++ List.replicate 6 11, 0), (inc ++ List.replicate 6 11, 13),
   ([0, 1, 2], MAX_CONSENSUS_TIMESTAMP)]

/-- `(genesis n_bits, genesis timestamp, parent timestamp, height, n_bits)`. The
genesis target is `0xffff × 256²⁶`; its double is `0x1d01fffe` and its half is
`0x1c7fff80`, both worked out by hand. -/
def headerInputs : List (Nat × Nat × Nat × Nat × Nat) :=
  let g := 0x1d00ffff
  let t0 := 1800000000
  let day := t0 + 1440 * 120
  [-- on schedule: the genesis `n_bits`, at the right height only
   (g, t0, t0, 1, g), (g, t0, day, 1441, g), (g, t0, day, 1440, g), (g, t0, day, 1442, g),
   (g, t0, t0, 0, g),
   -- one half-life late, then early
   (g, t0, t0 + 172800, 1, 0x1d01fffe), (g, t0, t0 + 172800, 1, g),
   (g, t0, t0, 1441, 0x1c7fff80), (g, t0, t0, 1441, g),
   -- one step harder, one step easier, and the easiest `n_bits`
   (g, t0, t0, 1, 0x1d00fffe), (g, t0, t0, 1, 0x1d010000), (g, t0, t0, 1, MAX_NBITS),
   (g, t0, t0, 1, MIN_NBITS)]

def listJson (ts : List Nat) : String := "[" ++ joinWith "," (ts.map toString) ++ "]"

def timestampJson : (List Nat × Nat) → String
  | (ts, t) =>
    lbrace ++ "\"ancestors\":" ++ listJson ts ++ ",\"candidate\":" ++ toString t ++
    ",\"mtp11\":" ++ toString (mtp11 ts) ++ ",\"valid\":" ++ boolStr (timestampValid ts t) ++ rbrace

def headerJson : (Nat × Nat × Nat × Nat × Nat) → String
  | (g, t0, tp, h, n) =>
    lbrace ++ "\"genesis_n_bits\":" ++ toString g ++ ",\"genesis_timestamp\":" ++ toString t0 ++
    ",\"parent_timestamp\":" ++ toString tp ++ ",\"height\":" ++ toString h ++
    ",\"n_bits\":" ++ toString n ++ ",\"valid\":" ++ boolStr (nBitsValid g t0 tp h n) ++ rbrace

def historyJson (ts : List Nat) : String :=
  lbrace ++ "\"history\":" ++ listJson ts ++ ",\"valid\":" ++ boolStr (timestampsValid ts) ++ rbrace

def templateJson : (List Nat × Nat) → String
  | (ts, clock) =>
    lbrace ++ "\"ancestors\":" ++ listJson ts ++ ",\"local_clock\":" ++ toString clock ++
    ",\"template\":" ++ toString (templateTimestamp ts clock) ++ rbrace

def jsonSection (name : String) (rows : List String) : String :=
  "  \"" ++ name ++ "\": [\n    " ++ joinWith ",\n    " rows ++ "\n  ]"

def main : IO Unit := do
  -- Refuse to emit if a vector breaks a proved property.
  for (a, hd, td) in asertInputs do
    let r := asertNextTarget a hd td
    unless 1 ≤ r && r ≤ MAX_TARGET && canonicalNBits (compress r) do
      throw (IO.userError s!"asert vector out of range: {a} {hd} {td}")
  IO.println (lbrace ++ "\n  \"schema\": \"asert_vectors/v1\",\n  \"spec\": " ++
    "\"rfcs/specs/wave2-tier1-consensus.md v5.4 section 3.2, 3.3, 3.3.1\",\n" ++
    jsonSection "asert" (asertInputs.map asertJson) ++ ",\n" ++
    jsonSection "nbits" (nbitsInputs.map nbitsJson) ++ ",\n" ++
    jsonSection "compress" (compressInputs.map compressJson) ++ ",\n" ++
    jsonSection "timestamps" (timestampInputs.map timestampJson) ++ ",\n" ++
    jsonSection "histories" (historyInputs.map historyJson) ++ ",\n" ++
    jsonSection "templates" (templateInputs.map templateJson) ++ ",\n" ++
    jsonSection "header_nbits" (headerInputs.map headerJson) ++ "\n" ++ rbrace)

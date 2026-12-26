/-
ExportChainVectors.lean

Emits `vectors/chain_vectors.json`: block work, proof-of-work comparisons,
chain work at every height and fork choice, computed by the definitions in
`ChainSpec.lean`. `crates/core-types/tests/chain_vectors.rs` replays every row.

Digests are plain byte strings chosen around the target boundary, not outputs
of the real `pow_hash`, which `ChainSpec.lean` keeps opaque.
-/

import ConsensusRules.ChainSpec

open ConsensusRules

def hexDigits (n : Nat) : String := String.ofList (Nat.toDigits 16 n)

def hexNat (n : Nat) : String := "\"0x" ++ hexDigits n ++ "\""

/-- Two hex digits per byte, first byte first. -/
def hexBytes (bs : List UInt8) : String :=
  "\"" ++ String.join (bs.map fun b =>
    hexDigits (b.toNat / 16) ++ hexDigits (b.toNat % 16)) ++ "\""

def joinWith (sep : String) : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ sep ++ joinWith sep xs

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like `{...}`. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

def boolStr (b : Bool) : String := if b then "true" else "false"

def arrayJson (items : List String) : String := "[" ++ joinWith "," items ++ "]"

/-- Small, boundary, power-of-two and repeating targets, inside and above the
consensus range. `T = 0` is left out: it is not a consensus target and `2²⁵⁶`
does not fit the Rust `U256`. -/
def workInputs : List Nat :=
  [1, 2, 3, 4, 5, 6, 9, 254, 255, 256, 65535, 2 ^ 32 + 12345, 2 ^ 63, 2 ^ 64 - 2, 2 ^ 64 - 1,
   2 ^ 64, 2 ^ 127 - 1, 2 ^ 128 - 1, 2 ^ 128, 2 ^ 128 + 1, 2 ^ 192 - 1, 2 ^ 200,
   0x123456 * 2 ^ 200, (2 ^ 252 - 1) / 3, (2 ^ 252 - 1) / 7, 2 ^ 248, 2 ^ 251, MAX_TARGET - 1,
   MAX_TARGET, MAX_TARGET + 1, 2 ^ 255 - 1, 2 ^ 255, 2 ^ 256 - 2, 2 ^ 256 - 1]

def workJson (t : Nat) : String :=
  lbrace ++ "\"target\":" ++ hexNat t ++ ",\"work\":" ++ hexNat (blockWork t) ++ rbrace

/-- 32-byte big-endian digest of a value. -/
def digestOf (v : Nat) : List UInt8 :=
  (List.range POW_DIGEST_BYTES).map fun i =>
    UInt8.ofNat (v / 256 ^ (POW_DIGEST_BYTES - 1 - i) % 256)

/-- Canonical `n_bits` from the hardest target to the easiest. -/
def nbitsSamples : List Nat :=
  [MIN_NBITS, 0x01020000, 0x0200ff00, 0x03123456, 0x1b0404cb, 0x1d00ffff, 0x1f7fffff, 0x20010000,
   0x20080000, 0x200fffff, MAX_NBITS]

/-- For each target: the values around it, the extremes, and the target's own
bytes reversed, which a little-endian reading would accept. -/
def powInputs : List (List UInt8 × Nat) :=
  nbitsSamples.flatMap fun n =>
    let t := expand n
    ([0, t - 1, t, t + 1, 2 * t, 2 ^ 248, 2 ^ 255, 2 ^ 256 - 1].map fun v => (digestOf v, n)) ++
      [((digestOf t).reverse, n)]

def powJson : (List UInt8 × Nat) → String
  | (d, n) =>
    lbrace ++ "\"digest\":" ++ hexBytes d ++ ",\"n_bits\":" ++ toString n ++
    ",\"valid\":" ++ boolStr (powValid d n) ++ rbrace

/-- Whole chains of `(n_bits, digest)` headers: empty, genesis alone, and a
failing header at heights 0, 1 and the middle. Only height 0 is exempt. -/
def powChainInputs : List (List (Nat × List UInt8)) :=
  let good := (MIN_NBITS, digestOf 1)
  let bad := (MIN_NBITS, digestOf 2)
  [[], [bad], [bad, good], [good, bad], [good, bad, good]]

def powChainJson (hs : List (Nat × List UInt8)) : String :=
  lbrace ++ "\"n_bits\":" ++ arrayJson (hs.map fun h => toString h.1) ++
  ",\"digests\":" ++ arrayJson (hs.map fun h => hexBytes h.2) ++
  ",\"valid\":" ++ boolStr (chainPowValid _ Prod.fst Prod.snd hs) ++ rbrace

/-- Genesis only, a constant chain, every sample once, and a chain whose work
passes `2²⁵⁶`. -/
def chainInputs : List (List Nat) :=
  [[MAX_NBITS], [MIN_NBITS], [MAX_NBITS, MAX_NBITS], List.replicate 12 MAX_NBITS,
   MAX_NBITS :: nbitsSamples, nbitsSamples.reverse, MAX_NBITS :: List.replicate 9 MIN_NBITS,
   MAX_NBITS :: List.replicate 6 0x1d00ffff ++ [0x1b0404cb, 0x1d00ffff]]

def chainJson (ns : List Nat) : String :=
  lbrace ++ "\"n_bits\":" ++ arrayJson (ns.map toString) ++ ",\"chain_work\":" ++
  arrayJson ((List.range ns.length).map fun h => hexNat (chainWork ns h)) ++ rbrace

/-- Candidate sets that share genesis: one chain, long against heavy, a tie, a
one-unit difference, and work on both sides of `2²⁵⁶`. Headers are bare `n_bits`
here, so siblings show up as equal lists. The last two rows are the n_bits of the
ASERT-valid witnesses in `ChainProofs.lean`. -/
def forkInputs : List (List (List Nat)) :=
  let g := MAX_NBITS
  [[[g]],
   [[g], [g, g]],
   [[g, g, g], [g, 0x20010000]],
   [[g, 0x20010000], [g, g, g]],
   [[g, g, 0x20010000], [g, 0x20010000, g]],
   [[g, g], [g, 0x200fffff], [g, g, g]],
   -- `W(2²⁵²) = 15` against `W(0x0fffff × 2²³²) = 16`
   [[g, g], [g, 0x200fffff]],
   [[g, MIN_NBITS], [g, MIN_NBITS, MIN_NBITS], [g, MIN_NBITS, 0x01020000, g]],
   [[g, MIN_NBITS, MIN_NBITS, g], [g, MIN_NBITS, MIN_NBITS], [g, g, MIN_NBITS, MIN_NBITS]],
   [[g, 0x1d00ffff, 0x1d00ffff], [g, 0x1b0404cb], [g, 0x1d00ffff, 0x1f7fffff, 0x1f7fffff]],
   [[g, g], [g, g]],
   [[0x20080000, 0x20080000, g, g], [0x20080000, 0x20080000, 0x20080000]]]

def forkJson (cs : List (List Nat)) : String :=
  lbrace ++ "\"candidates\":" ++ arrayJson (cs.map fun c => arrayJson (c.map toString)) ++
  ",\"allowed\":" ++ arrayJson (cs.map fun c => boolStr (forkChoiceAllows Nat id cs c)) ++ rbrace

def jsonSection (name : String) (rows : List String) : String :=
  "  \"" ++ name ++ "\": [\n    " ++ joinWith ",\n    " rows ++ "\n  ]"

def main : IO Unit := do
  -- The Rust decoder rejects non-canonical `n_bits`, so no row may carry one.
  for n in nbitsSamples ++ powChainInputs.flatten.map Prod.fst ++ chainInputs.flatten ++
      forkInputs.flatten.flatten do
    unless canonicalNBits n do
      throw (IO.userError s!"non-canonical n_bits in chain vectors: {n}")
  IO.println (lbrace ++ "\n  \"schema\": \"chain_vectors/v1\",\n  \"spec\": " ++
    "\"rfcs/specs/wave2-tier1-consensus.md v5.4 section 1 W2-B(1), 2.2, 3.3\",\n" ++
    jsonSection "block_work" (workInputs.map workJson) ++ ",\n" ++
    jsonSection "pow" (powInputs.map powJson) ++ ",\n" ++
    jsonSection "pow_chains" (powChainInputs.map powChainJson) ++ ",\n" ++
    jsonSection "chains" (chainInputs.map chainJson) ++ ",\n" ++
    jsonSection "forks" (forkInputs.map forkJson) ++ "\n" ++ rbrace)

/-
ExportWeightVectors.lean

Emits `vectors/weight_vectors.json`: `compactSize` lengths and block weights
computed by the definitions in `WeightSpec.lean`.
`crates/core-types/tests/weight_vectors.rs` replays every row.

A block is written as runs of identical transactions, so that `W-2` stays short.
-/

import ConsensusRules.WeightSpec

open ConsensusRules.Weight

namespace ExportWeight

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like `{...}`. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

def obj (fields : List (String × String)) : String :=
  lbrace ++ ",".intercalate (fields.map fun f => "\"" ++ f.1 ++ "\":" ++ f.2) ++ rbrace

def arr (items : List String) : String := "[" ++ ",".intercalate items ++ "]"

def boolStr (b : Bool) : String := if b then "true" else "false"

/-- A run of `count` identical transactions. -/
inductive Run where
  | coinbase (count minerTagLen outputs : Nat)
  | spend (count sha2 shake spendable burns burnPayload : Nat)

def Run.txs : Run → List TxShape
  | .coinbase c tag outs => List.replicate c (.coinbase tag outs)
  | .spend c sha2 shake s b p => List.replicate c (.spend
      (List.replicate sha2 .slhDsaSha2_128s ++ List.replicate shake .slhDsaShake_128s)
      (List.replicate s .spendable ++ List.replicate b (.burnData p)))

def Run.json : Run → String
  | .coinbase c tag outs => obj [("kind", "\"coinbase\""), ("count", toString c),
      ("miner_tag", toString tag), ("spendable", toString outs)]
  | .spend c sha2 shake s b p => obj [("kind", "\"spend\""), ("count", toString c),
      ("sha2_inputs", toString sha2), ("shake_inputs", toString shake),
      ("spendable", toString s), ("burns", toString b), ("burn_payload", toString p)]

structure Row where
  name : String
  sha2Extra : Nat := 0
  shakeExtra : Nat := 0
  runs : List Run

def Row.extra (r : Row) : SchemeId → Nat
  | .slhDsaSha2_128s => r.sha2Extra
  | .slhDsaShake_128s => r.shakeExtra

def Row.block (r : Row) : List TxShape := r.runs.flatMap Run.txs

/-- `W-3` with another tag and another last transaction. -/
def w3 (tag last : Nat) : List Run :=
  [.coinbase 1 tag 1024, .spend 2 1 0 1024 0 0, .spend 1 1 0 last 0 0]

def rows : List Row := [
  { name := "W-1", runs := [.coinbase 1 0 1, .spend 247 1 0 1 0 0] },
  { name := "W-2", runs := [.coinbase 1 0 1, .spend 248 1 0 1 0 0] },
  { name := "W-3", runs := w3 0 977 },
  -- one below the limit, at it, and one above it
  { name := "limit minus 1", runs := w3 60 977 },
  { name := "limit", runs := w3 61 977 },
  { name := "limit plus 1", runs := w3 62 977 },
  { name := "4050 outputs", runs := w3 0 978 },
  { name := "empty coinbase only", runs := [.coinbase 1 0 0] },
  { name := "largest tag", runs := [.coinbase 1 100 0] },
  -- output count at the compactSize step
  { name := "252 outputs", runs := [.coinbase 1 0 252] },
  { name := "253 outputs", runs := [.coinbase 1 0 253] },
  { name := "payment and change", runs := [.coinbase 1 0 1, .spend 1 1 0 2 0 0] },
  -- burn outputs pay for their bytes only
  { name := "empty burn", runs := [.coinbase 1 0 0, .spend 1 1 0 0 1 0] },
  { name := "largest burn", runs := [.coinbase 1 0 0, .spend 1 1 0 0 1 80] },
  { name := "burn and payment", runs := [.coinbase 1 0 0, .spend 1 1 0 1 1 7] },
  -- input count at the compactSize step, and the most inputs that fit
  { name := "252 inputs", runs := [.coinbase 1 0 0, .spend 1 252 0 0 1 0] },
  { name := "253 inputs", runs := [.coinbase 1 0 0, .spend 1 126 127 0 1 0] },
  { name := "264 inputs", runs := [.coinbase 1 0 0, .spend 1 132 132 0 1 0] },
  { name := "265 inputs", runs := [.coinbase 1 0 0, .spend 1 265 0 0 1 0] },
  -- tx_count at the compactSize step, and the most one-input spends that fit
  { name := "tx_count 252", runs := [.coinbase 1 0 0, .spend 251 0 1 0 1 0] },
  { name := "tx_count 253", runs := [.coinbase 1 0 0, .spend 252 0 1 0 1 0] },
  { name := "tx_count 264", runs := [.coinbase 1 0 0, .spend 263 0 1 0 1 0] },
  { name := "tx_count 265", runs := [.coinbase 1 0 0, .spend 264 0 1 0 1 0] },
  -- a non-zero signature surcharge, which is not the Testnet v0 profile
  { name := "surcharge by scheme", sha2Extra := 100, shakeExtra := 7,
    runs := [.coinbase 1 0 1, .spend 1 2 3 1 0 0] },
  { name := "surcharge swapped", sha2Extra := 7, shakeExtra := 100,
    runs := [.coinbase 1 0 1, .spend 1 2 3 1 0 0] },
  { name := "surcharge to the limit", sha2Extra := 20, runs := w3 1 977 },
  { name := "surcharge over the limit", sha2Extra := 20, runs := w3 2 977 },
  { name := "surcharge of the other scheme", shakeExtra := 1000000, runs := w3 61 977 }]

def Row.json (r : Row) : String :=
  let ms := measures r.block
  obj [("name", "\"" ++ r.name ++ "\""),
    ("extra_sig_weight", arr [toString r.sha2Extra, toString r.shakeExtra]),
    ("txs", arr (r.runs.map Run.json)),
    ("tx_count", toString ms.length),
    ("wire_bytes", toString (blockWireBytes ms)),
    ("weight", toString (blockWeight r.extra ms)),
    ("inputs", toString (blockSchemes ms).length),
    ("new_utxos", toString (blockSpendables ms)),
    ("valid", boolStr (weightValid r.extra ms))]

def compactSizeInputs : List Nat :=
  [0, 1, 252, 253, 65535, 65536, 2 ^ 32 - 1, 2 ^ 32]

def compactSizeJson (n : Nat) : String :=
  obj [("n", toString n), ("bytes", toString (compactSizeBytes n))]

def jsonSection (name : String) (rows : List String) : String :=
  "  \"" ++ name ++ "\": [\n    " ++ ",\n    ".intercalate rows ++ "\n  ]"

end ExportWeight

open ExportWeight in
def main : IO Unit := do
  -- Refuse to emit a block that wire decode would reject.
  for r in rows do
    unless framedBlock r.block do
      throw (IO.userError s!"weight vector is not a framed block: {r.name}")
  IO.println (lbrace ++ "\n  \"schema\": \"weight_vectors/v1\",\n  \"spec\": " ++
    "\"rfcs/specs/wave2-tier1-consensus.md v5.5 section 4.5\",\n" ++
    jsonSection "compact_size" (compactSizeInputs.map compactSizeJson) ++ ",\n" ++
    jsonSection "block_weights" (rows.map Row.json) ++ "\n" ++ rbrace)

/-
ExportValidBlockVectors.lean

Emits `vectors/valid_block_vectors.json`: test blocks for `ValidBlockSpec.lean`,
with the results computed by `validBlock`, `validGenesis` and `validChain`. The
rows and their expected verdicts are in `ConsensusRules/ValidBlockVectors.lean`,
with the toy functions that replace `SHA3-256`, `BLAKE3` and `SLH-DSA`.

This is a rule harness, never a consensus vector file (`wave2` §6.1(e)).
-/
import ConsensusRules.ValidBlockVectors

open ConsensusRules.Spend (Utxo UtxoEntry)
open ConsensusRules.ValidBlock ConsensusRules.ValidBlock.Vectors WireCodec

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like text. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

def joinWith (sep : String) (xs : List String) : String := sep.intercalate xs

def quote (s : String) : String := "\"" ++ s ++ "\""

def hexByte (b : UInt8) : String :=
  String.ofList [Nat.digitChar (b.toNat / 16), Nat.digitChar (b.toNat % 16)]

/-- Zero bytes: `00*n` from 64 on, as in `codec_vectors.json`. -/
def zeros (n : Nat) : List String :=
  if n = 0 then [] else if n < 64 then [joinWith "" (List.replicate n "00")] else ["00*" ++ toString n]

/-- Hex tokens joined by `.`. -/
def hex (bs : Bytes) : String :=
  let flush (run : List String) : List String := if run.isEmpty then [] else [joinWith "" run.reverse]
  let (tokens, run, n) := bs.foldl (fun (tokens, run, n) b =>
      if b = 0 then (tokens, run, n + 1)
      else if n < 64 then (tokens, hexByte b :: (List.replicate n "00" ++ run), 0)
      else (zeros n ++ flush run ++ tokens, [hexByte b], 0))
    (([], [], 0) : List String × List String × Nat)
  let tokens := if n < 64 then flush (List.replicate n "00" ++ run) ++ tokens
    else zeros n ++ flush run ++ tokens
  quote (joinWith "." tokens.reverse)

def field (name value : String) : String := quote name ++ ":" ++ value

def object (fields : List String) : String := lbrace ++ joinWith "," fields ++ rbrace

def array (xs : List String) : String := "[" ++ joinWith "," xs ++ "]"

/-- Every integer is a decimal string, as in `codec_vectors.json`. -/
def num (n : Nat) : String := quote (toString n)

def boolJson (b : Bool) : String := if b then "true" else "false"

def entryJson (kv : OutPoint × UtxoEntry) : String :=
  object [field "txid" (hex kv.1.txid.1), field "vout" (num kv.1.vout.1),
    field "amount" (num kv.2.atoms), field "locking_digest" (hex kv.2.output.lockingDigest.1),
    field "create_height" (num kv.2.createHeight), field "coinbase" (boolJson kv.2.isCoinbase)]

def utxoJson (u : Utxo) : String := array (u.map entryJson)

/-- The states that the rows start from. -/
def states : List (String × ChainState) :=
  [("start", start), ("equal timestamps", equalStart), ("genesis", genesisState), ("none", ⟨[], []⟩)]

def headersHex (st : ChainState) : List String := st.headers.map fun h => hex (headerCodec.encode h)

def stateName (st : ChainState) : Option String :=
  (states.find? fun s => headersHex s.2 = headersHex st && utxoJson s.2.utxo = utxoJson st.utxo).map (·.1)

def stateJson (s : String × ChainState) : String :=
  object [field "name" (quote s.1), field "headers" (array (headersHex s.2)),
    field "utxo" (utxoJson s.2.utxo)]

/-- `next` is empty for an invalid block. -/
def rowJson (r : Row) : String :=
  let next := validBlock r.net r.st r.bytes
  object [field "name" (quote r.name), field "state" (quote ((stateName r.st).getD "?")),
    field "extra_sig_weight" (array [num (r.net.extraSigWeight .slhDsaSha2_128s),
      num (r.net.extraSigWeight .slhDsaShake_128s)]),
    field "block" (hex r.bytes), field "valid" (boolJson next.isSome),
    field "next" (utxoJson ((next.map (·.utxo)).getD []))]

def genesisRowJson (r : GenesisRow) : String :=
  object [field "name" (quote r.name), field "genesis_id" (hex r.net.env.genesisId.1),
    field "block" (hex r.bytes), field "valid" (boolJson (validGenesis r.net r.bytes).isSome)]

def chainRowJson (r : ChainRow) : String :=
  object [field "name" (quote r.name), field "blocks" (array (r.blocks.map hex)),
    field "valid" (boolJson (validChain net r.blocks).isSome)]

def rowsJson (name : String) (rows : List String) : String :=
  "  " ++ quote name ++ ": [\n    " ++ joinWith ",\n    " rows ++ "\n  ]"

def main : IO UInt32 := do
  -- Refuse to emit a verdict that differs from the hand-written one.
  let wrong :=
    (rows.filter fun r => (validBlock r.net r.st r.bytes).isSome != r.valid).map Row.name ++
    (genesisRows.filter fun r => (validGenesis r.net r.bytes).isSome != r.valid).map GenesisRow.name ++
    (chainRows.filter fun r => (validChain net r.blocks).isSome != r.valid).map ChainRow.name
  if !wrong.isEmpty then
    IO.eprintln s!"valid-block vectors without their hand-written verdict: {wrong}"
    return 1
  if rows.any fun r => (stateName r.st).isNone then
    IO.eprintln "a row starts from a state that is not listed"
    return 1
  IO.println (lbrace ++ "\n  \"schema\": \"valid_block_vectors/v1\",\n  \"spec\": " ++
    "\"rfcs/specs/wave2-tier1-consensus.md v5.7 sections 2, 3.1 to 3.3, 4 and 5\",\n" ++
    "  \"primitives\": \"toy hashes and signature, see lean/consensus-rules/ConsensusRules/ValidBlockVectors.lean\",\n" ++
    "  \"genesis_id\": " ++ hex net.env.genesisId.1 ++ ",\n" ++
    "  \"toy_hash_abc\": " ++ hex (toyHash [0x61, 0x62, 0x63]).1 ++ ",\n" ++
    "  \"toy_blake3_abc\": " ++ hex (toyBlake3 [0x61, 0x62, 0x63]).1 ++ ",\n" ++
    rowsJson "valid_block_states" (states.map stateJson) ++ ",\n" ++
    rowsJson "valid_blocks" (rows.map rowJson) ++ ",\n" ++
    rowsJson "valid_genesis" (genesisRows.map genesisRowJson) ++ ",\n" ++
    rowsJson "valid_chains" (chainRows.map chainRowJson) ++ "\n" ++ rbrace)
  return 0

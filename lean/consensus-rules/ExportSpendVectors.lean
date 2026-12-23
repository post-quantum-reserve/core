/-
ExportSpendVectors.lean

Emits `vectors/spend_vectors.json`: test blocks for the §4.2–§4.4 spending
rules, with the result computed by `connectBlock`. The rows and their expected
verdicts are in `ConsensusRules/SpendVectors.lean`, where the toy hash and toy
signature that replace `SHA3-256` and `SLH-DSA` are defined.

This is a rule harness, never a consensus vector file (`wave2` §6.1(e)).
-/
import ConsensusRules.SpendVectors

open ConsensusRules.Spend ConsensusRules.Spend.Vectors WireCodec

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like text. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

def joinWith (sep : String) (xs : List String) : String := sep.intercalate xs

def hexByte (b : UInt8) : String :=
  String.ofList [Nat.digitChar (b.toNat / 16), Nat.digitChar (b.toNat % 16)]

def hex (bs : Bytes) : String := "\"" ++ joinWith "" (bs.map hexByte) ++ "\""

def field (name value : String) : String := "\"" ++ name ++ "\":" ++ value

def object (fields : List String) : String := lbrace ++ joinWith "," fields ++ rbrace

def array (xs : List String) : String := "[" ++ joinWith "," xs ++ "]"

/-- Atoms and heights are decimal strings, as in the other vector files with
values above 2⁵³. -/
def num (n : Nat) : String := "\"" ++ toString n ++ "\""

def boolJson (b : Bool) : String := if b then "true" else "false"

def entryJson (kv : OutPoint × UtxoEntry) : String :=
  object [field "txid" (hex kv.1.txid.1), field "vout" (toString kv.1.vout.1),
    field "amount" (num kv.2.atoms), field "locking_digest" (hex kv.2.output.lockingDigest.1),
    field "create_height" (num kv.2.createHeight), field "coinbase" (boolJson kv.2.isCoinbase)]

/-- The signature is its first 32 bytes followed by 7,824 zero bytes. -/
def witnessJson (w : InputWitness) : String :=
  object [field "scheme_id" (toString w.scheme.byte.toNat), field "pubkey" (hex w.pubkey.1),
    field "signature_head" (hex (w.signature.1.take 32))]

def txJson (t : Transaction) : String :=
  object [field "base_tx" (hex (baseTxCodec.encode t.base)),
    field "witness" (array (t.witness.1.map witnessJson))]

def rowJson (r : Row) : String :=
  let next := connectBlock toyEnv r.height utxo0 r.txs
  object [field "name" ("\"" ++ r.name ++ "\""), field "height" (num r.height),
    field "txs" (array (r.txs.map txJson)), field "valid" (boolJson next.isSome),
    field "next" (match next with
      | none => "null"
      | some u => array (u.map entryJson))]

def rowsJson (name : String) (rows : List String) : String :=
  "  \"" ++ name ++ "\": [\n    " ++ joinWith ",\n    " rows ++ "\n  ]"

def main : IO UInt32 := do
  -- Refuse to emit a verdict that differs from the hand-written one.
  for r in rows do
    if (connectBlock toyEnv r.height utxo0 r.txs).isSome != r.valid then
      IO.eprintln s!"spend vector '{r.name}' does not have its hand-written verdict"
      return 1
  IO.println (lbrace ++ "\n  \"schema\": \"spend_vectors/v1\",\n  \"spec\": " ++
    "\"rfcs/specs/wave2-tier1-consensus.md v5.5 section 4.2, 4.3, 4.4\",\n" ++
    "  \"primitives\": \"toy hash and signature, see lean/consensus-rules/ConsensusRules/SpendVectors.lean\",\n" ++
    "  \"genesis_id\": " ++ hex toyEnv.genesisId.1 ++ ",\n" ++
    "  \"subsidy_at_1000\": " ++ num SUBSIDY ++ ",\n" ++
    "  \"toy_hash_abc\": " ++ hex (toyHash [0x61, 0x62, 0x63]).1 ++ ",\n" ++
    rowsJson "spend_utxo" (utxo0.map entryJson) ++ ",\n" ++
    rowsJson "spend_blocks" (rows.map rowJson) ++ "\n" ++ rbrace)
  return 0

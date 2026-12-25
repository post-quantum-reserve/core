/-
Compares the Rust consensus decoders with `CodecSpec.lean`, the specification.

Run it in `lean/wire-codec`, after `lake build`:

    lake env lean --run ../../crates/decoder-fuzz/reference/Decode.lean <cases>

Each line of the file is `<object> <hex> <answer>`, as `decoder-fuzz cases` prints
them. The answer is the encoding of the decoded value, or `refused`. Lines of
other objects are skipped, because `decode_p2p.py` checks them.
-/
import WireCodec

open WireCodec

def nibble (c : UInt8) : Option UInt8 :=
  if 48 ≤ c ∧ c ≤ 57 then some (c - 48)
  else if 97 ≤ c ∧ c ≤ 102 then some (c - 87)
  else none

/-- The bytes of a hexadecimal word. `-` stands for no bytes. -/
def unhex (word : String) : Option Bytes := Id.run do
  if word = "-" then return some []
  let digits := word.toUTF8
  if digits.size % 2 ≠ 0 then return none
  let mut out : Bytes := []
  for i in [0:digits.size / 2] do
    let at_ := digits.size - 2 * (i + 1)
    match nibble digits[at_]!, nibble digits[at_ + 1]! with
    | some high, some low => out := (high * 16 + low) :: out
    | _, _ => return none
  return some out

def answer {α : Type} (c : Codec α) (bs : Bytes) : Option Bytes := (c.decodeAll bs).map c.encode

def specAnswer : String → Option (Bytes → Option Bytes)
  | "compact_size" => some (answer compactSizeCodec)
  | "header" => some (answer headerCodec)
  | "tx_out" => some (answer txOutCodec)
  | "tx_in" => some (answer txInCodec)
  | "base_tx" => some (answer baseTxCodec)
  | "tx_witness" => some (answer txWitnessCodec)
  | "sighash" => some (answer sighashCodec)
  | "transaction" => some (answer transactionCodec)
  | "block" => some (answer blockCodec)
  | _ => none

/-- Every object that this program compares. -/
def objects : List String :=
  ["compact_size", "header", "tx_out", "tx_in", "base_tx", "tx_witness", "sighash", "transaction",
   "block"]

def main (args : List String) : IO UInt32 := do
  let [path] := args | throw (IO.userError "usage: Decode.lean <cases>")
  let file ← IO.FS.Handle.mk path .read
  let mut accepted : List String := []
  let mut refused : List String := []
  let mut wrong := 0
  repeat
    let line ← file.getLine
    if line.isEmpty then break
    let [object, input, want] := line.trimAsciiEnd.toString.splitOn " "
      | throw (IO.userError "a line without three words")
    let some spec := specAnswer object
      | if object.startsWith "m" then continue else throw (IO.userError ("unknown object " ++ object))
    let some bytes := unhex input | throw (IO.userError "bad hexadecimal")
    let rust ← if want = "refused" then pure none else
      match unhex want with
      | some bs => pure (some bs)
      | none => throw (IO.userError "bad hexadecimal")
    let lean := spec bytes
    if lean.isSome then accepted := object :: accepted else refused := object :: refused
    if lean ≠ rust then
      wrong := wrong + 1
      if wrong ≤ 10 then
        IO.eprintln ("Lean " ++ (if lean.isSome then "accepts" else "refuses") ++ ", Rust "
          ++ (if rust.isSome then "accepts" else "refuses") ++ ": " ++ object ++ " " ++ input)
  IO.println ("Lean: " ++ toString accepted.length ++ " accepted, " ++ toString refused.length ++ " refused, "
    ++ toString wrong ++ " different")
  -- Cases that leave out an object, or one of its two answers, do not compare it.
  let whole := objects.all fun o => accepted.contains o && refused.contains o
  if !whole then IO.eprintln "some objects were not accepted or not refused"
  return if wrong = 0 && whole then 0 else 1

import Mersenne31

open Mersenne31

def fieldPairs : List (Nat × Nat) := [
  (0, 0),
  (0, 1),
  (1, 1),
  (P - 1, 1),
  (P - 1, P - 1),
  (P - 2, P - 3),
  (65536, 65536),
  (1073741824, 1073741824),
  (123456789, 987654321),
  (2147483646, 1073741823),
  (42, 2147483646),
  (1000000007, 2000000003)
]

def reduceInputs : List Nat := [
  0,
  1,
  P - 1,
  P,
  P + 1,
  2 * P,
  2 * P + 1,
  (P - 1) * (P - 1),
  2 ^ 61,
  2 ^ 62 - 1
]

def arithVectorToJson (pair : Nat × Nat) : String :=
  let (a, b) := pair
  let addRes := addRaw a b
  let subRes := subRaw a b
  let mulRes := mulRaw a b
  let negA := negRaw a
  s!"    \{\"a\": {a}, \"b\": {b}, \"add\": {addRes}, \"sub\": {subRes}, \"mul\": {mulRes}, \"neg_a\": {negA}}"

def reduceVectorToJson (x : Nat) : String :=
  s!"    \{\"x\": {x}, \"reduce_step\": {reduceStep x}, \"fast_reduce\": {fastReduce x}, \"mod_p\": {x % P}}"

def main : IO Unit := do
  let arithLines := String.intercalate ",\n" (fieldPairs.map arithVectorToJson)
  let reduceLines := String.intercalate ",\n" (reduceInputs.map reduceVectorToJson)
  let json := String.intercalate "\n" [
    "{",
    "  \"schema_version\": \"1.0.0\",",
    "  \"generated_by\": \"lean/mersenne31 (lake exe export-vectors)\",",
    s!"  \"modulus_p\": {P},",
    "  \"arithmetic_vectors\": [",
    arithLines,
    "  ],",
    "  \"fast_reduce_vectors\": [",
    reduceLines,
    "  ]",
    "}"
  ]
  IO.println json

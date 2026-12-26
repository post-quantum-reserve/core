import Mersenne31.Mersenne31Spec

open Mersenne31

def samplePairs : List (String × Nat × Nat) := [
  ("zero_zero", 0, 0),
  ("zero_one", 0, 1),
  ("one_one", 1, 1),
  ("max_plus_one", P - 1, 1),
  ("max_max", P - 1, P - 1),
  ("half_half", P / 2, P / 2 + 1),
  ("prime_seeds", 123456789, 987654321),
  ("high_bits", 2000000000, 2147483640),
  ("sub_wrap", 42, 2147483600),
  ("pow2_30", 1073741824, 1073741824)
]

def reductionInputs : List (String × Nat) := [
  ("zero", 0),
  ("p_minus_1", P - 1),
  ("exact_p", P),
  ("p_plus_1", P + 1),
  ("two_pow_31", 2 ^ 31),
  ("two_p", 2 * P),
  ("max_square", (P - 1) * (P - 1)),
  ("near_2_pow_62", 2 ^ 62 - 1)
]

def pairToJson (entry : String × Nat × Nat) : String :=
  let (label, a, b) := entry
  s!"    \{\"label\": \"{label}\", \"a\": {a}, \"b\": {b}, \"add\": {add a b}, \"sub\": {sub a b}, \"neg_a\": {neg a}, \"mul\": {mul a b}}"

def reduceToJson (entry : String × Nat) : String :=
  let (label, x) := entry
  s!"    \{\"label\": \"{label}\", \"x\": {x}, \"reduce_step\": {reduceStep x}, \"fast_reduce\": {fastReduce x}}"

def main : IO Unit := do
  let pairLines := String.intercalate ",\n" (samplePairs.map pairToJson)
  let redLines := String.intercalate ",\n" (reductionInputs.map reduceToJson)
  let json := String.intercalate "\n" [
    "{",
    "  \"schema_version\": \"1.0.0\",",
    "  \"generated_by\": \"lean/mersenne31 (lake exe export-vectors)\",",
    s!"  \"modulus\": {P},",
    "  \"field_op_vectors\": [",
    pairLines,
    "  ],",
    "  \"reduction_vectors\": [",
    redLines,
    "  ]",
    "}"
  ]
  IO.println json

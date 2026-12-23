import MonetaryInvariants.EmissionSpec

/-!
Writes `vectors/emission_vectors.json`: the 21 anchors of wave 2 §5 and nothing else, so
the file can be registered as a consensus vector file (`ARCHITECTURE.md` §8(a) condition 4).
Every number is a decimal string. `scripts/test_proof_inventory.py` compares the rows with
the table in the specification.
-/

open MonetaryInvariants

def anchorHeights : List Nat := [
  0, 1, 2,
  1314900,
  2629800, 2629801,
  7889400,
  18408600,
  19736006, 19736007,
  39447000,
  81523800,
  165677400,
  43084013400,
  74311696404, 74311696405, 74311696406,
  18408599999997370199, 18408599999997370200, 18408599999997370201,
  U64_MAX
]

def field (key : String) (value : Nat) : String :=
  s!"\"{key}\": \"{value}\""

def anchorToJson (h : Nat) : String :=
  "    {" ++ String.intercalate ", " [
    field "h" h,
    field "subsidyAtHeight" (subsidyAtHeight h),
    field "scheduledSupplyAfter" (scheduledSupplyAfter h)] ++ "}"

def main : IO Unit :=
  IO.println <| String.intercalate "\n" [
    "{",
    "  \"schema\": \"emission_vectors/v1\",",
    "  \"spec\": \"rfcs/specs/wave2-tier1-consensus.md section 5\",",
    "  " ++ field "max_supply_cap" MAX_SUPPLY_CAP ++ ",",
    "  " ++ field "frontier_period_blocks" FRONTIER_PERIOD_BLOCKS ++ ",",
    "  \"emission\": [",
    String.intercalate ",\n" (anchorHeights.map anchorToJson),
    "  ]",
    "}"]

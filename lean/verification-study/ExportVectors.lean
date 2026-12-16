import Study.AnchorSpec

open Accounting

-- Emit calculated results at the independently specified heights.
def rowText (row : Nat × Nat × Nat) : String :=
  let h := row.1
  "    [\"" ++ toString h ++ "\", \"" ++ toString (subsidy h) ++
    "\", \"" ++ toString (scheduled h) ++ "\"]"

def main : IO Unit := do
  IO.println <| "{\n  \"anchors\": [\n" ++ String.intercalate ",\n" (rows.map rowText) ++ "\n  ]\n}"

import EmissionAeneas

def isAllowedAxiom (ax : String) : Bool :=
  ax == "propext" || ax == "Classical.choice" || ax == "Quot.sound"

def disallowedInLine (line : String) : List String :=
  match line.splitOn "depends on axioms: [" with
  | _ :: rest :: _ =>
    match rest.splitOn "]" with
    | inner :: _ =>
      (inner.splitOn ", ").filter (fun ax => ax != "" && !isAllowedAxiom ax)
    | [] => []
  | _ => []

def main : IO Unit := do
  let out ← IO.Process.output {
    cmd := "lake"
    args := #["env", "lean", "AxiomCheck.lean"]
  }
  if out.exitCode != 0 then
    IO.eprintln s!"Axiom check failed to elaborate:\n{out.stderr}\n{out.stdout}"
    IO.Process.exit 1
  let combined := out.stdout ++ "\n" ++ out.stderr
  if (combined.splitOn "sorryAx").length > 1 then
    IO.eprintln s!"Forbidden sorryAx detected:\n{combined}"
    IO.Process.exit 1
  let mut bad : List String := []
  for line in combined.splitOn "\n" do
    bad := bad ++ disallowedInLine line
  if !bad.isEmpty then
    IO.eprintln s!"Non-standard axioms detected: {bad}\nFull output:\n{combined}"
    IO.Process.exit 1
  IO.println s!"Gate G2 axiom check passed for emission-aeneas:\n{out.stdout}"

import Lean

/-!
Gate G2 axiom audit for `monetary-invariants`.

The theorem list is read from `AxiomCheck.lean` as text. Their axioms are collected
from the environment loaded by `importModules`, never from the printed output of an
elaborated file. Proof files can define new commands, so output printed while
elaborating them cannot be trusted. The audited modules are not imported into this
executable, so their initializers never run here. `lake build` must run first.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- A pure environment-only monad, so `collectAxioms` runs without elaborating anything. -/
abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

/-- Names listed on `#print axioms <name>` lines of `AxiomCheck.lean`. -/
def listedTheorems (text : String) : List Name :=
  (text.splitOn "\n").filterMap fun line =>
    match ((line.replace "\r" "").splitOn " ").filter (· ≠ "") with
    | ["#print", "axioms", n] => some n.toName
    | _ => none

def main : IO UInt32 := do
  let targets := listedTheorems (← IO.FS.readFile "AxiomCheck.lean")
  if targets.isEmpty then
    IO.eprintln "No `#print axioms` targets found in AxiomCheck.lean."
    return 1
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `MonetaryInvariants }] {} 0
  let mut failed := false
  for n in targets do
    if !env.contains n then
      IO.eprintln s!"{n}: not found in the `MonetaryInvariants` environment"
      failed := true
      continue
    let used := ((collectAxioms n : EnvM (Array Name)).run' env).toList
    let bad := used.filter (fun a => !allowedAxioms.contains a)
    IO.println s!"'{n}' depends on axioms: {used}"
    if !bad.isEmpty then
      IO.eprintln s!"{n}: non-standard axioms {bad}"
      failed := true
  if failed then
    IO.eprintln "Gate G2 axiom check FAILED for monetary-invariants."
    return 1
  IO.println s!"Gate G2 axiom check passed for monetary-invariants ({targets.length} theorems)."
  return 0

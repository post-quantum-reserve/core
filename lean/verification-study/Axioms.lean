import Lean
open Lean

/- Use the environment audit approach from #193. AxiomCheck is built by Lake
   to typecheck its examples. Its console output plays no role in the audit. -/
abbrev AuditM := StateM Environment

instance : MonadEnv AuditM where
  getEnv := get
  modifyEnv := modify

def main : IO Unit := do
  let source ← IO.FS.readFile "AxiomCheck.lean"
  let names := (source.splitOn "\n").filterMap fun line =>
    match line.splitOn " " with
    | ["#print", "axioms", name] => some name.toName
    | _ => none
  unless names.length == 28 && names.eraseDups.length == names.length do
    throw <| IO.userError "Expected 28 distinct study declarations"
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `Study }] {} 0
  let allowed := [``propext, ``Classical.choice, ``Quot.sound]
  for name in names do
    unless env.contains name do
      throw <| IO.userError s!"Missing study declaration {name}"
    let axioms : Array Name := (collectAxioms name : AuditM (Array Name)).run' env
    IO.println s!"{name} depends on {axioms.toList}"
    for ax in axioms do
      unless allowed.contains ax do
        throw <| IO.userError s!"Unexpected axiom {ax} for {name}"

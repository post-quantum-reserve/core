/-
Export the constants declared in the given modules, with everything they depend on, for
`lake check --from-export` (#83). Used by scripts/lean_check.py:
lake env lean --run ../../scripts/lean_export.lean [--theorems-only] -- Mod1 Mod2 ... > export.ndjson
Unlike `lake check`, this leaves out the unused rest of the imported prelude and `Std`.
`--theorems-only` (for lean_exe roots) exports only the modules' theorems and axioms with
their dependencies, and prints nothing when there are none.
-/
import LeanExport.Basic
open Lean

def main (args : List String) : IO Unit := do
  -- `--` always ends the options, so a module named «--theorems-only» stays a module
  let (thmsOnly, mods) ← match args with
    | "--theorems-only" :: "--" :: mods => pure (true, mods)
    | "--" :: mods => pure (false, mods)
    | _ => throw <| IO.userError "usage: lean_export.lean [--theorems-only] -- Mod1 Mod2 ..."
  initSearchPath (← findSysroot)
  -- split by hand: `String.toName` reads `Pkg.01` as a numeric component
  let mods := mods.toArray.map fun s => (s.splitOn ".").foldl Name.str .anonymous
  if mods.isEmpty then throw <| IO.userError "lean_export: no modules given"
  let env ← importModules (mods.map ({ module := · })) {}
  -- keep private and `_`-named theorems/axioms; skip compiler-generated definitions
  let own := env.constants.toList.filterMap fun (n, ci) => do
    let idx ← env.getModuleIdxFor? n
    let proof := ci matches .thmInfo _ | .axiomInfo _
    let keep := if thmsOnly then proof else !(privateToUserName n).isInternal || proof
    guard (mods.contains env.header.moduleNames[idx.toNat]! && keep)
    return n
  if own.isEmpty && thmsOnly then return
  if own.isEmpty then throw <| IO.userError "lean_export: the modules declare no constants"
  LeanExport.dumpEnv env own

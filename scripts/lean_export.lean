/-
Export the constants declared in the given modules, with everything they depend on, for
`lake check --from-export` (#83). Used by scripts/lean_check.py:
lake env lean --run ../../scripts/lean_export.lean Mod1 Mod2 ... > export.ndjson
Unlike `lake check`, this leaves out the unused rest of the imported prelude and `Std`.
-/
import LeanExport.Basic
open Lean

def main (mods : List String) : IO Unit := do
  initSearchPath (← findSysroot)
  -- split by hand: `String.toName` reads `Pkg.01` as a numeric component
  let mods := mods.toArray.map fun s => (s.splitOn ".").foldl Name.str .anonymous
  if mods.isEmpty then throw <| IO.userError "lean_export: no modules given"
  let env ← importModules (mods.map ({ module := · })) {}
  -- keep private and `_`-named theorems/axioms; skip compiler-generated definitions
  let own := env.constants.toList.filterMap fun (n, ci) => do
    let idx ← env.getModuleIdxFor? n
    let keep := !(privateToUserName n).isInternal || (ci matches .thmInfo _ | .axiomInfo _)
    guard (mods.contains env.header.moduleNames[idx.toNat]! && keep)
    return n
  if own.isEmpty then throw <| IO.userError "lean_export: the modules declare no constants"
  LeanExport.dumpEnv env own

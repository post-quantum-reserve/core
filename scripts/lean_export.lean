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
  let mods := mods.toArray.map String.toName
  let env ← importModules (mods.map ({ module := · })) {}
  let own := env.constants.toList.filterMap fun (n, _) => do
    let idx ← env.getModuleIdxFor? n
    guard (mods.contains env.header.moduleNames[idx.toNat]! && !n.isInternal)
    return n
  LeanExport.dumpEnv env own

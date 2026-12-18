/-
Export the constants declared in the given modules, with everything they depend on, for
`lake check --from-export` (#83). Used by scripts/lean_check.py:
lake env lean --run ../../scripts/lean_export.lean [--theorems-only] -- Mod1 Mod2 ... > export.ndjson
Unlike `lake check`, this leaves out the unused rest of the imported prelude and `Std`.
`--theorems-only` (for lean_exe roots) exports only the modules' proofs (theorems, axioms,
and definitions or opaques whose type is a proposition) with their dependencies, and prints
nothing when there are none.
-/
import LeanExport.Basic
open Lean

/-- Whether `ty` is a proposition; if Meta cannot decide, say yes so the constant is exported. -/
def isPropType (env : Environment) (ty : Expr) : IO Bool := do
  let ctx : Core.Context := { fileName := "<lean_export>", fileMap := default }
  try
    let (b, _) ← ((Meta.isProp ty).run' {} {}).toIO ctx { env }
    return b
  catch _ => return true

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
  -- keep private and `_`-named proofs; skip other compiler-generated definitions
  let mut own := #[]
  for (n, ci) in env.constants.toList do
    let some idx := env.getModuleIdxFor? n | continue
    unless mods.contains env.header.moduleNames[idx.toNat]! do continue
    -- a proof is a theorem, an axiom, or a definition or opaque whose type is a Prop
    let proof ← if ci matches .thmInfo _ | .axiomInfo _ then pure true
      else if ci matches .defnInfo _ | .opaqueInfo _ then isPropType env ci.type
      else pure false
    let keep := proof || (!thmsOnly && !(privateToUserName n).isInternal)
    if keep then own := own.push n
  if own.isEmpty && thmsOnly then return
  if own.isEmpty then throw <| IO.userError "lean_export: the modules declare no constants"
  LeanExport.dumpEnv env own.toList

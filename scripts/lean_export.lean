/-
Export the constants declared in the given modules, with everything they depend on, for
`lake check --from-export` (#83). Used by scripts/lean_check.py, with the toolchain's library
first in LEAN_PATH (`lake env` puts the package's .lake first, where a proof file could have
written its own LeanExport):
lean --run scripts/lean_export.lean [--theorems-only] -- A/B C ... > export.ndjson
Modules are given as `/`-separated name components (the module's path without `.lean`), so
a component holding a dot, such as `«A.B»`, stays one component.
Every constant of the `require`d packages they load is exported too, but unlike `lake check`,
this leaves out the unused rest of the imported prelude and `Std`.
`--theorems-only` (for lean_exe roots) exports only the modules' proofs (theorems, axioms,
and definitions or opaques whose type is a proposition) with their dependencies, and prints
nothing when there are none.
Fails if a constant declared in the given modules, or in any other imported module outside
the toolchain's own library (such as a `require`d package), is `unsafe`, `@[extern]` or
`@[implemented_by]`: the external checkers never see such code, and no package here uses it.
Lean's generated `I.ctorIdx` and its unsafe `I.ctorIdx._impl` are the one exception, matched by
shape (see `generatedCtorIdx`).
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

/-- Strip leading lambdas. -/
partial def lambdaBody : Expr → Expr
  | .lam _ _ b _ => lambdaBody b
  | e => e

/-- Lean's own `I.ctorIdx`, which it compiles through the unsafe `I.ctorIdx._impl`
(`mkCtorIdx` / `mkCtorIdxImpl` in Lean/Meta/Constructions/CtorIdx.lean). Only what that
generator makes passes: `I` is a safe inductive with more than one constructor that is not a
proposition and whose `casesOn` eliminates into `Type`; `I.ctorIdx` and `I.ctorIdx._impl` are
declared in `I`'s own module; `I.ctorIdx` is a safe, non-`@[extern]` definition returning
`Nat` and `@[implemented_by I.ctorIdx._impl]`; `I.ctorIdx._impl` is a non-`@[extern]`,
non-`@[implemented_by]` definition of the same type whose body is `getObjTagNat`. A
hand-written pair (possible with `set_option genCtorIdx false`) must match all of that, and is
still safe for the replay: the kernel checks `I.ctorIdx`'s own definition, a safe declaration
cannot refer to the unsafe `_impl`, and compiled code only matters to `native_decide` (whose
`Lean.ofReduceBool` axiom the checkers reject) and to executables, which prove nothing. -/
def generatedCtorIdx (env : Environment) (n : Name) : Bool :=
  let ctorIdxOf (i : Name) : Bool := Id.run do
    let some (.inductInfo iv) := env.find? i | return false
    if iv.isUnsafe || iv.numCtors ≤ 1 || iv.type.getForallBody.isProp then return false
    let some cases := env.find? (mkCasesOnName i) | return false
    unless cases.levelParams.length > iv.levelParams.length do return false
    let c := i.str "ctorIdx"
    let impl := c.str "_impl"
    let some (.defnInfo cv) := env.find? c | return false
    let some (.defnInfo iv') := env.find? impl | return false
    let mod := env.getModuleIdxFor? i
    unless env.getModuleIdxFor? c == mod && env.getModuleIdxFor? impl == mod do return false
    return cv.safety != .unsafe && !isExtern env c && cv.type.getForallBody.isConstOf ``Nat
      && Compiler.getImplementedBy? env c == some impl
      && iv'.type == cv.type && (lambdaBody iv'.value).isAppOf ``getObjTagNat
      && !isExtern env impl && (Compiler.getImplementedBy? env impl).isNone
  match n with
  | .str (.str i "ctorIdx") "_impl" => ctorIdxOf i
  | .str i "ctorIdx" => ctorIdxOf i
  | _ => false

def main (args : List String) : IO Unit := do
  -- `--` always ends the options, so a module named «--theorems-only» stays a module
  let (thmsOnly, mods) ← match args with
    | "--theorems-only" :: "--" :: mods => pure (true, mods)
    | "--" :: mods => pure (false, mods)
    | _ => throw <| IO.userError "usage: lean_export.lean [--theorems-only] -- A/B C ..."
  let sysroot ← findSysroot
  initSearchPath sysroot
  -- split by hand on `/`: `String.toName` reads `Pkg.01` as a numeric component and `«A.B»`
  -- as two components
  let mods := mods.toArray.map fun s => (s.splitOn "/").foldl Name.str .anonymous
  if mods.isEmpty then throw <| IO.userError "lean_export: no modules given"
  -- `importAll` also loads `module`-private declarations from `.olean.private`
  let env ← importModules (mods.map ({ module := ·, importAll := true })) {}
  -- Every imported module outside the toolchain's own library (Init, Std, Lean, ...) is
  -- local: the given modules and any `require`d package, wherever its directory is.
  let toolchainLib := (← IO.FS.realPath (← getLibDir sysroot)).toString ++ "/"
  let mut localMods : NameSet := {}
  for m in env.header.moduleNames do
    let olean ← IO.FS.realPath (← findOLean m)
    unless olean.toString.startsWith toolchainLib do localMods := localMods.insert m
  -- keep private and `_`-named proofs; skip other compiler-generated definitions
  let mut own := #[]
  for (n, ci) in env.constants.toList do
    let some idx := env.getModuleIdxFor? n | continue
    let modName := env.header.moduleNames[idx.toNat]!
    unless localMods.contains modName do continue
    if (ci.isUnsafe || isExtern env n || (Compiler.getImplementedBy? env n).isSome)
        && !generatedCtorIdx env n then
      throw <| IO.userError s!"lean_export: {n} is unsafe, @[extern] or @[implemented_by]"
    -- A required package has its own replay, but of another build. The files here can hold a
    -- theorem that this package's proof files wrote there, so the library export covers them too.
    if thmsOnly && !mods.contains modName then continue
    -- a proof is a theorem, an axiom, or a definition or opaque whose type is a Prop
    let proof ← if ci matches .thmInfo _ | .axiomInfo _ then pure true
      else if ci matches .defnInfo _ | .opaqueInfo _ then isPropType env ci.type
      else pure false
    let keep := proof || (!thmsOnly && !(privateToUserName n).isInternal)
    if keep then own := own.push n
  if own.isEmpty && thmsOnly then return
  if own.isEmpty then throw <| IO.userError "lean_export: the modules declare no constants"
  LeanExport.dumpEnv env own.toList

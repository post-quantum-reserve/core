import Lean

/-!
Audit of the proofs, in the style of `lean/monetary-invariants/Axioms.lean`: the compiled
environment is read with `importModules`, never from the printed output of an elaborated file. Run
`lake build` first. It writes every module of this repository that the proofs use to the first file, and
it reads the second one, which `check.sh` writes.

This file and `RulesAeneas/RustSpec.lean` are G1-locked, so a statement cannot be weakened, or left
out of this list, without a maintainer's approval.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

structure Claim where
  thm : Name
  /-- The statement: a condition from `RustSpec.lean` applied to `rust`. -/
  stmt : Name
  /-- The translated Rust function. -/
  rust : Name
  /-- Its path in the Rust. `check.sh` gives it to Charon as a place to start from. -/
  path : String
  /-- Proves that some other function fails the condition. -/
  refutation : Name

/-- Every statement in `RustSpec.lean`. -/
def claims : List Claim := [
  ⟨`RulesAeneas.scheduled_supply_matches, `RulesAeneas.ScheduledSupplyMatchesStmt,
    `core_types.emission.scheduled_supply_after,
    "core_types::emission::scheduled_supply_after",
    `RulesAeneas.scheduled_supply_refuted⟩,
  ⟨`RulesAeneas.subsidy_matches, `RulesAeneas.SubsidyMatchesStmt,
    `core_types.emission.subsidy_at_height,
    "core_types::emission::subsidy_at_height",
    `RulesAeneas.subsidy_refuted⟩,
  ⟨`RulesAeneas.div_rem_matches, `RulesAeneas.DivRemMatchesStmt,
    `core_types.u256.U256.div_rem,
    "core_types::u256::{core_types::u256::U256}::div_rem",
    `RulesAeneas.div_rem_refuted⟩,
  ⟨`RulesAeneas.compress_matches, `RulesAeneas.CompressMatchesStmt,
    `core_types.asert.compress,
    "core_types::asert::compress",
    `RulesAeneas.compress_refuted⟩,
  ⟨`RulesAeneas.expand_matches, `RulesAeneas.ExpandMatchesStmt,
    `core_types.asert.expand,
    "core_types::asert::expand",
    `RulesAeneas.expand_refuted⟩,
  ⟨`RulesAeneas.header_read_matches, `RulesAeneas.HeaderReadMatchesStmt,
    `core_types.codec.BlockHeader.Insts.Core_typesCodecWire.read,
    "core_types::codec::{impl core_types::codec::Wire for core_types::codec::BlockHeader}::read",
    `RulesAeneas.header_read_refuted⟩,
  ⟨`RulesAeneas.merkle_root_matches, `RulesAeneas.MerkleRootMatchesStmt,
    `core_types.merkle.domain_merkle_root,
    "core_types::merkle::domain_merkle_root",
    `RulesAeneas.merkle_root_refuted⟩]

/-- All definitions of Aeneas that `Generated.lean` may use, without `Aeneas.Std` in front. Aeneas wrote them
by hand, so the proofs trust that each does the same as the part of Rust that it stands for, such as
`core.slice.Slice.split_at`. That is not true for all of them: `alloc.vec.from_elem`, for `vec![x; n]`, clones
`x` once more than Rust does. Before you add one, compare it with the Rust in the standard library. -/
def models : List Name := [
  `Array._sizeOf_inst, `Array.empty, `Array.index_usize, `Array.make, `Array.repeat, `Array.to_slice,
  `Array.to_slice_mut, `Array.update, `I32.ofInt, `Isize, `Isize.ofInt, `Result, `Result.ok,
  `SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter, `Slice._sizeOf_inst,
  `Slice.index_usize, `Slice.len, `U128, `U128.ofNat, `U32, `U32.ofNat, `U64, `U64.checked_sub, `U64.ofNat,
  `U8, `U8.ofNat, `UScalar._sizeOf_inst, `UScalar.cast, `UScalar.decLt, `UScalarDecidableLE, `Usize,
  `Usize.ofNat, `alloc.vec.Vec.deref, `alloc.vec.Vec.index, `alloc.vec.Vec.len, `alloc.vec.Vec.new,
  `alloc.vec.Vec.push, `alloc.vec.Vec.resize, `bind, `core.array.Array.index_mut,
  `core.array.equality.PartialEqArray.eq, `core.clone.CloneArray, `core.clone.CloneU8,
  `core.cmp.PartialEqU64, `core.cmp.PartialEqU8, `core.cmp.PartialOrd.ge.default,
  `core.cmp.PartialOrd.ge.trait_default, `core.cmp.PartialOrd.gt_body, `core.cmp.PartialOrd.le.default,
  `core.cmp.PartialOrd.le.trait_default, `core.cmp.PartialOrd.lt_body, `core.cmp.impls.OrdU64.cmp,
  `core.convert.AsRef.as_ref, `core.convert.FromSame, `core.convert.num.FromU64U32.from,
  `core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator.next,
  `core.iter.range.IteratorRange.next, `core.iter.range.StepUsize,
  `core.iter.traits.iterator.Iterator.rev.trait_default, `core.iter.traits.iterator.IteratorRange,
  `core.marker.CopyU8, `core.num.U32.from_be_bytes, `core.num.U32.from_le_bytes,
  `core.num.U64.from_le_bytes, `core.num.U64.leading_zeros, `core.num.U64.to_be_bytes, `core.num.Usize.BITS,
  `core.ops.control_flow.ControlFlow.casesOn, `core.ops.function.Fn.call, `core.ops.index.IndexMutSlice,
  `core.ops.range.Range.Insts.DoubleEndedIterator, `core.result.Result.Insts.CoreOpsTry.branch,
  `core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual,
  `core.slice.Slice.chunks_exact, `core.slice.Slice.copy_from_slice, `core.slice.Slice.split_at,
  `core.slice.cmp.PartialEqSlice.eq, `core.slice.index.SliceIndexRangeFromUsizeSlice,
  `core.slice.index.SliceIndexRangeToUsizeSlice, `core.slice.index.SliceIndexUsizeSlice,
  `core.slice.iter.IteratorChunksExact.next, `core.slice.iter.IteratorSliceIter.next, `instBEqUScalar_1,
  `instDecidableEqUScalar_1, `instHAddUScalarResult, `instHAndUScalar, `instHDivUScalarResult,
  `instHModUScalarResult, `instHMulUScalarResult, `instHShiftLeftUScalarIScalarResult,
  `instHShiftLeftUScalarResult, `instHShiftRightUScalarIScalarResult, `instHShiftRightUScalarResult,
  `instHSubUScalarResult, `instLEUScalar, `instLTUScalar, `instMonadResult, `lift, `loop, `uncurry]

def moduleOf? (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).map fun i => env.header.moduleNames[i.toNat]!

/-- Checks that `Generated.lean` uses only the definitions in `models`, and those that come with Lean. -/
def checkModels (env : Environment) : List String := Id.run do
  let mut found : NameSet := {}
  for (n, info) in env.constants.map₁.toList do
    if moduleOf? env n != some `RulesAeneas.Generated || info matches .thmInfo _ then continue
    for used in info.getUsedConstantsAsSet do
      let some module := moduleOf? env used | continue
      if module == `RulesAeneas.Generated || module.getRoot == `Init then continue
      if (env.find? used).any fun i => i matches .defnInfo _ || i matches .opaqueInfo _ || i matches .axiomInfo _ then
        found := found.insert used
  return found.toList.filter (fun n => !models.any (`Aeneas.Std ++ · == n))
    |>.map (s!"{·} is not in the list of models")

/-- `P` and `c`, when the expression is the constant `P` applied to the one argument `c`. -/
def app? : Expr → Option (Name × Expr)
  | .app (.const p _) c => some (p, c)
  | _ => none

/-- Checks one claim. `started` has the name in Lean and the path of each function that Charon found when
it looked up the paths in `check.sh`. -/
def checkClaim (env : Environment) (started : Array String) (c : Claim) : IO (List String) := do
  let mut errors : List String := []
  let typeOf (n : Name) : Option Expr := match env.find? n with
    | some (.thmInfo t) => some t.type
    | _ => none
  if typeOf c.thm != some (mkConst c.stmt) then
    errors := s!"{c.thm} is not a theorem that proves {c.stmt}" :: errors
  if (typeOf c.refutation).isNone then errors := s!"{c.refutation} is not a theorem" :: errors
  match ((env.find? c.stmt).bind (·.value?)).bind app? with
  | some (p, .const f _) =>
    for (n, mod) in [(c.stmt, `RulesAeneas.RustSpec), (p, `RulesAeneas.RustSpec),
        (c.rust, `RulesAeneas.Generated)] do
      if moduleOf? env n != some mod then errors := s!"{n} is not defined in {mod}" :: errors
    if f != c.rust then errors := s!"{c.stmt} is not about {c.rust}" :: errors
    match (typeOf c.refutation).bind (·.not?) |>.bind app? with
    | some (q, other) =>
      if q != p || other.getAppFn.constName? == some f then
        errors := s!"{c.refutation} does not refute {p} for another function" :: errors
    | none => errors := s!"{c.refutation} does not say ¬ {p} f" :: errors
  | _ => errors := s!"{c.stmt} is not a condition applied to one function" :: errors
  -- Two functions in the Rust can have the same name in Lean, such as `emission::f` and a method `f` of a
  -- type `emission`. If `emission.rs` has only `pub use other::f`, the translation leaves out `other::f`.
  unless started.contains s!"{c.rust} {c.path}" do
    errors := s!"{c.rust} is not the function that users call as {c.path}" :: errors
  return errors

/-- Checks every axiom that `names` depend on. `sorry` is one too.

Two modules may both have a theorem `T` with the same type. When Lean imports both, it keeps only one of
the proofs. So one module could prove `T` with `sorry` and another with `U`, and the same for `U` with
`T`. Lean could then keep the two that prove each other, and `collectAxioms` finds no axiom. So this
follows the proofs in all modules, and not only the ones that Lean keeps. -/
def checkAxioms (env : Environment) (names : List Name) : List String := Id.run do
  let mut repeated : NameMap (List ConstantInfo) := {}
  for i in [0:env.header.moduleData.size] do
    for info in env.header.moduleData[i]!.constants do
      let some first := env.getModuleIdxFor? info.name | continue
      if first.toNat != i then
        let others := (repeated.find? info.name).getD
          (env.header.moduleData[first.toNat]!.constants.toList.filter (·.name == info.name))
        repeated := repeated.insert info.name (info :: others)
  let mut errors : List String := []
  let mut todo := names.map fun n => (n, n)
  let mut seen : NameSet := .ofList names
  while true do
    let (n, user) :: rest := todo | break
    todo := rest
    for info in (repeated.find? n).getD (env.find? n).toList do
      if info matches .axiomInfo _ then
        unless allowedAxioms.contains n do errors := s!"{user} uses the axiom {n}" :: errors
      for used in info.getUsedConstantsAsSet do
        unless seen.contains used do
          seen := seen.insert used
          todo := (used, n) :: todo
  return errors

/-- The namespaces that `Generated.lean` opens, and the empty one. -/
def opened : List Name := [.anonymous, `Aeneas, `Aeneas.Std, `Aeneas.Std.Result,
  `Aeneas.Std.ControlFlow, `Aeneas.Std.Error]

/-- Names from the libraries that the Rust may use too, because Aeneas never writes them alone. The
second line has the names that Lean gives to every type. -/
def harmless : List Name := [`cmp, `get, `hash, `id, `max, `measure, `min, `read, `target,
  `rec, `casesOn, `noConfusion, `noConfusionType, `_sizeOf_1, `_sizeOf_inst]

/-- The names of all variables in `e`, with the constant that starts the type. -/
def variables (e : Expr) : Array (Name × Option Name) := Id.run do
  let mut todo := #[e]
  let mut seen : ExprSet := {}
  let mut found := #[]
  while h : todo.size > 0 do
    let e := todo.back
    todo := todo.pop
    if e.isAtomic || seen.contains e then continue
    seen := seen.insert e
    match e with
    | .lam n t b _ | .forallE n t b _ | .letE n t _ b _ =>
      found := found.push (n.eraseMacroScopes, t.getAppFn.constName?)
      todo := todo ++ #[t, b]
      if let .letE _ _ v _ _ := e then todo := todo.push v
    | .app f a => todo := todo ++ #[f, a]
    | .mdata _ e | .proj _ _ e => todo := todo.push e
    | _ => pure ()
  return found

/-- The modules that `module` imports, directly or not. -/
def importsOf (env : Environment) (module : Name) : NameSet := Id.run do
  let mut todo := [module]
  let mut found : NameSet := {}
  while true do
    let m :: rest := todo | break
    todo := rest
    let some i := env.getModuleIdx? m | continue
    for i in env.header.moduleData[i.toNat]!.imports do
      unless found.contains i.module do
        found := found.insert i.module
        todo := i.module :: todo
  return found

/-- `type` without the names that only stand for another type, such as a Rust struct `S(T)` for `T`. -/
def unfolded (env : Environment) (type : Expr) : Expr := Id.run do
  let mut type := type
  while true do
    let some (.defnInfo d) := type.getAppFn.constName?.bind env.find? | break
    type := d.value.beta type.getAppArgs
  return type

/-- If `n` is a constant that is a struct, the names of its fields, as Aeneas writes them. A trait
implementation is one too. Aeneas gives its method and the field one name, so leave those out. -/
def fieldsOf (env : Environment) (n : Name) : Array Name := Id.run do
  let some (.defnInfo d) := env.find? n | return #[]
  let some type := (unfolded env d.type.getForallBody).getAppFn.constName? | return #[]
  let some info := getStructureInfo? env type | return #[]
  let some (.inductInfo t) := env.find? type | return #[]
  let value := d.value.getLambdaBody
  let args := if t.ctors == value.getAppFn.constName?.toList then value.getAppArgs else #[]
  let mut found := #[]
  for h : i in [0:info.fieldNames.size] do
    let field := n ++ info.fieldNames[i]
    unless args[t.numParams + i]?.bind (·.getAppFn.constName?) == some field do found := found.push field
  return found

/-- Lean compiles a `match` to a constant that has the patterns in its type. If `n` is one, the variants
without fields that stand inside a larger pattern, such as `E.a` in `(E.a, x)`. -/
def innerVariants (env : Environment) (n : Name) : Array Name := Id.run do
  let some info := env.find? n | return #[]
  let mut found := #[]
  let mut type := info.type
  while let .forallE _ t b _ := type do
    type := b
    let branch := t.getForallBody
    unless branch.getAppFn.isBVar do continue
    for pattern in branch.getAppArgs do
      for c in pattern.getAppArgs.flatMap (·.getUsedConstants) do
        if let some (.ctorInfo c) := env.find? c then if c.numFields == 0 then found := found.push c.name
  return found

/-- Checks that Lean reads every name in `Generated.lean` as Aeneas means it.

Aeneas writes the names of the Rust as they are. Lean looks for a name first among the variables, then
in the namespace of the definition, and only then in the libraries. So with a Rust function
`emission::ok`, every `ok` in `emission.rs` would be that function, and with a parameter `alloc`,
`alloc.vec.Vec.push` would be a field of it. No name of the Rust may therefore be, or end in, a name
that means something without it. Lean takes the last part of a name for a field only if it does not know
the whole name. So with a struct `P` that is a constant, `P.f` must not be a name in a module `P`.

In a pattern, Lean looks for a variant first. So in a method of an enum with a variant `a`, the variable
`a` in `(a, x)` would be that variant, and no variable is left to check. Aeneas has no need for a variant
of the Rust without fields inside a pattern, so none may be there. -/
def checkNames (env : Environment) : List String := Id.run do
  let imports := importsOf env `RulesAeneas.Generated
  let mut rust : NameSet := {}
  let mut others : Array Name := #[]
  for m in env.header.moduleNames, data in env.header.moduleData do
    if m == `RulesAeneas.Generated then rust := data.constNames.foldl .insert rust
    else if imports.contains m then others := others ++ data.constNames
  -- For example `none`, which Lean exports from `Option`.
  for m in imports do
    if let some i := env.getModuleIdx? m then
      others := others ++ (aliasExtension.getModuleEntries env i).map (·.1)
  let mut meant : NameSet := {}
  for n in others do
    for o in opened do
      let short := n.replacePrefix o .anonymous
      if o.isPrefixOf n && (o.isAnonymous || !short.isAtomic || !isProtected env n) then
        meant := meant.insert short
  let mut fields : NameSet := {}
  for n in others ++ rust.toArray do
    for f in fieldsOf env n do
      for o in `core_types :: opened do
        if o.isPrefixOf f then fields := fields.insert (f.replacePrefix o .anonymous)
  -- The last parts of all names that Lean could find as a field or a method of some type.
  let lasts : NameSet := (others ++ rust.toArray.filter (rust.contains ·.getPrefix)).foldl (init := {})
    fun s n => s.insert (n.replacePrefix n.getPrefix .anonymous)
  let first (n : Name) : Name := n.components.headD .anonymous
  -- In Lean, any name can start with `_root_`. A Rust module `_root_` with a module `core_types` in it makes
  -- such names inside `core_types`, and a variable `_root_` would come first there.
  let firsts : NameSet := meant.foldl (init := .insert {} `_root_) fun s n => s.insert (first n)
  let short (n : Name) : Name := n.replacePrefix `core_types .anonymous
  let mut errors : List String := []
  -- If one of these is missing, this function does not see what Lean sees.
  for n in [`ok, `none, `read_discriminant, `Array.index_usize, `alloc.vec.Vec.push] do
    unless meant.contains n do errors := s!"{n} is missing from the names of the libraries" :: errors
  for n in rust.toList do
    -- Lean keeps one module for each name, the first that has it, and asks only that one about the name.
    -- Names that the compiler makes count too, such as `f._redArg` for a function `f`.
    if let some m := moduleOf? env n then
      if m != `RulesAeneas.Generated then errors := s!"{m} hides {n}" :: errors
    -- With a Rust module `_root_`, a name would leave `core_types`. Under RulesAeneas.WireCodec it would
    -- come before the rule `WireCodec.x` in `RustSpec.lean`. Lean itself names the instances like this.
    unless (`core_types).isPrefixOf n || n.toString.startsWith "instDiscriminant" do
      errors := s!"{n} is outside core_types" :: errors
    if isProtected env n then continue
    -- Aeneas gives every Rust enum this function.
    if let .str t "read_discriminant" := n then
      if let some (.inductInfo t) := env.find? t then if t.numCtors > 1 then continue
    let mut rest := (short n).components
    while !rest.isEmpty do
      let e := rest.foldl (· ++ ·) .anonymous
      if meant.contains e && !harmless.contains e || e != short n && rust.contains (`core_types ++ e) then
        errors := s!"{n} hides {e}" :: errors
      let mut part := e
      while !part.isAnonymous do
        if fields.contains part then errors := s!"{n} hides the field {part}" :: errors
        part := part.getPrefix
      rest := rest.tail
    for v in innerVariants env n do
      if rust.contains v then errors := s!"a pattern in {n} has the variant {short v}" :: errors
    if isNoConfusion env n then continue
    let some info := env.find? n | continue
    if info matches .thmInfo _ then continue
    for (x, type) in variables info.type ++ (info.value?.map variables).getD #[] do
      if firsts.contains x && !harmless.contains x then
        errors := s!"the variable {x} of {n} hides {x}" :: errors
      -- With a variable `spend : codec.Spend`, `spend.f` could be `codec.Spend.f`. With a variable
      -- `spend : Std.U64`, it could be `UScalar.f`. So if the type is not a struct or enum of the Rust, no
      -- `f` may be the last part of a library name or of a name that belongs to a type of the Rust. A
      -- struct `S(T)` is such a type, because Aeneas makes `S` another name for `T`.
      let known := type.filter fun t => rust.contains t && env.find? t matches some (.inductInfo _)
      for f in rust.toList do
        if (`core_types ++ x).isPrefixOf f && f != `core_types ++ x then
          let field := first (f.replacePrefix (`core_types ++ x) .anonymous)
          if (known.map fun t => rust.toList.any (t ++ field).isPrefixOf).getD (lasts.contains field) then
            errors := s!"the variable {x} of {n} hides {short f}" :: errors
  return errors

def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `RulesAeneas }] {} 0
  let [used, started] := args | throw (IO.userError "usage: axioms USED STARTED, as in check.sh")
  let started ← IO.FS.lines started
  let root ← IO.FS.realPath (".." / "..")
  let ours ← env.header.moduleNames.filterM fun n => do
    let path := (← IO.FS.realPath (← findOLean n)).components
    let folder := path.take (path.length - n.components.length)
    return root.components.isPrefixOf folder && !("/".intercalate folder).contains "/.lake/packages/"
  IO.FS.writeFile used ("\n".intercalate (ours.toList.map toString) ++ "\n")
  let mut errors := checkNames env ++ checkModels env
  for c in claims do errors := errors ++ (← checkClaim env started c)
  -- Every statement must be proved, and nothing in this package may be assumed.
  let names := env.constants.map₁.toList.map (·.1) |>.filter fun n =>
    ((moduleOf? env n).map (·.getRoot)) == some `RulesAeneas
  errors := errors ++ checkAxioms env (claims.flatMap (fun c => [c.thm, c.refutation]) ++ names)
  let top := (env.getModuleIdx? `RulesAeneas).bind (env.header.moduleData[·.toNat]?)
  if top.any (!·.constNames.isEmpty) then
    errors := "RulesAeneas.lean may only import, so it may not declare anything" :: errors
  for n in names do
    if moduleOf? env n == some `RulesAeneas.RustSpec && n.toString.endsWith "Stmt" &&
        !claims.any (·.stmt == n) then
      errors := s!"{n} is not in the list of claims" :: errors
  IO.println s!"{claims.length} statements, {names.length} constants checked"
  for e in errors do IO.eprintln s!"error: {e}"
  return if errors.isEmpty then 0 else 1

import Lean

/-!
Audit of the proofs, in the style of `lean/monetary-invariants/Axioms.lean`: the compiled
environment is read with `importModules`, never from the printed output of an elaborated file. Run
`lake build` first. With the name of a file, it writes there every module of this repository that the
proofs use.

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
  /-- Proves that some other function fails the condition. -/
  refutation : Name

/-- Every statement in `RustSpec.lean`. -/
def claims : List Claim := [
  ⟨`RulesAeneas.scheduled_supply_matches, `RulesAeneas.ScheduledSupplyMatchesStmt,
    `core_types.emission.scheduled_supply_after, `RulesAeneas.scheduled_supply_refuted⟩,
  ⟨`RulesAeneas.subsidy_matches, `RulesAeneas.SubsidyMatchesStmt,
    `core_types.emission.subsidy_at_height, `RulesAeneas.subsidy_refuted⟩,
  ⟨`RulesAeneas.div_rem_matches, `RulesAeneas.DivRemMatchesStmt,
    `core_types.u256.U256.div_rem, `RulesAeneas.div_rem_refuted⟩,
  ⟨`RulesAeneas.compress_matches, `RulesAeneas.CompressMatchesStmt,
    `core_types.asert.compress, `RulesAeneas.compress_refuted⟩,
  ⟨`RulesAeneas.expand_matches, `RulesAeneas.ExpandMatchesStmt,
    `core_types.asert.expand, `RulesAeneas.expand_refuted⟩,
  ⟨`RulesAeneas.header_read_matches, `RulesAeneas.HeaderReadMatchesStmt,
    `core_types.codec.BlockHeader.Insts.Core_typesCodecWire.read,
    `RulesAeneas.header_read_refuted⟩,
  ⟨`RulesAeneas.merkle_root_matches, `RulesAeneas.MerkleRootMatchesStmt,
    `core_types.merkle.domain_merkle_root, `RulesAeneas.merkle_root_refuted⟩]

abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

def moduleOf? (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).map fun i => env.header.moduleNames[i.toNat]!

/-- `P` and `c`, when the expression is the constant `P` applied to the one argument `c`. -/
def app? : Expr → Option (Name × Expr)
  | .app (.const p _) c => some (p, c)
  | _ => none

def checkClaim (env : Environment) (c : Claim) : IO (List String) := do
  let mut errors : List String := []
  let typeOf (n : Name) : Option Expr := match env.find? n with
    | some (.thmInfo t) => some t.type
    | _ => none
  if typeOf c.thm != some (mkConst c.stmt) then
    errors := s!"{c.thm} is not a theorem that proves {c.stmt}" :: errors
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
    | none => errors := s!"{c.refutation} is not a theorem of the form ¬ {p} f" :: errors
  | _ => errors := s!"{c.stmt} is not a condition applied to one function" :: errors
  for thm in [c.thm, c.refutation] do
    let used := ((collectAxioms thm : EnvM (Array Name)).run' env).toList
    IO.println s!"'{thm}' depends on axioms: {used}"
    for a in used do
      unless allowedAxioms.contains a do errors := s!"non-standard axiom {a}" :: errors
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

/-- Checks that Lean reads every name in `Generated.lean` as Aeneas means it.

Aeneas writes the names of the Rust as they are. Lean looks for a name first among the variables, then
in the namespace of the definition, and only then in the libraries. So with a Rust function
`emission::ok`, every `ok` in `emission.rs` would be that function, and with a parameter `alloc`,
`alloc.vec.Vec.push` would be a field of it. No name of the Rust may therefore be, or end in, a name
that means something without it. -/
def checkNames (env : Environment) : List String := Id.run do
  let generated := env.getModuleIdx? `RulesAeneas.Generated
  let mut rust : NameSet := {}
  let mut others : Array Name := #[]
  for (n, _) in env.constants.map₁.toList do
    if env.getModuleIdxFor? n == generated then rust := rust.insert n else others := others.push n
  -- For example `none`, which Lean exports from `Option`.
  for i in [0:env.header.moduleNames.size] do
    others := others ++ (aliasExtension.getModuleEntries env i).map (·.1)
  let mut meant : NameSet := {}
  for n in others do
    for o in opened do
      if o.isPrefixOf n && (o.isAnonymous || !isProtected env n) then
        meant := meant.insert (n.replacePrefix o .anonymous)
  let first (n : Name) : Name := n.components.headD .anonymous
  let firsts : NameSet := meant.foldl (init := {}) fun s n => s.insert (first n)
  let short (n : Name) : Name := n.replacePrefix `core_types .anonymous
  let mut errors : List String := []
  -- If one of these is missing, this function does not see what Lean sees.
  for n in [`ok, `none, `read_discriminant, `Array.index_usize, `alloc.vec.Vec.push] do
    unless meant.contains n do errors := s!"{n} is missing from the names of the libraries" :: errors
  for n in rust.toList do
    if isProtected env n then continue
    -- Aeneas gives every Rust enum this function.
    if let .str t "read_discriminant" := n then
      if let some (.inductInfo t) := env.find? t then if t.numCtors > 1 then continue
    let mut rest := (short n).components
    while !rest.isEmpty do
      let e := rest.foldl (· ++ ·) .anonymous
      if meant.contains e && !harmless.contains e || e != short n && rust.contains (`core_types ++ e) then
        errors := s!"{n} hides {e}" :: errors
      rest := rest.tail
    if isNoConfusion env n then continue
    let some info := env.find? n | continue
    if info matches .thmInfo _ then continue
    for (x, type) in variables info.type ++ (info.value?.map variables).getD #[] do
      if firsts.contains x && !harmless.contains x then
        errors := s!"the variable {x} of {n} hides {x}" :: errors
      -- With a variable `spend : codec.Spend`, `spend.f` could be `codec.Spend.f`.
      let some type := type | continue
      if !rust.contains type then continue
      for f in rust.toList do
        if (`core_types ++ x).isPrefixOf f && f != `core_types ++ x then
          let e := type ++ first (f.replacePrefix (`core_types ++ x) .anonymous)
          if rust.toList.any e.isPrefixOf then
            errors := s!"the variable {x} of {n} hides {short f}" :: errors
  return errors

def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `RulesAeneas }] {} 0
  if let [file] := args then
    let root ← IO.FS.realPath (".." / "..")
    let ours ← env.header.moduleNames.filterM fun n => do
      let path := (← IO.FS.realPath (← findOLean n)).components
      let folder := path.take (path.length - n.components.length)
      return root.components.isPrefixOf folder && !("/".intercalate folder).contains "/.lake/packages/"
    IO.FS.writeFile file ("\n".intercalate (ours.toList.map toString) ++ "\n")
  let mut errors := checkNames env
  for c in claims do errors := errors ++ (← checkClaim env c)
  -- Every statement must be proved, and nothing in this package may be assumed.
  let names := env.constants.map₁.toList.filter fun (n, _) =>
    ((moduleOf? env n).map (·.getRoot)) == some `RulesAeneas
  for (n, info) in names do
    if info matches .axiomInfo _ then errors := s!"{n} is an axiom" :: errors
    if moduleOf? env n == some `RulesAeneas then
      errors := s!"{n} is in RulesAeneas.lean, which may only import" :: errors
    if info.getUsedConstantsAsSet.contains ``sorryAx then errors := s!"{n} uses sorry" :: errors
    if moduleOf? env n == some `RulesAeneas.RustSpec && n.toString.endsWith "Stmt" &&
        !claims.any (·.stmt == n) then
      errors := s!"{n} is not in the list of claims" :: errors
  IO.println s!"{claims.length} statements, {names.length} constants checked"
  for e in errors do IO.eprintln s!"error: {e}"
  return if errors.isEmpty then 0 else 1

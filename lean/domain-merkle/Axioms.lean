import Lean

/-!
Gate G2 axiom audit for `domain-merkle`.

The theorem list is read from `AxiomCheck.lean` as text. Their axioms are collected
from the environment loaded by `importModules`, never from the printed output of an
elaborated file. Proof files can define new commands, so output printed while
elaborating them cannot be trusted. The audited modules are not imported into this
executable, so their initializers never run here. `lake build` must run first.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Each locked statement and the theorem that must prove it. In `DomainMerkleSpec`,
each `*Stmt` is parameterized by `(H : UInt8 → List UInt8 → Digest) : Prop`, so the
theorem's kernel type must syntactically quantify every parameter of `stmt` with the
exact parameter types and conclude `stmt` applied to those parameters without
definitional unfolding (`L-261216-7tvl`, `#266`). -/
def lockedSpecModule : Name := `DomainMerkle.DomainMerkleSpec

def lockedPairs : List (Name × Name) := [
  (`DomainMerkle.completeness_stmt, `DomainMerkle.CompletenessStmt),
  (`DomainMerkle.binding_stmt, `DomainMerkle.BindingStmt),
  (`DomainMerkle.soundness_stmt, `DomainMerkle.SoundnessStmt),
  (`DomainMerkle.padding_stmt, `DomainMerkle.PaddingStmt),
  (`DomainMerkle.cross_depth_soundness_stmt, `DomainMerkle.CrossDepthSoundnessStmt)]

def matchesLockedStmt (stmt : Name) : Expr → Expr → List Expr → Bool
  | .sort .zero, thmTy, revArgs =>
    thmTy == mkAppN (mkConst stmt) revArgs.reverse.toArray
  | .forallE _ sDom sBody _, .forallE _ tDom tBody _, revArgs =>
    sDom == tDom &&
      let nextArgs := (.bvar 0) :: revArgs.map (·.liftLooseBVars 0 1)
      matchesLockedStmt stmt sBody tBody nextArgs
  | _, _, _ => false

/-- A pure environment-only monad, so `collectAxioms` runs without elaborating anything. -/
abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

/-- Names listed on `#print axioms <name>` lines of `AxiomCheck.lean`. The file is
not elaborated, so parse it strictly: after dropping `--` comments and normalizing
tabs, every non-blank line must be `import <module>` or `#print axioms <name>`. -/
def listedTheorems (text : String) : Except String (List Name) := do
  let mut names := []
  for raw in text.splitOn "\n" do
    let line := ((raw.replace "\r" "").replace "\t" " ").splitOn "--" |>.headD ""
    match (line.splitOn " ").filter (· ≠ "") with
    | [] => pure ()
    | ["import", _] => pure ()
    | ["#print", "axioms", n] => names := names ++ [n.toName]
    | _ => throw s!"unexpected line in AxiomCheck.lean: {raw}"
  return names

def main : IO UInt32 := do
  let parsed := listedTheorems (← IO.FS.readFile "AxiomCheck.lean")
  if let .error e := parsed then
    IO.eprintln e
    return 1
  let targets := parsed.toOption.getD []
  if targets.isEmpty then
    IO.eprintln "No `#print axioms` targets found in AxiomCheck.lean."
    return 1
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `DomainMerkle }] {} 0
  let mut failed := false
  for (thm, stmt) in lockedPairs do
    unless targets.contains thm do
      IO.eprintln s!"{thm}: proves locked {stmt} but is missing from AxiomCheck.lean"
      failed := true
    let mut stmtTy? : Option Expr := none
    match env.find? stmt, env.getModuleIdxFor? stmt with
    | some (.defnInfo di), some idx =>
      stmtTy? := some di.type
      if env.header.moduleNames[idx.toNat]! != lockedSpecModule then
        IO.eprintln s!"{stmt}: not declared in {lockedSpecModule}"
        failed := true
    | _, _ =>
      IO.eprintln s!"{stmt}: not a definition imported from {lockedSpecModule}"
      failed := true
    match env.find? thm, stmtTy? with
    | some (.thmInfo ti), some stmtTy =>
      if !matchesLockedStmt stmt stmtTy ti.type [] then
        IO.eprintln s!"{thm}: type {ti.type} is not the locked {stmt}"
        failed := true
    | _, _ => pure ()
  for n in targets do
    -- Require a kernel-checked theorem: `thmInfo` is safe, Prop-typed and
    -- non-recursive. A `def` or an `unsafe` declaration can have no axioms.
    match env.find? n with
    | some (.thmInfo _) => pure ()
    | some _ =>
      IO.eprintln s!"{n}: not a theorem"
      failed := true
      continue
    | none =>
      IO.eprintln s!"{n}: not found in the `DomainMerkle` environment"
      failed := true
      continue
    let used := ((collectAxioms n : EnvM (Array Name)).run' env).toList
    let bad := used.filter (fun a => !allowedAxioms.contains a)
    IO.println s!"'{n}' depends on axioms: {used}"
    if !bad.isEmpty then
      IO.eprintln s!"{n}: non-standard axioms {bad}"
      failed := true
  if failed then
    IO.eprintln "Gate G2 axiom check FAILED for domain-merkle."
    return 1
  IO.println s!"Gate G2 axiom check passed for domain-merkle ({targets.length} theorems)."
  return 0

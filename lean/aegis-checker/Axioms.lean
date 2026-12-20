import Lean

/-!
Gate G2 axiom audit for `aegis-checker`.

The theorem list is read from `AxiomCheck.lean` as text. Their axioms are collected
from the environment loaded by `importModules`, never from the printed output of an
elaborated file. Proof files can define new commands, so output printed while
elaborating them cannot be trusted. The audited modules are not imported into this
executable, so their initializers never run here. `lake build` must run first.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Each locked statement and the theorem that must prove it. The theorem's
kernel type must be exactly the constant `stmt`, and `stmt` must be declared in
the G1-locked module, so an edit to the unlocked proof file cannot weaken what
is proved (`L-261216-7tvl`). -/
def lockedSpecModule : Name := `AegisChecker.RulesSpec

def lockedPairs : List (Name × Name) := [
  (`Aegis.Checker.match_iff_no_findings, `Aegis.Checker.MatchIffNoFindingsStmt),
  (`Aegis.Checker.reject_dominates, `Aegis.Checker.RejectDominatesStmt),
  (`Aegis.Checker.wait_only, `Aegis.Checker.WaitOnlyStmt),
  (`Aegis.Checker.waiver, `Aegis.Checker.WaiverStmt),
  (`Aegis.Checker.match_outputs, `Aegis.Checker.MatchOutputsStmt),
  (`Aegis.Checker.match_amounts, `Aegis.Checker.MatchAmountsStmt),
  (`Aegis.Checker.match_silent_fields, `Aegis.Checker.MatchSilentFieldsStmt),
  (`Aegis.Checker.match_payee_amounts, `Aegis.Checker.MatchPayeeAmountsStmt)]

/-- Locked statements whose body is not a predicate applied to a candidate
(`MatchAmountsFor check`), each with the reason it needs no refutation. Empty:
every locked statement here is parameterised by the checker. -/
def exemptFromRefutation : List (Name × String) := []

/-- The predicate constant and arguments of a statement body of the form
`P a₁ … aₙ`, such as `MatchAmountsFor check`. -/
def predicateApp? (e : Expr) : Option (Name × Array Expr) :=
  match e.getAppFn with
  | .const p _ => if e.getAppNumArgs > 0 then some (p, e.getAppArgs) else none
  | _ => none

/-- The conjuncts of a proposition, with `∧` flattened. -/
partial def conjuncts (e : Expr) : List Expr :=
  if e.isAppOfArity ``And 2 then conjuncts e.appFn!.appArg! ++ conjuncts e.appArg! else [e]

/-- `e` is `¬ P args'` for arguments other than `args`: the locked predicate
fails for some other candidate, so it rules something out (`L-261216-qzii`). -/
def refutes (p : Name) (args : Array Expr) (e : Expr) : Bool :=
  e.isAppOfArity ``Not 1 &&
    match predicateApp? e.appArg! with
    | some (q, args') => q == p && args'.size == args.size && args' != args
    | none => false

-- The classifier on hand-built terms, checked whenever G2 builds this file.
section SelfTest
private def cP (n : Name) : Expr := mkConst n
#guard refutes `P #[cP `check] (mkNot (mkApp (cP `P) (cP `acceptAll)))
#guard !refutes `P #[cP `check] (mkNot (mkApp (cP `P) (cP `check)))
#guard !refutes `P #[cP `check] (mkApp (cP `P) (cP `acceptAll))
#guard !refutes `P #[cP `check] (mkNot (mkApp (cP `Q) (cP `acceptAll)))
#guard !refutes `P #[cP `check] (mkNot (mkApp2 (cP `P) (cP `acceptAll) (cP `x)))
#guard conjuncts (mkAnd (cP `a) (mkAnd (cP `b) (cP `c))) == [cP `a, cP `b, cP `c]
#guard (predicateApp? (mkApp (cP `P) (cP `check))).map (·.1) == some `P
#guard (predicateApp? (cP `P)).isNone
end SelfTest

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
  let env ← importModules #[{ module := `AegisChecker }] {} 0
  let mut failed := false
  -- Every locked statement must be audited, and its theorem must have exactly
  -- the locked type.
  for (thm, stmt) in lockedPairs do
    unless targets.contains thm do
      IO.eprintln s!"{thm}: proves locked {stmt} but is missing from AxiomCheck.lean"
      failed := true
    match env.find? stmt, env.getModuleIdxFor? stmt with
    | some (.defnInfo _), some idx =>
      if env.header.moduleNames[idx.toNat]! != lockedSpecModule then
        IO.eprintln s!"{stmt}: not declared in {lockedSpecModule}"
        failed := true
    | _, _ =>
      IO.eprintln s!"{stmt}: not a definition imported from {lockedSpecModule}"
      failed := true
    match env.find? thm with
    | some (.thmInfo ti) =>
      if ti.type != mkConst stmt then
        IO.eprintln s!"{thm}: type {ti.type} is not the locked {stmt}"
        failed := true
    | _ => pure ()
  -- Non-vacuity: each locked statement of the form `P checker` needs an
  -- audited theorem with a conjunct `¬ P candidate` for another candidate.
  -- This checks the refutation exists and is kernel-checked; whether the
  -- candidate is the right permissive one is still for review.
  let audited := targets.filterMap fun n =>
    match env.find? n with
    | some (.thmInfo ti) => some ti.type
    | _ => none
  let facts := audited.flatMap conjuncts
  for (_, stmt) in lockedPairs do
    let body := match env.find? stmt with
      | some (.defnInfo di) => some di.value
      | _ => none
    match body.bind predicateApp? with
    | some (p, args) =>
      unless facts.any (refutes p args) do
        IO.eprintln s!"{stmt}: no audited theorem proves ¬ {p} for another candidate (L-261216-qzii)"
        failed := true
    | none =>
      unless exemptFromRefutation.any (·.1 == stmt) do
        IO.eprintln s!"{stmt}: not of the form `P candidate`; refute it or list it in exemptFromRefutation with a reason"
        failed := true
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
      IO.eprintln s!"{n}: not found in the `AegisChecker` environment"
      failed := true
      continue
    let used := ((collectAxioms n : EnvM (Array Name)).run' env).toList
    let bad := used.filter (fun a => !allowedAxioms.contains a)
    IO.println s!"'{n}' depends on axioms: {used}"
    if !bad.isEmpty then
      IO.eprintln s!"{n}: non-standard axioms {bad}"
      failed := true
  if failed then
    IO.eprintln "Gate G2 axiom check FAILED for aegis-checker."
    return 1
  IO.println s!"Gate G2 axiom check passed for aegis-checker ({targets.length} theorems)."
  return 0

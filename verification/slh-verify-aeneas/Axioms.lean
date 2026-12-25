import Lean

/-!
Axiom audit, in the style of `lean/monetary-invariants/Axioms.lean`: the compiled environment is
read with `importModules`, never from the printed output of an elaborated file. Run `lake build`
first.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

structure Claim where
  thm : Name
  stmt : Name
  /-- The constants the statement must mention, each with the module that must define it. -/
  about : List (Name × Name)

def rust (n : Name) : Name × Name := (n, `SlhVerifyAeneas.Generated)
def fips (n : Name) : Name × Name := (n, `SlhVerifyAeneas.Fips205)

/-- The statements in `Statements.lean`. Each must compare a generated function with `Fips205.lean`. -/
def claims : List Claim := [
  ⟨`SlhVerifyAeneas.verify_internal_matches, `SlhVerifyAeneas.VerifyInternalMatchesStmt,
    [rust `slh_verify.verify_internal, fips `Fips205.slh_verify_internal]⟩,
  ⟨`SlhVerifyAeneas.verify_matches, `SlhVerifyAeneas.VerifyMatchesStmt,
    [rust `slh_verify.verify, fips `Fips205.slh_verify]⟩,
  ⟨`SlhVerifyAeneas.sha2_implements, `SlhVerifyAeneas.Sha2ImplementsStmt,
    [rust `slh_verify.hashes.Sha2.Insts.Slh_verifyHashes, fips `Fips205.sha2_128s]⟩,
  ⟨`SlhVerifyAeneas.shake_implements, `SlhVerifyAeneas.ShakeImplementsStmt,
    [rust `slh_verify.hashes.Shake.Insts.Slh_verifyHashes, fips `Fips205.shake_128s]⟩,
  ⟨`SlhVerifyAeneas.verify_sha2_matches, `SlhVerifyAeneas.VerifySha2MatchesStmt,
    [rust `slh_verify.hashes.verify_sha2_128s, fips `Fips205.slh_verify, fips `Fips205.sha2_128s]⟩,
  ⟨`SlhVerifyAeneas.verify_shake_matches, `SlhVerifyAeneas.VerifyShakeMatchesStmt,
    [rust `slh_verify.hashes.verify_shake_128s, fips `Fips205.slh_verify, fips `Fips205.shake_128s]⟩]

/-- The theorems in `NonVacuous.lean`, which show that the statements are not empty. -/
def required : List Name := [
  `SlhVerifyAeneas.zeroHashes_implements, `SlhVerifyAeneas.verify_zeros, `SlhVerifyAeneas.not_constant,
  `SlhVerifyAeneas.isSha256_exists, `SlhVerifyAeneas.isShake256_exists,
  `SlhVerifyAeneas.uncompressed_refuted, `SlhVerifyAeneas.not_constant_sha2,
  `SlhVerifyAeneas.not_constant_shake]

abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

def moduleOf? (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).map fun i => env.header.moduleNames[i.toNat]!

/-- Checks every axiom that `n` depends on, also through other packages. -/
def checkAxioms (env : Environment) (n : Name) : IO (List String) := do
  let used := ((collectAxioms n : EnvM (Array Name)).run' env).toList
  IO.println s!"'{n}' depends on axioms: {used}"
  return used.filter (!allowedAxioms.contains ·) |>.map (s!"{n} uses the non-standard axiom {·}")

def checkClaim (env : Environment) (c : Claim) : IO (List String) := do
  let mut errors : List String := []
  match env.find? c.thm with
  | some (.thmInfo ti) =>
    if ti.type != mkConst c.stmt then errors := s!"{c.thm} does not prove {c.stmt}" :: errors
  | _ => return [s!"{c.thm} is not a theorem"]
  if moduleOf? env c.stmt != some `SlhVerifyAeneas.Statements then
    errors := s!"{c.stmt} is not defined in Statements.lean" :: errors
  for (n, mod) in c.about do
    if moduleOf? env n != some mod then errors := s!"{n} is not defined in {mod}" :: errors
    unless ((env.find? c.stmt).bind (·.value?)).any (·.getUsedConstants.contains n) do
      errors := s!"{c.stmt} does not mention {n}" :: errors
  return errors ++ (← checkAxioms env c.thm)

def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `SlhVerifyAeneas }] {} 0
  let mut errors : List String := []
  for c in claims do errors := errors ++ (← checkClaim env c)
  for n in required do
    if env.find? n matches some (.thmInfo _) then errors := errors ++ (← checkAxioms env n)
    else errors := s!"{n} is not a theorem" :: errors
  -- Every statement must be proved, and nothing in this package may be assumed.
  let names := env.constants.map₁.toList.filter fun (n, _) =>
    ((moduleOf? env n).map (·.getRoot)) == some `SlhVerifyAeneas
  for (n, info) in names do
    if info matches .axiomInfo _ then errors := s!"{n} is an axiom" :: errors
    if moduleOf? env n == some `SlhVerifyAeneas.Statements && n.toString.endsWith "Stmt" &&
        !claims.any (·.stmt == n) then
      errors := s!"{n} is not in the list of claims" :: errors
  -- Read each module by itself: when two modules have the same theorem, `env` keeps only one proof.
  for (mod, data) in env.header.moduleNames.zip env.header.moduleData do
    if mod.getRoot == `SlhVerifyAeneas then
      -- check.sh gives only the files directly in SlhVerifyAeneas/ to leanchecker.
      if mod.getNumParts != 2 && !data.constants.isEmpty then
        errors := s!"{mod} may not declare anything" :: errors
      for info in data.constants do
        if info.getUsedConstantsAsSet.contains ``sorryAx then
          errors := s!"{info.name} in {mod} uses sorry" :: errors
  IO.println s!"{claims.length} statements, {names.length} constants checked"
  for e in errors do IO.eprintln s!"error: {e}"
  return if errors.isEmpty then 0 else 1

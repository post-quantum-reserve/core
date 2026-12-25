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

def rust (n : Name) : Name × Name := (n, `RulesAeneas.Generated)
def codecSpec (n : Name) : Name × Name := (n, `WireCodec.CodecSpec)

/-- The statements in `Statements.lean`. Each must compare generated functions with locked
definitions, not with copies. Division is compared with division of natural numbers. -/
def claims : List Claim := [
  ⟨`RulesAeneas.div_rem_matches, `RulesAeneas.DivRemMatchesStmt,
    [rust `core_types.u256.U256.div_rem]⟩,
  ⟨`RulesAeneas.compress_matches, `RulesAeneas.CompressMatchesStmt,
    [rust `core_types.asert.compress, codecSpec `WireCodec.compress]⟩,
  ⟨`RulesAeneas.expand_matches, `RulesAeneas.ExpandMatchesStmt,
    [rust `core_types.asert.expand, codecSpec `WireCodec.expand, codecSpec `WireCodec.canonicalNBits]⟩,
  ⟨`RulesAeneas.header_read_matches, `RulesAeneas.HeaderReadMatchesStmt,
    [rust `core_types.codec.BlockHeader.Insts.Core_typesCodecWire.read,
      codecSpec `WireCodec.headerCodec]⟩,
  ⟨`RulesAeneas.merkle_root_matches, `RulesAeneas.MerkleRootMatchesStmt,
    [rust `core_types.merkle.domain_merkle_root,
      (`DomainMerkle.root, `DomainMerkle.DomainMerkleSpec)]⟩]

abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

def moduleOf? (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).map fun i => env.header.moduleNames[i.toNat]!

def checkClaim (env : Environment) (c : Claim) : IO (List String) := do
  let mut errors : List String := []
  match env.find? c.thm with
  | some (.thmInfo ti) =>
    if ti.type != mkConst c.stmt then errors := s!"{c.thm} does not prove {c.stmt}" :: errors
  | _ => return [s!"{c.thm} is not a theorem"]
  if moduleOf? env c.stmt != some `RulesAeneas.Statements then
    errors := s!"{c.stmt} is not defined in Statements.lean" :: errors
  for (n, mod) in c.about do
    if moduleOf? env n != some mod then errors := s!"{n} is not defined in {mod}" :: errors
    unless ((env.find? c.stmt).bind (·.value?)).any (·.getUsedConstants.contains n) do
      errors := s!"{c.stmt} does not mention {n}" :: errors
  let used := ((collectAxioms c.thm : EnvM (Array Name)).run' env).toList
  IO.println s!"'{c.thm}' depends on axioms: {used}"
  for a in used do
    unless allowedAxioms.contains a do errors := s!"non-standard axiom {a}" :: errors
  return errors

def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `RulesAeneas }] {} 0
  let mut errors : List String := []
  for c in claims do errors := errors ++ (← checkClaim env c)
  -- Every statement must be proved, and nothing in this package may be assumed.
  let names := env.constants.map₁.toList.filter fun (n, _) =>
    ((moduleOf? env n).map (·.getRoot)) == some `RulesAeneas
  for (n, info) in names do
    if info matches .axiomInfo _ then errors := s!"{n} is an axiom" :: errors
    if info.getUsedConstantsAsSet.contains ``sorryAx then errors := s!"{n} uses sorry" :: errors
    if moduleOf? env n == some `RulesAeneas.Statements && n.toString.endsWith "Stmt" &&
        !claims.any (·.stmt == n) then
      errors := s!"{n} is not in the list of claims" :: errors
  IO.println s!"{claims.length} statements, {names.length} constants checked"
  for e in errors do IO.eprintln s!"error: {e}"
  return if errors.isEmpty then 0 else 1

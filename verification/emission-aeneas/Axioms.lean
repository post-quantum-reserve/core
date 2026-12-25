import Lean

/-!
Axiom audit, in the style of `lean/monetary-invariants/Axioms.lean`: the compiled environment is
read with `importModules`, never from the printed output of an elaborated file. Run `lake build`
first.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

def thm : Name := `EmissionAeneas.emission_matches
def stmt : Name := `EmissionAeneas.EmissionMatchesStmt

/-- The generated functions that the statement must be about. -/
def translated : List Name :=
  [`core_types.emission.scheduled_supply_after, `core_types.emission.subsidy_at_height]

/-- The locked model that the statement must compare them with. -/
def model : List Name :=
  [`MonetaryInvariants.scheduledSupplyAfter, `MonetaryInvariants.subsidyAtHeight]

abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

def moduleOf? (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).map fun i => env.header.moduleNames[i.toNat]!

def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `EmissionAeneas }] {} 0
  let mut errors : List String := []
  match env.find? thm with
  | some (.thmInfo ti) =>
    if ti.type != mkConst stmt then errors := s!"{thm} does not prove {stmt}" :: errors
  | _ => errors := s!"{thm} is not a theorem" :: errors
  -- The statement must compare the generated functions with the locked spec, not with copies.
  for (n, mod) in translated.map (·, `EmissionAeneas.Generated) ++
      model.map (·, `MonetaryInvariants.EmissionSpec) do
    if moduleOf? env n != some mod then
      errors := s!"{n} is not defined in {mod}" :: errors
    unless ((env.find? stmt).bind (·.value?)).any (·.getUsedConstants.contains n) do
      errors := s!"{stmt} does not mention {n}" :: errors
  let used := ((collectAxioms thm : EnvM (Array Name)).run' env).toList
  IO.println s!"'{thm}' depends on axioms: {used}"
  for a in used do
    unless allowedAxioms.contains a do errors := s!"non-standard axiom {a}" :: errors
  for e in errors do IO.eprintln s!"error: {e}"
  return if errors.isEmpty then 0 else 1

import Lean

/-!
Axiom audit for the Aegis pilot proofs, run by `replay.sh` as
`lean --run Audit.lean <Module> <profile>:<theorem> ...`.

It follows the G2 check in `lean/CoreLemmas/Axioms.lean`. Proof files can define
new commands, so text printed while elaborating them is not evidence. This file
never elaborates the proofs: it loads the compiled module with `importModules`
(initializers do not run) and calls `collectAxioms` on each named declaration.
Each name must be a kernel theorem, and its transitive axioms must equal the
profile's set exactly, so a proof that loses or gains an axiom also fails.
-/

open Lean

/-- A pure environment-only monad, so `collectAxioms` runs without elaborating anything. -/
abbrev EnvM := StateM Environment

instance : MonadEnv EnvM where
  getEnv := get
  modifyEnv := modify

def profile : String → Option (List Name)
  | "std" => some [``propext, ``Classical.choice, ``Quot.sound]
  | "quot" => some [``propext, ``Quot.sound]
  | "prop" => some [``propext]
  | "none" => some []
  | _ => none

/-- Parse `<profile>:<theorem>` strictly: one colon, a known profile, a non-empty name. -/
def parseSpec (spec : String) : Except String (Name × List Name) :=
  match spec.splitOn ":" with
  | [kind, decl] =>
    match profile kind with
    | none => .error s!"unknown axiom profile in {spec}"
    | some axs =>
      let n := decl.toName
      if decl.isEmpty || n.isAnonymous then .error s!"bad theorem name in {spec}"
      else .ok (n, axs)
  | _ => .error s!"expected <profile>:<theorem>, got {spec}"

def main (args : List String) : IO UInt32 := do
  let mod :: specs := args
    | do IO.eprintln "usage: Audit <Module> <profile>:<theorem> ..."; return 1
  if specs.isEmpty then
    IO.eprintln "empty audit"
    return 1
  let mut targets := #[]
  for spec in specs do
    match parseSpec spec with
    | .error e =>
      IO.eprintln e
      return 1
    | .ok t =>
      if targets.any (·.1 == t.1) then
        IO.eprintln s!"duplicate theorem {t.1}"
        return 1
      targets := targets.push t
  initSearchPath (← findSysroot)
  -- No initializers or environment-extension hooks from the audited module may run:
  -- an initializer could print passing lines and exit before the checks below.
  -- `loadExts := false` is the default in Lean 4.35; keep it explicit.
  let env ← importModules #[{ module := mod.toName }] {} (loadExts := false)
  let mut failed := false
  for (n, expected) in targets do
    -- `thmInfo` is safe, Prop-typed and non-recursive. A `def` or an `unsafe`
    -- declaration can have an empty axiom set.
    match env.find? n with
    | some (.thmInfo _) => pure ()
    | some _ =>
      IO.eprintln s!"{n}: not a theorem"
      failed := true
      continue
    | none =>
      IO.eprintln s!"{n}: not found in the compiled {mod} module"
      failed := true
      continue
    let used := ((collectAxioms n : EnvM (Array Name)).run' env).toList
    IO.println s!"'{n}' depends on axioms: {used}"
    unless used.length == expected.length && expected.all used.contains do
      IO.eprintln s!"{n}: expected exactly {expected}"
      failed := true
  if failed then
    IO.eprintln s!"Axiom audit FAILED for {mod}."
    return 1
  IO.println s!"Axiom audit passed for {mod} ({targets.size} theorems)."
  return 0

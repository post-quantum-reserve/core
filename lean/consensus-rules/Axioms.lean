import Lean

/-!
Gate G2 axiom audit for `consensus-rules`.

The theorem list is read from `AxiomCheck.lean` as text. Their axioms are collected
from the environment loaded by `importModules`, never from the printed output of an
elaborated file. Proof files can define new commands, so output printed while
elaborating them cannot be trusted. The audited modules are not imported into this
executable, so their initializers never run here. `lake build` must run first.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Each locked statement: the theorem that must prove it, the statement and the
G1-locked module that must declare it. The theorem's kernel type must be exactly
the constant `stmt`, so an edit to the unlocked proof file cannot weaken what
is proved (`L-261216-7tvl`). -/
def lockedTriples : List (Name × Name × Name) := [
  (`ConsensusRules.expand_canonical_range, `ConsensusRules.ExpandCanonicalRangeStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.canonical_injective, `ConsensusRules.CanonicalInjectiveStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.compress_canonical, `ConsensusRules.CompressCanonicalStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.compress_monotone, `ConsensusRules.CompressMonotoneStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.expected_nbits_canonical, `ConsensusRules.ExpectedNBitsCanonicalStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_range, `ConsensusRules.AsertRangeStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_schedule_fixed_point, `ConsensusRules.AsertScheduleFixedPointStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_half_life, `ConsensusRules.AsertHalfLifeStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_time_monotone, `ConsensusRules.AsertTimeMonotoneStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_height_antitone, `ConsensusRules.AsertHeightAntitoneStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.timestamps_monotone, `ConsensusRules.TimestampsMonotoneStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.template_timestamp_valid, `ConsensusRules.TemplateTimestampValidStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.no_seven_equal_timestamps, `ConsensusRules.NoSevenEqualTimestampsStmt,
    `ConsensusRules.AsertSpec),
  (`ConsensusRules.digest_big_endian, `ConsensusRules.DigestBigEndianStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.digest_bijection, `ConsensusRules.DigestBijectionStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.chain_pow_iff, `ConsensusRules.ChainPowIffStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.pow_target_monotone, `ConsensusRules.PowTargetMonotoneStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_floor, `ConsensusRules.BlockWorkFloorStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_complement, `ConsensusRules.BlockWorkComplementStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_range, `ConsensusRules.BlockWorkRangeStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_antitone, `ConsensusRules.BlockWorkAntitoneStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.tip_work_sum, `ConsensusRules.TipWorkSumStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.chain_work_prefix, `ConsensusRules.ChainWorkPrefixStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.tip_work_extend, `ConsensusRules.TipWorkExtendStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.tip_work_increases, `ConsensusRules.TipWorkIncreasesStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.work_fits, `ConsensusRules.WorkFitsStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_exists, `ConsensusRules.ForkChoiceExistsStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_iff, `ConsensusRules.ForkChoiceIffStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_agreement, `ConsensusRules.ForkChoiceAgreementStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_step, `ConsensusRules.ForkChoiceStepStmt,
    `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_from_ancestor, `ConsensusRules.ForkFromAncestorStmt,
    `ConsensusRules.ChainSpec)]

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
  let env ← importModules #[{ module := `ConsensusRules }] {} 0
  let mut failed := false
  -- Every locked statement must be audited, and its theorem must have exactly
  -- the locked type.
  for (thm, stmt, specModule) in lockedTriples do
    unless targets.contains thm do
      IO.eprintln s!"{thm}: proves locked {stmt} but is missing from AxiomCheck.lean"
      failed := true
    match env.find? stmt, env.getModuleIdxFor? stmt with
    | some (.defnInfo _), some idx =>
      if env.header.moduleNames[idx.toNat]! != specModule then
        IO.eprintln s!"{stmt}: not declared in {specModule}"
        failed := true
    | _, _ =>
      IO.eprintln s!"{stmt}: not a definition imported from {specModule}"
      failed := true
    match env.find? thm with
    | some (.thmInfo ti) =>
      if ti.type != mkConst stmt then
        IO.eprintln s!"{thm}: type {ti.type} is not the locked {stmt}"
        failed := true
    | _ => pure ()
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
      IO.eprintln s!"{n}: not found in the `ConsensusRules` environment"
      failed := true
      continue
    let used := ((collectAxioms n : EnvM (Array Name)).run' env).toList
    let bad := used.filter (fun a => !allowedAxioms.contains a)
    IO.println s!"'{n}' depends on axioms: {used}"
    if !bad.isEmpty then
      IO.eprintln s!"{n}: non-standard axioms {bad}"
      failed := true
  if failed then
    IO.eprintln "Gate G2 axiom check FAILED for consensus-rules."
    return 1
  IO.println s!"Gate G2 axiom check passed for consensus-rules ({targets.length} theorems)."
  return 0

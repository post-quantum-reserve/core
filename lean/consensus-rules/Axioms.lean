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

/-- Each locked statement, the theorem that must prove it, and the G1-locked
module that must declare it: `(theorem, statement, spec module)`. The theorem's
kernel type must be exactly the constant `statement`, so an edit to the unlocked
proof file cannot weaken what is proved (`L-261216-7tvl`). Every statement in a
`*Spec` module of this package must have an entry. -/
def lockedTriples : List (Name × Name × Name) := [
  (`ConsensusRules.expand_canonical_range, `ConsensusRules.ExpandCanonicalRangeStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.canonical_injective, `ConsensusRules.CanonicalInjectiveStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.compress_canonical, `ConsensusRules.CompressCanonicalStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.compress_monotone, `ConsensusRules.CompressMonotoneStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.expected_nbits_canonical, `ConsensusRules.ExpectedNBitsCanonicalStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.nbits_valid, `ConsensusRules.NBitsValidStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_range, `ConsensusRules.AsertRangeStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_schedule_fixed_point, `ConsensusRules.AsertScheduleFixedPointStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_half_life, `ConsensusRules.AsertHalfLifeStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_time_monotone, `ConsensusRules.AsertTimeMonotoneStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.asert_height_antitone, `ConsensusRules.AsertHeightAntitoneStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.timestamps_monotone, `ConsensusRules.TimestampsMonotoneStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.template_timestamp_valid, `ConsensusRules.TemplateTimestampValidStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.no_seven_equal_timestamps, `ConsensusRules.NoSevenEqualTimestampsStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.timestamps_iff, `ConsensusRules.TimestampsIffStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.template_timestamp_least, `ConsensusRules.TemplateTimestampLeastStmt, `ConsensusRules.AsertSpec),
  (`ConsensusRules.digest_big_endian, `ConsensusRules.DigestBigEndianStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.digest_bijection, `ConsensusRules.DigestBijectionStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.chain_pow_iff, `ConsensusRules.ChainPowIffStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.pow_target_monotone, `ConsensusRules.PowTargetMonotoneStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_floor, `ConsensusRules.BlockWorkFloorStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_complement, `ConsensusRules.BlockWorkComplementStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_range, `ConsensusRules.BlockWorkRangeStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.block_work_antitone, `ConsensusRules.BlockWorkAntitoneStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.tip_work_sum, `ConsensusRules.TipWorkSumStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.chain_work_prefix, `ConsensusRules.ChainWorkPrefixStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.tip_work_extend, `ConsensusRules.TipWorkExtendStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.tip_work_increases, `ConsensusRules.TipWorkIncreasesStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.work_fits, `ConsensusRules.WorkFitsStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_exists, `ConsensusRules.ForkChoiceExistsStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_iff, `ConsensusRules.ForkChoiceIffStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_agreement, `ConsensusRules.ForkChoiceAgreementStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_choice_step, `ConsensusRules.ForkChoiceStepStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.fork_from_ancestor, `ConsensusRules.ForkFromAncestorStmt, `ConsensusRules.ChainSpec),
  (`ConsensusRules.Weight.testnet_profile, `ConsensusRules.Weight.TestnetProfileStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.compact_size, `ConsensusRules.Weight.CompactSizeStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.tx_length, `ConsensusRules.Weight.TxLengthStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.tx_measure, `ConsensusRules.Weight.TxMeasureStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.measures_eq, `ConsensusRules.Weight.MeasuresStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.block_length, `ConsensusRules.Weight.BlockLengthStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.framed_block, `ConsensusRules.Weight.FramedBlockStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.block_weight_exact, `ConsensusRules.Weight.BlockWeightExactStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.weight_valid_iff, `ConsensusRules.Weight.WeightValidIffStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.wire_bound, `ConsensusRules.Weight.WireBoundStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.sig_inputs_bound, `ConsensusRules.Weight.SigInputsBoundStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.loose_spendable_bound, `ConsensusRules.Weight.LooseSpendableBoundStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.spendable_bound, `ConsensusRules.Weight.SpendableBoundStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.spendable_overflow, `ConsensusRules.Weight.SpendableOverflowStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.boundary_shapes, `ConsensusRules.Weight.BoundaryShapesStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Weight.boundary_blocks, `ConsensusRules.Weight.BoundaryBlocksStmt, `ConsensusRules.WeightSpec),
  (`ConsensusRules.Spend.spend_exact, `ConsensusRules.Spend.SpendExactStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.block_exact, `ConsensusRules.Spend.BlockExactStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.spend_conserves, `ConsensusRules.Spend.SpendConservesStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.block_conserves, `ConsensusRules.Spend.BlockConservesStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.chain_supply, `ConsensusRules.Spend.ChainSupplyStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.no_double_spend, `ConsensusRules.Spend.NoDoubleSpendStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.input_provenance, `ConsensusRules.Spend.InputProvenanceStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.created_fresh, `ConsensusRules.Spend.CreatedFreshStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.key_binding, `ConsensusRules.Spend.KeyBindingStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.wrong_key_rejects, `ConsensusRules.Spend.WrongKeyRejectsStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.cross_scheme_rejects, `ConsensusRules.Spend.CrossSchemeRejectsStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.measures_exact, `ConsensusRules.Spend.MeasuresStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.set_ops, `ConsensusRules.Spend.SetOpsStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.message_exact, `ConsensusRules.Spend.MessageStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.replay_steps, `ConsensusRules.Spend.ReplayStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.one_burn, `ConsensusRules.Spend.OneBurnStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.burn_bytes, `ConsensusRules.Spend.BurnBytesStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.Spend.maturity, `ConsensusRules.Spend.MaturityStmt, `ConsensusRules.SpendSpec),
  (`ConsensusRules.ValidBlock.block_exact, `ConsensusRules.ValidBlock.BlockExactStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.genesis_exact, `ConsensusRules.ValidBlock.GenesisExactStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.chain_steps, `ConsensusRules.ValidBlock.ChainStepsStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.chain_parts, `ConsensusRules.ValidBlock.ChainPartsStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.chain_supply, `ConsensusRules.ValidBlock.ChainSupplyStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.block_limits, `ConsensusRules.ValidBlock.BlockLimitsStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.best_chain, `ConsensusRules.ValidBlock.BestChainStmt, `ConsensusRules.ValidBlockSpec),
  (`ConsensusRules.ValidBlock.reorg, `ConsensusRules.ValidBlock.ReorgStmt, `ConsensusRules.ValidBlockSpec)]

/-- Locked statements that are not a locked predicate applied to one locked
definition (`AsertRangeFor asertNextTarget`), each with the reason it needs no
refutation. Empty: every locked statement here has that shape. -/
def exemptFromRefutation : List (Name × String) := []

/-- Definitions in a locked module that no locked statement mentions, directly or
through other definitions, each with a reason. Nothing is proved about them. -/
def unclaimedDefinitions : List (Name × String) := [
  (`ConsensusRules.MIN_NBITS, "encodes MIN_TARGET; used by the proofs and vectors only"),
  (`ConsensusRules.MAX_NBITS, "encodes MAX_TARGET; used by the proofs and vectors only")]

/-- The predicate, its universe levels and its one argument, for `P c`. Only a
single explicit argument counts: with more, a refutation could vary another
argument and keep the definition under test. -/
def unaryPredApp? (e : Expr) : Option (Name × List Level × Expr) :=
  match e with
  | .app (.const p us) cand => some (p, us, cand)
  | _ => none

/-- A locked statement body `P c`: `P` and the constant `c` are both declared in
a locked module. Connectives and relations (`∧`, `=`, `∃`, `¬`, `↔`, a `Bool`
coerced to `Prop`) are not declared there, so they do not match and must be
listed in `exemptFromRefutation` instead. -/
def lockedStmtApp? (inSpec : Name → Bool) (e : Expr) : Option (Name × List Level × Expr) := do
  let (p, us, cand) ← unaryPredApp? e
  let .const c _ := cand | none
  if inSpec p && inSpec c then some (p, us, cand) else none

/-- The conjuncts of a proposition, with `∧` flattened. -/
partial def conjuncts (e : Expr) : List Expr :=
  if e.isAppOfArity ``And 2 then conjuncts e.appFn!.appArg! ++ conjuncts e.appArg! else [e]

/-- `e` is `¬ P c'` at the same universe levels for a candidate `c'` other than
`cand`: the locked predicate fails for some other candidate, so it rules
something out (`L-261216-qzii`). `c'` may be any term, such as a lambda. -/
def refutes (p : Name) (us : List Level) (cand : Expr) (e : Expr) : Bool :=
  e.isAppOfArity ``Not 1 &&
    match unaryPredApp? e.appArg! with
    | some (q, us', cand') => q == p && us' == us && cand' != cand
    | none => false

/-- The non-vacuity errors for locked statements, each given with its body,
when `facts` are the conjuncts of the audited theorems: a statement `P c`
needs a refutation (an exemption for one is an error), and any other shape
needs an exemption. -/
def refutationErrors (inSpec : Name → Bool) (exempt : List (Name × String))
    (bodies : List (Name × Option Expr)) (facts : List Expr) : List String :=
  bodies.filterMap fun (stmt, body) =>
    match body.bind (lockedStmtApp? inSpec) with
    | some (p, us, cand) =>
      if exempt.any (·.1 == stmt) then
        some s!"{stmt}: is {p} applied to a locked definition, so it needs a refutation; remove it from exemptFromRefutation"
      else if facts.any (refutes p us cand) then none
      else some s!"{stmt}: no audited theorem proves ¬ {p} for another candidate (L-261216-qzii)"
    | none =>
      if exempt.any (·.1 == stmt) then none
      else some s!"{stmt}: not a locked predicate applied to one locked definition; make it one or list it in exemptFromRefutation with a reason"

-- The classifier on hand-built terms, checked whenever G2 builds this file.
section SelfTest
private def cP (n : Name) : Expr := mkConst n
private def real : Expr := cP `real
private def inSpec (n : Name) : Bool := [`P, `real].contains n
#guard refutes `P [] real (mkNot (mkApp (cP `P) (cP `broken)))
#guard !refutes `P [] real (mkNot (mkApp (cP `P) real))
#guard !refutes `P [] real (mkApp (cP `P) (cP `broken))
#guard !refutes `P [] real (mkNot (mkApp (cP `Q) (cP `broken)))
-- More than one argument never refutes: another argument could vary instead.
#guard !refutes `P [] real (mkNot (mkApp2 (cP `P) (cP `broken) (cP `x)))
#guard !refutes `P [] real (mkNot (mkApp2 (cP `P) (cP `false) real))
-- Universe levels must match.
#guard !refutes `P [Level.zero] real (mkNot (mkApp (mkConst `P [Level.one]) (cP `broken)))
#guard conjuncts (mkAnd (cP `a) (mkAnd (cP `b) (cP `c))) == [cP `a, cP `b, cP `c]
#guard (lockedStmtApp? inSpec (mkApp (cP `P) real)).map (·.1) == some `P
#guard (lockedStmtApp? inSpec (cP `P)).isNone
-- Only a locked predicate applied to a locked constant counts.
#guard (lockedStmtApp? inSpec (mkApp (cP `P) (cP `broken))).isNone
#guard (lockedStmtApp? inSpec (mkApp (cP `Q) real)).isNone
#guard (lockedStmtApp? inSpec (mkApp (cP `P) (mkApp (cP `real) (cP `real)))).isNone
#guard (lockedStmtApp? inSpec (mkApp (cP ``Not) real)).isNone
#guard (lockedStmtApp? inSpec (mkApp2 (cP `P) (cP `true) real)).isNone
#guard (lockedStmtApp? inSpec (mkAnd (cP `True) (cP `True))).isNone
#guard (lockedStmtApp? inSpec (mkApp3 (mkConst ``Eq [Level.one]) (cP ``Bool) (cP ``true) (cP ``true))).isNone
#guard (lockedStmtApp? inSpec (mkNot (mkApp (cP `P) real))).isNone
-- The audit loop itself: every unrefuted or unexempted statement is reported.
private def stmts : List (Name × Option Expr) :=
  [(`S1, some (mkApp (cP `P) real)), (`S2, some (mkApp (cP `P) real)), (`S3, some (cP `True))]
#guard (refutationErrors inSpec [] stmts []).length == 3
#guard (refutationErrors inSpec [] stmts [mkNot (mkApp (cP `P) (cP `broken))]).length == 1
#guard (refutationErrors inSpec [(`S3, "why")] stmts
  [mkNot (mkApp (cP `P) (cP `broken))]).isEmpty
#guard (refutationErrors inSpec [(`S3, "why")] [(`S4, none)] []).length == 1
-- An exemption cannot stand in for a refutation of a `P c` statement.
#guard (refutationErrors inSpec [(`S1, "why")] stmts
  [mkNot (mkApp (cP `P) (cP `broken))]).length == 2
end SelfTest

/-- Every constant that the constants in `todo` mention, directly or not. -/
partial def reachable (env : Environment) : List Name → NameSet → NameSet
  | [], seen => seen
  | n :: todo, seen =>
    if seen.contains n then reachable env todo seen
    else
      let used := match env.find? n with
        | some (.inductInfo i) => i.type.getUsedConstants.toList ++ i.ctors
        | some c => c.type.getUsedConstants.toList ++
            (c.value? (allowOpaque := true)).elim [] (·.getUsedConstants.toList)
        | none => []
      reachable env (used ++ todo) (seen.insert n)

/-- Whether `s` is a name Lean gives an unnamed instance, such as `instDecidableEqCoin`. -/
def isInstanceName (s : String) : Bool :=
  match s.toList with
  | 'i' :: 'n' :: 's' :: 't' :: c :: _ => c.isUpper
  | _ => false

/-- Whether Lean generated `n`: a projection, a recursor or helper of an inductive
type, an unnamed instance, or a `notation`. -/
def isGenerated (env : Environment) (c : ConstantInfo) : Bool :=
  let n := c.name
  let last := (n.components.getLastD .anonymous).toString
  let ofInductive := match env.find? n.getPrefix with
    | some (.inductInfo _) | some (.ctorInfo _) => true
    | _ => false
  n.isInternal || env.isProjectionFn n || n.components.any (isInstanceName ·.toString) ||
    c.type.isConstOf ``ParserDescr || c.type.isConstOf ``TrailingParserDescr ||
    (ofInductive && ["casesOn", "recOn", "below", "brecOn", "noConfusion", "noConfusionType",
      "ctorIdx", "toCtorIdx", "ofNat", "ctorElim", "ctorElimType", "elim"].contains last)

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
  -- Every `*Spec` module that was built, so a new one cannot be left out of the table.
  let specModules := (lockedTriples.map (·.2.2) ++ env.header.moduleNames.toList.filter fun m =>
    m.getRoot == `ConsensusRules && m.toString.endsWith "Spec").eraseDups
  -- What a spec module may declare: nothing the kernel cannot unfold (`opaque`, `partial`)
  -- and nothing that runs as other code (`unsafe`, `@[extern]`, `@[implemented_by]`), because
  -- the proofs or the exported vectors would then be about something else. And every
  -- definition is mentioned by some locked statement, or listed with a reason.
  let claimed := reachable env (lockedTriples.map (·.2.1)) {}
  let mut unclaimed := []
  for specMod in specModules do
    let some idx := env.getModuleIdx? specMod | continue
    for n in env.header.moduleData[idx.toNat]!.constNames do
      let some c := env.find? n | continue
      if c matches .thmInfo _ | .ctorInfo _ | .recInfo _ then continue
      let generatedCtorIdx := n.components.any (·.toString == "ctorIdx")
      if !generatedCtorIdx && (c matches .opaqueInfo _ || c.isUnsafe || isExtern env n
          || (Compiler.getImplementedBy? env n).isSome) then
        IO.eprintln s!"{n}: a spec module cannot use opaque, partial, unsafe, @[extern] or @[implemented_by]"
        failed := true
      else if !claimed.contains n && !isGenerated env c then
        unclaimed := n :: unclaimed
  for n in unclaimed do
    unless unclaimedDefinitions.any (·.1 == n) do
      IO.eprintln s!"{n}: no locked statement mentions it; add one or list it in unclaimedDefinitions with a reason"
      failed := true
  for (n, r) in unclaimedDefinitions do
    unless unclaimed.contains n && !r.all Char.isWhitespace do
      IO.eprintln s!"{n}: listed in unclaimedDefinitions without a reason, or a locked statement mentions it"
      failed := true
  -- Every exemption names a locked statement and gives a reason.
  for (s, r) in exemptFromRefutation do
    unless lockedTriples.any (·.2.1 == s) do
      IO.eprintln s!"{s}: listed in exemptFromRefutation but not a locked statement"
      failed := true
    if r.all Char.isWhitespace then
      IO.eprintln s!"{s}: exempt from refutation without a reason"
      failed := true
  -- Every closed proposition and every `*Stmt` in a locked module has an entry, so none
  -- can go unproved unnoticed.
  for specMod in specModules do
    match env.getModuleIdx? specMod with
    | some idx =>
      for n in env.header.moduleData[idx.toNat]!.constNames do
        let closedProp := (env.find? n).any fun c => !(c matches .thmInfo _) && c.type == .sort .zero
        if (closedProp || (n.components.getLastD .anonymous).toString.endsWith "Stmt")
            && !lockedTriples.any (·.2.1 == n) then
          IO.eprintln s!"{n}: declared in {specMod} but missing from lockedTriples"
          failed := true
    | none =>
      IO.eprintln s!"{specMod}: not a module imported by `ConsensusRules`"
      failed := true
  -- Every locked statement must be audited, and its theorem must have exactly
  -- the locked type.
  for (thm, stmt, specMod) in lockedTriples do
    unless targets.contains thm do
      IO.eprintln s!"{thm}: proves locked {stmt} but is missing from AxiomCheck.lean"
      failed := true
    match env.find? stmt, env.getModuleIdxFor? stmt with
    | some (.defnInfo _), some idx =>
      if env.header.moduleNames[idx.toNat]! != specMod then
        IO.eprintln s!"{stmt}: not declared in {specMod}"
        failed := true
    | _, _ =>
      IO.eprintln s!"{stmt}: not a definition imported from {specMod}"
      failed := true
    match env.find? thm with
    | some (.thmInfo ti) =>
      if ti.type != mkConst stmt then
        IO.eprintln s!"{thm}: type {ti.type} is not the locked {stmt}"
        failed := true
    | _ => pure ()
  -- Non-vacuity: each locked statement `P c` needs an audited theorem with a
  -- conjunct `¬ P c'` for another candidate. This checks the refutation exists and
  -- is kernel-checked; whether `c'` is a plausible bug is still for review.
  let audited := targets.filterMap fun n =>
    match env.find? n with
    | some (.thmInfo ti) => some ti.type
    | _ => none
  let facts := audited.flatMap conjuncts
  let inSpec (n : Name) : Bool :=
    match env.getModuleIdxFor? n with
    | some idx => specModules.contains env.header.moduleNames[idx.toNat]!
    | none => false
  let bodies := lockedTriples.map fun (_, stmt, _) =>
    (stmt, match env.find? stmt with
      | some (.defnInfo di) => some di.value
      | _ => none)
  for e in refutationErrors inSpec exemptFromRefutation bodies facts do
    IO.eprintln e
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

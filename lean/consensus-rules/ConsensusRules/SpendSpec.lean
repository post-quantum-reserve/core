/-
SpendSpec.lean

Spec-locked statements for the Wave 2 contextual spending rules in
`rfcs/specs/wave2-tier1-consensus.md` (`v5.6`), for a candidate block at
height `h ≥ 1`:

* §4.2 `coinbase.block_height == candidate_height`, the coinbase first and
  only `Spend`s after it, intra-transaction and intra-block `OutPoint`
  uniqueness, left-to-right execution;
* §4.3 value conservation (including `BurnData`), the coinbase bound
  `≤ subsidyAtHeight(h) + Σ fees`, `min_spend_height`,
  `min_input_age_blocks` and `COINBASE_MATURITY = 720`;
* §4.4 `SingleSig` authorization: the `locking_digest` match **and** the
  signature over the 228 B sighash preimage, under the same
  `(scheme_id, pubkey)`.

Scope:

* Transactions are the decoded values of `WireCodec.CodecSpec`. Its types
  already enforce the wire rules used here: bounded non-empty input and output
  lists, amounts in `1..=MAX_SUPPLY_ATOMS`, and only `Spendable` coinbase
  outputs. `txid`, `locking_digest` and the signed message are its functions.
* `subsidyAtHeight` is the one of `MonetaryInvariants.EmissionSpec`.
* `SHA3-256` and `SLH-DSA.Verify` are fields of `Env`, and the statements hold
  for every choice of them. No collision resistance is assumed. Where a
  statement needs it, the alternative conclusion names a collision between two
  values that occur in the chain or witness at hand, never a bare existential.
* Sums are unbounded `Nat`. In Rust each fits `u64`: at most `1,024` amounts of
  at most `MAX_SUPPLY_ATOMS` per transaction and `4,095` fees per block.
  `h_create + age` and `h_create + 720` must be checked additions, and an
  overflow rejects: the exact sum then exceeds every `u64` height.
* Block weight, header rules, Merkle roots and genesis are other specs.
* `ThresholdMultisig`, `DelayedVault` and `HashTimeLock` (§7) are not modeled.

Nothing in this file is a proof. Proofs live in `SpendProofs.lean`.
-/
import WireCodec.CodecSpec
import MonetaryInvariants.EmissionSpec

namespace ConsensusRules.Spend

open WireCodec

/-- `COINBASE_MATURITY = 720` blocks (§4.3). -/
def COINBASE_MATURITY : Nat := 720

/-- `BurnData` outputs one transaction may carry (§4.2). -/
def MAX_BURN_OUTPUTS : Nat := 1

/-- The two §8(b) primitives and the network. -/
structure Env where
  /-- `SHA3-256`. -/
  hash : Bytes → Hash32
  /-- `SLH-DSA.Verify(pubkey, message, signature, ctx = b"")` under the
  parameter set of the scheme: `verify scheme pubkey message signature`. -/
  verify : SchemeId → FixedBytes 32 → Hash32 → FixedBytes SIGNATURE_BYTES → Bool
  /-- `network.expected_genesis_id`. -/
  genesisId : Hash32

/-! ## The unspent output set -/

/-- `output` is what the creating transaction locked, `createHeight` the
height of its block. -/
structure UtxoEntry where
  output : Spendable
  createHeight : Nat
  isCoinbase : Bool
deriving DecidableEq

abbrev Utxo := List (OutPoint × UtxoEntry)

def lookup : Utxo → OutPoint → Option UtxoEntry
  | [], _ => none
  | (k, e) :: rest, op => if k = op then some e else lookup rest op

/-- Atoms of an entry. -/
def UtxoEntry.atoms (e : UtxoEntry) : Nat := e.output.amount.1.1

/-- Unspent value in atoms, immature coinbase outputs included. -/
def utxoValue (u : Utxo) : Nat := (u.map (·.2.atoms)).sum

/-! ## Amounts -/

/-- Atoms an output takes from the inputs: the amount of a `Spendable`, the
burned amount of a `BurnData`. -/
def outAtoms : TxOut → Nat
  | .spendable o => o.amount.1.1
  | .burnData b => b.amount.1.1

def burnAtoms : TxOut → Nat
  | .spendable _ => 0
  | .burnData b => b.amount.1.1

/-- `total_output_atoms` (§4.3), burns included. -/
def totalOut (outs : List TxOut) : Nat := (outs.map outAtoms).sum

def totalBurn (outs : List TxOut) : Nat := (outs.map burnAtoms).sum

/-- The number of `BurnData` outputs, whatever they burn. -/
def burnCount (outs : List TxOut) : Nat :=
  outs.countP fun | .burnData _ => true | .spendable _ => false

/-- `total_input_atoms` (§4.3). -/
def totalIn (prev : List UtxoEntry) : Nat := (prev.map (·.atoms)).sum

/-! ## Created entries -/

/-- `n` as a `u32`. Exact for `n < 2³²`; every use below is an index under
`1,024`. -/
def toU32 (n : Nat) : U32 := ⟨n % 256 ^ 4, Nat.mod_lt _ (by decide)⟩

/-- `n` as a `u64`. Exact for `n < 2⁶⁴`; every use below is at most
`MAX_SUPPLY_ATOMS` whenever the transaction is accepted. -/
def toU64 (n : Nat) : U64 := ⟨n % 256 ^ 8, Nat.mod_lt _ (by decide)⟩

/-- Entries created by a transaction. The index counts every output, and a
`BurnData` output is never inserted (§4.1). -/
def createdFrom (txid : Hash32) (height : Nat) (cb : Bool) : Nat → List TxOut → Utxo
  | _, [] => []
  | n, .spendable o :: rest =>
    (⟨txid, toU32 n⟩, ⟨o, height, cb⟩) :: createdFrom txid height cb (n + 1) rest
  | n, .burnData _ :: rest => createdFrom txid height cb (n + 1) rest

def outputsOf : BaseTx → List TxOut
  | .coinbase c => c.outputs.1
  | .spend s => s.outputs.1

def isCoinbaseTx : BaseTx → Bool
  | .coinbase _ => true
  | .spend _ => false

/-- Entries created by a `BaseTx` confirmed at height `h`. -/
def created (env : Env) (h : Nat) (b : BaseTx) : Utxo :=
  createdFrom (txid env.hash b) h (isCoinbaseTx b) 0 (outputsOf b)

/-- No created `OutPoint` is still unspent. Inserting over an unspent entry
would destroy its value, so the block is rejected. `CreatedFreshStmt` shows
that this needs two distinct transactions with the same `txid`. -/
def allFresh (u new : Utxo) : Bool := new.all fun kv => (lookup u kv.1).isNone

/-! ## Spend authorization (§4.4) -/

/-- The message signed for input `i`: the network, the whole `Spend`, the spent
outputs, `total_input_atoms`, `fee_atoms`, the index and the scheme. -/
def inputMessage (env : Env) (s : Spend) (spent : SpentOutputs s) (i : Nat) (scheme : SchemeId) :
    Hash32 :=
  let total := (spent.1.map (·.amount.1.1)).sum
  SignedSpend.message env.hash {
    genesisId := env.genesisId
    spend := s
    spent := spent
    totalInputAtoms := toU64 total
    feeAtoms := toU64 (total - totalOut s.outputs.1)
    inputIndex := toU32 i
    scheme := scheme }

/-- Both §4.4 checks for input `i`, under one `(scheme_id, pubkey)`. -/
def authorized (env : Env) (s : Spend) (spent : SpentOutputs s) (i : Nat) (e : UtxoEntry)
    (w : InputWitness) : Bool :=
  decide (singleSigLockingDigest env.hash w.scheme w.pubkey = e.output.lockingDigest) &&
    env.verify w.scheme w.pubkey (inputMessage env s spent i w.scheme) w.signature

/-! ## One `Spend` -/

/-- The entries spent by the inputs, in order, or `none` if one is missing. -/
def resolve (u : Utxo) : List TxIn → Option (List UtxoEntry)
  | [] => some []
  | i :: rest =>
    match lookup u i.prevout, resolve u rest with
    | some e, some es => some (e :: es)
    | _, _ => none

def prevouts (s : Spend) : List OutPoint := s.inputs.1.map (·.prevout)

/-- §4.3 relative lock and coinbase maturity of one input at height `h`. -/
def ageOk (h : Nat) (i : TxIn) (e : UtxoEntry) : Bool :=
  decide (e.createHeight + i.minAge.1 ≤ h) &&
    (!e.isCoinbase || decide (e.createHeight + COINBASE_MATURITY ≤ h))

/-- Every check on a `Spend` whose inputs resolved to `prev`. Three of them
cannot be the only failing check of a block, so removing one changes no test
block:
* `wits.length`: a decoded `Transaction` always has one witness per input;
* `(prevouts s).Nodup`: `connectBlock` checks the same over the whole block;
* `totalOut ≤ MAX_SUPPLY_ATOMS`: follows from `totalOut ≤ totalIn` and the
  bound on `totalIn`.
They stay because §4.2 and §4.3 list them for a transaction on its own. -/
def spendOk (env : Env) (h : Nat) (s : Spend) (wits : List InputWitness)
    (prev : List UtxoEntry) : Bool :=
  decide (wits.length = s.inputs.1.length) && decide (prevouts s).Nodup &&
    decide (totalIn prev ≤ MAX_SUPPLY_ATOMS) && decide (totalOut s.outputs.1 ≤ MAX_SUPPLY_ATOMS) &&
    decide (totalOut s.outputs.1 ≤ totalIn prev) && decide (s.minSpendHeight.1 ≤ h) &&
    decide (burnCount s.outputs.1 ≤ MAX_BURN_OUTPUTS) &&
    ((s.inputs.1.zip prev).all fun (i, e) => ageOk h i e) &&
    if hl : (prev.map (·.output)).length = s.inputs.1.length then
      (prev.zip wits).zipIdx.all fun ((e, w), i) => authorized env s ⟨_, hl⟩ i e w
    else false

/-- The set without the entries a `Spend` consumes. -/
def removeSpent (u : Utxo) (ops : List OutPoint) : Utxo :=
  u.filter fun kv => !ops.contains kv.1

/-- Validate one `Spend` at height `h` against `u`. Returns the next set and
`fee_atoms`, or `none` if the transaction is invalid. -/
def applySpend (env : Env) (h : Nat) (u : Utxo) (s : Spend) (wits : List InputWitness) :
    Option (Utxo × Nat) :=
  match resolve u s.inputs.1 with
  | none => none
  | some prev =>
    let rest := removeSpent u (prevouts s)
    let new := created env h (.spend s)
    if spendOk env h s wits prev && allFresh rest new then
      some (rest ++ new, totalIn prev - totalOut s.outputs.1)
    else none

/-! ## One block -/

/-- The transactions of one block, in order. -/
abbrev BlockTxs := List Transaction

/-- Execute `Spend`s left to right and add up their fees. A `Coinbase` here is
a `Coinbase` after position `0` and is invalid. -/
def runSpends (env : Env) (h : Nat) : Utxo → BlockTxs → Option (Utxo × Nat)
  | u, [] => some (u, 0)
  | u, t :: rest =>
    match t.base with
    | .coinbase _ => none
    | .spend s =>
      match applySpend env h u s t.witness.1 with
      | none => none
      | some (u₁, fee) =>
        match runSpends env h u₁ rest with
        | none => none
        | some (u₂, fees) => some (u₂, fee + fees)

/-- `OutPoint`s consumed by a transaction. -/
def txSpent (b : BaseTx) : List OutPoint :=
  match b with
  | .coinbase _ => []
  | .spend s => prevouts s

def blockSpent (txs : BlockTxs) : List OutPoint := txs.flatMap fun t => txSpent t.base

/-- Validate the transactions of a candidate block at height `h ≥ 1` against
the parent's set, and return the next set. The coinbase outputs enter after
the `Spend`s. No `Spend` of the same block could use them before
`COINBASE_MATURITY` anyway. -/
def connectBlock (env : Env) (h : Nat) (u : Utxo) : BlockTxs → Option Utxo
  | [] => none
  | t :: rest =>
    match t.base with
    | .spend _ => none
    | .coinbase c =>
      match runSpends env h u rest with
      | none => none
      | some (mid, fees) =>
        let new := created env h (.coinbase c)
        if decide (1 ≤ h) && decide (c.blockHeight.1 = h) && decide (blockSpent rest).Nodup &&
            decide (totalOut c.outputs.1 ≤ MonetaryInvariants.subsidyAtHeight h + fees) &&
            allFresh mid new then
          some (mid ++ new)
        else none

/-! ## Rules as a parameter

Each locked statement is a predicate on `Rules`, applied to `rules`. That lets
`SpendProofs.lean` show that a permissive or over-strict variant fails it. -/

structure Rules where
  spend : Env → Nat → Utxo → Spend → List InputWitness → Option (Utxo × Nat)
  block : Env → Nat → Utxo → BlockTxs → Option Utxo

/-- The consensus rules defined above. -/
def rules : Rules := ⟨applySpend, connectBlock⟩

/-- Connect blocks at heights `h`, `h + 1`, … -/
def connectFrom (r : Rules) (env : Env) : Nat → Utxo → List BlockTxs → Option Utxo
  | _, u, [] => some u
  | h, u, b :: rest =>
    match r.block env h u b with
    | none => none
    | some u₁ => connectFrom r env (h + 1) u₁ rest

/-- Connect the blocks at heights `1, 2, …` on top of genesis, whose coinbase
has no outputs (§3.1), so the set starts empty. -/
def connectChain (r : Rules) (env : Env) (blocks : List BlockTxs) : Option Utxo :=
  connectFrom r env 1 [] blocks

def basesOf (blocks : List BlockTxs) : List BaseTx := blocks.flatten.map (·.base)

def blockBurn (b : BlockTxs) : Nat := (b.map fun t => totalBurn (outputsOf t.base)).sum

/-- `BurnData` payload bytes of an output. -/
def burnBytes : TxOut → Nat
  | .spendable _ => 0
  | .burnData b => b.payload.1.length

def blockBurnBytes (b : BlockTxs) : Nat :=
  (b.map fun t => ((outputsOf t.base).map burnBytes).sum).sum

/-- Atoms claimed by the first transaction of a block, its `Coinbase`. -/
def blockClaim (b : BlockTxs) : Nat := ((b.take 1).map fun t => totalOut (outputsOf t.base)).sum

/-- Two distinct transactions of `l` share a `txid`: a concrete `SHA3-256`
collision among the transactions at hand. -/
def TxidCollision (env : Env) (l : List BaseTx) : Prop :=
  ∃ a ∈ l, ∃ b ∈ l, a ≠ b ∧ txid env.hash a = txid env.hash b

/-! ## Locked statements

The rules and the statements share the definitions above, so a wrong one could
change both sides at once: with `isCoinbaseTx := fun _ => false` no output would
ever count as a coinbase output, in the rules or in a statement that asks
`isCoinbaseTx`. `MeasuresStmt`, `SetOpsStmt`, `MessageStmt` and `ReplayStmt` fix
each shared definition by its cases, in terms of the fields of the decoded
transaction. `SpendUnique.lean` proves that this leaves no freedom: whatever
satisfies the statements accepts the same blocks and chains, with the same
unspent outputs.

The remaining definitions, such as `spendOk`, `authorized`, `createdFrom` and
`COINBASE_MATURITY`, occur in no statement. They only build definitions that
the statements fix. -/

/-- What a transaction, a block or the set adds up to. -/
structure Measures where
  outputsOf : BaseTx → List TxOut
  isCoinbaseTx : BaseTx → Bool
  txSpent : BaseTx → List OutPoint
  totalOut : List TxOut → Nat
  totalBurn : List TxOut → Nat
  burnCount : List TxOut → Nat
  totalIn : List UtxoEntry → Nat
  utxoValue : Utxo → Nat
  blockSpent : BlockTxs → List OutPoint
  blockBurn : BlockTxs → Nat
  blockBurnBytes : BlockTxs → Nat
  blockClaim : BlockTxs → Nat
  basesOf : List BlockTxs → List BaseTx
  TxidCollision : Env → List BaseTx → Prop

def measures : Measures := {
  outputsOf, isCoinbaseTx, txSpent, totalOut, totalBurn, burnCount, totalIn, utxoValue
  blockSpent, blockBurn, blockBurnBytes, blockClaim, basesOf, TxidCollision }

/-- Each measure, by cases. -/
structure MeasuresFor (m : Measures) : Prop where
  outputs_coinbase : ∀ c, m.outputsOf (.coinbase c) = c.outputs.1
  outputs_spend : ∀ s, m.outputsOf (.spend s) = s.outputs.1
  is_coinbase : ∀ c, m.isCoinbaseTx (.coinbase c) = true
  is_spend : ∀ s, m.isCoinbaseTx (.spend s) = false
  spent_coinbase : ∀ c, m.txSpent (.coinbase c) = []
  spent_spend : ∀ s, m.txSpent (.spend s) = s.inputs.1.map (·.prevout)
  out_nil : m.totalOut [] = 0
  out_spendable : ∀ o l, m.totalOut (.spendable o :: l) = o.amount.1.1 + m.totalOut l
  out_burn : ∀ b l, m.totalOut (.burnData b :: l) = b.amount.1.1 + m.totalOut l
  burn_nil : m.totalBurn [] = 0
  burn_spendable : ∀ o l, m.totalBurn (.spendable o :: l) = m.totalBurn l
  burn_burn : ∀ b l, m.totalBurn (.burnData b :: l) = b.amount.1.1 + m.totalBurn l
  count_nil : m.burnCount [] = 0
  count_spendable : ∀ o l, m.burnCount (.spendable o :: l) = m.burnCount l
  count_burn : ∀ b l, m.burnCount (.burnData b :: l) = m.burnCount l + 1
  in_nil : m.totalIn [] = 0
  in_cons : ∀ e l, m.totalIn (e :: l) = e.output.amount.1.1 + m.totalIn l
  value_nil : m.utxoValue [] = 0
  value_cons : ∀ op e u, m.utxoValue ((op, e) :: u) = e.output.amount.1.1 + m.utxoValue u
  block_spent_nil : m.blockSpent [] = []
  block_spent_cons : ∀ t b, m.blockSpent (t :: b) = m.txSpent t.base ++ m.blockSpent b
  block_burn_nil : m.blockBurn [] = 0
  block_burn_cons : ∀ t b, m.blockBurn (t :: b) = m.totalBurn (m.outputsOf t.base) + m.blockBurn b
  block_bytes_nil : m.blockBurnBytes [] = 0
  block_bytes_cons : ∀ t b, m.blockBurnBytes (t :: b) =
    ((m.outputsOf t.base).map fun
      | .spendable _ => 0
      | .burnData x => x.payload.1.length).sum + m.blockBurnBytes b
  claim_nil : m.blockClaim [] = 0
  claim_cons : ∀ t b, m.blockClaim (t :: b) = m.totalOut (m.outputsOf t.base)
  bases_nil : m.basesOf [] = []
  bases_cons : ∀ b l, m.basesOf (b :: l) = b.map (·.base) ++ m.basesOf l
  collision_iff : ∀ env l, m.TxidCollision env l ↔
    ∃ a b, a ∈ l ∧ b ∈ l ∧ a ≠ b ∧ txid env.hash a = txid env.hash b

def MeasuresStmt : Prop := MeasuresFor measures

/-- The operations on the unspent output set. -/
structure SetOps where
  lookup : Utxo → OutPoint → Option UtxoEntry
  removeSpent : Utxo → List OutPoint → Utxo
  unmarked : Utxo → Utxo
  created : Env → Nat → BaseTx → Utxo
  resolve : Utxo → List TxIn → Option (List UtxoEntry)

/-- The set with every coinbase mark removed. -/
def unmarked (u : Utxo) : Utxo := u.map fun kv => (kv.1, { kv.2 with isCoinbase := false })

def setOps : SetOps := { lookup, removeSpent, unmarked, created, resolve }

/-- Each operation, by the entries of its result. `created` numbers every
output, `BurnData` included, and has an entry only for the `Spendable` ones. -/
structure SetOpsFor (o : SetOps) : Prop where
  lookup_iff : ∀ u op e, (u.map (·.1)).Nodup → (o.lookup u op = some e ↔ (op, e) ∈ u)
  remove_iff : ∀ u ops kv, kv ∈ o.removeSpent u ops ↔ kv ∈ u ∧ kv.1 ∉ ops
  remove_nodup : ∀ u ops, (u.map (·.1)).Nodup → ((o.removeSpent u ops).map (·.1)).Nodup
  unmarked_iff : ∀ u op e, (op, e) ∈ o.unmarked u ↔
    e.isCoinbase = false ∧ ∃ cb, (op, { e with isCoinbase := cb }) ∈ u
  created_iff : ∀ env h b op e, (op, e) ∈ o.created env h b ↔
    op.txid = txid env.hash b ∧ (outputsOf b)[op.vout.1]? = some (.spendable e.output) ∧
      e.createHeight = h ∧ e.isCoinbase = isCoinbaseTx b
  created_nodup : ∀ env h b, ((o.created env h b).map (·.1)).Nodup
  resolve_iff : ∀ u ins prev, o.resolve u ins = some prev ↔
    prev.map some = ins.map fun i => o.lookup u i.prevout

def SetOpsStmt : Prop := SetOpsFor setOps

/-- `inputMessage` is the `SignedSpend` message whose `total_input_atoms` is the
sum of the spent amounts and whose `fee_atoms` is the rest after the outputs. -/
def MessageFor (m : Env → (s : Spend) → SpentOutputs s → Nat → SchemeId → Hash32) : Prop :=
  ∀ env (x : SignedSpend), x.genesisId = env.genesisId →
    x.totalInputAtoms.1 = (x.spent.1.map (·.amount.1.1)).sum →
    x.totalInputAtoms.1 = totalOut x.spend.outputs.1 + x.feeAtoms.1 →
    m env x.spend x.spent x.inputIndex.1 x.scheme = x.message env.hash

def MessageStmt : Prop := MessageFor inputMessage

/-- How blocks and chains apply the rules one step at a time. -/
structure Replay where
  spends : Env → Nat → Utxo → BlockTxs → Option (Utxo × Nat)
  chain : Env → List BlockTxs → Option Utxo

def replay : Replay := ⟨runSpends, connectChain rules⟩

/-- The `Spend`s of a block run in order, each on the set that the previous one
left, and their fees add up. A chain starts at height 1 with an empty set, and
each block runs on the set that the previous one left. -/
structure ReplayFor (r : Replay) : Prop where
  spends_nil : ∀ env h u, r.spends env h u [] = some (u, 0)
  spends_cons : ∀ env h u t b u' fees, r.spends env h u (t :: b) = some (u', fees) ↔
    ∃ s u₁ f₁ f₂, t.base = .spend s ∧ applySpend env h u s t.witness.1 = some (u₁, f₁) ∧
      r.spends env h u₁ b = some (u', f₂) ∧ fees = f₁ + f₂
  chain_nil : ∀ env, r.chain env [] = some []
  chain_snoc : ∀ env blocks b u', r.chain env (blocks ++ [b]) = some u' ↔
    ∃ u, r.chain env blocks = some u ∧ connectBlock env (blocks.length + 1) u b = some u'

def ReplayStmt : Prop := ReplayFor replay

/-- What §4.2–§4.4 require of input `i` of a `Spend` at height `h`. The signed
message is spelled out: `x` is the one `SignedSpend` with these fields. -/
structure InputRules (env : Env) (h : Nat) (u : Utxo) (s : Spend) (prev : List UtxoEntry)
    (fee i : Nat) (inp : TxIn) (e : UtxoEntry) (w : InputWitness) : Prop where
  unspent : lookup u inp.prevout = some e
  relative_lock : h ≥ e.createHeight + inp.minAge.1
  maturity : e.isCoinbase = true → h ≥ e.createHeight + 720
  key_commitment : singleSigLockingDigest env.hash w.scheme w.pubkey = e.output.lockingDigest
  signature : ∃ x : SignedSpend, x.genesisId = env.genesisId ∧ x.spend = s ∧
    x.spent.1 = prev.map (·.output) ∧ x.totalInputAtoms.1 = totalIn prev ∧ x.feeAtoms.1 = fee ∧
    x.inputIndex.1 = i ∧ x.scheme = w.scheme ∧
    env.verify w.scheme w.pubkey (x.message env.hash) w.signature = true

/-- §4.2–§4.4 for one `Spend`, written as propositions over the input index.
`prev` lists the spent entries in input order. -/
structure SpendRules (env : Env) (h : Nat) (u : Utxo) (s : Spend) (wits : List InputWitness)
    (prev : List UtxoEntry) (fee : Nat) : Prop where
  witness_count : wits.length = s.inputs.1.length
  prev_count : prev.length = s.inputs.1.length
  distinct_inputs : (s.inputs.1.map (·.prevout)).Nodup
  max_in : totalIn prev ≤ MAX_SUPPLY_ATOMS
  max_out : totalOut s.outputs.1 ≤ MAX_SUPPLY_ATOMS
  conservation : totalIn prev = totalOut s.outputs.1 + fee
  absolute_lock : h ≥ s.minSpendHeight.1
  one_burn : burnCount s.outputs.1 ≤ 1
  inputs : ∀ (i : Nat) inp e w, s.inputs.1[i]? = some inp → prev[i]? = some e →
    wits[i]? = some w → InputRules env h u s prev fee i inp e w
  fresh : ∀ kv ∈ created env h (.spend s), 
    lookup (removeSpent u (s.inputs.1.map (·.prevout))) kv.1 = none

/-- A `Spend` is accepted exactly when the §4.2–§4.4 rules hold, and then the
next set is the old one without the spent entries, plus the created ones. The
"if" direction means no unlisted rule can reject a payment. -/
def SpendExactFor (r : Rules) : Prop :=
  ∀ env h u s wits u' fee,
    r.spend env h u s wits = some (u', fee) ↔
      ∃ prev, SpendRules env h u s wits prev fee ∧
        u' = removeSpent u (s.inputs.1.map (·.prevout)) ++ created env h (.spend s)

def SpendExactStmt : Prop := SpendExactFor rules

/-- A block is accepted exactly when it is one `Coinbase` followed by valid
`Spend`s, with the coinbase height, the coinbase bound and intra-block
`OutPoint` uniqueness. The limit of 4,049 outputs per block in `WeightSpec.lean`
relies on the single coinbase. -/
def BlockExactFor (r : Rules) : Prop :=
  ∀ env h u b u',
    r.block env h u b = some u' ↔
      ∃ t rest c mid fees, b = t :: rest ∧ t.base = .coinbase c ∧ 1 ≤ h ∧ c.blockHeight.1 = h ∧
        runSpends env h u rest = some (mid, fees) ∧ (blockSpent rest).Nodup ∧
        totalOut c.outputs.1 ≤ MonetaryInvariants.subsidyAtHeight h + fees ∧
        (∀ kv ∈ created env h (.coinbase c), lookup mid kv.1 = none) ∧
        u' = mid ++ created env h (.coinbase c)

def BlockExactStmt : Prop := BlockExactFor rules

/-- One `Spend` neither creates nor loses value: what remains unspent, what it
burns and its fee add up to what was unspent before. -/
def SpendConservesFor (r : Rules) : Prop :=
  ∀ env h u s wits u' fee, (u.map (·.1)).Nodup → r.spend env h u s wits = some (u', fee) →
    utxoValue u' + totalBurn s.outputs.1 + fee = utxoValue u

def SpendConservesStmt : Prop := SpendConservesFor rules

/-- One block adds exactly its subsidy, less the burns and what the miner left
unclaimed of `subsidy + fees`. It also keeps `OutPoint`s unique in the set. -/
def BlockConservesFor (r : Rules) : Prop :=
  ∀ env h u b u', (u.map (·.1)).Nodup → r.block env h u b = some u' →
    (u'.map (·.1)).Nodup ∧
      ∃ mid fees unclaimed, runSpends env h u b.tail = some (mid, fees) ∧
        blockClaim b + unclaimed = MonetaryInvariants.subsidyAtHeight h + fees ∧
        utxoValue u' + blockBurn b + unclaimed =
          utxoValue u + MonetaryInvariants.subsidyAtHeight h

def BlockConservesStmt : Prop := BlockConservesFor rules

/-- No transaction of a valid block has two `BurnData` outputs (§4.2): two
positions that both hold one are the same position. -/
def OneBurnFor (r : Rules) : Prop :=
  ∀ env h u b u', r.block env h u b = some u' →
    ∀ t ∈ b, ∀ (i j : Nat) x y, (outputsOf t.base)[i]? = some (.burnData x) →
      (outputsOf t.base)[j]? = some (.burnData y) → i = j

def OneBurnStmt : Prop := OneBurnFor rules

/-- A valid block holds at most 80 bytes of `BurnData` payload per input
witness, so per 7,856-byte signature. No `Spend` escapes this by having no
input, no signature or a tiny weight. With the limit of 264 inputs in
`WeightSpec.lean` that is at most 21,120 bytes per block. -/
def BurnBytesFor (r : Rules) : Prop :=
  ∀ env h u b u', r.block env h u b = some u' →
    blockBurnBytes b ≤ 80 * (b.map fun t => t.witness.1.length).sum

def BurnBytesStmt : Prop := BurnBytesFor rules

/-- Coinbase maturity is exactly 720 blocks (§4.3). A `Spend` is valid exactly
when it would be valid with no output marked as a coinbase output, and every
coinbase output it spends is at least 720 blocks old. -/
def MaturityFor (r : Rules) : Prop :=
  ∀ env h u s wits,
    (r.spend env h u s wits).isSome = true ↔
      (r.spend env h (unmarked u) s wits).isSome = true ∧
        ∀ inp ∈ s.inputs.1, ∀ e, lookup u inp.prevout = some e → e.isCoinbase = true →
          h ≥ e.createHeight + 720

def MaturityStmt : Prop := MaturityFor rules

/-- On every valid chain from genesis, unspent value plus everything ever
burned never exceeds the scheduled supply at the tip, which is below 21 M
coins. -/
def ChainSupplyFor (r : Rules) : Prop :=
  ∀ env blocks u, connectChain r env blocks = some u →
    utxoValue u + (blocks.map blockBurn).sum ≤
        MonetaryInvariants.scheduledSupplyAfter blocks.length ∧
      utxoValue u + (blocks.map blockBurn).sum < MAX_SUPPLY_ATOMS

def ChainSupplyStmt : Prop := ChainSupplyFor rules

/-- No `OutPoint` is spent twice anywhere in a valid chain, and a spent one is
not unspent again, unless two distinct transactions of that chain share a
`txid`. -/
def NoDoubleSpendFor (r : Rules) : Prop :=
  ∀ env blocks u, connectChain r env blocks = some u →
    ((blocks.flatMap blockSpent).Nodup ∧
      ∀ op ∈ blocks.flatMap blockSpent, lookup u op = none) ∨
    TxidCollision env (basesOf blocks)

def NoDoubleSpendStmt : Prop := NoDoubleSpendFor rules

/-- Every input on a valid chain spends a real `Spendable` output of a
transaction that comes earlier in the chain, at the height the relative locks
are measured from, with that output's key. For the `Spend` at position `k` of
the block at index `n` (height `n + 1`), an earlier block, or an earlier
position of the same block, holds a transaction whose `txid` and output index
are the input's `OutPoint`. The relative lock holds against that block's height
`m + 1`, a coinbase output is at least 720 blocks old, and the witness key
hashes to that output's `locking_digest`. -/
def InputProvenanceFor (r : Rules) : Prop :=
  ∀ env blocks u, connectChain r env blocks = some u →
    ∀ n b k t s, blocks[n]? = some b → b[k]? = some t → t.base = .spend s →
      ∀ (i : Nat) (inp : TxIn), s.inputs.1[i]? = some inp →
        ∃ (m : Nat) (b' : BlockTxs) (k' : Nat) (t' : Transaction) (o : Spendable)
          (w : InputWitness),
          blocks[m]? = some b' ∧ b'[k']? = some t' ∧ (m < n ∨ m = n ∧ k' < k) ∧
          txid env.hash t'.base = inp.prevout.txid ∧
          (outputsOf t'.base)[inp.prevout.vout.1]? = some (.spendable o) ∧
          m + 1 + inp.minAge.1 ≤ n + 1 ∧
          ((∃ c, t'.base = .coinbase c) → m + 1 + 720 ≤ n + 1) ∧
          t.witness.1[i]? = some w ∧
          singleSigLockingDigest env.hash w.scheme w.pubkey = o.lockingDigest

def InputProvenanceStmt : Prop := InputProvenanceFor rules

/-- The freshness check never rejects a block unless two distinct
transactions share a `txid`. `mid` is the set after the valid `Spend`s `pre`
of the next block. Neither a further `Spend` whose inputs are unspent nor that
block's `Coinbase` can create an `OutPoint` that is still unspent. -/
def CreatedFreshFor (r : Rules) : Prop :=
  ∀ env blocks u pre mid fees, connectChain r env blocks = some u →
    runSpends env (blocks.length + 1) u pre = some (mid, fees) →
    ∀ b : BaseTx,
      (match b with
        | .spend s => ∀ i ∈ s.inputs.1, (lookup mid i.prevout).isSome = true
        | .coinbase c => c.blockHeight.1 = blocks.length + 1) →
      (∀ n, lookup mid ⟨txid env.hash b, n⟩ = none) ∨
        TxidCollision env (basesOf blocks ++ pre.map (·.base) ++ [b])

def CreatedFreshStmt : Prop := CreatedFreshFor rules

/-- An output locked to `(scheme, pubkey)` is spent only by a witness carrying
exactly that scheme and key, with a signature that verifies under them over
this input's message. The only alternative is a `SHA3-256` collision between
the owner's `35 B` locking preimage and the witness's. -/
def KeyBindingFor (r : Rules) : Prop :=
  ∀ env h u s wits u' fee, r.spend env h u s wits = some (u', fee) →
    ∃ prev, resolve u s.inputs.1 = some prev ∧
      ∃ hl : (prev.map (·.output)).length = s.inputs.1.length,
      ∀ (i : Nat) e scheme pubkey, prev[i]? = some e →
        e.output.lockingDigest = singleSigLockingDigest env.hash scheme pubkey →
        ∃ w, wits[i]? = some w ∧
          ((w.scheme = scheme ∧ w.pubkey = pubkey ∧
              env.verify scheme pubkey (inputMessage env s ⟨_, hl⟩ i scheme) w.signature = true) ∨
            (HashInput.lock (.singleSig w.scheme w.pubkey) ≠ .lock (.singleSig scheme pubkey) ∧
              hashInput env.hash (.lock (.singleSig w.scheme w.pubkey)) =
                hashInput env.hash (.lock (.singleSig scheme pubkey))))

def KeyBindingStmt : Prop := KeyBindingFor rules

/-- First mandatory negative vector (§4.4 item 3), for all keys: a signature
that is valid over the exact message, but under another key `pkB ≠ pkA`,
rejects. The two locking digests are assumed distinct. -/
def WrongKeyRejectsFor (r : Rules) : Prop :=
  ∀ env h u s wits prev (i : Nat) e w pkA, resolve u s.inputs.1 = some prev →
    ∀ hl : (prev.map (·.output)).length = s.inputs.1.length,
    prev[i]? = some e → wits[i]? = some w →
    e.output.lockingDigest = singleSigLockingDigest env.hash w.scheme pkA → w.pubkey ≠ pkA →
    singleSigLockingDigest env.hash w.scheme w.pubkey ≠
      singleSigLockingDigest env.hash w.scheme pkA →
    env.verify w.scheme w.pubkey (inputMessage env s ⟨_, hl⟩ i w.scheme) w.signature = true →
    r.spend env h u s wits = none

def WrongKeyRejectsStmt : Prop := WrongKeyRejectsFor rules

/-- Second mandatory negative vector (§4.4 item 3), for all keys: a signature
that verifies under `scheme_id = 0x02` rejects when the output committed to
`0x01` over the same key. The two locking digests are assumed distinct. -/
def CrossSchemeRejectsFor (r : Rules) : Prop :=
  ∀ env h u s wits prev (i : Nat) e w, resolve u s.inputs.1 = some prev →
    ∀ hl : (prev.map (·.output)).length = s.inputs.1.length,
    prev[i]? = some e → wits[i]? = some w → w.scheme = .shake_128s →
    e.output.lockingDigest = singleSigLockingDigest env.hash .sha2_128s w.pubkey →
    singleSigLockingDigest env.hash .shake_128s w.pubkey ≠
      singleSigLockingDigest env.hash .sha2_128s w.pubkey →
    env.verify w.scheme w.pubkey (inputMessage env s ⟨_, hl⟩ i w.scheme) w.signature = true →
    r.spend env h u s wits = none

def CrossSchemeRejectsStmt : Prop := CrossSchemeRejectsFor rules

end ConsensusRules.Spend

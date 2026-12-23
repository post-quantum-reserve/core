/-
SpendSpec.lean

Spec-locked statements for the Wave 2 contextual spending rules in
`rfcs/specs/wave2-tier1-consensus.md` (`v5.4`), for a candidate block at
height `h ≥ 1`:

* §4.2 `coinbase.block_height == candidate_height`, intra-transaction and
  intra-block `OutPoint` uniqueness, left-to-right `Spend` execution;
* §4.3 value conservation (including `BurnData`), the coinbase bound
  `≤ subsidyAtHeight(h) + Σ fees`, `min_spend_height`,
  `min_input_age_blocks` and `COINBASE_MATURITY = 720`;
* §4.4 `SingleSig` authorization: the `locking_digest` match **and** the
  signature over the sighash message, under the same `(scheme_id, pubkey)`.

Scope:

* Transactions here are decoded values. Byte layouts, `VecBounded` limits,
  `tx_version` and field widths belong to the wire codec (#87). `spendShape`
  and `coinbaseShape` restate only the decode-time facts the statements below
  rely on, so the rules are safe on their own.
* `SHA3-256`, `SLH-DSA.Verify`, the `txid` of a `BaseTx`, the sighash message
  and the subsidy schedule are fields of `Env`. The statements hold for every
  choice of them. No collision resistance is assumed: where a statement needs
  it, the alternative conclusion names a collision between two values that
  occur in the chain or witness at hand, never a bare existential.
* Arithmetic is unbounded `Nat`. In Rust every sum here fits `u64` when the
  wire limits hold: at most `1,024` amounts of at most `MAX_SUPPLY_ATOMS` per
  transaction and `4,095` fees per block. `h_create + age` and
  `h_create + 720` must be checked additions, and an overflow rejects: the
  exact sum then exceeds every `u64` height.
* Block weight, header rules, Merkle roots and genesis are other specs.
* `ThresholdMultisig`, `DelayedVault` and `HashTimeLock` (§7) are not modeled.

Nothing in this file is a proof. Proofs live in `SpendProofs.lean`.
-/

namespace ConsensusRules.Spend

/-! ## Constants -/

/-- `MAX_SUPPLY_ATOMS = 21,000,000 × 10⁸`. -/
def MAX_SUPPLY_ATOMS : Nat := 2100000000000000

/-- `COINBASE_MATURITY = 720` blocks (§4.3). -/
def COINBASE_MATURITY : Nat := 720

/-! ## Decoded transactions (§4.1, §4.2) -/

abbrev Bytes := List UInt8

/-- `scheme_id`: the FIPS 205 parameter set. -/
inductive SchemeId where
  | slhDsaSha2_128s
  | slhDsaShake_128s
  deriving DecidableEq, Repr

/-- Wire byte of a `scheme_id`. -/
def SchemeId.byte : SchemeId → UInt8
  | .slhDsaSha2_128s => 0x01
  | .slhDsaShake_128s => 0x02

structure OutPoint where
  txid : Bytes
  vout : Nat
  deriving DecidableEq, Repr

structure TxIn where
  prevout : OutPoint
  minInputAge : Nat
  deriving DecidableEq, Repr

inductive TxOut where
  | spendable (amount : Nat) (lockingDigest : Bytes)
  | burnData (burnAmount : Nat) (payload : Bytes)
  deriving DecidableEq, Repr

structure Coinbase where
  blockHeight : Nat
  minerTag : Bytes
  outputs : List TxOut
  deriving DecidableEq, Repr

structure SpendBase where
  minSpendHeight : Nat
  inputs : List TxIn
  outputs : List TxOut
  deriving DecidableEq, Repr

/-- `BaseTx`: the part of a transaction its `txid` commits to. -/
inductive BaseTx where
  | coinbase (c : Coinbase)
  | spend (s : SpendBase)
  deriving DecidableEq, Repr

/-- `InputWitness` with `template_tag = 0x00 SingleSig`, the only template in
Testnet v0. Every other tag fails wire decode. -/
structure InputWitness where
  scheme : SchemeId
  pubkey : Bytes
  signature : Bytes
  deriving DecidableEq, Repr

structure Tx where
  base : BaseTx
  witness : List InputWitness
  deriving DecidableEq, Repr

/-- The transactions of one block, in order. -/
abbrev Block := List Tx

/-! ## The unspent output set -/

structure UtxoEntry where
  amount : Nat
  lockingDigest : Bytes
  createHeight : Nat
  isCoinbase : Bool
  deriving DecidableEq, Repr

abbrev Utxo := List (OutPoint × UtxoEntry)

def lookup : Utxo → OutPoint → Option UtxoEntry
  | [], _ => none
  | (k, e) :: rest, op => if k = op then some e else lookup rest op

/-- Unspent value in atoms, immature coinbase outputs included. -/
def utxoValue (u : Utxo) : Nat := (u.map (·.2.amount)).sum

/-- Everything a rule needs from outside this file. -/
structure Env where
  /-- `SHA3-256`. -/
  hash : Bytes → Bytes
  /-- `SLH-DSA.Verify(pubkey, message, signature, ctx = b"")` under the
  parameter set of the scheme: `verify scheme pubkey message signature`. -/
  verify : SchemeId → Bytes → Bytes → Bytes → Bool
  /-- `txid(BaseTx)` (tag `0x10`). It cannot see the witness. -/
  txid : BaseTx → Bytes
  /-- `M = SHA3-256(SighashPreimage_227B)` for one input: the spend, the spent
  entries in input order, the input index and the witness `scheme_id`. -/
  sighash : SpendBase → List UtxoEntry → Nat → SchemeId → Bytes
  /-- `subsidyAtHeight`. -/
  subsidy : Nat → Nat

/-! ## Amounts -/

/-- Atoms an output takes from the inputs: the amount of a `Spendable`, the
burned amount of a `BurnData`. -/
def outAtoms : TxOut → Nat
  | .spendable a _ => a
  | .burnData b _ => b

def burnAtoms : TxOut → Nat
  | .spendable _ _ => 0
  | .burnData b _ => b

/-- `total_output_atoms` (§4.3), burns included. -/
def totalOut (outs : List TxOut) : Nat := (outs.map outAtoms).sum

def totalBurn (outs : List TxOut) : Nat := (outs.map burnAtoms).sum

/-- `total_input_atoms` (§4.3). -/
def totalIn (prev : List UtxoEntry) : Nat := (prev.map (·.amount)).sum

/-- §4.1 amount range: `1..=MAX` for a `Spendable`, `0..=MAX` for a burn. -/
def outAmountOk : TxOut → Bool
  | .spendable a _ => decide (1 ≤ a) && decide (a ≤ MAX_SUPPLY_ATOMS)
  | .burnData b _ => decide (b ≤ MAX_SUPPLY_ATOMS)

def isSpendable : TxOut → Bool
  | .spendable _ _ => true
  | .burnData _ _ => false

/-- Entries created by a transaction. The index counts every output, and a
`BurnData` output is never inserted (§4.1). -/
def createdFrom (txid : Bytes) (height : Nat) (cb : Bool) : Nat → List TxOut → Utxo
  | _, [] => []
  | n, .spendable a d :: rest =>
    (⟨txid, n⟩, ⟨a, d, height, cb⟩) :: createdFrom txid height cb (n + 1) rest
  | n, .burnData _ _ :: rest => createdFrom txid height cb (n + 1) rest

def BaseTx.outputs : BaseTx → List TxOut
  | .coinbase c => c.outputs
  | .spend s => s.outputs

def BaseTx.isCoinbase : BaseTx → Bool
  | .coinbase _ => true
  | .spend _ => false

/-- Entries created by a `BaseTx` confirmed at height `h`. -/
def created (env : Env) (h : Nat) (b : BaseTx) : Utxo :=
  createdFrom (env.txid b) h b.isCoinbase 0 b.outputs

/-- No created `OutPoint` is still unspent. Inserting over an unspent entry
would destroy its value, so the block is rejected. `CreatedFreshStmt` shows
that this needs two distinct transactions with the same `txid`. -/
def allFresh (u new : Utxo) : Bool := new.all fun kv => (lookup u kv.1).isNone

/-! ## Spend authorization (§4.4) -/

/-- The `35 B` `SingleSig` preimage `0x30 ‖ 0x00 ‖ scheme_id ‖ pubkey`. -/
def lockingPreimage (scheme : SchemeId) (pubkey : Bytes) : Bytes :=
  0x30 :: 0x00 :: scheme.byte :: pubkey

/-- `locking_digest` of a `SingleSig` key. -/
def lockingDigest (env : Env) (scheme : SchemeId) (pubkey : Bytes) : Bytes :=
  env.hash (lockingPreimage scheme pubkey)

/-- Both §4.4 checks for input `i`, under one `(scheme_id, pubkey)`. -/
def authorized (env : Env) (s : SpendBase) (prev : List UtxoEntry) (i : Nat)
    (e : UtxoEntry) (w : InputWitness) : Bool :=
  decide (lockingDigest env w.scheme w.pubkey = e.lockingDigest) &&
    env.verify w.scheme w.pubkey (env.sighash s prev i w.scheme) w.signature

/-! ## One `Spend` -/

/-- The entries spent by the inputs, in order, or `none` if one is missing. -/
def resolve (u : Utxo) : List TxIn → Option (List UtxoEntry)
  | [] => some []
  | i :: rest =>
    match lookup u i.prevout, resolve u rest with
    | some e, some es => some (e :: es)
    | _, _ => none

def prevouts (s : SpendBase) : List OutPoint := s.inputs.map (·.prevout)

/-- Decode-time facts (#87) restated: inputs and outputs are non-empty, one
witness per input, and every output amount is in range. -/
def spendShape (s : SpendBase) (wits : List InputWitness) : Bool :=
  !s.inputs.isEmpty && !s.outputs.isEmpty && decide (wits.length = s.inputs.length) &&
    s.outputs.all outAmountOk

/-- §4.3 relative lock and coinbase maturity of one input at height `h`. -/
def ageOk (h : Nat) (i : TxIn) (e : UtxoEntry) : Bool :=
  decide (e.createHeight + i.minInputAge ≤ h) &&
    (!e.isCoinbase || decide (e.createHeight + COINBASE_MATURITY ≤ h))

/-- Every check on a `Spend` whose inputs resolved to `prev`. -/
def spendOk (env : Env) (h : Nat) (s : SpendBase) (wits : List InputWitness)
    (prev : List UtxoEntry) : Bool :=
  spendShape s wits && decide (prevouts s).Nodup &&
    decide (totalIn prev ≤ MAX_SUPPLY_ATOMS) && decide (totalOut s.outputs ≤ MAX_SUPPLY_ATOMS) &&
    decide (totalOut s.outputs ≤ totalIn prev) && decide (s.minSpendHeight ≤ h) &&
    ((s.inputs.zip prev).all fun (i, e) => ageOk h i e) &&
    ((prev.zip wits).zipIdx.all fun ((e, w), i) => authorized env s prev i e w)

/-- The set without the entries a `Spend` consumes. -/
def removeSpent (u : Utxo) (ops : List OutPoint) : Utxo :=
  u.filter fun kv => !ops.contains kv.1

/-- Validate one `Spend` at height `h` against `u`. Returns the next set and
`fee_atoms`, or `none` if the transaction is invalid. -/
def applySpend (env : Env) (h : Nat) (u : Utxo) (s : SpendBase) (wits : List InputWitness) :
    Option (Utxo × Nat) :=
  match resolve u s.inputs with
  | none => none
  | some prev =>
    let rest := removeSpent u (prevouts s)
    let new := created env h (.spend s)
    if spendOk env h s wits prev && allFresh rest new then
      some (rest ++ new, totalIn prev - totalOut s.outputs)
    else none

/-! ## One block -/

/-- Execute `Spend`s left to right and add up their fees. A `Coinbase` here is
a `Coinbase` after position `0` and is invalid. -/
def runSpends (env : Env) (h : Nat) : Utxo → List Tx → Option (Utxo × Nat)
  | u, [] => some (u, 0)
  | _, ⟨.coinbase _, _⟩ :: _ => none
  | u, ⟨.spend s, wits⟩ :: rest =>
    match applySpend env h u s wits with
    | none => none
    | some (u₁, fee) =>
      match runSpends env h u₁ rest with
      | none => none
      | some (u₂, fees) => some (u₂, fee + fees)

/-- `OutPoint`s consumed by a transaction. -/
def txSpent (t : Tx) : List OutPoint :=
  match t.base with
  | .coinbase _ => []
  | .spend s => prevouts s

def blockSpent (txs : List Tx) : List OutPoint := txs.flatMap txSpent

/-- Decode-time facts (#87) restated: an empty witness, and only `Spendable`
outputs with amounts in range. -/
def coinbaseShape (c : Coinbase) (wits : List InputWitness) : Bool :=
  wits.isEmpty && c.outputs.all fun o => isSpendable o && outAmountOk o

/-- Validate the transactions of a candidate block at height `h ≥ 1` against
the parent's set, and return the next set. The coinbase outputs enter after
the `Spend`s. No `Spend` of the same block could use them before
`COINBASE_MATURITY` anyway. -/
def connectBlock (env : Env) (h : Nat) (u : Utxo) : Block → Option Utxo
  | ⟨.coinbase c, wits⟩ :: rest =>
    match runSpends env h u rest with
    | none => none
    | some (mid, fees) =>
      let new := created env h (.coinbase c)
      if decide (1 ≤ h) && decide (c.blockHeight = h) && coinbaseShape c wits &&
          decide (blockSpent rest).Nodup && decide (totalOut c.outputs ≤ env.subsidy h + fees) &&
          allFresh mid new then
        some (mid ++ new)
      else none
  | _ => none

/-! ## Rules as a parameter

Each locked statement is a predicate on `Rules`, applied to `rules`. That lets
`SpendProofs.lean` show that a permissive or over-strict variant fails it. -/

structure Rules where
  spend : Env → Nat → Utxo → SpendBase → List InputWitness → Option (Utxo × Nat)
  block : Env → Nat → Utxo → Block → Option Utxo

/-- The consensus rules defined above. -/
def rules : Rules := ⟨applySpend, connectBlock⟩

/-- Connect blocks at heights `h`, `h + 1`, … -/
def connectFrom (r : Rules) (env : Env) : Nat → Utxo → List Block → Option Utxo
  | _, u, [] => some u
  | h, u, b :: rest =>
    match r.block env h u b with
    | none => none
    | some u₁ => connectFrom r env (h + 1) u₁ rest

/-- Connect the blocks at heights `1, 2, …` on top of genesis, whose coinbase
has no outputs (§3.1), so the set starts empty. -/
def connectChain (r : Rules) (env : Env) (blocks : List Block) : Option Utxo :=
  connectFrom r env 1 [] blocks

def basesOf (blocks : List Block) : List BaseTx := blocks.flatten.map (·.base)

def blockBurn (b : Block) : Nat := (b.map fun t => totalBurn t.base.outputs).sum

/-- `Σ_{i=1}^{n} subsidyAtHeight(i)`. -/
def issued (env : Env) : Nat → Nat
  | 0 => 0
  | n + 1 => issued env n + env.subsidy (n + 1)

/-- Two distinct transactions of `l` share a `txid`: a concrete `SHA3-256`
collision among the transactions at hand. -/
def TxidCollision (env : Env) (l : List BaseTx) : Prop :=
  ∃ a ∈ l, ∃ b ∈ l, a ≠ b ∧ env.txid a = env.txid b

/-! ## Locked statements -/

/-- What §4.2–§4.4 require of input `i` of a `Spend` at height `h`. -/
structure InputRules (env : Env) (h : Nat) (u : Utxo) (s : SpendBase) (prev : List UtxoEntry)
    (i : Nat) (inp : TxIn) (e : UtxoEntry) (w : InputWitness) : Prop where
  unspent : lookup u inp.prevout = some e
  relative_lock : h ≥ e.createHeight + inp.minInputAge
  maturity : e.isCoinbase = true → h ≥ e.createHeight + COINBASE_MATURITY
  key_commitment : env.hash (lockingPreimage w.scheme w.pubkey) = e.lockingDigest
  signature : env.verify w.scheme w.pubkey (env.sighash s prev i w.scheme) w.signature = true

/-- §4.2–§4.4 for one `Spend`, written as propositions over the input index.
`prev` lists the spent entries in input order. -/
structure SpendRules (env : Env) (h : Nat) (u : Utxo) (s : SpendBase) (wits : List InputWitness)
    (prev : List UtxoEntry) (fee : Nat) : Prop where
  inputs_nonempty : s.inputs ≠ []
  outputs_nonempty : s.outputs ≠ []
  witness_count : wits.length = s.inputs.length
  prev_count : prev.length = s.inputs.length
  amounts : ∀ o ∈ s.outputs, outAmountOk o = true
  distinct_inputs : (s.inputs.map (·.prevout)).Nodup
  max_in : totalIn prev ≤ MAX_SUPPLY_ATOMS
  max_out : totalOut s.outputs ≤ MAX_SUPPLY_ATOMS
  conservation : totalIn prev = totalOut s.outputs + fee
  absolute_lock : h ≥ s.minSpendHeight
  inputs : ∀ i inp e w, s.inputs[i]? = some inp → prev[i]? = some e → wits[i]? = some w →
    InputRules env h u s prev i inp e w
  fresh : ∀ kv ∈ created env h (.spend s), lookup (removeSpent u (prevouts s)) kv.1 = none

/-- A `Spend` is accepted exactly when the §4.2–§4.4 rules hold, and then the
next set is the old one without the spent entries, plus the created ones. The
"if" direction means no unlisted rule can reject a payment. -/
def SpendExactFor (r : Rules) : Prop :=
  ∀ env h u s wits u' fee,
    r.spend env h u s wits = some (u', fee) ↔
      ∃ prev, SpendRules env h u s wits prev fee ∧
        u' = removeSpent u (prevouts s) ++ created env h (.spend s)

def SpendExactStmt : Prop := SpendExactFor rules

/-- A block is accepted exactly when it is one `Coinbase` followed by valid
`Spend`s, with the coinbase height, the coinbase bound and intra-block
`OutPoint` uniqueness. -/
def BlockExactFor (r : Rules) : Prop :=
  ∀ env h u b u',
    r.block env h u b = some u' ↔
      ∃ c rest mid fees, b = ⟨.coinbase c, []⟩ :: rest ∧ 1 ≤ h ∧ c.blockHeight = h ∧
        (∀ o ∈ c.outputs, isSpendable o = true ∧ outAmountOk o = true) ∧
        runSpends env h u rest = some (mid, fees) ∧ (blockSpent rest).Nodup ∧
        totalOut c.outputs ≤ env.subsidy h + fees ∧
        (∀ kv ∈ created env h (.coinbase c), lookup mid kv.1 = none) ∧
        u' = mid ++ created env h (.coinbase c)

def BlockExactStmt : Prop := BlockExactFor rules

/-- One `Spend` neither creates nor loses value: what remains unspent, what it
burns and its fee add up to what was unspent before. -/
def SpendConservesFor (r : Rules) : Prop :=
  ∀ env h u s wits u' fee, (u.map (·.1)).Nodup → r.spend env h u s wits = some (u', fee) →
    utxoValue u' + totalBurn s.outputs + fee = utxoValue u

def SpendConservesStmt : Prop := SpendConservesFor rules

/-- One block adds at most its subsidy, and keeps `OutPoint`s unique in the
set. The gap is what the miner left unclaimed. -/
def BlockConservesFor (r : Rules) : Prop :=
  ∀ env h u b u', (u.map (·.1)).Nodup → r.block env h u b = some u' →
    (u'.map (·.1)).Nodup ∧ utxoValue u' + blockBurn b ≤ utxoValue u + env.subsidy h

def BlockConservesStmt : Prop := BlockConservesFor rules

/-- Unspent value plus everything ever burned never exceeds the subsidies of
the connected heights, from genesis, on every valid chain. -/
def ChainSupplyFor (r : Rules) : Prop :=
  ∀ env blocks u, connectChain r env blocks = some u →
    utxoValue u + (blocks.map blockBurn).sum ≤ issued env blocks.length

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
transaction already in the chain, at the height the locks are measured from,
with that output's key. For the block at index `n` (height `n + 1`) and its
transaction `s`, some block at index `m ≤ n` holds a transaction whose `txid`
and output index are the input's `OutPoint`; the relative lock holds against
height `m + 1`, a coinbase output is at least 720 blocks old, and the witness
key hashes to that output's `locking_digest`. -/
def InputProvenanceFor (r : Rules) : Prop :=
  ∀ env blocks u, connectChain r env blocks = some u →
    ∀ n b s wits, blocks[n]? = some b → ⟨.spend s, wits⟩ ∈ b →
      ∀ (i : Nat) (inp : TxIn), s.inputs[i]? = some inp →
        ∃ (m : Nat) (b' : Block) (t : Tx) (a : Nat) (d : Bytes) (w : InputWitness), m ≤ n ∧ blocks[m]? = some b' ∧ t ∈ b' ∧
          env.txid t.base = inp.prevout.txid ∧
          t.base.outputs[inp.prevout.vout]? = some (.spendable a d) ∧
          m + 1 + inp.minInputAge ≤ n + 1 ∧
          (t.base.isCoinbase = true → m + 1 + COINBASE_MATURITY ≤ n + 1) ∧
          wits[i]? = some w ∧ env.hash (lockingPreimage w.scheme w.pubkey) = d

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
        | .spend s => s.inputs ≠ [] ∧ ∀ i ∈ s.inputs, (lookup mid i.prevout).isSome = true
        | .coinbase c => c.blockHeight = blocks.length + 1) →
      (∀ n, lookup mid ⟨env.txid b, n⟩ = none) ∨
        TxidCollision env (basesOf blocks ++ pre.map (·.base) ++ [b])

def CreatedFreshStmt : Prop := CreatedFreshFor rules

/-- An output locked to `(scheme, pubkey)` is spent only by a witness carrying
exactly that scheme and key, with a signature that verifies under them over
this input's sighash message. The only alternative is a `SHA3-256` collision
between the owner's `35 B` preimage and the witness's. -/
def KeyBindingFor (r : Rules) : Prop :=
  ∀ env h u s wits u' fee, r.spend env h u s wits = some (u', fee) →
    ∃ prev, resolve u s.inputs = some prev ∧
      ∀ i e scheme pubkey, prev[i]? = some e → e.lockingDigest = lockingDigest env scheme pubkey →
        ∃ w, wits[i]? = some w ∧
          ((w.scheme = scheme ∧ w.pubkey = pubkey ∧
              env.verify scheme pubkey (env.sighash s prev i scheme) w.signature = true) ∨
            (lockingPreimage w.scheme w.pubkey ≠ lockingPreimage scheme pubkey ∧
              env.hash (lockingPreimage w.scheme w.pubkey) =
                env.hash (lockingPreimage scheme pubkey)))

def KeyBindingStmt : Prop := KeyBindingFor rules

/-- First mandatory negative vector (§4.4 item 3), for all keys: a signature
that is valid over the exact message, but under another key `pkB ≠ pkA`,
rejects. The two digests are assumed distinct. -/
def WrongKeyRejectsFor (r : Rules) : Prop :=
  ∀ env h u s wits prev i e w scheme pkA,
    resolve u s.inputs = some prev → prev[i]? = some e → wits[i]? = some w →
    e.lockingDigest = lockingDigest env scheme pkA →
    w.scheme = scheme → w.pubkey ≠ pkA →
    lockingDigest env scheme w.pubkey ≠ lockingDigest env scheme pkA →
    env.verify w.scheme w.pubkey (env.sighash s prev i w.scheme) w.signature = true →
    r.spend env h u s wits = none

def WrongKeyRejectsStmt : Prop := WrongKeyRejectsFor rules

/-- Second mandatory negative vector (§4.4 item 3), for all keys: a signature
that verifies under `scheme_id = 0x02` rejects when the output committed to
`0x01` over the same key. The two digests are assumed distinct. -/
def CrossSchemeRejectsFor (r : Rules) : Prop :=
  ∀ env h u s wits prev i e w pk,
    resolve u s.inputs = some prev → prev[i]? = some e → wits[i]? = some w →
    e.lockingDigest = lockingDigest env .slhDsaSha2_128s pk →
    w.scheme = .slhDsaShake_128s → w.pubkey = pk →
    lockingDigest env .slhDsaShake_128s pk ≠ lockingDigest env .slhDsaSha2_128s pk →
    env.verify w.scheme w.pubkey (env.sighash s prev i w.scheme) w.signature = true →
    r.spend env h u s wits = none

def CrossSchemeRejectsStmt : Prop := CrossSchemeRejectsFor rules

end ConsensusRules.Spend

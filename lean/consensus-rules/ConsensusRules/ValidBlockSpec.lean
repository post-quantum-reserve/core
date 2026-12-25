/-
ValidBlockSpec.lean

Which blocks and chains are valid: the one definition that joins the Wave 2
specs of `rfcs/specs/wave2-tier1-consensus.md` (`v5.7`), tracked in #528.

* `validBlock`: decode (`CodecSpec`), parent link, timestamp and difficulty
  (`AsertSpec`), proof of work (`CodecSpec`, `ChainSpec`), both Merkle roots (`CodecSpec`),
  weight (`WeightSpec`) and spending (`SpendSpec`), on a given chain state;
* `validGenesis`: §3.1, the height-0 block of a network;
* `validChain`: genesis, then `validBlock` at every height;
* `bestChain`: the §1 W2-B(1) fork choice over the valid chains only;
* `Store`: a node that connects and undoes blocks, for reorganizations.

This file defines no rule of its own except the §3.1 genesis fields. It says
which values each rule gets. `docs/valid-block-coverage.md` maps every wave 2
clause to the definition that enforces it.

Scope:

* Blocks are byte strings, so nothing is assumed to have been decoded or
  measured by a caller.
* `SHA3-256`, `BLAKE3` and `SLH-DSA.Verify` are fields of `Network`, and the
  statements hold for every choice of them. No collision resistance is assumed.
* The limit on timestamps ahead of the local clock (§3.4 item 2) only delays a
  block, and equal-work ties are node policy. Neither is validity.
* §3.4 tells a wrong body from an invalid block ID. Both are `none` here.
* Heights are unbounded `Nat`. `coinbase.block_height` is a `u64`, so no valid
  chain is higher than `2⁶⁴ − 1`.
* Nothing here is about a Rust node. `crates/core-types/tests/valid_block_vectors.rs`
  compares the Rust rules with `validBlock` on test blocks only.

Nothing in this file is a proof. Proofs live in `ValidBlockProofs.lean`.
-/
import ConsensusRules.AsertSpec
import ConsensusRules.ChainSpec
import ConsensusRules.WeightSpec
import ConsensusRules.SpendSpec

namespace ConsensusRules.ValidBlock

open WireCodec
open ConsensusRules.Spend (Env Utxo connectBlock connectChain rules lookup removeSpent
  utxoValue blockBurn outputsOf)

/-! ## The network and the chain state -/

/-- What a `NetworkConfig` fixes, with the primitives of §§2 and 4.4. -/
structure Network where
  /-- `SHA3-256`, `SLH-DSA.Verify` and `network.expected_genesis_id`. -/
  env : Env
  /-- `BLAKE3`, used only inside `pow_hash`. -/
  blake3 : Bytes → Hash32
  /-- `extra_sig_weight` (§4.5). -/
  extraSigWeight : Weight.SchemeId → Nat

/-- What a valid chain leaves behind: its headers from height 0 to the tip, and
the unspent outputs. The next block has height `headers.length`. -/
structure ChainState where
  headers : List BlockHeader
  utxo : Utxo
deriving DecidableEq

/-! ## Headers after genesis (§3.2, §3.3) -/

def timestampOf (h : BlockHeader) : Nat := h.timestamp.1.1

def nBitsOf (h : BlockHeader) : Nat := h.nBits.1.1

/-- Every rule on a header after `chain`, whose first header is genesis and
whose last is the parent. Its version, its timestamp ceiling and a canonical
`n_bits` were checked at decode. -/
def headerValid (net : Network) (chain : List BlockHeader) (h : BlockHeader) : Bool :=
  match chain.head?, chain.getLast? with
  | some genesis, some parent =>
    decide (h.prevHash = blockId net.env.hash parent) &&
      timestampValid (chain.map timestampOf) (timestampOf h) &&
      nBitsValid (nBitsOf genesis) (timestampOf genesis) (timestampOf parent) chain.length
        (nBitsOf h) &&
      powValid (powHash net.env.hash net.blake3 h).1 (nBitsOf h)
  | _, _ => false

/-! ## Weight of decoded transactions (§4.5) -/

/-- The scheme as `WeightSpec` names it. -/
def weightScheme : SchemeId → Weight.SchemeId
  | .sha2_128s => .slhDsaSha2_128s
  | .shake_128s => .slhDsaShake_128s

/-- What the weight rule reads from a transaction: the length of its encoding,
the scheme of every witness and the number of `Spendable` outputs. -/
def txMeasure (t : Transaction) : Weight.TxMeasure where
  wireBytes := (transactionCodec.encode t).length
  schemes := t.witness.1.map fun w => weightScheme w.scheme
  spendables := (outputsOf t.base).countP TxOut.isSpendable

/-! ## One block and one chain -/

/-- Validate the bytes of a block after the chain `st`, at height
`st.headers.length`. Returns the next state, or `none` if it is invalid. -/
def validBlock (net : Network) (st : ChainState) (bytes : Bytes) : Option ChainState :=
  match blockCodec.decodeAll bytes with
  | none => none
  | some b =>
    if headerValid net st.headers b.header && b.rootsMatch net.env.hash &&
        Weight.weightValid net.extraSigWeight (b.txs.1.map txMeasure) then
      match connectBlock net.env st.headers.length st.utxo b.txs.1 with
      | none => none
      | some u => some ⟨st.headers ++ [b.header], u⟩
    else none

/-- 32 zero bytes. -/
def zeroHash : Hash32 := ⟨List.replicate 32 0, List.length_replicate⟩

/-- §3.1: one `Coinbase` with height 0. It has no outputs and no witness, which
was checked at decode. -/
def genesisBody : List Transaction → Bool
  | [t] =>
    match t.base with
    | .coinbase c => decide (c.blockHeight.1 = 0)
    | .spend _ => false
  | _ => false

/-- Validate the bytes of the height-0 block (§3.1). There is no proof of work,
and nothing is unspent after it. -/
def validGenesis (net : Network) (bytes : Bytes) : Option ChainState :=
  match blockCodec.decodeAll bytes with
  | none => none
  | some b =>
    if decide (b.header.nonce = zeroHash) && decide (b.header.prevHash = zeroHash) &&
        decide (blockId net.env.hash b.header = net.env.genesisId) &&
        b.rootsMatch net.env.hash && genesisBody b.txs.1 then
      some ⟨[b.header], []⟩
    else none

/-- Validate blocks one after the other. -/
def validFrom (net : Network) : ChainState → List Bytes → Option ChainState
  | st, [] => some st
  | st, b :: rest =>
    match validBlock net st b with
    | none => none
    | some st' => validFrom net st' rest

/-- Validate the chain `[block 0, block 1, …]` of a network. -/
def validChain (net : Network) : List Bytes → Option ChainState
  | [] => none
  | g :: rest =>
    match validGenesis net g with
    | none => none
    | some st => validFrom net st rest

/-! ## Fork choice (§1 W2-B(1)) -/

/-- `n_bits` of an encoded block. The `0` is never used: `bestChain` asks only
about chains that decoded. -/
def blockNBits (bytes : Bytes) : Nat :=
  match blockCodec.decodeAll bytes with
  | some b => nBitsOf b.header
  | none => 0

/-- `c` is an allowed fork choice of a node that knows the chains `known`: it
is one of the valid ones, and no other valid one has strictly more work. -/
def bestChain (net : Network) (known : List (List Bytes)) (c : List Bytes) : Bool :=
  forkChoiceAllows Bytes blockNBits (known.filter fun d => (validChain net d).isSome) c

/-! ## Reorganizations

A node does not replay the chain from genesis when it changes branches. It
undoes blocks with stored records and connects others. The model keeps one
record for each block above genesis. -/

/-- What one block changed: the entries it removed, and the `OutPoint`s it
created. An output created and spent in the same block is in neither. -/
structure Undo where
  removed : Utxo
  created : List OutPoint

/-- The record for a block that turned `before` into `after`. -/
def undoOf (before after : Utxo) : Undo where
  removed := before.filter fun kv => decide (lookup after kv.1 ≠ lookup before kv.1)
  created := (after.map (·.1)).filter fun op => decide (lookup after op ≠ lookup before op)

/-- The set before the block that `d` records. -/
def Undo.apply (d : Undo) (u : Utxo) : Utxo := removeSpent u d.created ++ d.removed

/-- The active branch of a node, its state, and the undo records, newest first. -/
structure Store where
  blocks : List Bytes
  state : ChainState
  undo : List Undo

inductive Step where
  | connect (block : Bytes)
  | disconnect

/-- One step of a node. An invalid block and undoing genesis change nothing. -/
def Store.step (net : Network) (s : Store) : Step → Store
  | .connect b =>
    match validBlock net s.state b with
    | none => s
    | some st => ⟨s.blocks ++ [b], st, undoOf s.state.utxo st.utxo :: s.undo⟩
  | .disconnect =>
    match s.undo with
    | [] => s
    | d :: ds => ⟨s.blocks.dropLast, ⟨s.state.headers.dropLast, d.apply s.state.utxo⟩, ds⟩

/-- The store after `steps`, starting with the genesis block `g`. -/
def runStore (step : Network → Store → Step → Store) (net : Network) (g : Bytes)
    (steps : List Step) : Option Store :=
  (validGenesis net g).map fun st => steps.foldl (step net) ⟨[g], st, []⟩

/-- Two sets hold the same coins. The order of a `Utxo` has no meaning. -/
def SameCoins (u v : Utxo) : Prop := ∀ op, lookup u op = lookup v op

/-! ## Locked statements

`BlockExactStmt`, `GenesisExactStmt` and `ChainStepsStmt` together fix
`validChain` completely. They name each hashed byte string and each limit in
full, so a slip in a definition above cannot change both sides at once. -/

/-- `pow_hash` (§2.2) with every hashed byte string in full:
`SHA3-256(0x07 ‖ BLAKE3(header) ‖ nonce ‖ SHA3-256(0x08 ‖ header[32..144]))`. -/
def powDigest (net : Network) (h : BlockHeader) : Hash32 :=
  net.env.hash (0x07 :: ((net.blake3 (headerCodec.encode h)).1 ++ h.nonce.1 ++
    (net.env.hash (0x08 :: (headerCodec.encode h).drop 32)).1))

/-- §2.2, §3.2 and §3.3 for a header `h` at height `height ≥ 1`. -/
structure HeaderRules (net : Network) (chain : List BlockHeader) (height : Nat)
    (h : BlockHeader) : Prop where
  parent_link : ∀ parent, chain[height - 1]? = some parent →
    h.prevHash = net.env.hash (0x06 :: headerCodec.encode parent)
  not_before_parent : ∀ parent, chain[height - 1]? = some parent →
    parent.timestamp.1.1 ≤ h.timestamp.1.1
  after_median : mtp11 (chain.map (·.timestamp.1.1)) < h.timestamp.1.1
  ceiling : h.timestamp.1.1 ≤ 2 ^ 40
  difficulty : ∀ genesis parent, chain[0]? = some genesis → chain[height - 1]? = some parent →
    h.nBits.1.1 = compress (asertNextTarget (expand genesis.nBits.1.1) (height - 1)
      ((parent.timestamp.1.1 : Int) - (genesis.timestamp.1.1 : Int)))
  proof_of_work : beNat (powDigest net h).1 ≤ expand h.nBits.1.1

/-- §2.1: both header roots commit to the body. -/
structure RootRules (H : Bytes → Hash32) (b : Block) : Prop where
  tx_root : b.header.txMerkleRoot = txMerkleRoot H (b.txs.map fun t => txid H t.base)
  witness_root : b.header.witnessCommitmentRoot = witnessCommitmentRoot H (b.txs.map (wtxid H))

/-- `block_weight` (§4.5) over the bytes of the encoded transactions. -/
def encodedWeight (extra : Weight.SchemeId → Nat) (b : Block) : Nat :=
  144 + (compactSizeBytes b.txs.1.length).length +
    (b.txs.1.map fun t => (transactionCodec.encode t).length +
      (t.witness.1.map fun w => match w.scheme with
        | .sha2_128s => extra .slhDsaSha2_128s
        | .shake_128s => extra .slhDsaShake_128s).sum +
      471 * ((outputsOf t.base).countP fun
        | .spendable _ => true
        | .burnData _ => false)).sum

/-- A block is accepted exactly when it is the encoding of a block that meets
every rule: header, roots, weight and spending, at the height after the tip.
The "if" direction means that no unlisted rule can reject it. -/
def BlockExactFor (valid : Network → ChainState → Bytes → Option ChainState) : Prop :=
  ∀ net st bytes st', valid net st bytes = some st' ↔
    ∃ (b : Block) (u : Utxo), bytes = blockCodec.encode b ∧ 1 ≤ st.headers.length ∧
      HeaderRules net st.headers st.headers.length b.header ∧ RootRules net.env.hash b ∧
      encodedWeight net.extraSigWeight b ≤ 2097152 ∧
      connectBlock net.env st.headers.length st.utxo b.txs.1 = some u ∧
      st' = ⟨st.headers ++ [b.header], u⟩

def BlockExactStmt : Prop := BlockExactFor validBlock

/-- §3.1: the height-0 block is accepted exactly when its nonce and `prev_hash`
are zero, its ID is the one that the network pins, both roots match, and its
only transaction is a `Coinbase` with height 0, no outputs and no witness. It
leaves nothing unspent. -/
def GenesisExactFor (valid : Network → Bytes → Option ChainState) : Prop :=
  ∀ net bytes st, valid net bytes = some st ↔
    ∃ (b : Block) (t : Transaction) (c : Coinbase), bytes = blockCodec.encode b ∧
      b.header.nonce.1 = List.replicate 32 0 ∧ b.header.prevHash.1 = List.replicate 32 0 ∧
      net.env.hash (0x06 :: headerCodec.encode b.header) = net.env.genesisId ∧
      RootRules net.env.hash b ∧ b.txs.1 = [t] ∧ t.base = .coinbase c ∧ t.witness.1 = [] ∧
      c.blockHeight.1 = 0 ∧ c.outputs.1 = [] ∧ st = ⟨[b.header], []⟩

def GenesisExactStmt : Prop := GenesisExactFor validGenesis

/-- A chain starts with a valid genesis block, and each later block is valid
after the ones before it. -/
def ChainStepsFor (chain : Network → List Bytes → Option ChainState) : Prop :=
  ∀ net, chain net [] = none ∧ (∀ g, chain net [g] = validGenesis net g) ∧
    ∀ blocks b st, blocks ≠ [] → (chain net (blocks ++ [b]) = some st ↔
      ∃ parent, chain net blocks = some parent ∧ validBlock net parent b = some st)

def ChainStepsStmt : Prop := ChainStepsFor validChain

/-- A valid chain passes the whole-chain rules of the other specs, on its real
headers and transactions: `timestampsValid` (`AsertSpec`), `chainPowValid`
(`ChainSpec`) and `connectChain` (`SpendSpec`), whose set is the unspent set of
the chain. Every header names the one before it, and the first is the pinned
genesis. So what those specs prove about chains holds for valid chains. -/
def ChainPartsFor (chain : Network → List Bytes → Option ChainState) : Prop :=
  ∀ net blocks st, chain net blocks = some st →
    ∃ bs : List Block, blocks = bs.map blockCodec.encode ∧ st.headers = bs.map (·.header) ∧
      timestampsValid (bs.map (·.header.timestamp.1.1)) = true ∧
      chainPowValid BlockHeader (·.nBits.1.1)
        (fun h => (powDigest net h).1) (bs.map (·.header)) = true ∧
      connectChain rules net.env (bs.tail.map (·.txs.1)) = some st.utxo ∧
      (∀ g, bs[0]? = some g →
        net.env.hash (0x06 :: headerCodec.encode g.header) = net.env.genesisId) ∧
      ∀ i p b, bs[i]? = some p → bs[i + 1]? = some b →
        b.header.prevHash = net.env.hash (0x06 :: headerCodec.encode p.header)

def ChainPartsStmt : Prop := ChainPartsFor validChain

/-- On every valid chain, unspent value plus everything ever burned is at most
the scheduled supply at the tip, which is below 21,000,000 coins of `10⁸`
atoms. A chain of `n + 1` blocks has its tip at height `n`. -/
def ChainSupplyFor (chain : Network → List Bytes → Option ChainState) : Prop :=
  ∀ net (bs : List Block) st, chain net (bs.map blockCodec.encode) = some st →
    utxoValue st.utxo + (bs.map fun b => blockBurn b.txs.1).sum ≤
        MonetaryInvariants.scheduledSupplyAfter (bs.length - 1) ∧
      utxoValue st.utxo + (bs.map fun b => blockBurn b.txs.1).sum < 21000000 * 10 ^ 8

def ChainSupplyStmt : Prop := ChainSupplyFor validChain

/-- The §4.5 limits hold for the bytes of every valid block, on any state and
for every `extra_sig_weight`: at most 2 MiB, 264 signatures and 4,049 new
`Spendable` outputs. -/
def BlockLimitsFor (valid : Network → ChainState → Bytes → Option ChainState) : Prop :=
  ∀ net st (b : Block) st', valid net st (blockCodec.encode b) = some st' →
    (blockCodec.encode b).length ≤ 2097152 ∧
      (b.txs.1.map fun t => t.witness.1.length).sum ≤ 264 ∧
      (b.txs.1.map fun t => (outputsOf t.base).countP TxOut.isSpendable).sum ≤ 4049

def BlockLimitsStmt : Prop := BlockLimitsFor validBlock

/-- The allowed choices are exactly the known valid chains that no known valid
chain beats on work. An invalid chain never counts, whatever its work. -/
def BestChainFor (best : Network → List (List Bytes) → List Bytes → Bool) : Prop :=
  ∀ net known c, best net known c = true ↔
    c ∈ known ∧ ∃ st, validChain net c = some st ∧
      ∀ d ∈ known, ∀ st', validChain net d = some st' →
        tipWork (st'.headers.map (·.nBits.1.1)) ≤ tipWork (st.headers.map (·.nBits.1.1))

def BestChainStmt : Prop := BestChainFor bestChain

/-- Connecting and undoing blocks in any order gives the same coins as
connecting the active branch from genesis. After any steps:

* the active branch is a valid chain, with the same headers and the same coins;
* a block connects exactly when it is valid after that branch from genesis;
* undoing removes the last block, down to genesis.

With `ChainSupplyStmt`, the supply bound holds after every reorganization. -/
def ReorgFor (step : Network → Store → Step → Store) : Prop :=
  ∀ net g steps s, runStore step net g steps = some s →
    (∃ st, validChain net s.blocks = some st ∧ st.headers = s.state.headers ∧
      SameCoins st.utxo s.state.utxo) ∧
    (∀ b, (step net s (.connect b)).blocks =
      if (validChain net (s.blocks ++ [b])).isSome then s.blocks ++ [b] else s.blocks) ∧
    (step net s .disconnect).blocks =
      if s.blocks.length ≤ 1 then s.blocks else s.blocks.dropLast

def ReorgStmt : Prop := ReorgFor Store.step

end ConsensusRules.ValidBlock

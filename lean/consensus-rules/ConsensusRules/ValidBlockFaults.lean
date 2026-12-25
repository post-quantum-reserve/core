import ConsensusRules.ValidBlockProofs
import ConsensusRules.ValidBlockVectors

/-!
Planted faults in `validBlock` (`L-261216-qzii`).

`faultyBlock` leaves out or miswires one condition at a time.
`every_block_fault_caught` shows that each fault gives a wrong verdict on a test
block, and that it therefore fails the locked `BlockExactStmt`.
-/

namespace ConsensusRules.ValidBlock

open WireCodec Vectors
open ConsensusRules.Spend (connectBlock outputsOf)

/-! ## One planted fault for each joined condition -/

/-- What is left out, or what is wired to the wrong value. -/
inductive BlockFault where
  /-- Bytes after the block are ignored. -/
  | trailingBytes
  | noParentLink
  /-- `prev_hash` is compared with the genesis ID. -/
  | linkToGenesis
  | noTimestamps
  /-- Only the parent's timestamp is known, so it is also the median. -/
  | parentTimestampOnly
  | noDifficulty
  /-- ASERT gets the candidate's timestamp instead of the parent's. -/
  | ownTimestamp
  /-- ASERT gets the parent's height. -/
  | difficultyHeight
  | noProofOfWork
  /-- The proof of work is on `block_id`. -/
  | powOnBlockId
  /-- The digest is compared with the genesis target. -/
  | powGenesisTarget
  /-- The digest is compared with the parent's target. -/
  | powParentTarget
  | noTxRoot
  | noWitnessRoot
  | noWeight
  /-- The witness bytes are not counted. -/
  | weightWithoutWitness
  /-- The two surcharges are swapped. -/
  | swappedSchemes
  /-- Only the first signature of a transaction pays a surcharge. -/
  | firstSignatureOnly
  /-- Every signature pays the surcharge of the first one's scheme. -/
  | firstSchemeForAll
  /-- Every output pays the surcharge of a `Spendable` one. -/
  | burnsWeighed
  | noSpending
  /-- The spending rules get the parent's height. -/
  | spendingHeight
  /-- The spending rules see only the coinbase. -/
  | coinbaseOnly
deriving DecidableEq

def allBlockFaults : List BlockFault :=
  [.trailingBytes, .noParentLink, .linkToGenesis, .noTimestamps, .parentTimestampOnly,
    .noDifficulty, .ownTimestamp, .difficultyHeight, .noProofOfWork, .powOnBlockId, .powGenesisTarget,
    .powParentTarget, .noTxRoot,
    .noWitnessRoot, .noWeight, .weightWithoutWitness, .swappedSchemes, .firstSignatureOnly,
    .firstSchemeForAll, .burnsWeighed, .noSpending,
    .spendingHeight, .coinbaseOnly]

theorem allBlockFaults_complete : ∀ f, f ∈ allBlockFaults := by intro f; cases f <;> decide

def faultyMeasure (f : Option BlockFault) (t : Transaction) : Weight.TxMeasure :=
  let m := txMeasure t
  if f = some .weightWithoutWitness then { m with wireBytes := (baseTxCodec.encode t.base).length }
  else if f = some .swappedSchemes then
    { m with schemes := m.schemes.map fun
      | .slhDsaSha2_128s => .slhDsaShake_128s
      | .slhDsaShake_128s => .slhDsaSha2_128s }
  else if f = some .firstSignatureOnly then { m with schemes := m.schemes.take 1 }
  else if f = some .firstSchemeForAll then
    { m with schemes := m.schemes.map fun s => m.schemes.head?.getD s }
  else if f = some .burnsWeighed then { m with spendables := (outputsOf t.base).length }
  else m

/-- The rules after decoding, with the fault `f`. -/
def faultyBody (f : Option BlockFault) (net : Network) (st : ChainState) (b : Block) :
    Option ChainState :=
  match st.headers.head?, st.headers.getLast? with
  | some genesis, some parent =>
    let h := b.header
    let H := net.env.hash
    let height := st.headers.length
    let linked := if f = some .linkToGenesis then net.env.genesisId else blockId H parent
    let times := if f = some .parentTimestampOnly then [timestampOf parent]
      else st.headers.map timestampOf
    let from_ := if f = some .ownTimestamp then timestampOf h else timestampOf parent
    let asertHeight := if f = some .difficultyHeight then height - 1 else height
    let target := if f = some .powGenesisTarget then nBitsOf genesis
      else if f = some .powParentTarget then nBitsOf parent else nBitsOf h
    let digest := if f = some .powOnBlockId then blockId H h else powHash net.env.hash net.blake3 h
    if (f = some .noParentLink || decide (h.prevHash = linked)) &&
        (f = some .noTimestamps || timestampValid times (timestampOf h)) &&
        (f = some .noDifficulty ||
          nBitsValid (nBitsOf genesis) (timestampOf genesis) from_ asertHeight (nBitsOf h)) &&
        (f = some .noProofOfWork || powValid digest.1 target) &&
        (f = some .noTxRoot || decide (h.txMerkleRoot = txMerkleRoot H (b.txids H))) &&
        (f = some .noWitnessRoot ||
          decide (h.witnessCommitmentRoot = witnessCommitmentRoot H (b.wtxids H))) &&
        (f = some .noWeight ||
          Weight.weightValid net.extraSigWeight (b.txs.1.map (faultyMeasure f))) then
      let txs := if f = some .coinbaseOnly then b.txs.1.take 1 else b.txs.1
      let at_ := if f = some .spendingHeight then height - 1 else height
      match connectBlock net.env at_ st.utxo txs with
      | none => if f = some .noSpending then some ⟨st.headers ++ [h], st.utxo⟩ else none
      | some u => some ⟨st.headers ++ [h], u⟩
    else none
  | _, _ => none

/-- `validBlock` with the fault `f`. -/
def faultyBlock (f : Option BlockFault) (net : Network) (st : ChainState) (bytes : Bytes) :
    Option ChainState :=
  (if f = some .trailingBytes then (blockCodec.decode bytes).map (·.1)
    else blockCodec.decodeAll bytes).bind (faultyBody f net st)

/-- The rules can be checked on the block itself. That spares the kernel the
decoding of the signatures. -/
theorem faultyBlock_encode (f : Option BlockFault) (net : Network) (st : ChainState) (b : Block) :
    faultyBlock f net st (blockCodec.encode b) = faultyBody f net st b := by
  have h1 : blockCodec.decodeAll (blockCodec.encode b) = some b := decodeAll_iff.mpr rfl
  have h2 : blockCodec.decode (blockCodec.encode b) = some (b, []) := by
    simpa using lawful_stmt.2.2.2.2.2.2.2.2.1.decode_encode b []
  unfold faultyBlock
  rw [h1, h2]
  split <;> rfl

/-- Without a fault it is `validBlock`, so each fault changes one thing only. -/
theorem faultyBlock_none : faultyBlock none = validBlock := by
  funext net st bytes
  have hm : faultyMeasure none = txMeasure := by funext t; simp [faultyMeasure]
  simp only [faultyBlock, validBlock, reduceCtorEq, ite_false]
  cases blockCodec.decodeAll bytes with
  | none => rfl
  | some b =>
    obtain ⟨x, hx⟩ : ∃ x, st.headers.head? = x := ⟨_, rfl⟩
    obtain ⟨y, hy⟩ : ∃ y, st.headers.getLast? = y := ⟨_, rfl⟩
    cases x <;> cases y <;>
      simp [faultyBody, headerValid, Block.rootsMatch, hm, hx, hy, and_assoc]
    congr

/-- `BlockExactFor` leaves no freedom. -/
theorem block_exact_unique {v : Network → ChainState → Bytes → Option ChainState}
    (h : BlockExactFor v) : v = validBlock := by
  funext net st bytes
  exact Option.ext fun st' => (h net st bytes st').trans (block_exact net st bytes st').symm

/-- Whether a row passes `faultyBlock f`. -/
def rowPasses (f : Option BlockFault) (r : Row) : Bool :=
  match r.raw with
  | none => (faultyBody f r.net r.st r.block).isSome
  | some bytes => (faultyBlock f r.net r.st bytes).isSome

theorem rowPasses_eq (f : Option BlockFault) (r : Row) :
    rowPasses f r = (faultyBlock f r.net r.st r.bytes).isSome := by
  unfold rowPasses Row.bytes
  cases r.raw with
  | none => simp [faultyBlock_encode]
  | some bytes => rfl

/-- A row that `f` gets wrong. -/
def catcher : BlockFault → String
  | .trailingBytes => "trailing byte"
  | .noParentLink => "prev_hash of the grandparent"
  | .linkToGenesis => "coinbase only"
  | .noTimestamps => "timestamp one second before the parent"
  | .parentTimestampOnly => "timestamp of the parent"
  | .noDifficulty => "n_bits of genesis"
  | .ownTimestamp => "coinbase only"
  | .difficultyHeight => "coinbase only"
  | .noProofOfWork => "proof of work above the target"
  | .powOnBlockId => "coinbase only"
  | .powGenesisTarget => "proof of work above the target"
  | .powParentTarget => "proof of work above the target"
  | .noTxRoot => "tx_merkle_root of another body"
  | .noWitnessRoot => "witness_commitment_root of another body"
  | .noWeight => "scheme 0x01 surcharge one above the limit"
  | .weightWithoutWitness => "scheme 0x01 surcharge one above the limit"
  | .swappedSchemes => "surcharge of a scheme that is not used"
  | .firstSignatureOnly => "surcharge of a second signature one above the limit"
  | .firstSchemeForAll => "surcharge of a second signature one above the limit"
  | .burnsWeighed => "scheme 0x01 surcharge up to the limit"
  | .noSpending => "claim one atom above the subsidy"
  | .spendingHeight => "coinbase of height 11"
  | .coinbaseOnly => "missing input"

/-- All that the kernel evaluates about the rows, in one step. In three, it would
build and hash every block three times, and the external checkers of the proof
replay keep all three in memory at once. -/
theorem rows_evaluated :
    (∀ r ∈ rows, rowPasses none r = r.valid) ∧
    (rows.filter fun r => !meets r.block.header).map Row.name =
      ["proof of work above the target", "genesis after genesis"] ∧
    ∀ f ∈ allBlockFaults, (rows.find? fun r => r.name == catcher f).any
      (fun r => rowPasses (some f) r != r.valid) = true := by decide +kernel

/-- Every test block is accepted or rejected as written by hand. -/
theorem block_rows_expected :
    ∀ r ∈ rows, (validBlock r.net r.st r.bytes).isSome = r.valid := by
  intro r hr
  rw [← faultyBlock_none, ← rowPasses_eq]
  exact rows_evaluated.1 r hr

/-- The proof of work of every row is right but for two: the row about it, and
genesis itself. -/
theorem rows_mined : (rows.filter fun r => !meets r.block.header).map Row.name =
    ["proof of work above the target", "genesis after genesis"] := rows_evaluated.2.1

/-- Every fault gives a wrong verdict on some test block. -/
theorem block_faults_differ : ∀ f, ∃ r ∈ rows,
    (faultyBlock (some f) r.net r.st r.bytes).isSome ≠ r.valid := by
  intro f
  have h1 := rows_evaluated.2.2 f (allBlockFaults_complete f)
  cases hr : rows.find? fun r => r.name == catcher f with
  | none => rw [hr] at h1; exact Bool.noConfusion h1
  | some r =>
    rw [hr, Option.any_some, bne_iff_ne, rowPasses_eq] at h1
    exact ⟨r, List.mem_of_find?_eq_some hr, h1⟩

theorem every_block_fault_caught : ∀ f, ¬ BlockExactFor (faultyBlock (some f)) := by
  intro f h
  obtain ⟨r, hr, hne⟩ := block_faults_differ f
  rw [block_exact_unique h] at hne
  exact hne (block_rows_expected r hr)

/-- Ignoring the proof of work fails the locked statement. -/
theorem block_exact_nonvacuous : ¬ BlockExactFor (faultyBlock (some .noProofOfWork)) :=
  every_block_fault_caught _

end ConsensusRules.ValidBlock

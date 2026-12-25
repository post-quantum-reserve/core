import ConsensusRules.ValidBlockProofs
import ConsensusRules.ValidBlockVectors

/-!
Planted faults in `validGenesis` (`L-261216-qzii`), as in `ValidBlockFaults.lean`:
each one fails the locked `GenesisExactStmt`.
-/

namespace ConsensusRules.ValidBlock

open WireCodec Vectors

/-- The valid genesis block does not meet its own target, so asking for proof of
work at height 0 would reject it. -/
theorem genesis_without_pow : meets genesis.header = false := by decide +kernel

inductive GenesisFault where
  | trailingBytes
  | anyNonce
  | anyPrevHash
  | anyId
  | noTxRoot
  | noWitnessRoot
  /-- Any body with one transaction or more. -/
  | anyBody
  /-- Only the first transaction is looked at. -/
  | moreTransactions
  /-- A coinbase of any height. -/
  | anyHeight
  /-- The header needs a proof of work. -/
  | proofOfWork
deriving DecidableEq

def allGenesisFaults : List GenesisFault :=
  [.trailingBytes, .anyNonce, .anyPrevHash, .anyId, .noTxRoot, .noWitnessRoot, .anyBody,
    .moreTransactions, .anyHeight, .proofOfWork]

theorem allGenesisFaults_complete : ∀ f, f ∈ allGenesisFaults := by intro f; cases f <;> decide

def faultyGenesisBody (f : Option GenesisFault) (txs : List Transaction) : Bool :=
  if f = some .anyBody then true
  else if f = some .moreTransactions then genesisBody (txs.take 1)
  else if f = some .anyHeight then
    match txs with
    | [t] => Spend.isCoinbaseTx t.base
    | _ => false
  else genesisBody txs

/-- The genesis rules after decoding, with the fault `f`. -/
def faultyGenesisBlock (f : Option GenesisFault) (net : Network) (b : Block) : Option ChainState :=
  let h := b.header
  let H := net.env.hash
  if (f = some .anyNonce || decide (h.nonce = zeroHash)) &&
      (f = some .anyPrevHash || decide (h.prevHash = zeroHash)) &&
      (f = some .anyId || decide (blockId H h = net.env.genesisId)) &&
      (f = some .noTxRoot || decide (h.txMerkleRoot = txMerkleRoot H (b.txids H))) &&
      (f = some .noWitnessRoot ||
        decide (h.witnessCommitmentRoot = witnessCommitmentRoot H (b.wtxids H))) &&
      faultyGenesisBody f b.txs.1 &&
      (f ≠ some .proofOfWork || powValid (powHash net.env.hash net.blake3 h).1 (nBitsOf h)) then
    some ⟨[h], []⟩
  else none

/-- `validGenesis` with the fault `f`. -/
def faultyGenesis (f : Option GenesisFault) (net : Network) (bytes : Bytes) : Option ChainState :=
  (if f = some .trailingBytes then (blockCodec.decode bytes).map (·.1)
    else blockCodec.decodeAll bytes).bind (faultyGenesisBlock f net)

theorem faultyGenesis_encode (f : Option GenesisFault) (net : Network) (b : Block) :
    faultyGenesis f net (blockCodec.encode b) = faultyGenesisBlock f net b := by
  have h1 : blockCodec.decodeAll (blockCodec.encode b) = some b := decodeAll_iff.mpr rfl
  have h2 : blockCodec.decode (blockCodec.encode b) = some (b, []) := by
    simpa using lawful_stmt.2.2.2.2.2.2.2.2.1.decode_encode b []
  unfold faultyGenesis
  rw [h1, h2]
  split <;> rfl

theorem faultyGenesis_none : faultyGenesis none = validGenesis := by
  funext net bytes
  simp only [faultyGenesis, validGenesis, reduceCtorEq, ite_false]
  cases blockCodec.decodeAll bytes with
  | none => rfl
  | some b =>
    simp [faultyGenesisBlock, faultyGenesisBody, Block.rootsMatch, and_assoc]

theorem genesis_exact_unique {v : Network → Bytes → Option ChainState}
    (h : GenesisExactFor v) : v = validGenesis := by
  funext net bytes
  exact Option.ext fun st => (h net bytes st).trans (genesis_exact net bytes st).symm

/-- Whether a row passes `faultyGenesis f`. -/
def genesisRowPasses (f : Option GenesisFault) (r : GenesisRow) : Bool :=
  if r.tail = [] then (faultyGenesisBlock f r.net r.block).isSome
  else (faultyGenesis f r.net r.bytes).isSome

theorem genesisRowPasses_eq (f : Option GenesisFault) (r : GenesisRow) :
    genesisRowPasses f r = (faultyGenesis f r.net r.bytes).isSome := by
  unfold genesisRowPasses
  split
  · next h => rw [GenesisRow.bytes, h, List.append_nil, faultyGenesis_encode]
  · rfl

theorem genesis_rows_expected :
    ∀ r ∈ genesisRows, (validGenesis r.net r.bytes).isSome = r.valid := by
  have h : ∀ r ∈ genesisRows, genesisRowPasses none r = r.valid := by decide +kernel
  intro r hr
  rw [← faultyGenesis_none, ← genesisRowPasses_eq]
  exact h r hr

theorem genesis_faults_differ : ∀ f ∈ allGenesisFaults, ∃ r ∈ genesisRows,
    (faultyGenesis (some f) r.net r.bytes).isSome ≠ r.valid := by
  have h : ∀ f ∈ allGenesisFaults, ∃ r ∈ genesisRows, genesisRowPasses (some f) r ≠ r.valid := by
    decide +kernel
  simpa only [genesisRowPasses_eq] using h

theorem every_genesis_fault_caught : ∀ f, ¬ GenesisExactFor (faultyGenesis (some f)) := by
  intro f h
  obtain ⟨r, hr, hne⟩ := genesis_faults_differ f (allGenesisFaults_complete f)
  rw [genesis_exact_unique h] at hne
  exact hne (genesis_rows_expected r hr)

/-- Accepting a genesis block with another ID fails the locked statement. -/
theorem genesis_exact_nonvacuous : ¬ GenesisExactFor (faultyGenesis (some .anyId)) :=
  every_genesis_fault_caught _

end ConsensusRules.ValidBlock

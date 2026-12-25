import ConsensusRules.ValidBlockFaults
import ConsensusRules.ValidBlockGenesisFaults

/-!
Non-vacuity of the statements about chains, limits, fork choice and
reorganizations locked in `ValidBlockSpec.lean` (`L-261216-qzii`). A wrong rule
fails each of them. `ValidBlockFaults.lean` and `ValidBlockGenesisFaults.lean`
do the same for one block and for genesis.
-/

namespace ConsensusRules.ValidBlock

open WireCodec Vectors
open ConsensusRules.Spend (Utxo connectBlock outputsOf toU32 toU64)
open ConsensusRules.Spend.Vectors (fill32 amt pay payTo coin input keyA coinbaseTx)

/-! ## Chains -/

theorem chain_rows_expected :
    ∀ r ∈ chainRows, (validChain net r.blocks).isSome = r.valid := by
  decide +kernel

def genesisBytes : Bytes := blockCodec.encode genesis

theorem genesis_chain : ∃ st, validChain net [genesisBytes] = some st :=
  Option.isSome_iff_exists.mp (chain_rows_expected
    { name := "genesis alone", blocks := [genesisBytes], valid := true } (by simp [chainRows, genesisBytes]))

/-- `ChainStepsFor` leaves no freedom. -/
theorem chain_steps_unique {c : Network → List Bytes → Option ChainState}
    (h : ChainStepsFor c) : c = validChain := by
  funext net blocks
  have key : ∀ n (blocks : List Bytes), blocks.length = n → c net blocks = validChain net blocks := by
    intro n
    induction n with
    | zero =>
      intro blocks hl
      rw [List.eq_nil_of_length_eq_zero hl, (h net).1, (chain_steps net).1]
    | succ n ih =>
      intro blocks hl
      have hne : blocks ≠ [] := by intro he; simp [he] at hl
      obtain ⟨init, b, rfl⟩ : ∃ init b, blocks = init ++ [b] :=
        ⟨_, _, (List.dropLast_concat_getLast hne).symm⟩
      by_cases hi : init = []
      · subst hi
        exact ((h net).2.1 b).trans ((chain_steps net).2.1 b).symm
      · refine Option.ext fun st => ?_
        rw [(h net).2.2 init b st hi, (chain_steps net).2.2 init b st hi, ih init (by simpa using hl)]
  exact key _ blocks rfl

/-- Every block is checked against genesis alone, so forks of genesis would
count as one chain. -/
def flatChain (net : Network) : List Bytes → Option ChainState
  | [] => none
  | g :: rest =>
    match validGenesis net g with
    | none => none
    | some st => if rest.all fun b => (validBlock net st b).isSome then some st else none

theorem chain_steps_nonvacuous : ¬ ChainStepsFor flatChain := by
  intro h
  have h1 : (flatChain net steadyBytes).isSome = false := by decide +kernel
  have h2 : (validChain net steadyBytes).isSome = true := by decide +kernel
  rw [chain_steps_unique h, h2] at h1
  exact Bool.noConfusion h1

/-- A chain that starts with a genesis block of any ID. -/
theorem chain_parts_nonvacuous : ¬ ChainPartsFor fun net blocks =>
    match blocks with
    | [g] => faultyGenesis (some .anyId) net g
    | _ => none := by
  intro h
  have h1 : (faultyGenesis (some .anyId) (netFor (fill32 0x99)) genesisBytes).isSome = true := by
    decide +kernel
  obtain ⟨st, h2⟩ := Option.isSome_iff_exists.mp h1
  obtain ⟨bs, h3, _, _, _, _, h4, _⟩ := h (netFor (fill32 0x99)) [genesisBytes] st h2
  cases bs with
  | nil => simp at h3
  | cons b rest =>
    simp only [List.map_cons, List.cons.injEq] at h3
    obtain rfl := encode_inj h3.1
    exact absurd (h4 genesis rfl) (by decide +kernel)

/-- A premine of one atom at genesis. -/
theorem chain_supply_nonvacuous : ¬ ChainSupplyFor fun net blocks =>
    (validChain net blocks).map fun st =>
      { st with utxo := (coin 0 0, ⟨payTo keyA (amt 1), 0, false⟩) :: st.utxo } := by
  intro h
  obtain ⟨st, h1⟩ := genesis_chain
  have h2 := (h net [genesis] _ (by
    show Option.map _ (validChain net [genesisBytes]) = _
    rw [h1]; rfl)).1
  have h3 : MonetaryInvariants.scheduledSupplyAfter ([genesis].length - 1) = 0 := by decide
  have h4 : Spend.UtxoEntry.atoms ⟨payTo keyA (amt 1), 0, false⟩ = 1 := by decide +kernel
  rw [h3] at h2
  simp only [Spend.utxoValue, List.map_cons, List.sum_cons, h4] at h2
  omega

/-- `n` copies of `a`. -/
def copies {α : Type} {lo hi : Nat} (n : Nat) (a : α) (h : lo ≤ n ∧ n ≤ hi) : Vec α lo hi :=
  ⟨List.replicate n a, by rw [List.length_replicate]; exact h⟩

/-- A `Spend` with 265 inputs. -/
def spend265 : Transaction :=
  ⟨.spend ⟨toU64 0, copies 265 (input (coin 0 0)) (by decide), ⟨[pay keyA (amt 1)], by decide⟩⟩,
    copies 265 ⟨.sha2_128s, fill32 0, ⟨List.replicate SIGNATURE_BYTES 0, List.length_replicate⟩⟩
      (by decide),
    by simp only [witnessCountOk, copies, List.length_replicate, beq_self_eq_true]⟩

/-- Without the weight rule 265 signatures pass. -/
theorem block_limits_nonvacuous : ¬ BlockLimitsFor fun _ st bytes =>
    (blockCodec.decodeAll bytes).map fun b => { st with headers := st.headers ++ [b.header] } := by
  intro h
  have := (h net start (genesisWith (one spend265)) _ (by
    show Option.map _ (blockCodec.decodeAll _) = _
    rw [decodeAll_iff.mpr rfl]; rfl)).2.1
  have hs : ((genesisWith (one spend265)).txs.1.map fun t => t.witness.1.length).sum = 265 := by
    show ([spend265].map fun t => t.witness.1.length).sum = 265
    simp only [List.map_cons, List.map_nil, spend265, copies, List.length_replicate,
      List.sum_cons, List.sum_nil, Nat.add_zero]
  omega

/-- A second block that claims one atom too many: more work, but not valid. -/
def greedy : Bytes := blockCodec.encode (mine 20 (template genesisState 1000100 (one
  (coinbaseTx 1 ⟨[pay keyA (amt 798539510)], by simp [MAX_TX_OUTPUTS]⟩ rfl))))

/-- Fork choice by work alone follows an invalid chain. -/
theorem best_chain_nonvacuous : ¬ BestChainFor fun _ known c =>
    forkChoiceAllows Bytes blockNBits known c := by
  intro h
  have h1 := (h net [[genesisBytes], [genesisBytes, greedy]] [genesisBytes, greedy]).mp
    (by decide +kernel)
  obtain ⟨_, st, h2, _⟩ := h1
  have h3 : validChain net [genesisBytes, greedy] = none := by decide +kernel
  rw [h3] at h2
  exact absurd h2 (by simp)

/-! ## Reorganizations -/

/-- A step whose undo record forgets the outputs that the block created. -/
def leakyStep (net : Network) (s : Store) (x : Step) : Store :=
  let s' := s.step net x
  match x with
  | .connect _ => { s' with undo := s'.undo.map fun d => { d with created := [] } }
  | .disconnect => s'

/-- A first block that claims its whole subsidy. -/
def firstBlock : Bytes := blockCodec.encode (mine 16 (template genesisState 1000100 (one
  (coinbaseTx 1 ⟨[pay keyA (amt 798539509)], by simp [MAX_TX_OUTPUTS]⟩ rfl))))

def firstOut : OutPoint :=
  ⟨txid toyHash (coinbaseTx 1 ⟨[pay keyA (amt 798539509)], by simp [MAX_TX_OUTPUTS]⟩ rfl).base,
    toU32 0⟩

/-- Connecting that block and undoing it would leave its coins unspent. -/
theorem reorg_nonvacuous : ¬ ReorgFor leakyStep := by
  intro h
  have h1 : ((runStore leakyStep net genesisBytes [.connect firstBlock, .disconnect]).map
      fun s => (s.blocks, (Spend.lookup s.state.utxo firstOut).isSome)) =
        some ([genesisBytes], true) := by decide +kernel
  obtain ⟨s, h2, h3⟩ := Option.map_eq_some_iff.mp h1
  simp only [Prod.mk.injEq] at h3
  obtain ⟨⟨st, h4, _, h5⟩, _⟩ := h net genesisBytes _ s h2
  have h6 : ((validChain net [genesisBytes]).map fun st =>
      (Spend.lookup st.utxo firstOut).isSome) = some false := by decide +kernel
  rw [h3.1] at h4
  rw [h4, Option.map_some, Option.some.injEq, h5 firstOut, h3.2] at h6
  exact Bool.noConfusion h6

end ConsensusRules.ValidBlock

import ConsensusRules.SpendProofs
import ConsensusRules.SpendVectors

/-!
Non-vacuity of the statements locked in `SpendSpec.lean` (`L-261216-qzii`): each
one fails for a plausible wrong implementation, and the hypotheses of the
chain-level ones are reached by a real 721-block chain.
-/

namespace ConsensusRules.Spend

open WireCodec Vectors

/-! ## The test blocks -/

/-- Every test block is accepted or rejected as written by hand. Each rule has
a pair of rows that differ only in it. -/
theorem vectors_expected :
    ∀ r ∈ rows, (connectBlock toyEnv r.height utxo0 r.txs).isSome = r.valid := by
  decide +kernel

/-! ## Wrong shared definitions

Each one would leave the rules and most statements in agreement. -/

/-- No output would count as a coinbase output. -/
theorem measures_exact_nonvacuous : ¬ MeasuresFor { measures with isCoinbaseTx := fun _ => false } :=
  fun h => Bool.noConfusion (h.is_coinbase ⟨toU64 0, ⟨[], by decide⟩, ⟨[], by decide⟩, rfl⟩)

/-- Nothing could be spent. -/
theorem set_ops_nonvacuous : ¬ SetOpsFor { setOps with lookup := fun _ _ => none } := by
  intro h
  have := (h.lookup_iff [(coin 0x01 0, ⟨coinA, 900, false⟩)] (coin 0x01 0) ⟨coinA, 900, false⟩
    (by simp)).mpr (by simp)
  exact absurd (show (none : Option UtxoEntry) = some _ from this) (by simp)

/-- The signature would not cover the fee. -/
theorem message_exact_nonvacuous : ¬ MessageFor fun env s spent i scheme =>
    SignedSpend.message env.hash ⟨env.genesisId, s, spent,
      toU64 (spent.1.map (·.amount.1.1)).sum, toU64 0, toU32 i, scheme⟩ := by
  intro h
  have := h toyEnv ⟨toyEnv.genesisId, sA, ⟨[coinA], rfl⟩, toU64 5000, toU64 1000, toU32 0,
    .sha2_128s⟩ rfl (by decide +kernel) (by decide +kernel)
  revert this
  decide +kernel

/-- No chain would be valid, so every statement about chains would hold. -/
theorem replay_steps_nonvacuous : ¬ ReplayFor { replay with chain := fun _ _ => none } := fun h =>
  absurd (show (none : Option Utxo) = some [] from h.chain_nil toyEnv) (by simp)

/-! ## Wrong implementations -/

/-- Checks nothing: it skips missing inputs, never removes a spent entry and
reports no fee. -/
def lax : Rules where
  spend env h u s _ := some (u ++ created env h (.spend s), 0)
  block env h u b := some (u ++ b.flatMap fun t => created env h t.base)

/-- Rejects everything. -/
def strict : Rules := ⟨fun _ _ _ _ _ => none, fun _ _ _ _ => none⟩

/-- `txA` pays 4,000 of 5,000, so it is valid with fee 1,000. -/
theorem txA_accepted : (applySpend toyEnv H0 utxo0 sA txA.witness.1).isSome = true := by
  decide +kernel

theorem cbEmpty_accepted : (connectBlock toyEnv H0 utxo0 [cbEmpty]).isSome = true := by
  decide +kernel

/-- A spend worth more than its input. -/
def sInflate : Spend := sA 0 0 (pay keyA (amt 5001))

theorem sInflate_rejected : applySpend toyEnv H0 utxo0 sInflate [] = none := by decide +kernel

theorem accepted_of_spendExact {r : Rules} (h : SpendExactFor r) {env : Env} {ht : Nat} {u : Utxo}
    {s : Spend} {wits : List InputWitness} (ha : (applySpend env ht u s wits).isSome = true) :
    (r.spend env ht u s wits).isSome = true := by
  obtain ⟨⟨u', fee⟩, h1⟩ := Option.isSome_iff_exists.mp ha
  rw [(h env ht u s wits u' fee).mpr ((spend_exact env ht u s wits u' fee).mp h1)]; rfl

theorem accepted_of_blockExact {r : Rules} (h : BlockExactFor r) {env : Env} {ht : Nat} {u : Utxo}
    {b : BlockTxs} (ha : (connectBlock env ht u b).isSome = true) :
    (r.block env ht u b).isSome = true := by
  obtain ⟨u', h1⟩ := Option.isSome_iff_exists.mp ha
  rw [(h env ht u b u').mpr ((block_exact env ht u b u').mp h1)]; rfl

theorem spend_exact_nonvacuous : ¬ SpendExactFor lax ∧ ¬ SpendExactFor strict := by
  constructor
  · intro h
    have h1 := (spend_exact toyEnv H0 utxo0 sInflate [] _ 0).mpr ((h ..).mp rfl)
    exact absurd (sInflate_rejected.symm.trans h1) (by simp)
  · intro h
    exact Bool.noConfusion (accepted_of_spendExact h txA_accepted)

theorem block_exact_nonvacuous : ¬ BlockExactFor lax ∧ ¬ BlockExactFor strict := by
  constructor
  · intro h
    obtain ⟨_, _, _, _, _, h1, _⟩ := (h toyEnv H0 utxo0 [] _).mp rfl
    simp at h1
  · intro h
    exact Bool.noConfusion (accepted_of_blockExact h cbEmpty_accepted)

theorem spend_conserves_nonvacuous : ¬ SpendConservesFor lax := by
  intro h
  have := h toyEnv H0 utxo0 sInflate [] _ _ (by decide +kernel) rfl
  exact absurd this (by decide +kernel)

/-- A coinbase that claims one atom more than its subsidy. -/
def cbOver : Transaction := cb (SUBSIDY + 1)

/-- The rules, but every block destroys the whole unspent set. -/
def confiscate : Rules := ⟨applySpend, fun env h u b => (connectBlock env h u b).map fun _ => []⟩

theorem block_conserves_nonvacuous :
    ¬ BlockConservesFor lax ∧ ¬ BlockConservesFor confiscate := by
  constructor
  · intro h
    obtain ⟨_, _, fees, unclaimed, h1, h2, _⟩ :=
      h toyEnv H0 utxo0 [cbOver] _ (by decide +kernel) rfl
    simp only [List.tail_cons, runSpends, Option.some.injEq, Prod.mk.injEq] at h1
    have h3 : blockClaim [cbOver] = MonetaryInvariants.subsidyAtHeight H0 + 1 := by decide +kernel
    omega
  · intro h
    obtain ⟨u', h0⟩ := Option.isSome_iff_exists.mp cbEmpty_accepted
    obtain ⟨_, _, fees, unclaimed, h1, h2, h3⟩ :=
      h toyEnv H0 utxo0 [cbEmpty] [] (by decide +kernel) (by simp [confiscate, h0])
    simp only [List.tail_cons, runSpends, Option.some.injEq, Prod.mk.injEq] at h1
    have h4 : 0 < utxoValue utxo0 := by decide +kernel
    have h5 : utxoValue [] = 0 := rfl
    have h6 : blockBurn [cbEmpty] = 0 := by decide +kernel
    have h7 : blockClaim [cbEmpty] = 0 := by decide +kernel
    omega

theorem one_burn_nonvacuous : ¬ OneBurnFor lax := by
  intro h
  exact absurd (h toyEnv H0 utxo0 [cbEmpty, txTwoBurns] _ rfl txTwoBurns (by simp) 0 1 _ _ rfl rfl)
    (by decide)

/-- One signature, and two full payloads. -/
def txTwoPayloads : Transaction :=
  txOuts ⟨List.replicate 2 (.burnData ⟨⟨toU64 0, by decide⟩, ⟨List.replicate 80 0, by decide⟩⟩),
    by decide⟩

theorem burn_bytes_nonvacuous : ¬ BurnBytesFor lax := by
  intro h
  exact absurd (h toyEnv H0 utxo0 [cbEmpty, txTwoPayloads] _ rfl) (by decide +kernel)

/-- The rules with a coinbase maturity of `n` blocks. -/
def maturityOf (n : Nat) : Rules where
  spend env h u s wits :=
    if s.inputs.1.all (fun i => match lookup u i.prevout with
      | some e => !e.isCoinbase || decide (e.createHeight + n ≤ h)
      | none => true) then applySpend env h (unmarked u) s wits else none
  block := connectBlock

/-- A maturity one block shorter or longer fails, on outputs 719 and 720 blocks old. -/
theorem maturity_nonvacuous : ¬ MaturityFor (maturityOf 719) ∧ ¬ MaturityFor (maturityOf 721) := by
  constructor
  · intro h
    have h1 := ((h toyEnv H0 utxo0 (sAged (coin 0x03 0) 0) (txAged (coin 0x03 0) 0).witness.1).mp
      (by decide +kernel)).2 _ (List.mem_singleton.mpr rfl) ⟨coinB, 281, true⟩ (by decide +kernel) rfl
    exact absurd h1 (by decide)
  · intro h
    have h1 := (h toyEnv H0 utxo0 (sAged (coin 0x02 3) 0) (txAged (coin 0x02 3) 0).witness.1).mpr
      ⟨by decide +kernel, by decide +kernel⟩
    exact absurd h1 (by decide +kernel)

/-- Height 1 pays at most 798,539,509 atoms. -/
theorem chain_supply_nonvacuous : ¬ ChainSupplyFor lax := by
  intro h
  have := (h toyEnv [[cb 798539510]] _ rfl).1
  exact absurd this (by decide +kernel)

/-! ### Statements about chains

`lax` accepts any list of blocks, so the chains below reach every hypothesis.
The toy hash gives their transactions distinct `txid`s. -/

instance (env : Env) (l : List BaseTx) : Decidable (TxidCollision env l) := by
  unfold TxidCollision; infer_instance

theorem no_double_spend_nonvacuous : ¬ NoDoubleSpendFor lax := by
  intro h
  rcases h toyEnv [[txA], [txBoth]] _ rfl with h | h
  · exact absurd h.1 (by decide +kernel)
  · exact absurd h (by decide +kernel)

/-- Under `lax` the inputs of `txChild` stay unspent, so it could be applied
twice, and the second time it creates an `OutPoint` that is still unspent. -/
theorem created_fresh_nonvacuous : ¬ CreatedFreshFor lax := by
  intro h
  rcases h toyEnv [[txA, txChild]] _ [] _ _ rfl rfl txChild.base
    (by show ∀ i ∈ sChild.inputs.1, _; decide +kernel) with h | h
  · exact absurd (h (toU32 0)) (by decide +kernel)
  · exact absurd h (by decide +kernel)

/-! ### Key binding -/

/-- The witness of `txA` under another key, with a valid signature by it. -/
def wrongKeyWits : List InputWitness := [sign sA [coinA] 0 ⟨.sha2_128s, fill32 0xbb⟩]
/-- The witness of `txA` under the same key bytes and the other scheme. -/
def crossSchemeWits : List InputWitness := [sign sA [coinA] 0 keyAShake]

def prevA : List UtxoEntry := [⟨coinA, 900, false⟩]

theorem prevA_resolved : resolve utxo0 sA.inputs.1 = some prevA := by decide +kernel

theorem key_binding_nonvacuous : ¬ KeyBindingFor lax := by
  intro h
  obtain ⟨prev, h1, hl, h2⟩ := h toyEnv H0 utxo0 sA wrongKeyWits _ _ rfl
  rw [prevA_resolved] at h1
  cases h1
  obtain ⟨w, hw, h3⟩ := h2 0 ⟨coinA, 900, false⟩ keyA.scheme keyA.pubkey rfl rfl
  simp only [wrongKeyWits, List.getElem?_cons_zero, Option.some.injEq] at hw
  subst hw
  rcases h3 with ⟨_, h3, _⟩ | ⟨_, h3⟩
  · exact absurd h3 (by decide +kernel)
  · exact absurd h3 (by decide +kernel)

/-- Both mandatory negative vectors satisfy every hypothesis, including the
valid signature, and the rightful key is accepted (`txA_accepted`). -/
theorem wrong_key_rejects_nonvacuous : ¬ WrongKeyRejectsFor lax := by
  intro h
  have := h toyEnv H0 utxo0 sA wrongKeyWits prevA 0 ⟨coinA, 900, false⟩ _ keyA.pubkey
    prevA_resolved rfl rfl rfl rfl (by decide +kernel) (by decide +kernel) (by decide +kernel)
  simp [lax] at this

theorem cross_scheme_rejects_nonvacuous : ¬ CrossSchemeRejectsFor lax := by
  intro h
  have := h toyEnv H0 utxo0 sA crossSchemeWits prevA 0 ⟨coinA, 900, false⟩ _
    prevA_resolved rfl rfl rfl rfl rfl (by decide +kernel) (by decide +kernel)
  simp [lax] at this

/-! ## A valid chain that spends a mature coinbase -/

/-- The coinbase of height 1 pays 5,000 to `keyA`. -/
def cbFirst : Transaction := coinbaseTx 1 ⟨[pay keyA (amt 5000)], by simp [MAX_TX_OUTPUTS]⟩ rfl

/-- Spends it, paying 4,000 with a fee of 1,000. -/
def txMature : Transaction :=
  spendTx (sOne ⟨txid toyHash cbFirst.base, toU32 0⟩ (pay keyB (amt 4000))) [coinA] [keyA]

/-- Heights 1 to `n`: `cbFirst`, then empty coinbases. The last block also
holds `txMature`. -/
def matureChain (n : Nat) : List BlockTxs :=
  [cbFirst] :: (List.range (n - 2)).map (fun i => [cbEmpty (i + 2)]) ++ [[cbEmpty n, txMature]]

/-- The first height that can spend the coinbase of height 1 is 721. -/
theorem maturity_reached :
    (connectChain rules toyEnv (matureChain 721)).isSome = true ∧
      (connectChain rules toyEnv (matureChain 720)).isSome = false := by
  decide +kernel

/-! ### Order inside a block -/

/-- The rules, but the `Spend`s of a block run from the last to the first. -/
def backwards : Rules := ⟨applySpend, fun env h u b =>
  connectBlock env h u (b.take 1 ++ (b.drop 1).reverse)⟩

/-- Spends output 0 of `txMature`. -/
def txLate : Transaction :=
  spendTx (sOne ⟨txid toyHash txMature.base, toU32 0⟩ (pay keyA (amt 3000)))
    [payTo keyB (amt 4000)] [keyB]

/-- 721 blocks. In the last one `txLate` comes before the transaction it spends. -/
def lateChain : List BlockTxs :=
  [cbFirst] :: (List.range 719).map (fun i => [cbEmpty (i + 2)]) ++ [[cbEmpty 721, txLate, txMature]]

theorem mem_before {blocks : List BlockTxs} {n k m k' : Nat} {b b' : BlockTxs} {t' : Transaction}
    (hn : blocks[n]? = some b) (hm : blocks[m]? = some b') (hk : b'[k']? = some t')
    (h : m < n ∨ m = n ∧ k' < k) : t' ∈ (blocks.take n).flatten ++ b.take k := by
  rcases h with h | ⟨rfl, h⟩
  · refine List.mem_append_left _ (List.mem_flatten.mpr ⟨b', ?_, List.mem_of_getElem? hk⟩)
    exact List.mem_of_getElem? (i := m) (by rw [List.getElem?_take, ite_eq_left h]; exact hm)
  · obtain rfl : b = b' := by rw [hn] at hm; exact Option.some.inj hm
    exact List.mem_append_right _
      (List.mem_of_getElem? (i := k') (by rw [List.getElem?_take, ite_eq_left h]; exact hk))

/-- `lax` accepts an input that no transaction created. `backwards` accepts one
that only a later transaction of the block creates. -/
theorem input_provenance_nonvacuous :
    ¬ InputProvenanceFor lax ∧ ¬ InputProvenanceFor backwards := by
  constructor
  · intro h
    obtain ⟨m, b', k', t', o, w, h1, h2, h3, h4, _⟩ :=
      h toyEnv [[txA]] _ rfl 0 [txA] 0 txA sA rfl rfl rfl 0 (input (coin 0x01 0)) rfl
    omega
  · intro h
    have hc : (connectChain backwards toyEnv lateChain).isSome = true := by decide +kernel
    obtain ⟨u, hu⟩ := Option.isSome_iff_exists.mp hc
    have hn : lateChain[720]? = some [cbEmpty 721, txLate, txMature] := by
      -- By length: `simp [lateChain]` times out in `lean4lean`
      let l := [cbFirst] :: (List.range 719).map (fun i => [cbEmpty (i + 2)])
      have hl : l.length = 720 := by rw [List.length_cons, List.length_map, List.length_range]
      exact hl ▸ List.getElem?_concat_length (l := l) (a := [cbEmpty 721, txLate, txMature])
    obtain ⟨m, b', k', t', o, w, h1, h2, h3, h4, _⟩ :=
      h toyEnv lateChain u hu 720 _ 1 txLate _ hn rfl rfl 0 _ rfl
    have h5 := mem_before hn h1 h2 h3
    have h6 : ∀ t ∈ (lateChain.take 720).flatten ++ [cbEmpty 721, txLate, txMature].take 1,
        txid toyHash t.base ≠ txid toyHash txMature.base := by decide +kernel
    exact h6 t' h5 h4

/-! ## When the check for an unspent `OutPoint` runs -/

/-- Every hash collides and every signature verifies. -/
def flatEnv : Env := ⟨fun _ => fill32 0, fun _ _ _ _ => true, fill32 0⟩

/-- One output, at the only `OutPoint` that a one-output transaction creates here. -/
def flatUtxo : Utxo := [(⟨fill32 0, toU32 0⟩, ⟨⟨amt 5, fill32 0⟩, 900, false⟩)]

def flatSpend : Transaction := spendTx (sOne ⟨fill32 0, toU32 0⟩ (burn 5)) [⟨amt 5, fill32 0⟩] [keyA]

/-- The coinbase outputs are checked after the `Spend`s of the block: the same
coinbase is rejected while the `OutPoint` is unspent, and accepted in a block
that spends it. -/
theorem coinbase_checked_last :
    (connectBlock flatEnv H0 flatUtxo [cb 1]).isSome = false ∧
      (connectBlock flatEnv H0 flatUtxo [cb 1, flatSpend]).isSome = true := by
  decide +kernel

end ConsensusRules.Spend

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

theorem block_conserves_nonvacuous : ¬ BlockConservesFor lax := by
  intro h
  have := (h toyEnv H0 utxo0 [cbOver] _ (by decide +kernel) rfl).2
  exact absurd this (by decide +kernel)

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

theorem input_provenance_nonvacuous : ¬ InputProvenanceFor lax := by
  intro h
  obtain ⟨m, b', t', o, w, h1, h2, h3, h4, _⟩ :=
    h toyEnv [[txA]] _ rfl 0 [txA] txA sA rfl (by simp) rfl 0 (input (coin 0x01 0)) rfl
  obtain rfl : m = 0 := by omega
  simp only [List.getElem?_cons_zero, Option.some.injEq] at h2
  subst h2
  simp only [List.mem_singleton] at h3
  subst h3
  exact absurd h4 (by decide +kernel)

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

end ConsensusRules.Spend

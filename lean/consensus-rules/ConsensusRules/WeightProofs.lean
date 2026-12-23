/-
WeightProofs.lean

Proofs of the statements locked in `WeightSpec.lean`, plus non-vacuity
witnesses and refutations of wrong definitions (`L-261216-qzii`).

Proof outline: each framed `Spend` weighs at least `7,946 + 512` for each
`Spendable` output, and at least `7,930` for each input. Summing over the block
gives the limits. The exact 4,050-output minimum also counts the three-byte
`compactSize` that a transaction with 253 or more outputs needs.
-/

import ConsensusRules.WeightSpec

namespace ConsensusRules.Weight

/-! ## The weight rule -/

theorem sum_txWeight (extra : SchemeId → Nat) (txs : List TxMeasure) :
    (txs.map (txWeight extra)).sum =
      (txs.map TxMeasure.wireBytes).sum + ((blockSchemes txs).map extra).sum +
        S_OUT_WEIGHT * blockSpendables txs := by
  induction txs with
  | nil => rfl
  | cons t ts ih =>
    simp only [List.map_cons, List.sum_cons, blockSchemes, List.flatMap_cons, List.map_append,
      List.sum_append, blockSpendables, Nat.mul_add] at ih ⊢
    rw [ih]
    unfold txWeight
    omega

theorem block_weight_exact : BlockWeightExactStmt := by
  intro extra txs
  unfold blockWeight blockWireBytes
  rw [sum_txWeight]
  omega

theorem weight_valid_iff : WeightValidIffStmt := by
  intro extra txs
  exact decide_eq_true_iff

theorem wire_le_weight (extra : SchemeId → Nat) (txs : List TxMeasure) :
    blockWireBytes txs + S_OUT_WEIGHT * blockSpendables txs ≤ blockWeight extra txs := by
  rw [block_weight_exact extra txs]
  omega

theorem wire_bound : WireBoundStmt := by
  intro extra txs h
  have := (weight_valid_iff extra txs).mp h
  have := wire_le_weight extra txs
  omega

/-! ## Lengths of framed transactions -/

theorem compactSize_ge (n : Nat) : 1 ≤ compactSizeBytes n := by
  unfold compactSizeBytes
  split <;> (try split) <;> (try split) <;> omega

theorem compactSize_ge3 {n : Nat} (h : 253 ≤ n) : 3 ≤ compactSizeBytes n := by
  unfold compactSizeBytes
  split <;> (try split) <;> (try split) <;> omega

/-- Encoded outputs: 10 bytes each, and 31 more for each `Spendable`. -/
theorem outputs_wire_ge (outs : List OutShape) :
    10 * outs.length + 31 * outs.countP OutShape.isSpendable ≤
      (outs.map OutShape.wireBytes).sum := by
  induction outs with
  | nil => simp
  | cons o os ih =>
    rw [List.countP_cons, List.map_cons, List.sum_cons, List.length_cons]
    cases o with
    | spendable =>
      simp only [OutShape.isSpendable, OutShape.wireBytes, SPENDABLE_BYTES, ite_true]
      omega
    | burnData n =>
      simp only [OutShape.isSpendable, OutShape.wireBytes, BURN_FIXED_BYTES,
        Bool.false_eq_true, ite_false]
      omega

/-- Lower bounds for one framed `Spend`: by outputs, and by inputs. -/
theorem spend_bounds {tx : TxShape} (h : tx.framedSpend = true) :
    tx.measure.spendables ≤ 1024 ∧
      7946 + 41 * tx.measure.spendables ≤ tx.measure.wireBytes ∧
      (253 ≤ tx.measure.spendables →
        7948 + 41 * tx.measure.spendables ≤ tx.measure.wireBytes) ∧
      7930 * tx.measure.schemes.length ≤ tx.measure.wireBytes := by
  cases tx with
  | coinbase _ _ => simp [TxShape.framedSpend] at h
  | spend ins outs =>
    simp only [TxShape.framedSpend, Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨⟨⟨⟨h1, _⟩, h3⟩, h4⟩, _⟩ := h
    have h4 : outs.length ≤ 1024 := h4
    have hs : outs.countP OutShape.isSpendable ≤ outs.length := List.countP_le_length
    have hw := outputs_wire_ge outs
    have hi := compactSize_ge ins.length
    have ho := compactSize_ge outs.length
    have ho3 := @compactSize_ge3 outs.length
    simp only [TxShape.measure, TxShape.wireBytes, TXIN_BYTES, INPUT_WITNESS_BYTES]
    refine ⟨by omega, by omega, ?_, by omega⟩
    intro h253
    have := ho3 (by omega)
    omega

theorem coinbase_bounds {tx : TxShape} (h : tx.framedCoinbase = true) :
    tx.measure.spendables ≤ 1024 ∧
      12 + 41 * tx.measure.spendables ≤ tx.measure.wireBytes ∧
      (253 ≤ tx.measure.spendables →
        14 + 41 * tx.measure.spendables ≤ tx.measure.wireBytes) ∧
      tx.measure.schemes = [] := by
  cases tx with
  | spend _ _ => simp [TxShape.framedCoinbase] at h
  | coinbase tagLen outs =>
    simp only [TxShape.framedCoinbase, Bool.and_eq_true, decide_eq_true_eq] at h
    have h2 : outs ≤ 1024 := h.2
    have ht := compactSize_ge tagLen
    have ho := compactSize_ge outs
    have ho3 := @compactSize_ge3 outs
    simp only [TxShape.measure, TxShape.wireBytes, SPENDABLE_BYTES]
    refine ⟨h2, by omega, ?_, trivial⟩
    intro h253
    have := ho3 h253
    omega

/-- The same bounds summed over the spends of a block. -/
theorem spends_bounds (txs : List TxShape) (h : txs.all TxShape.framedSpend = true) :
    blockSpendables (measures txs) ≤ 1024 * txs.length ∧
      7946 * txs.length + 41 * blockSpendables (measures txs) ≤
        ((measures txs).map TxMeasure.wireBytes).sum ∧
      7930 * (blockSchemes (measures txs)).length ≤
        ((measures txs).map TxMeasure.wireBytes).sum := by
  induction txs with
  | nil => simp [measures, blockSpendables, blockSchemes]
  | cons t ts ih =>
    simp only [List.all_cons, Bool.and_eq_true] at h
    obtain ⟨b1, b2, _, b4⟩ := spend_bounds h.1
    have ih := ih h.2
    simp only [measures, blockSpendables, blockSchemes, List.map_cons, List.sum_cons,
      List.flatMap_cons, List.length_append, List.length_cons] at ih ⊢
    omega

theorem framed_cons {txs : List TxShape} (h : framedBlock txs = true) :
    ∃ cb spends, txs = cb :: spends ∧ cb.framedCoinbase = true ∧
      spends.all TxShape.framedSpend = true := by
  cases txs with
  | nil => simp [framedBlock] at h
  | cons cb spends =>
    simp only [framedBlock, Bool.and_eq_true] at h
    exact ⟨cb, spends, rfl, h.1.1, h.1.2⟩

/-- Any transaction, framed or not, has 12 bytes besides its `Spendable` outputs. -/
theorem shape_wire_ge (tx : TxShape) :
    12 + 41 * tx.measure.spendables ≤ tx.measure.wireBytes := by
  cases tx with
  | coinbase tagLen outs =>
    have := compactSize_ge tagLen
    have := compactSize_ge outs
    simp only [TxShape.measure, TxShape.wireBytes, SPENDABLE_BYTES]
    omega
  | spend ins outs =>
    have := outputs_wire_ge outs
    have : outs.countP OutShape.isSpendable ≤ outs.length := List.countP_le_length
    have := compactSize_ge outs.length
    simp only [TxShape.measure, TxShape.wireBytes]
    omega

theorem shapes_wire_ge (txs : List TxShape) :
    41 * blockSpendables (measures txs) ≤ ((measures txs).map TxMeasure.wireBytes).sum := by
  induction txs with
  | nil => simp [measures, blockSpendables]
  | cons t ts ih =>
    have := shape_wire_ge t
    simp only [measures, blockSpendables, List.map_cons, List.sum_cons] at ih ⊢
    omega

/-! ## Block limits -/

theorem loose_spendable_bound : LooseSpendableBoundStmt := by
  intro extra txs hv
  have := (weight_valid_iff extra _).mp hv
  have hw := wire_le_weight extra (measures txs)
  cases txs with
  | nil => exact Nat.zero_le _
  | cons t ts =>
    have := shape_wire_ge t
    have := shapes_wire_ge ts
    have := compactSize_ge (measures (t :: ts)).length
    simp only [blockWireBytes, HEADER_BYTES, S_OUT_WEIGHT, measures, blockSpendables,
      List.map_cons, List.sum_cons] at *
    omega

/-- 264 inputs in one `Spend` whose only output is an empty `BurnData`. -/
def block264 : List TxShape :=
  [.coinbase 0 0, .spend (List.replicate 264 .slhDsaSha2_128s) [.burnData 0]]

theorem sig_inputs_bound : SigInputsBoundStmt := by
  refine ⟨?_, block264, by decide +kernel, by decide +kernel, by decide +kernel⟩
  intro extra txs hf hv
  have hw := wire_bound extra _ hv
  obtain ⟨cb, spends, rfl, hc, hs⟩ := framed_cons hf
  obtain ⟨_, _, _, c4⟩ := coinbase_bounds hc
  obtain ⟨_, _, s3⟩ := spends_bounds spends hs
  simp only [blockWireBytes, measures, blockSchemes, List.map_cons, List.sum_cons,
    List.flatMap_cons, List.length_append, c4, List.length_nil] at *
  omega

/-- Four transactions with 1,024, 1,024, 1,024 and 978 `Spendable` outputs. -/
def block4050 : List TxShape :=
  [.coinbase 0 1024,
   .spend [.slhDsaSha2_128s] (List.replicate 1024 .spendable),
   .spend [.slhDsaSha2_128s] (List.replicate 1024 .spendable),
   .spend [.slhDsaSha2_128s] (List.replicate 978 .spendable)]

theorem spendable_overflow : SpendableOverflowStmt := by
  refine ⟨?_, block4050, by decide +kernel, by decide +kernel, by decide +kernel⟩
  intro extra txs hf h4050
  have hw := wire_le_weight extra (measures txs)
  refine Nat.le_trans ?_ hw
  obtain ⟨cb, spends, rfl, hc, hs⟩ := framed_cons hf
  obtain ⟨c1, c2, c3, _⟩ := coinbase_bounds hc
  obtain ⟨s1, s2, _⟩ := spends_bounds spends hs
  have hn := compactSize_ge (measures (cb :: spends)).length
  by_cases h4 : 4 ≤ spends.length
  · simp only [blockWireBytes, HEADER_BYTES, S_OUT_WEIGHT, measures, blockSpendables,
      List.map_cons, List.sum_cons] at *
    omega
  · -- Three spends at most, so each transaction needs a three-byte output count.
    match spends, hs with
    | [], _ => simp [measures, blockSpendables] at *; omega
    | [_], _ => simp [measures, blockSpendables] at *; omega
    | [_, _], _ => simp [measures, blockSpendables] at *; omega
    | [x, y, z], hs =>
      simp only [List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true] at hs
      obtain ⟨x1, _, x3, _⟩ := spend_bounds hs.1
      obtain ⟨y1, _, y3, _⟩ := spend_bounds hs.2.1
      obtain ⟨z1, _, z3, _⟩ := spend_bounds hs.2.2
      simp only [blockWireBytes, HEADER_BYTES, S_OUT_WEIGHT, measures, blockSpendables,
        List.map_cons, List.map_nil, List.sum_cons, List.sum_nil] at *
      have := c3 (by omega)
      have := x3 (by omega)
      have := y3 (by omega)
      have := z3 (by omega)
      omega
    | _ :: _ :: _ :: _ :: _, _ => simp at h4

theorem spendable_bound : SpendableBoundStmt := by
  refine ⟨?_, blockW3, by decide +kernel, by decide +kernel, by decide +kernel⟩
  intro extra txs hf hv
  have := (weight_valid_iff extra _).mp hv
  have := spendable_overflow.1 extra txs hf
  omega

theorem boundary_blocks : BoundaryBlocksStmt := by
  unfold BoundaryBlocksStmt BoundaryBlocksFor
  decide +kernel

/-! ## Non-vacuity: wrong definitions fail the locked statements

The candidates are mistakes an implementation could make. -/

/-- A check that accepts everything. -/
def acceptAll (_ : SchemeId → Nat) (_ : List TxMeasure) : Bool := true

/-- A check on serialized length alone, without the output surcharge. -/
def wireOnlyValid (_ : SchemeId → Nat) (txs : List TxMeasure) : Bool :=
  decide (blockWireBytes txs ≤ W_MAX)

/-- `<` in place of `≤`. -/
def strictValid (extra : SchemeId → Nat) (txs : List TxMeasure) : Bool :=
  decide (blockWeight extra txs < W_MAX)

/-- A weight that leaves out the coinbase. -/
def skipCoinbaseWeight (extra : SchemeId → Nat) (txs : List TxMeasure) : Nat :=
  blockWeight extra txs.tail

/-- A BIP 141 style discount: each input's 7,890 witness bytes count a quarter. -/
def discountedWeight (extra : SchemeId → Nat) (txs : List TxMeasure) : Nat :=
  blockWeight extra txs - 3 * (INPUT_WITNESS_BYTES * (blockSchemes txs).length) / 4

/-- The check that goes with `discountedWeight`. -/
def discountedValid (extra : SchemeId → Nat) (txs : List TxMeasure) : Bool :=
  decide (discountedWeight extra txs ≤ W_MAX)

/-- Neither the coinbase nor signature bytes nor the surcharges may be dropped. -/
theorem block_weight_exact_refutes :
    ¬ BlockWeightExactFor skipCoinbaseWeight ∧ ¬ BlockWeightExactFor discountedWeight ∧
      ¬ BlockWeightExactFor (fun _ txs => blockWireBytes txs) ∧
      ¬ BlockWeightExactFor (fun _ txs => blockWeight testnetV0ExtraSigWeight txs) := by
  refine ⟨fun h => ?_, fun h => ?_, fun h => ?_, fun h => ?_⟩
  · exact absurd (h testnetV0ExtraSigWeight (measures blockW1)) (by decide +kernel)
  · exact absurd (h testnetV0ExtraSigWeight (measures blockW1)) (by decide +kernel)
  · exact absurd (h testnetV0ExtraSigWeight (measures blockW1)) (by decide +kernel)
  · exact absurd (h (fun _ => 1) (measures blockW1)) (by decide +kernel)

/-- A block of exactly `2,097,152`: `W-3` with a 61-byte `miner_tag`. -/
def blockAtLimit : List TxShape := .coinbase 61 1024 :: blockW3.tail

/-- One byte more. -/
def blockOverLimit : List TxShape := .coinbase 62 1024 :: blockW3.tail

theorem limit_is_reached :
    framedBlock blockAtLimit = true ∧ framedBlock blockOverLimit = true ∧
      blockWeight testnetV0ExtraSigWeight (measures blockAtLimit) = 2097152 ∧
      blockWeight testnetV0ExtraSigWeight (measures blockOverLimit) = 2097153 := by
  decide +kernel

theorem weight_valid_iff_refutes :
    ¬ WeightValidIffFor strictValid ∧ ¬ WeightValidIffFor wireOnlyValid ∧
      ¬ WeightValidIffFor acceptAll := by
  refine ⟨fun h => ?_, fun h => ?_, fun h => ?_⟩
  · exact absurd (h testnetV0ExtraSigWeight (measures blockAtLimit)) (by decide +kernel)
  · exact absurd (h testnetV0ExtraSigWeight (measures blockW2)) (by decide +kernel)
  · exact absurd (h testnetV0ExtraSigWeight (measures blockW2)) (by decide +kernel)

/-- 265 one-input spends with a small burn: 2,108,499 bytes on the wire. -/
def block265 : List TxShape :=
  .coinbase 0 0 :: List.replicate 265 (.spend [.slhDsaShake_128s] [.burnData 0])

/-- With a signature discount a 2 MiB block limit no longer holds. -/
theorem wire_bound_refutes : ¬ WireBoundFor discountedValid ∧ ¬ WireBoundFor acceptAll := by
  refine ⟨fun h => ?_, fun h => ?_⟩
  · exact absurd (h testnetV0ExtraSigWeight (measures block265)) (by decide +kernel)
  · exact absurd (h testnetV0ExtraSigWeight (measures block265)) (by decide +kernel)

theorem sig_inputs_bound_refutes :
    ¬ SigInputsBoundFor discountedValid ∧ ¬ SigInputsBoundFor (fun _ _ => false) := by
  refine ⟨fun h => ?_, fun h => ?_⟩
  · exact absurd (h.1 testnetV0ExtraSigWeight block265) (by decide +kernel)
  · obtain ⟨_, _, hv, _⟩ := h.2
    exact Bool.false_ne_true hv

/-- Without the output surcharge both output bounds fail. -/
def blockManyOutputs : List TxShape :=
  .coinbase 0 1024 ::
    List.replicate 4 (.spend [.slhDsaSha2_128s] (List.replicate 1024 .spendable))

theorem loose_spendable_bound_refutes : ¬ LooseSpendableBoundFor wireOnlyValid := by
  intro h
  exact absurd (h testnetV0ExtraSigWeight blockManyOutputs) (by decide +kernel)

/-- The loose bound is attained, by a coinbase over the 1,024-output limit. -/
theorem loose_spendable_bound_reached :
    weightValid testnetV0ExtraSigWeight (measures [.coinbase 0 4095]) = true ∧
      blockSpendables (measures [.coinbase 0 4095]) = 4095 := by
  decide +kernel

theorem spendable_bound_refutes :
    ¬ SpendableBoundFor wireOnlyValid ∧ ¬ SpendableBoundFor (fun _ _ => false) := by
  refine ⟨fun h => ?_, fun h => ?_⟩
  · exact absurd (h.1 testnetV0ExtraSigWeight blockManyOutputs) (by decide +kernel)
  · obtain ⟨_, _, hv, _⟩ := h.2
    exact Bool.false_ne_true hv

/-- Four coinbases, each within the 1,024-output limit. -/
def fourCoinbases : List TxShape := .coinbase 0 1023 :: List.replicate 3 (.coinbase 0 1024)

/-- The exact bound needs the coinbase rule of `framedBlock`: four well-formed
coinbases create 4,095 outputs and pass the weight check. -/
theorem spendable_bound_needs_framing :
    fourCoinbases.all TxShape.framedCoinbase = true ∧ framedBlock fourCoinbases = false ∧
      weightValid testnetV0ExtraSigWeight (measures fourCoinbases) = true ∧
      blockSpendables (measures fourCoinbases) = 4095 := by
  decide +kernel

theorem spendable_overflow_refutes :
    ¬ SpendableOverflowFor (fun _ txs => blockWireBytes txs) ∧
      ¬ SpendableOverflowFor skipCoinbaseWeight ∧
      ¬ SpendableOverflowFor (fun extra txs => blockWeight extra txs + 1) := by
  refine ⟨fun h => ?_, fun h => ?_, fun h => ?_⟩
  · exact absurd (h.1 testnetV0ExtraSigWeight block4050) (by decide +kernel)
  · exact absurd (h.1 testnetV0ExtraSigWeight block4050) (by decide +kernel)
  · -- Meets the lower bound, but misses the minimum by one.
    obtain ⟨txs, hf, hs, hw⟩ := h.2
    have := spendable_overflow.1 testnetV0ExtraSigWeight txs hf (by omega)
    have hw : blockWeight testnetV0ExtraSigWeight (measures txs) + 1 = 2097603 := hw
    omega

theorem boundary_blocks_refutes :
    ¬ BoundaryBlocksFor skipCoinbaseWeight ∧ ¬ BoundaryBlocksFor discountedWeight := by
  unfold BoundaryBlocksFor
  decide +kernel

/-! ## Worked lengths (spec §4.5, ARCHITECTURE.md §4.3) -/

example : (TxShape.coinbase 0 1).wireBytes = 53 := by decide
example : oneInOneOut.wireBytes = 7987 := by decide
example : (TxShape.spend [.slhDsaShake_128s] [.spendable, .spendable]).wireBytes = 8028 := by decide
example : blockWireBytes (measures block264) = 2093707 := by decide +kernel
example : blockWireBytes (measures block265) = 2108499 := by decide +kernel

end ConsensusRules.Weight

import ConsensusRules.ValidBlockSpec
import ConsensusRules.AsertProofs
import ConsensusRules.ChainProofs
import ConsensusRules.WeightProofs
import ConsensusRules.SpendProofs
import WireCodec.CodecProofs

/-!
Proofs of the statements locked in `ValidBlockSpec.lean`. The refutations are in
`ValidBlockNonvacuity.lean`.
-/

namespace ConsensusRules.ValidBlock

open WireCodec
open ConsensusRules.Spend (Env Utxo UtxoEntry BlockTxs connectBlock connectChain connectFrom
  runSpends applySpend rules lookup removeSpent created allFresh resolve prevouts blockSpent
  utxoValue blockBurn outputsOf lookup_append lookup_removeSpent resolve_congr allFresh_iff)

/-! ## Decoding -/

theorem decodeAll_iff {bytes : Bytes} {b : Block} :
    blockCodec.decodeAll bytes = some b ↔ bytes = blockCodec.encode b :=
  bijection_stmt blockCodec lawful_stmt.2.2.2.2.2.2.2.2.1 bytes b

theorem encode_inj {a b : Block} (h : blockCodec.encode a = blockCodec.encode b) : a = b :=
  Option.some.inj ((decodeAll_iff.mpr rfl).symm.trans (decodeAll_iff.mpr h))

/-! ## One block -/

theorem rootsMatch_iff (H : Bytes → Hash32) (b : Block) :
    b.rootsMatch H = true ↔ RootRules H b := by
  simp only [Block.rootsMatch, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨fun h => ⟨h.1, h.2⟩, fun h => ⟨h.1, h.2⟩⟩

theorem getLast?_eq {α : Type} (l : List α) : l.getLast? = l[l.length - 1]? :=
  List.getLast?_eq_getElem?

theorem parentTimestamp_map {chain : List BlockHeader} {p : BlockHeader}
    (hp : chain[chain.length - 1]? = some p) :
    parentTimestamp (chain.map timestampOf) = timestampOf p := by
  simp [parentTimestamp, List.getD, hp]

theorem powHash_eq (net : Network) (h : BlockHeader) :
    powHash net.env.hash net.blake3 h = powDigest net h := by
  unfold powHash powOuterOf powDigest hashInput
  rw [powContext_bytes]
  rfl

theorem headerValid_iff (net : Network) (chain : List BlockHeader) (h : BlockHeader) :
    headerValid net chain h = true ↔ 1 ≤ chain.length ∧ HeaderRules net chain chain.length h := by
  cases hc : chain with
  | nil => simp [headerValid]
  | cons g rest =>
    have hl : 1 ≤ chain.length := by rw [hc]; simp
    rw [← hc]
    have hg : chain[0]? = some g := by rw [hc]; rfl
    obtain ⟨p, hp⟩ : ∃ p, chain[chain.length - 1]? = some p :=
      ⟨chain[chain.length - 1]'(by omega), by simp⟩
    have hne : (chain.map timestampOf).isEmpty = false := by rw [hc]; rfl
    simp only [headerValid, List.head?_eq_getElem?, getLast?_eq, hg, hp, Bool.and_eq_true,
      decide_eq_true_eq, timestampValid, hne, Bool.not_false, true_and, parentTimestamp_map hp,
      nBitsValid, expectedTarget, powHash_eq, powValid_iff]
    constructor
    · rintro ⟨⟨⟨h1, ⟨h2, h3⟩, h4⟩, _, h5⟩, _, h6⟩
      refine ⟨hl, ⟨?_, ?_, h3, h4, ?_, h6⟩⟩
      · intro q hq; rw [hp] at hq; cases hq; exact h1
      · intro q hq; rw [hp] at hq; cases hq; exact h2
      · intro g' q hg' hq; rw [hg] at hg'; rw [hp] at hq; cases hg'; cases hq; exact of_decide_eq_true h5
    · rintro ⟨_, r⟩
      exact ⟨⟨⟨r.parent_link p hp, ⟨r.not_before_parent p hp, r.after_median⟩, r.ceiling⟩, hl,
        decide_eq_true (r.difficulty g p hg hp)⟩, (powDigest net h).2, r.proof_of_work⟩

theorem weight_encoded (extra : Weight.SchemeId → Nat) (b : Block) :
    Weight.blockWeight extra (b.txs.1.map txMeasure) = encodedWeight extra b := by
  have hc : ∀ n, Weight.compactSizeBytes n = (compactSizeBytes n).length := by
    intro n; rw [compactSizeBytes_length]; rfl
  unfold Weight.blockWeight encodedWeight
  rw [List.length_map, hc, List.map_map]
  congr 2
  refine List.map_congr_left fun t _ => ?_
  have hs : (t.witness.1.map fun w => weightScheme w.scheme).map extra =
      t.witness.1.map fun w => match w.scheme with
        | .sha2_128s => extra .slhDsaSha2_128s
        | .shake_128s => extra .slhDsaShake_128s := by
    rw [List.map_map]
    refine List.map_congr_left fun w _ => ?_
    cases h : w.scheme <;> simp [h, weightScheme]
  have ho : TxOut.isSpendable = fun
      | .spendable _ => true
      | .burnData _ => false := by funext o; cases o <;> rfl
  simp only [Function.comp, Weight.txWeight, txMeasure, hs, ho, Weight.S_OUT_WEIGHT]
  rfl

theorem weightValid_encoded (extra : Weight.SchemeId → Nat) (b : Block) :
    Weight.weightValid extra (b.txs.1.map txMeasure) = true ↔ encodedWeight extra b ≤ 2097152 := by
  rw [Weight.weight_valid_iff, weight_encoded]

theorem block_exact : BlockExactStmt := by
  intro net st bytes st'
  unfold validBlock
  constructor
  · intro h
    split at h
    · simp at h
    · next b hb =>
      split at h
      · next hc =>
        simp only [Bool.and_eq_true, headerValid_iff, rootsMatch_iff, weightValid_encoded] at hc
        obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := hc
        split at h
        · simp at h
        · next u hu => exact ⟨b, u, decodeAll_iff.mp hb, h1, h2, h3, h4, hu, by simpa using h.symm⟩
      · simp at h
  · rintro ⟨b, u, hb, h1, h2, h3, h4, hu, rfl⟩
    have hc : (headerValid net st.headers b.header && b.rootsMatch net.env.hash &&
        Weight.weightValid net.extraSigWeight (b.txs.1.map txMeasure)) = true := by
      simp only [Bool.and_eq_true, headerValid_iff, rootsMatch_iff, weightValid_encoded]
      exact ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩
    simp only [decodeAll_iff.mpr hb, hc, ite_true, hu]

/-! ## Genesis and chains -/

theorem zeroHash_iff (d : Hash32) : d = zeroHash ↔ d.1 = List.replicate 32 0 :=
  ⟨fun h => by rw [h]; rfl, fun h => Subtype.ext h⟩

theorem genesisBody_iff (txs : List Transaction) : genesisBody txs = true ↔
    ∃ t c, txs = [t] ∧ t.base = .coinbase c ∧ t.witness.1 = [] ∧ c.blockHeight.1 = 0 ∧
      c.outputs.1 = [] := by
  constructor
  · intro h
    unfold genesisBody at h
    split at h
    · next t =>
      split at h
      · next c hc =>
        have h0 : c.blockHeight.1 = 0 := by simpa using h
        have hw := t.countOk
        rw [hc] at hw
        have ho := c.outputsOk
        simp only [coinbaseOutputsOk, h0, Bool.and_eq_true] at ho
        refine ⟨t, c, rfl, hc, ?_, h0, ?_⟩
        · simpa [witnessCountOk] using hw
        · simpa using ho.2
      · simp at h
    · simp at h
  · rintro ⟨t, c, rfl, hc, _, h0, _⟩
    simp [genesisBody, hc, h0]

theorem genesis_exact : GenesisExactStmt := by
  intro net bytes st
  unfold validGenesis
  constructor
  · intro h
    split at h
    · simp at h
    · next b hb =>
      split at h
      · next hc =>
        simp only [Bool.and_eq_true, decide_eq_true_eq, zeroHash_iff, rootsMatch_iff,
          genesisBody_iff] at hc
        obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, t, c, h5, h6, h7, h8, h9⟩ := hc
        exact ⟨b, t, c, decodeAll_iff.mp hb, h1, h2, h3, h4, h5, h6, h7, h8, h9,
          by simpa using h.symm⟩
      · simp at h
  · rintro ⟨b, t, c, hb, h1, h2, h3, h4, h5, h6, h7, h8, h9, rfl⟩
    have hc : (decide (b.header.nonce = zeroHash) && decide (b.header.prevHash = zeroHash) &&
        decide (blockId net.env.hash b.header = net.env.genesisId) &&
        b.rootsMatch net.env.hash && genesisBody b.txs.1) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq, zeroHash_iff, rootsMatch_iff,
        genesisBody_iff]
      exact ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, t, c, h5, h6, h7, h8, h9⟩
    simp only [decodeAll_iff.mpr hb, hc, ite_true]

theorem validFrom_append {net : Network} {st st' : ChainState} {xs : List Bytes} {b : Bytes} :
    validFrom net st (xs ++ [b]) = some st' ↔
      ∃ mid, validFrom net st xs = some mid ∧ validBlock net mid b = some st' := by
  induction xs generalizing st with
  | nil =>
    simp only [List.nil_append, validFrom, Option.some.injEq, exists_eq_left']
    cases validBlock net st b <;> simp
  | cons x xs ih =>
    simp only [List.cons_append, validFrom]
    cases validBlock net st x with
    | none => simp
    | some mid => exact ih

theorem chain_steps : ChainStepsStmt := by
  refine fun net => ⟨rfl, fun g => ?_, fun blocks b st hne => ?_⟩
  · simp only [validChain, validFrom]
    cases validGenesis net g <;> rfl
  · cases blocks with
    | nil => exact absurd rfl hne
    | cons g rest =>
      simp only [List.cons_append, validChain]
      cases validGenesis net g with
      | none => simp
      | some st₀ => exact validFrom_append

/-- Induction from genesis to the tip. -/
theorem chain_induction {net : Network} {P : List Bytes → ChainState → Prop}
    (h0 : ∀ g st, validGenesis net g = some st → P [g] st)
    (hs : ∀ blocks st b st', blocks ≠ [] → validChain net blocks = some st → P blocks st →
      validBlock net st b = some st' → P (blocks ++ [b]) st') :
    ∀ blocks st, validChain net blocks = some st → P blocks st := by
  have key : ∀ n (blocks : List Bytes) st, blocks.length = n → validChain net blocks = some st →
      P blocks st := by
    intro n
    induction n with
    | zero =>
      intro blocks st hl h
      rw [List.eq_nil_of_length_eq_zero hl] at h
      simp [validChain] at h
    | succ n ih =>
      intro blocks st hl h
      have hne : blocks ≠ [] := by intro he; simp [he] at hl
      obtain ⟨init, b, rfl⟩ : ∃ init b, blocks = init ++ [b] :=
        ⟨_, _, (List.dropLast_concat_getLast hne).symm⟩
      by_cases hi : init = []
      · subst hi
        exact h0 b st (by rw [← (chain_steps net).2.1 b]; exact h)
      · obtain ⟨mid, h1, h2⟩ := ((chain_steps net).2.2 init b st hi).mp h
        exact hs init mid b st hi h1 (ih init mid (by simpa using hl) h1) h2
  exact fun blocks st => key _ blocks st rfl

/-! ## The whole-chain rules of the other specs -/

theorem getD_append_left {l r : List Nat} {i : Nat} (h : i < l.length) :
    (l ++ r).getD i 0 = l.getD i 0 := by
  simp [List.getD, List.getElem?_append_left h]

theorem timestampsValid_snoc {ts : List Nat} {t : Nat} (h : timestampsValid ts = true)
    (ht : timestampValid ts t = true) : timestampsValid (ts ++ [t]) = true := by
  simp only [timestampsValid, Bool.and_eq_true, List.all_eq_true, List.mem_range,
    decide_eq_true_eq, Bool.or_eq_true, beq_iff_eq] at h ⊢
  obtain ⟨⟨h1, h2⟩, h3⟩ := h
  have hl : 0 < ts.length := by
    cases ts with
    | nil => simp at h1
    | cons _ _ => simp
  refine ⟨⟨by simp, ?_⟩, ?_⟩
  · rw [getD_append_left hl]; exact h2
  · intro i hi
    simp only [List.length_append, List.length_cons, List.length_nil] at hi
    by_cases hlt : i < ts.length
    · rw [List.take_append_of_le_length (by omega), getD_append_left hlt]
      exact h3 i hlt
    · obtain rfl : i = ts.length := by omega
      right
      simpa [List.getD] using ht

theorem chain_parts : ChainPartsStmt := by
  intro net
  refine chain_induction ?_ ?_
  · intro g st h
    obtain ⟨b, t, c, h1, _, _, h3, _, _, _, _, _, _, rfl⟩ := (genesis_exact net g st).mp h
    refine ⟨[b], by simp [h1], rfl, ?_, rfl, rfl, ?_, ?_⟩
    · have := b.header.timestamp.2
      simp only [decide_eq_true_eq] at this
      have h40 : MAX_CONSENSUS_TIMESTAMP = WireCodec.MAX_CONSENSUS_TIMESTAMP := rfl
      simpa [timestampsValid, List.getD, List.range_succ, h40] using this
    · intro g' hg; simp only [List.getElem?_cons_zero, Option.some.injEq] at hg; subst hg; exact h3
    · intro i p q _ hq; simp at hq
  · rintro blocks st bytes st' hne hc ⟨bs, rfl, hh, hts, hpow, hsp, hg, hlink⟩ hb
    obtain ⟨b, u, rfl, hl, hr, _, _, hu, rfl⟩ := (block_exact net st bytes st').mp hb
    have hbs : bs ≠ [] := by intro he; simp [he] at hne
    have hlen : st.headers.length = bs.length := by rw [hh]; simp
    have hpos : 0 < bs.length := List.length_pos_iff.mpr hbs
    refine ⟨bs ++ [b], by simp, by simp [hh], ?_, ?_, ?_, ?_, ?_⟩
    · rw [List.map_append]
      refine timestampsValid_snoc hts ?_
      have hv := (headerValid_iff net st.headers b.header).mpr ⟨hl, hr⟩
      simp only [headerValid] at hv
      split at hv
      · simp only [Bool.and_eq_true] at hv
        have := hv.1.1.2
        rw [hh, List.map_map] at this
        exact this
      · simp at hv
    · obtain ⟨g, rest, rfl⟩ := List.exists_cons_of_ne_nil hbs
      simp only [List.cons_append, List.map_cons, chainPowValid, List.map_append, List.all_append,
        List.map_nil, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true] at hpow ⊢
      exact ⟨hpow, powValid_iff.mpr ⟨(net.env.hash _).2, hr.proof_of_work⟩⟩
    · rw [List.tail_append_of_ne_nil hbs, List.map_append]
      refine (Spend.replay_steps.chain_snoc net.env _ _ _).mpr ⟨st.utxo, hsp, ?_⟩
      have : (List.map (fun x : Block => x.txs.1) bs.tail).length + 1 = st.headers.length := by
        rw [hlen]; simp; omega
      rw [this]; exact hu
    · intro g h0
      rw [List.getElem?_append_left hpos] at h0
      exact hg g h0
    · intro i p q hp hq
      by_cases hi : i + 1 < bs.length
      · rw [List.getElem?_append_left (by omega)] at hp
        rw [List.getElem?_append_left hi] at hq
        exact hlink i p q hp hq
      · have hlt := (List.getElem?_eq_some_iff.mp hq).1
        simp only [List.length_append, List.length_cons, List.length_nil] at hlt
        rw [List.getElem?_append_left (by omega)] at hp
        obtain rfl : i = bs.length - 1 := by omega
        rw [List.getElem?_append_right (by omega)] at hq
        have : bs.length - 1 + 1 - bs.length = 0 := by omega
        rw [this] at hq
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hq
        subst hq
        exact hr.parent_link p.header (by rw [hlen, hh, List.getElem?_map, hp]; rfl)

theorem chain_supply : ChainSupplyStmt := by
  intro net bs st h
  obtain ⟨bs', he, _, _, _, hsp, _, _⟩ := chain_parts net _ st h
  obtain rfl : bs = bs' := by
    have := congrArg (List.map blockCodec.decodeAll) he
    simp only [List.map_map] at this
    have hd : (blockCodec.decodeAll ∘ blockCodec.encode) = some := by
      funext b; exact decodeAll_iff.mpr rfl
    rw [hd] at this
    exact (List.map_inj_right fun _ _ => Option.some.inj).mp this
  obtain ⟨h1, h2⟩ := Spend.chain_supply net.env _ _ hsp
  cases bs with
  | nil => simp [validChain] at h
  | cons g rest =>
    -- A genesis coinbase burns nothing.
    have hg : blockBurn g.txs.1 = 0 := by
      obtain ⟨st₀, h0⟩ : ∃ st₀, validGenesis net (blockCodec.encode g) = some st₀ := by
        simp only [List.map_cons, validChain] at h
        cases h0 : validGenesis net (blockCodec.encode g) with
        | none => simp [h0] at h
        | some st₀ => exact ⟨st₀, rfl⟩
      obtain ⟨b, t, c, hb, _, _, _, _, ht, hc, _, _, ho, _⟩ := (genesis_exact net _ st₀).mp h0
      obtain rfl := encode_inj hb
      simp [ht, blockBurn, hc, outputsOf, ho, Spend.totalBurn]
    simp only [List.tail_cons, List.map_map, List.length_map] at h1 h2
    simp only [List.map_cons, List.sum_cons, hg, Nat.zero_add, List.length_cons,
      Nat.add_sub_cancel]
    exact ⟨h1, h2⟩

/-! ## The limits of §4.5 -/

/-- An output as `WeightSpec` counts it. -/
def outShape : TxOut → Weight.OutShape
  | .spendable _ => .spendable
  | .burnData b => .burnData b.payload.1.length

/-- A transaction as `WeightSpec` counts it. -/
def txShape (t : Transaction) : Weight.TxShape :=
  match t.base with
  | .coinbase c => .coinbase c.minerTag.1.length c.outputs.1.length
  | .spend s => .spend (t.witness.1.map fun w => weightScheme w.scheme) (s.outputs.1.map outShape)

theorem outs_wire (outs : List TxOut) :
    ((outs.map outShape).map Weight.OutShape.wireBytes).sum = (outs.map TxOut.wireLength).sum := by
  rw [List.map_map]
  congr 1
  refine List.map_congr_left fun o _ => ?_
  cases o <;> rfl

theorem outs_spendable (outs : List TxOut) :
    (outs.map outShape).countP Weight.OutShape.isSpendable = outs.countP TxOut.isSpendable := by
  rw [List.countP_map]
  congr 1
  funext o
  cases o <;> rfl

theorem compactSize_agree (n : Nat) : Weight.compactSizeBytes n = compactSizeLength n := rfl

/-- The lengths that `WeightSpec` counts from the field widths are the lengths
that `CodecSpec` encodes. -/
theorem shape_measure (t : Transaction) : (txShape t).measure = txMeasure t := by
  obtain ⟨base, w, hw⟩ := t
  have hlen : (transactionCodec.encode ⟨base, w, hw⟩).length =
      (baseTxCodec.encode base).length + (txWitnessCodec.encode w).length := by
    rw [← List.length_append]; rfl
  have hwl := lengths_stmt.2.2.2.2.2.2.2.1 w
  change (txWitnessCodec.encode w).length = _ at hwl
  cases base with
  | coinbase c =>
    have h0 : w.1 = [] := by simpa [witnessCountOk] using hw
    have hbl := lengths_stmt.2.2.2.2.1 c
    change (baseTxCodec.encode _).length = _ at hbl
    have ho := c.outputsOk
    simp only [coinbaseOutputsOk, Bool.and_eq_true, List.all_eq_true] at ho
    have hs : (c.outputs.1.map TxOut.wireLength).sum = 41 * c.outputs.1.length := by
      rw [← sum_const 41 c.outputs.1]
      congr 1
      refine List.map_congr_left fun o hm => ?_
      have := ho.1 o hm
      cases o <;> simp_all [TxOut.isSpendable, TxOut.wireLength]
    have ht : compactSizeLength c.minerTag.1.length = 1 := by
      have := c.minerTag.2.2
      simp only [MAX_MINER_TAG] at this
      simp only [compactSizeLength]
      rw [ite_eq_left (by omega)]
    simp only [Weight.TxShape.measure, txShape, txMeasure, Weight.TxMeasure.mk.injEq]
    refine ⟨?_, by simp [h0], ?_⟩
    · rw [hlen, hbl, hwl, h0, hs]
      simp only [Weight.TxShape.wireBytes, compactSize_agree, ht, Weight.SPENDABLE_BYTES,
        List.length_nil]
      have : compactSizeLength 0 = 1 := rfl
      omega
    · exact (List.countP_eq_length.mpr ho.1).symm
  | spend s =>
    have hn : w.1.length = s.inputs.1.length := by simpa [witnessCountOk] using hw
    have hbl := lengths_stmt.2.2.2.2.2.1 s
    change (baseTxCodec.encode _).length = _ at hbl
    simp only [Weight.TxShape.measure, txShape, txMeasure, Weight.TxMeasure.mk.injEq]
    refine ⟨?_, trivial, outs_spendable _⟩
    rw [hlen, hbl, hwl]
    simp only [Weight.TxShape.wireBytes, compactSize_agree, Weight.INPUT_BYTES, List.length_map,
      outs_wire, hn]
    omega

theorem spend_of_run {env : Env} {h : Nat} {txs : BlockTxs} {u mid : Utxo} {fees : Nat}
    (hr : runSpends env h u txs = some (mid, fees)) {y : Transaction} (hy : y ∈ txs) :
    ∃ s, y.base = .spend s := by
  induction txs generalizing u fees with
  | nil => simp at hy
  | cons z zs ih =>
    obtain ⟨s, u₁, f₁, f₂, h1, _, h3, _⟩ := (Spend.replay_steps.spends_cons ..).mp hr
    rcases List.mem_cons.mp hy with rfl | hy
    · exact ⟨s, h1⟩
    · exact ih h3 hy

/-- A block that `SpendSpec` accepts has the framing that the limits assume. -/
theorem framed_of_connect {env : Env} {h : Nat} {u u' : Utxo} {b : Block}
    (hb : connectBlock env h u b.txs.1 = some u') :
    Weight.framedBlock (b.txs.1.map txShape) = true := by
  obtain ⟨t, rest, c, mid, fees, ht, hc, _, _, hrun, _⟩ := (Spend.block_exact env h u _ u').mp hb
  have hl := b.txs.2.2
  rw [ht] at hl ⊢
  refine (Weight.framed_block _).mpr ⟨c.minerTag.1.length, c.outputs.1.length, rest.map txShape,
    by simp [txShape, hc], c.minerTag.2.2, c.outputs.2.2, ?_, ?_⟩
  · simp only [MAX_BLOCK_TXS, List.length_cons] at hl
    rw [List.length_map]; omega
  · intro x hx
    obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
    obtain ⟨s, hs⟩ := spend_of_run hrun hy
    have hw := y.countOk
    rw [hs] at hw
    have hw : y.witness.1.length = s.inputs.1.length := by simpa [witnessCountOk] using hw
    refine ⟨y.witness.1.map fun w => weightScheme w.scheme, s.outputs.1.map outShape,
      by simp only [txShape, hs], ?_, ?_, ?_, ?_, ?_⟩
    · rw [List.length_map, hw]; exact s.inputs.2.1
    · rw [List.length_map, hw]; exact s.inputs.2.2
    · rw [List.length_map]; exact s.outputs.2.1
    · rw [List.length_map]; exact s.outputs.2.2
    · intro n hn
      obtain ⟨o, _, ho⟩ := List.mem_map.mp hn
      cases o with
      | spendable _ => simp [outShape] at ho
      | burnData d =>
        simp only [outShape, Weight.OutShape.burnData.injEq] at ho
        rw [← ho]; exact d.payload.2.2

theorem block_limits : BlockLimitsStmt := by
  intro net st b st' h
  obtain ⟨b', u, he, _, _, _, hw, hu, _⟩ := (block_exact ..).mp h
  obtain rfl := encode_inj he
  have hf := framed_of_connect hu
  have hv := (weightValid_encoded net.extraSigWeight b).mpr hw
  have hm : Weight.measures (b.txs.1.map txShape) = b.txs.1.map txMeasure := by
    rw [Weight.measures, List.map_map]
    exact List.map_congr_left fun t _ => shape_measure t
  rw [← hm] at hv
  refine ⟨?_, ?_, ?_⟩
  · have := Weight.wire_bound _ _ hv
    rw [hm] at this
    refine Nat.le_trans (Nat.le_of_eq ?_) this
    have hl : blockCodec.encode b = headerCodec.encode b.header ++
        (compactSizeBytes b.txs.1.length ++ b.txs.1.flatMap transactionCodec.encode) := rfl
    rw [hl, List.length_append, List.length_append, header_length, compactSizeBytes_length,
      List.length_flatMap]
    simp only [Weight.blockWireBytes, Weight.HEADER_BYTES, List.length_map, List.map_map,
      compactSize_agree]
    rw [Nat.add_assoc]
    rfl
  · have := Weight.sig_inputs_bound.1 _ _ hf hv
    rw [hm] at this
    refine Nat.le_trans (Nat.le_of_eq ?_) this
    simp only [Weight.blockSchemes, List.length_flatMap, List.map_map]
    congr 1
    exact List.map_congr_left fun t _ => by simp [txMeasure]
  · have := Weight.spendable_bound.1 _ _ hf hv
    rw [hm] at this
    refine Nat.le_trans (Nat.le_of_eq ?_) this
    simp only [Weight.blockSpendables, List.map_map]
    rfl

/-! ## Fork choice -/

theorem blockNBits_headers {net : Network} {c : List Bytes} {st : ChainState}
    (h : validChain net c = some st) : c.map blockNBits = st.headers.map (·.nBits.1.1) := by
  obtain ⟨bs, rfl, hh, _⟩ := chain_parts net c st h
  rw [hh, List.map_map, List.map_map]
  refine List.map_congr_left fun b _ => ?_
  simp [blockNBits, decodeAll_iff.mpr rfl, nBitsOf]

theorem best_chain : BestChainStmt := by
  intro net known c
  rw [bestChain, fork_choice_iff]
  simp only [List.mem_filter, Option.isSome_iff_exists]
  constructor
  · rintro ⟨⟨hc, st, hst⟩, hd⟩
    refine ⟨hc, st, hst, fun d hm st' hst' => ?_⟩
    rw [← blockNBits_headers hst, ← blockNBits_headers hst']
    exact hd d ⟨hm, st', hst'⟩
  · rintro ⟨hc, st, hst, hd⟩
    refine ⟨⟨hc, st, hst⟩, ?_⟩
    rintro d ⟨hm, st', hst'⟩
    rw [blockNBits_headers hst, blockNBits_headers hst']
    exact hd d hm st' hst'

/-! ## Reorganizations -/

theorem SameCoins.symm {u v : Utxo} (h : SameCoins u v) : SameCoins v u := fun op => (h op).symm

theorem SameCoins.trans {u v w : Utxo} (h : SameCoins u v) (h' : SameCoins v w) : SameCoins u w :=
  fun op => (h op).trans (h' op)

theorem SameCoins.append {u v : Utxo} (h : SameCoins u v) (w : Utxo) :
    SameCoins (u ++ w) (v ++ w) := fun op => by rw [lookup_append, lookup_append, h op]

theorem SameCoins.removeSpent {u v : Utxo} (h : SameCoins u v) (ops : List OutPoint) :
    SameCoins (Spend.removeSpent u ops) (Spend.removeSpent v ops) := fun op => by
  rw [lookup_removeSpent, lookup_removeSpent, h op]

theorem allFresh_congr {u v : Utxo} (h : SameCoins u v) (new : Utxo) :
    allFresh u new = allFresh v new := by
  simp only [allFresh, h _]

theorem applySpend_congr {env : Env} {h : Nat} {u v u' : Utxo} {s : Spend}
    {wits : List InputWitness} {fee : Nat} (hs : SameCoins u v)
    (ha : applySpend env h u s wits = some (u', fee)) :
    ∃ v', applySpend env h v s wits = some (v', fee) ∧ SameCoins u' v' := by
  unfold applySpend at ha ⊢
  rw [← resolve_congr (u := u) (v := v) fun i _ => hs i.prevout]
  cases hr : resolve u s.inputs.1 with
  | none => simp [hr] at ha
  | some prev =>
    simp only [hr] at ha ⊢
    rw [← allFresh_congr (hs.removeSpent _)]
    split at ha
    · next hc =>
      simp only [Option.some.injEq, Prod.mk.injEq] at ha
      refine ⟨_, by rw [ite_eq_left hc, ha.2], ?_⟩
      rw [← ha.1]
      exact (hs.removeSpent _).append _
    · simp at ha

theorem runSpends_congr {env : Env} {h : Nat} {txs : BlockTxs} {u v u' : Utxo} {fees : Nat}
    (hs : SameCoins u v) (ha : runSpends env h u txs = some (u', fees)) :
    ∃ v', runSpends env h v txs = some (v', fees) ∧ SameCoins u' v' := by
  induction txs generalizing u v fees with
  | nil =>
    simp only [runSpends, Option.some.injEq, Prod.mk.injEq] at ha
    exact ⟨v, by simp [runSpends, ha.2], ha.1 ▸ hs⟩
  | cons t rest ih =>
    obtain ⟨s, u₁, f₁, f₂, h1, h2, h3, h4⟩ := (Spend.replay_steps.spends_cons ..).mp ha
    obtain ⟨v₁, h5, h6⟩ := applySpend_congr hs h2
    obtain ⟨v', h7, h8⟩ := ih h6 h3
    exact ⟨v', (Spend.replay_steps.spends_cons ..).mpr ⟨s, v₁, f₁, f₂, h1, h5, h7, h4⟩, h8⟩

theorem connectBlock_congr {env : Env} {h : Nat} {txs : BlockTxs} {u v u' : Utxo}
    (hs : SameCoins u v) (ha : connectBlock env h u txs = some u') :
    ∃ v', connectBlock env h v txs = some v' ∧ SameCoins u' v' := by
  obtain ⟨t, rest, c, mid, fees, h1, h2, h3, h4, h5, h6, h7, h8, rfl⟩ :=
    (Spend.block_exact ..).mp ha
  obtain ⟨mid', h9, h10⟩ := runSpends_congr hs h5
  exact ⟨_, (Spend.block_exact ..).mpr ⟨t, rest, c, mid', fees, h1, h2, h3, h4, h9, h6, h7,
    fun kv hk => by rw [← h10 kv.1]; exact h8 kv hk, rfl⟩, h10.append _⟩

/-- The order of the unspent set changes neither the verdict nor the coins. -/
theorem validBlock_congr {net : Network} {st₁ st₂ st₁' : ChainState} {bytes : Bytes}
    (hh : st₁.headers = st₂.headers) (hu : SameCoins st₁.utxo st₂.utxo)
    (h : validBlock net st₁ bytes = some st₁') :
    ∃ st₂', validBlock net st₂ bytes = some st₂' ∧ st₁'.headers = st₂'.headers ∧
      SameCoins st₁'.utxo st₂'.utxo := by
  obtain ⟨b, u, h1, h2, h3, h4, h5, h6, rfl⟩ := (block_exact ..).mp h
  obtain ⟨v, h7, h8⟩ := connectBlock_congr hu h6
  rw [hh] at h2 h3 h7
  exact ⟨⟨st₂.headers ++ [b.header], v⟩,
    (block_exact ..).mpr ⟨b, v, h1, h2, h3, h4, h5, h7, rfl⟩, by simp [hh], h8⟩

theorem lookup_filter (u : Utxo) (p : OutPoint → Bool) (op : OutPoint) :
    lookup (u.filter fun kv => p kv.1) op = if p op then lookup u op else none := by
  induction u with
  | nil => simp [lookup]
  | cons kv rest ih =>
    obtain ⟨k, e⟩ := kv
    by_cases hk : k = op
    · subst hk
      by_cases hp : p k <;> simp [lookup, hp, ih]
    · by_cases hp : p k <;> simp [lookup, hp, hk, ih]

/-- A record undoes its block. -/
theorem undo_apply (before after : Utxo) :
    SameCoins ((undoOf before after).apply after) before := by
  intro op
  have hf := lookup_filter before (fun k => decide (lookup after k ≠ lookup before k)) op
  simp only [Undo.apply, undoOf, lookup_append, lookup_removeSpent, hf, List.mem_filter,
    decide_eq_true_eq]
  by_cases he : lookup after op = lookup before op
  · simp [he]
  · by_cases hm : op ∈ after.map (·.1)
    · simp [he, hm]
    · simp [(Spend.lookup_none_iff after op).mpr hm]

/-- The invariant of a node's store: undoing from here down to genesis passes
through the states of the active branch, up to the order of the coins. -/
def Tracks (net : Network) : List Bytes → List Undo → List BlockHeader → Utxo → Prop
  | blocks, [], hs, u => ∃ g st, blocks = [g] ∧ validChain net blocks = some st ∧
      st.headers = hs ∧ SameCoins st.utxo u
  | blocks, d :: ds, hs, u => blocks.length = ds.length + 2 ∧
      (∃ st, validChain net blocks = some st ∧ st.headers = hs ∧ SameCoins st.utxo u) ∧
      Tracks net blocks.dropLast ds hs.dropLast (d.apply u)

theorem Tracks.valid {net : Network} {blocks : List Bytes} {ds : List Undo}
    {hs : List BlockHeader} {u : Utxo} (h : Tracks net blocks ds hs u) :
    blocks.length = ds.length + 1 ∧
      ∃ st, validChain net blocks = some st ∧ st.headers = hs ∧ SameCoins st.utxo u := by
  cases ds with
  | nil => obtain ⟨g, st, rfl, h1, h2, h3⟩ := h; exact ⟨rfl, st, h1, h2, h3⟩
  | cons d ds => exact ⟨h.1, h.2.1⟩

theorem Tracks.congr {net : Network} {ds : List Undo} : ∀ {blocks : List Bytes}
    {hs : List BlockHeader} {u v : Utxo}, SameCoins u v → Tracks net blocks ds hs u →
      Tracks net blocks ds hs v := by
  induction ds with
  | nil =>
    rintro blocks hs u v huv ⟨g, st, h1, h2, h3, h4⟩
    exact ⟨g, st, h1, h2, h3, h4.trans huv⟩
  | cons d ds ih =>
    rintro blocks hs u v huv ⟨h1, ⟨st, h2, h3, h4⟩, h5⟩
    exact ⟨h1, ⟨st, h2, h3, h4.trans huv⟩, ih ((huv.removeSpent _).append _) h5⟩

def Good (net : Network) (s : Store) : Prop :=
  Tracks net s.blocks s.undo s.state.headers s.state.utxo

/-- A block connects to the store exactly when it extends the chain from genesis. -/
theorem connect_iff {net : Network} {s : Store} (h : Good net s) (b : Bytes) :
    (validBlock net s.state b).isSome = (validChain net (s.blocks ++ [b])).isSome := by
  obtain ⟨hl, st, h1, h2, h3⟩ := h.valid
  have hne : s.blocks ≠ [] := by intro he; simp [he] at hl
  rw [Bool.eq_iff_iff, Option.isSome_iff_exists, Option.isSome_iff_exists]
  constructor
  · rintro ⟨st', h4⟩
    obtain ⟨st'', h5, _⟩ := validBlock_congr h2.symm h3.symm h4
    exact ⟨st'', ((chain_steps net).2.2 _ b st'' hne).mpr ⟨st, h1, h5⟩⟩
  · rintro ⟨st', h4⟩
    obtain ⟨p, h5, h6⟩ := ((chain_steps net).2.2 _ b st' hne).mp h4
    rw [h1] at h5; cases h5
    obtain ⟨st'', h7, _⟩ := validBlock_congr h2 h3 h6
    exact ⟨st'', h7⟩

theorem good_step {net : Network} {s : Store} (h : Good net s) (x : Step) :
    Good net (s.step net x) := by
  cases x with
  | connect b =>
    simp only [Store.step]
    split
    · exact h
    · next st' hb =>
      obtain ⟨hl, st, h1, h2, h3⟩ := h.valid
      have hne : s.blocks ≠ [] := by intro he; simp [he] at hl
      obtain ⟨st'', h4, h5, h6⟩ := validBlock_congr h2.symm h3.symm hb
      obtain ⟨_, _, _, _, _, _, _, _, he⟩ := (block_exact ..).mp hb
      refine ⟨by simp [hl], ⟨st'', ((chain_steps net).2.2 _ b st'' hne).mpr ⟨st, h1, h4⟩,
        h5.symm, h6.symm⟩, ?_⟩
      rw [List.dropLast_concat, he, List.dropLast_concat, ← he]
      exact Tracks.congr (undo_apply _ _).symm h
  | disconnect =>
    simp only [Store.step]
    split
    · exact h
    · next d ds hd =>
      have h' := h
      rw [Good, hd] at h'
      exact h'.2.2

theorem reorg : ReorgStmt := by
  intro net g steps s hr
  have hg : Good net s := by
    unfold runStore at hr
    cases h0 : validGenesis net g with
    | none => simp [h0] at hr
    | some st =>
      simp only [h0, Option.map_some, Option.some.injEq] at hr
      subst hr
      have : Good net ⟨[g], st, []⟩ :=
        ⟨g, st, rfl, by rw [(chain_steps net).2.1]; exact h0, rfl, fun _ => rfl⟩
      revert this
      generalize (⟨[g], st, []⟩ : Store) = s₀
      induction steps generalizing s₀ with
      | nil => exact id
      | cons x xs ih => exact fun h => ih _ (good_step h x)
  obtain ⟨hl, hv⟩ := hg.valid
  refine ⟨hv, fun b => ?_, ?_⟩
  · rw [← connect_iff hg b]
    simp only [Store.step]
    cases validBlock net s.state b <;> rfl
  · simp only [Store.step]
    cases hd : s.undo with
    | nil => simp [hl, hd]
    | cons d ds => simp [hl, hd]

end ConsensusRules.ValidBlock

import ConsensusRules.SpendProofs

/-!
The statements locked in `SpendSpec.lean` allow only one set of rules.

`Defs` holds a free variable for every definition that the exact statements
use. `Locked d` is `MeasuresStmt`, `SetOpsStmt`, `MessageStmt`, `ReplayStmt`,
`SpendExactStmt` and `BlockExactStmt` read over those variables. `locked_real`
shows that the locked statements prove it for the real definitions, and
`locked_unique` that whatever satisfies it accepts the same transactions,
blocks and chains, with the same fees and unspent outputs.

A `Utxo` is a list, but its order has no meaning, so sets are compared by their
entries (`Same`). Sets with two entries for one `OutPoint` are left out: no
valid chain reaches one (`BlockConservesStmt`). The result is relative to the
codec and the emission schedule, which their own packages fix, and holds for
every hash, signature verifier and genesis id in `Env`.

Two helpers are compared less strictly, which does not affect the rules:
`unmarked` by its entries only, and the signed message only where the index and
the sums are in range.
-/

namespace ConsensusRules.Spend

open WireCodec

structure Defs where
  rules : Rules
  m : Measures
  o : SetOps
  message : Env → (s : Spend) → SpentOutputs s → Nat → SchemeId → Hash32
  replay : Replay

def realDefs : Defs := ⟨rules, measures, setOps, inputMessage, replay⟩

/-- `InputRules` over `d`. -/
structure InputLocked (d : Defs) (env : Env) (h : Nat) (u : Utxo) (s : Spend)
    (prev : List UtxoEntry) (fee i : Nat) (inp : TxIn) (e : UtxoEntry) (w : InputWitness) :
    Prop where
  unspent : d.o.lookup u inp.prevout = some e
  relative_lock : h ≥ e.createHeight + inp.minAge.1
  maturity : e.isCoinbase = true → h ≥ e.createHeight + 720
  key_commitment : singleSigLockingDigest env.hash w.scheme w.pubkey = e.output.lockingDigest
  signature : ∃ x : SignedSpend, x.genesisId = env.genesisId ∧ x.spend = s ∧
    x.spent.1 = prev.map (·.output) ∧ x.totalInputAtoms.1 = d.m.totalIn prev ∧
    x.feeAtoms.1 = fee ∧ x.inputIndex.1 = i ∧ x.scheme = w.scheme ∧
    env.verify w.scheme w.pubkey (x.message env.hash) w.signature = true

/-- `SpendRules` over `d`. -/
structure SpendLocked (d : Defs) (env : Env) (h : Nat) (u : Utxo) (s : Spend)
    (wits : List InputWitness) (prev : List UtxoEntry) (fee : Nat) : Prop where
  witness_count : wits.length = s.inputs.1.length
  prev_count : prev.length = s.inputs.1.length
  distinct_inputs : (s.inputs.1.map (·.prevout)).Nodup
  max_in : d.m.totalIn prev ≤ MAX_SUPPLY_ATOMS
  max_out : d.m.totalOut s.outputs.1 ≤ MAX_SUPPLY_ATOMS
  conservation : d.m.totalIn prev = d.m.totalOut s.outputs.1 + fee
  absolute_lock : h ≥ s.minSpendHeight.1
  one_burn : d.m.burnCount s.outputs.1 ≤ 1
  inputs : ∀ (i : Nat) inp e w, s.inputs.1[i]? = some inp → prev[i]? = some e →
    wits[i]? = some w → InputLocked d env h u s prev fee i inp e w
  fresh : ∀ kv ∈ d.o.created env h (.spend s),
    d.o.lookup (d.o.removeSpent u (s.inputs.1.map (·.prevout))) kv.1 = none

/-- The exact statements over `d`. -/
structure Locked (d : Defs) : Prop where
  measures : MeasuresFor d.m
  lookup : ∀ u op e, (u.map (·.1)).Nodup → (d.o.lookup u op = some e ↔ (op, e) ∈ u)
  remove : ∀ u ops kv, kv ∈ d.o.removeSpent u ops ↔ kv ∈ u ∧ kv.1 ∉ ops
  remove_nodup : ∀ u ops, (u.map (·.1)).Nodup → ((d.o.removeSpent u ops).map (·.1)).Nodup
  unmarked : ∀ u op e, (op, e) ∈ d.o.unmarked u ↔
    e.isCoinbase = false ∧ ∃ cb, (op, { e with isCoinbase := cb }) ∈ u
  created : ∀ env h b op e, (op, e) ∈ d.o.created env h b ↔
    op.txid = txid env.hash b ∧ (d.m.outputsOf b)[op.vout.1]? = some (.spendable e.output) ∧
      e.createHeight = h ∧ e.isCoinbase = d.m.isCoinbaseTx b
  created_nodup : ∀ env h b, ((d.o.created env h b).map (·.1)).Nodup
  resolve : ∀ u ins prev, d.o.resolve u ins = some prev ↔
    prev.map some = ins.map fun i => d.o.lookup u i.prevout
  message : ∀ env (x : SignedSpend), x.genesisId = env.genesisId →
    x.totalInputAtoms.1 = (x.spent.1.map (·.amount.1.1)).sum →
    x.totalInputAtoms.1 = d.m.totalOut x.spend.outputs.1 + x.feeAtoms.1 →
    d.message env x.spend x.spent x.inputIndex.1 x.scheme = x.message env.hash
  spends_nil : ∀ env h u, d.replay.spends env h u [] = some (u, 0)
  spends_cons : ∀ env h u t b u' fees, d.replay.spends env h u (t :: b) = some (u', fees) ↔
    ∃ s u₁ f₁ f₂, t.base = .spend s ∧ d.rules.spend env h u s t.witness.1 = some (u₁, f₁) ∧
      d.replay.spends env h u₁ b = some (u', f₂) ∧ fees = f₁ + f₂
  chain_nil : ∀ env, d.replay.chain env [] = some []
  chain_snoc : ∀ env blocks b u', d.replay.chain env (blocks ++ [b]) = some u' ↔
    ∃ u, d.replay.chain env blocks = some u ∧
      d.rules.block env (blocks.length + 1) u b = some u'
  spend : ∀ env h u s wits u' fee, d.rules.spend env h u s wits = some (u', fee) ↔
    ∃ prev, SpendLocked d env h u s wits prev fee ∧
      u' = d.o.removeSpent u (s.inputs.1.map (·.prevout)) ++ d.o.created env h (.spend s)
  block : ∀ env h u b u', d.rules.block env h u b = some u' ↔
    ∃ t rest c mid fees, b = t :: rest ∧ t.base = .coinbase c ∧ 1 ≤ h ∧ c.blockHeight.1 = h ∧
      d.replay.spends env h u rest = some (mid, fees) ∧ (d.m.blockSpent rest).Nodup ∧
      d.m.totalOut c.outputs.1 ≤ MonetaryInvariants.subsidyAtHeight h + fees ∧
      (∀ kv ∈ d.o.created env h (.coinbase c), d.o.lookup mid kv.1 = none) ∧
      u' = mid ++ d.o.created env h (.coinbase c)

theorem spendLocked_real {env : Env} {h : Nat} {u : Utxo} {s : Spend} {wits : List InputWitness}
    {prev : List UtxoEntry} {fee : Nat} :
    SpendLocked realDefs env h u s wits prev fee ↔ SpendRules env h u s wits prev fee := by
  constructor
  · rintro ⟨a, b, c, d, e, f, g, i, j, k⟩
    refine ⟨a, b, c, d, e, f, g, i, fun n inp e w h1 h2 h3 => ?_, k⟩
    obtain ⟨p, q, r, s, t⟩ := j n inp e w h1 h2 h3
    exact ⟨p, q, r, s, t⟩
  · rintro ⟨a, b, c, d, e, f, g, i, j, k⟩
    refine ⟨a, b, c, d, e, f, g, i, fun n inp e w h1 h2 h3 => ?_, k⟩
    obtain ⟨p, q, r, s, t⟩ := j n inp e w h1 h2 h3
    exact ⟨p, q, r, s, t⟩

/-- The locked theorems prove `Locked` for the real definitions. -/
theorem locked_real : Locked realDefs where
  measures := measures_exact
  lookup := set_ops.lookup_iff
  remove := set_ops.remove_iff
  remove_nodup := set_ops.remove_nodup
  unmarked := set_ops.unmarked_iff
  created := set_ops.created_iff
  created_nodup := set_ops.created_nodup
  resolve := set_ops.resolve_iff
  message := message_exact
  spends_nil := replay_steps.spends_nil
  spends_cons := replay_steps.spends_cons
  chain_nil := replay_steps.chain_nil
  chain_snoc := replay_steps.chain_snoc
  spend env h u s wits u' fee := by
    simp only [spendLocked_real]
    exact spend_exact env h u s wits u' fee
  block := block_exact

/-! ## Uniqueness -/

/-- The same unspent outputs, each listed once. -/
structure Same (u v : Utxo) : Prop where
  left : (u.map (·.1)).Nodup
  right : (v.map (·.1)).Nodup
  mem : ∀ kv, kv ∈ u ↔ kv ∈ v

theorem Same.refl {u : Utxo} (h : (u.map (·.1)).Nodup) : Same u u := ⟨h, h, fun _ => Iff.rfl⟩

/-- Both reject, or both accept with the same fee and the same set. -/
def SameStep (a b : Option (Utxo × Nat)) : Prop :=
  (a = none ∧ b = none) ∨ ∃ u v fee, a = some (u, fee) ∧ b = some (v, fee) ∧ Same u v

/-- Both reject, or both accept with the same set. -/
def SameSet (a b : Option Utxo) : Prop :=
  (a = none ∧ b = none) ∨ ∃ u v, a = some u ∧ b = some v ∧ Same u v

theorem measures_unique {m : Measures} (h : MeasuresFor m) : m = measures := by
  have r := measures_exact
  have outs : m.outputsOf = measures.outputsOf := by
    funext b; cases b
    · rw [h.outputs_coinbase, r.outputs_coinbase]
    · rw [h.outputs_spend, r.outputs_spend]
  have isCb : m.isCoinbaseTx = measures.isCoinbaseTx := by
    funext b; cases b
    · rw [h.is_coinbase, r.is_coinbase]
    · rw [h.is_spend, r.is_spend]
  have spent : m.txSpent = measures.txSpent := by
    funext b; cases b
    · rw [h.spent_coinbase, r.spent_coinbase]
    · rw [h.spent_spend, r.spent_spend]
  have tout : m.totalOut = measures.totalOut := by
    funext l; induction l with
    | nil => rw [h.out_nil, r.out_nil]
    | cons o l ih => cases o <;> simp only [h.out_spendable, h.out_burn, r.out_spendable, r.out_burn, ih]
  have tburn : m.totalBurn = measures.totalBurn := by
    funext l; induction l with
    | nil => rw [h.burn_nil, r.burn_nil]
    | cons o l ih =>
      cases o <;> simp only [h.burn_spendable, h.burn_burn, r.burn_spendable, r.burn_burn, ih]
  have cnt : m.burnCount = measures.burnCount := by
    funext l; induction l with
    | nil => rw [h.count_nil, r.count_nil]
    | cons o l ih =>
      cases o <;> simp only [h.count_spendable, h.count_burn, r.count_spendable, r.count_burn, ih]
  have tin : m.totalIn = measures.totalIn := by
    funext l; induction l with
    | nil => rw [h.in_nil, r.in_nil]
    | cons e l ih => rw [h.in_cons, r.in_cons, ih]
  have val : m.utxoValue = measures.utxoValue := by
    funext l; induction l with
    | nil => rw [h.value_nil, r.value_nil]
    | cons e l ih => obtain ⟨op, e⟩ := e; rw [h.value_cons, r.value_cons, ih]
  have bspent : m.blockSpent = measures.blockSpent := by
    funext l; induction l with
    | nil => rw [h.block_spent_nil, r.block_spent_nil]
    | cons t l ih => rw [h.block_spent_cons, r.block_spent_cons, ih, spent]
  have bburn : m.blockBurn = measures.blockBurn := by
    funext l; induction l with
    | nil => rw [h.block_burn_nil, r.block_burn_nil]
    | cons t l ih => rw [h.block_burn_cons, r.block_burn_cons, ih, tburn, outs]
  have bbytes : m.blockBurnBytes = measures.blockBurnBytes := by
    funext l; induction l with
    | nil => rw [h.block_bytes_nil, r.block_bytes_nil]
    | cons t l ih => rw [h.block_bytes_cons, r.block_bytes_cons, ih, outs]
  have claim : m.blockClaim = measures.blockClaim := by
    funext l; cases l with
    | nil => rw [h.claim_nil, r.claim_nil]
    | cons t l => rw [h.claim_cons, r.claim_cons, tout, outs]
  have bases : m.basesOf = measures.basesOf := by
    funext l; induction l with
    | nil => rw [h.bases_nil, r.bases_nil]
    | cons b l ih => rw [h.bases_cons, r.bases_cons, ih]
  have coll : m.TxidCollision = measures.TxidCollision := by
    funext env l
    exact propext ((h.collision_iff env l).trans (r.collision_iff env l).symm)
  cases m
  simp only at outs isCb spent tout tburn cnt tin val bspent bburn bbytes claim bases coll
  subst outs isCb spent tout tburn cnt tin val bspent bburn bbytes claim bases coll
  rfl

variable {d d' : Defs}

theorem lookup_same (h : Locked d) (h' : Locked d') {u v : Utxo} (s : Same u v) (op : OutPoint) :
    d.o.lookup u op = d'.o.lookup v op := by
  apply Option.ext
  intro e
  rw [h.lookup u op e s.left, h'.lookup v op e s.right, s.mem]

theorem remove_same (h : Locked d) (h' : Locked d') {u v : Utxo} (s : Same u v)
    (ops : List OutPoint) : Same (d.o.removeSpent u ops) (d'.o.removeSpent v ops) :=
  ⟨h.remove_nodup u ops s.left, h'.remove_nodup v ops s.right,
    fun kv => by rw [h.remove, h'.remove, s.mem]⟩

theorem created_same (h : Locked d) (h' : Locked d') (env : Env) (ht : Nat) (b : BaseTx) :
    Same (d.o.created env ht b) (d'.o.created env ht b) :=
  ⟨h.created_nodup env ht b, h'.created_nodup env ht b, fun ⟨op, e⟩ => by
    rw [h.created, h'.created, measures_unique h.measures, measures_unique h'.measures]⟩

theorem absent (h : Locked d) {u : Utxo} (hu : (u.map (·.1)).Nodup) {op : OutPoint}
    (hl : d.o.lookup u op = none) : lookup u op = none := by
  rw [← hl]
  exact lookup_same locked_real h (Same.refl hu) op

theorem append_same (h : Locked d) (h' : Locked d') {u v a b : Utxo} (s : Same u v)
    (t : Same a b) (fr : ∀ kv ∈ a, d.o.lookup u kv.1 = none) : Same (u ++ a) (v ++ b) :=
  ⟨keys_append_nodup s.left t.left fun kv hk => absent h s.left (fr kv hk),
    keys_append_nodup s.right t.right fun kv hk => absent h' s.right (by
      rw [← lookup_same h h' s]; exact fr kv ((t.mem kv).mpr hk)),
    fun kv => by simp only [List.mem_append, s.mem, t.mem]⟩

theorem spend_same (h : Locked d) (h' : Locked d') {env : Env} {ht : Nat} {u v u' : Utxo}
    {s : Spend} {wits : List InputWitness} {fee : Nat} (hs : Same u v)
    (ha : d.rules.spend env ht u s wits = some (u', fee)) :
    ∃ v', d'.rules.spend env ht v s wits = some (v', fee) ∧ Same u' v' := by
  obtain ⟨prev, r, rfl⟩ := (h.spend ..).mp ha
  have hm : d.m = d'.m := (measures_unique h.measures).trans (measures_unique h'.measures).symm
  have hr := remove_same h h' hs (s.inputs.1.map (·.prevout))
  have hc := created_same h h' env ht (.spend s)
  refine ⟨_, (h'.spend ..).mpr ⟨prev, ?_, rfl⟩, append_same h h' hr hc r.fresh⟩
  refine ⟨r.witness_count, r.prev_count, r.distinct_inputs, hm ▸ r.max_in, hm ▸ r.max_out,
    hm ▸ r.conservation, r.absolute_lock, hm ▸ r.one_burn, fun i inp e w h1 h2 h3 => ?_,
    fun kv hk => ?_⟩
  · have q := r.inputs i inp e w h1 h2 h3
    exact ⟨by rw [← lookup_same h h' hs]; exact q.unspent, q.relative_lock, q.maturity,
      q.key_commitment, hm ▸ q.signature⟩
  · rw [← lookup_same h h' hr]
    exact r.fresh kv ((hc.mem kv).mpr hk)

theorem spends_same (h : Locked d) (h' : Locked d') {env : Env} {ht : Nat} {b : BlockTxs} :
    ∀ {u v u' : Utxo} {fees : Nat}, Same u v → d.replay.spends env ht u b = some (u', fees) →
      ∃ v', d'.replay.spends env ht v b = some (v', fees) ∧ Same u' v' := by
  induction b with
  | nil =>
    intro u v u' fees hs ha
    rw [h.spends_nil] at ha
    cases ha
    exact ⟨v, h'.spends_nil .., hs⟩
  | cons t b ih =>
    intro u v u' fees hs ha
    obtain ⟨s, u₁, f₁, f₂, h1, h2, h3, h4⟩ := (h.spends_cons ..).mp ha
    obtain ⟨v₁, g2, s₁⟩ := spend_same h h' hs h2
    obtain ⟨v', g3, s₂⟩ := ih s₁ h3
    exact ⟨v', (h'.spends_cons ..).mpr ⟨s, v₁, f₁, f₂, h1, g2, g3, h4⟩, s₂⟩

theorem block_same (h : Locked d) (h' : Locked d') {env : Env} {ht : Nat} {u v u' : Utxo}
    {b : BlockTxs} (hs : Same u v) (ha : d.rules.block env ht u b = some u') :
    ∃ v', d'.rules.block env ht v b = some v' ∧ Same u' v' := by
  obtain ⟨t, rest, c, mid, fees, h1, h2, h3, h4, h5, h6, h7, h8, rfl⟩ := (h.block ..).mp ha
  have hm : d.m = d'.m := (measures_unique h.measures).trans (measures_unique h'.measures).symm
  obtain ⟨mid', g5, s₁⟩ := spends_same h h' hs h5
  have hc := created_same h h' env ht (.coinbase c)
  exact ⟨_, (h'.block ..).mpr ⟨t, rest, c, mid', fees, h1, h2, h3, h4, g5, hm ▸ h6, hm ▸ h7,
    fun kv hk => by rw [← lookup_same h h' s₁]; exact h8 kv ((hc.mem kv).mpr hk), rfl⟩,
    append_same h h' s₁ hc h8⟩

theorem chain_same (h : Locked d) (h' : Locked d') {env : Env} (n : Nat) :
    ∀ {blocks : List BlockTxs} {u : Utxo}, blocks.length = n →
      d.replay.chain env blocks = some u →
      ∃ v, d'.replay.chain env blocks = some v ∧ Same u v := by
  induction n with
  | zero =>
    intro blocks u hn ha
    cases List.length_eq_zero_iff.mp hn
    rw [h.chain_nil] at ha
    cases ha
    exact ⟨[], h'.chain_nil env, Same.refl (by simp)⟩
  | succ n ih =>
    intro blocks u hn ha
    have hne : blocks ≠ [] := by rintro rfl; simp at hn
    rw [← List.dropLast_concat_getLast hne] at ha ⊢
    obtain ⟨w, h1, h2⟩ := (h.chain_snoc ..).mp ha
    obtain ⟨v, g1, s₁⟩ := ih (by simp [hn]) h1
    obtain ⟨v', g2, s₂⟩ := block_same h h' s₁ h2
    exact ⟨v', (h'.chain_snoc ..).mpr ⟨v, g1, g2⟩, s₂⟩

theorem sameStep_of {a b : Option (Utxo × Nat)}
    (h1 : ∀ u fee, a = some (u, fee) → ∃ v, b = some (v, fee) ∧ Same u v)
    (h2 : ∀ u fee, b = some (u, fee) → ∃ v, a = some (v, fee) ∧ Same u v) : SameStep a b := by
  cases a with
  | some p => obtain ⟨v, g, s⟩ := h1 p.1 p.2 rfl; exact .inr ⟨_, v, _, rfl, g, s⟩
  | none =>
    cases b with
    | none => exact .inl ⟨rfl, rfl⟩
    | some p => obtain ⟨_, g, _⟩ := h2 p.1 p.2 rfl; cases g

theorem sameSet_of {a b : Option Utxo} (h1 : ∀ u, a = some u → ∃ v, b = some v ∧ Same u v)
    (h2 : ∀ u, b = some u → ∃ v, a = some v ∧ Same u v) : SameSet a b := by
  cases a with
  | some p => obtain ⟨v, g, s⟩ := h1 p rfl; exact .inr ⟨_, v, rfl, g, s⟩
  | none =>
    cases b with
    | none => exact .inl ⟨rfl, rfl⟩
    | some p => obtain ⟨_, g, _⟩ := h2 p rfl; cases g

/-- `d` agrees with the real definitions, from any set without duplicates. -/
structure Agrees (d : Defs) : Prop where
  measures : d.m = measures
  lookup : ∀ u op, (u.map (·.1)).Nodup → d.o.lookup u op = lookup u op
  remove : ∀ u ops, (u.map (·.1)).Nodup → Same (d.o.removeSpent u ops) (removeSpent u ops)
  unmarked : ∀ u kv, kv ∈ d.o.unmarked u ↔ kv ∈ unmarked u
  created : ∀ env h b, Same (d.o.created env h b) (created env h b)
  resolve : ∀ u ins, (u.map (·.1)).Nodup → d.o.resolve u ins = resolve u ins
  message : ∀ env s (ps : SpentOutputs s) i scheme, i < 2 ^ 32 →
    (ps.1.map (·.amount.1.1)).sum < 2 ^ 64 →
    totalOut s.outputs.1 ≤ (ps.1.map (·.amount.1.1)).sum →
    d.message env s ps i scheme = inputMessage env s ps i scheme
  spend : ∀ env h u s wits, (u.map (·.1)).Nodup →
    SameStep (d.rules.spend env h u s wits) (applySpend env h u s wits)
  spends : ∀ env h u b, (u.map (·.1)).Nodup →
    SameStep (d.replay.spends env h u b) (runSpends env h u b)
  block : ∀ env h u b, (u.map (·.1)).Nodup →
    SameSet (d.rules.block env h u b) (connectBlock env h u b)
  chain : ∀ env blocks, SameSet (d.replay.chain env blocks) (connectChain rules env blocks)

theorem locked_unique (h : Locked d) : Agrees d := by
  have r := locked_real
  have hm := measures_unique h.measures
  have hl : ∀ u op, (u.map (·.1)).Nodup → d.o.lookup u op = lookup u op :=
    fun u op hn => lookup_same h r (Same.refl hn) op
  exact {
    measures := hm
    lookup := hl
    remove := fun u ops hn => remove_same h r (Same.refl hn) ops
    unmarked := fun u ⟨op, e⟩ => (h.unmarked u op e).trans (r.unmarked u op e).symm
    created := created_same h r
    resolve := fun u ins hn => by
      apply Option.ext
      intro prev
      rw [h.resolve]
      simp only [hl u _ hn]
      exact (r.resolve u ins prev).symm
    message := fun env s ps i scheme hi hs ho => by
      have h1 : (toU64 (ps.1.map (·.amount.1.1)).sum).1 = _ := toU64_val hs
      have h2 : (toU64 ((ps.1.map (·.amount.1.1)).sum - totalOut s.outputs.1)).1 = _ :=
        toU64_val (by omega)
      have h3 : (toU32 i).1 = i := toU32_val hi
      have hx := h.message env ⟨env.genesisId, s, ps, toU64 (ps.1.map (·.amount.1.1)).sum,
        toU64 ((ps.1.map (·.amount.1.1)).sum - totalOut s.outputs.1), toU32 i, scheme⟩ rfl h1 (by
          rw [hm]
          exact h1.trans (by rw [h2]; show _ = totalOut s.outputs.1 + _; omega))
      simp only [h3] at hx
      exact hx
    spend := fun _ _ _ _ _ hn => sameStep_of (fun _ _ => spend_same h r (Same.refl hn))
      (fun _ _ => spend_same r h (Same.refl hn))
    spends := fun _ _ _ _ hn => sameStep_of (fun _ _ => spends_same h r (Same.refl hn))
      (fun _ _ => spends_same r h (Same.refl hn))
    block := fun _ _ _ _ hn => sameSet_of (fun _ => block_same h r (Same.refl hn))
      (fun _ => block_same r h (Same.refl hn))
    chain := fun _ _ => sameSet_of (fun _ => chain_same h r _ rfl)
      (fun _ => chain_same r h _ rfl) }

end ConsensusRules.Spend

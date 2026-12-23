import ConsensusRules.SpendSpec

/-!
Proofs of the statements locked in `SpendSpec.lean`, and the refutations that
show each of them rules something out (`L-261216-qzii`).
-/

namespace ConsensusRules.Spend

/-! ## Lookup, removal and creation -/

theorem lookup_none_iff (u : Utxo) (op : OutPoint) :
    lookup u op = none ↔ op ∉ u.map (·.1) := by
  induction u with
  | nil => simp [lookup]
  | cons kv rest ih =>
    obtain ⟨k, e⟩ := kv
    by_cases hk : k = op
    · simp [lookup, hk]
    · simp [lookup, hk, ih, Ne.symm hk]

theorem mem_of_lookup {u : Utxo} {op : OutPoint} {e : UtxoEntry} (h : lookup u op = some e) :
    (op, e) ∈ u := by
  induction u with
  | nil => simp [lookup] at h
  | cons kv rest ih =>
    obtain ⟨k, e'⟩ := kv
    by_cases hk : k = op
    · simp [lookup, hk] at h; simp [hk, h]
    · simp [lookup, hk] at h; exact List.mem_cons_of_mem _ (ih h)

theorem lookup_isSome_iff (u : Utxo) (op : OutPoint) :
    (lookup u op).isSome = true ↔ op ∈ u.map (·.1) := by
  have := lookup_none_iff u op
  cases h : lookup u op <;> simp_all

theorem lookup_append (u v : Utxo) (op : OutPoint) :
    lookup (u ++ v) op = (lookup u op).or (lookup v op) := by
  induction u with
  | nil => simp [lookup]
  | cons kv rest ih =>
    obtain ⟨k, e⟩ := kv
    by_cases hk : k = op <;> simp [lookup, hk, ih]

theorem mem_removeSpent {u : Utxo} {ops : List OutPoint} {kv : OutPoint × UtxoEntry} :
    kv ∈ removeSpent u ops ↔ kv ∈ u ∧ kv.1 ∉ ops := by
  simp [removeSpent]

theorem keys_removeSpent_nodup {u : Utxo} (ops : List OutPoint) (h : (u.map (·.1)).Nodup) :
    ((removeSpent u ops).map (·.1)).Nodup :=
  h.sublist (List.Sublist.map _ List.filter_sublist)

theorem lookup_removeSpent (u : Utxo) (ops : List OutPoint) (op : OutPoint) :
    lookup (removeSpent u ops) op = if op ∈ ops then none else lookup u op := by
  induction u with
  | nil => simp [removeSpent, lookup]
  | cons kv rest ih =>
    obtain ⟨k, e⟩ := kv
    simp only [removeSpent] at ih ⊢
    by_cases hk : k ∈ ops
    · have hf : (!ops.contains k) = false := by simp [hk]
      simp only [List.filter_cons, hf, Bool.false_eq_true, ite_false, ih, lookup]
      by_cases ho : op ∈ ops
      · simp [ho]
      · have : k ≠ op := fun h => ho (h ▸ hk)
        simp [ho, this]
    · have : (!ops.contains k) = true := by simp [hk]
      simp only [List.filter_cons, this, ite_true, lookup, ih]
      by_cases ho : k = op
      · subst ho; simp [hk]
      · simp [ho]

theorem utxoValue_append (u v : Utxo) : utxoValue (u ++ v) = utxoValue u + utxoValue v := by
  simp [utxoValue]

theorem removeSpent_nil (u : Utxo) : removeSpent u [] = u := by simp [removeSpent]

theorem removeSpent_cons (u : Utxo) (op : OutPoint) (ops : List OutPoint) :
    removeSpent u (op :: ops) = removeSpent (removeSpent u [op]) ops := by
  simp only [removeSpent, List.filter_filter]
  congr 1
  funext kv
  simp [Bool.and_comm]

theorem removeSpent_eq_self {u : Utxo} {op : OutPoint} (h : op ∉ u.map (·.1)) :
    removeSpent u [op] = u := by
  simp only [removeSpent, List.filter_eq_self]
  intro kv hkv
  have : kv.1 ≠ op := fun he => h (he ▸ List.mem_map_of_mem hkv)
  simp [this]

theorem value_remove_one {u : Utxo} {op : OutPoint} {e : UtxoEntry} (hn : (u.map (·.1)).Nodup)
    (h : lookup u op = some e) : utxoValue (removeSpent u [op]) + e.amount = utxoValue u := by
  induction u with
  | nil => simp [lookup] at h
  | cons kv rest ih =>
    obtain ⟨k, e'⟩ := kv
    simp only [List.map_cons, List.nodup_cons] at hn
    by_cases hk : k = op
    · subst hk
      simp only [lookup, ite_true, Option.some.injEq] at h
      subst h
      have h1 : removeSpent ((k, e') :: rest) [k] = removeSpent rest [k] := by simp [removeSpent]
      rw [h1, removeSpent_eq_self hn.1]
      simp [utxoValue, Nat.add_comm]
    · simp only [lookup, hk, ite_false] at h
      have h1 : removeSpent ((k, e') :: rest) [op] = (k, e') :: removeSpent rest [op] := by
        simp [removeSpent, hk]
      have := ih hn.2 h
      rw [h1]
      simp only [utxoValue, List.map_cons, List.sum_cons] at this ⊢
      omega

theorem resolve_length {u : Utxo} {ins : List TxIn} {prev : List UtxoEntry}
    (h : resolve u ins = some prev) : prev.length = ins.length := by
  induction ins generalizing prev with
  | nil => simp [resolve] at h; simp [← h]
  | cons i rest ih =>
    simp only [resolve] at h
    split at h
    · next e es _ h2 => simp only [Option.some.injEq] at h; subst h; simp [ih h2]
    · simp at h

theorem resolve_iff {u : Utxo} {ins : List TxIn} {prev : List UtxoEntry} :
    resolve u ins = some prev ↔ prev.length = ins.length ∧
      ∀ (i : Nat) (inp : TxIn) (e : UtxoEntry), ins[i]? = some inp → prev[i]? = some e →
        lookup u inp.prevout = some e := by
  induction ins generalizing prev with
  | nil => cases prev <;> simp [resolve]
  | cons a rest ih =>
    constructor
    · intro h
      refine ⟨resolve_length h, ?_⟩
      simp only [resolve] at h
      split at h
      · next e es h1 h2 =>
        simp only [Option.some.injEq] at h; subst h
        intro i inp e' hi hp
        cases i with
        | zero => simp at hi hp; subst hi hp; exact h1
        | succ i => exact (ih.mp h2).2 i inp e' (by simpa using hi) (by simpa using hp)
      · simp at h
    · intro ⟨hl, h⟩
      cases prev with
      | nil => simp at hl
      | cons e es =>
        have h1 := h 0 a e (by simp) (by simp)
        have h2 : resolve u rest = some es := ih.mpr ⟨by simpa using hl, fun i inp e' hi hp =>
          h (i + 1) inp e' (by simpa using hi) (by simpa using hp)⟩
        simp [resolve, h1, h2]

theorem resolve_congr {u v : Utxo} {ins : List TxIn}
    (h : ∀ i ∈ ins, lookup u i.prevout = lookup v i.prevout) : resolve u ins = resolve v ins := by
  induction ins with
  | nil => rfl
  | cons i rest ih =>
    simp only [resolve]
    rw [h i (by simp), ih fun j hj => h j (List.mem_cons_of_mem _ hj)]

theorem value_removeSpent {u : Utxo} {ins : List TxIn} {prev : List UtxoEntry}
    (hu : (u.map (·.1)).Nodup) (hd : (ins.map (·.prevout)).Nodup)
    (h : resolve u ins = some prev) :
    utxoValue (removeSpent u (ins.map (·.prevout))) + totalIn prev = utxoValue u := by
  induction ins generalizing u prev with
  | nil => simp [resolve] at h; subst h; simp [removeSpent_nil, totalIn]
  | cons i rest ih =>
    simp only [resolve] at h
    split at h
    · next e es h1 h2 =>
      simp only [Option.some.injEq] at h; subst h
      simp only [List.map_cons, List.nodup_cons] at hd
      have h3 : resolve (removeSpent u [i.prevout]) rest = some es := by
        rw [← h2]
        apply resolve_congr
        intro j hj
        rw [lookup_removeSpent]
        have : j.prevout ≠ i.prevout := fun he =>
          hd.1 (he ▸ List.mem_map_of_mem (f := TxIn.prevout) hj)
        simp [this]
      have h4 := ih (keys_removeSpent_nodup _ hu) hd.2 h3
      have h5 := value_remove_one hu h1
      rw [List.map_cons, removeSpent_cons]
      simp only [totalIn, List.map_cons, List.sum_cons] at h4 ⊢
      omega
    · simp at h

theorem mem_createdFrom {id : Bytes} {h : Nat} {cb : Bool} {n : Nat} {outs : List TxOut}
    {kv : OutPoint × UtxoEntry} (hk : kv ∈ createdFrom id h cb n outs) :
    ∃ j a d, kv = (⟨id, n + j⟩, ⟨a, d, h, cb⟩) ∧ outs[j]? = some (.spendable a d) := by
  induction outs generalizing n with
  | nil => simp [createdFrom] at hk
  | cons o rest ih =>
    cases o with
    | spendable a d =>
      simp only [createdFrom, List.mem_cons] at hk
      rcases hk with hk | hk
      · exact ⟨0, a, d, hk, by simp⟩
      · obtain ⟨j, a', d', h1, h2⟩ := ih hk
        exact ⟨j + 1, a', d', by rw [h1]; simp [Nat.add_assoc, Nat.add_comm 1], by simpa using h2⟩
    | burnData b p =>
      obtain ⟨j, a', d', h1, h2⟩ := ih hk
      exact ⟨j + 1, a', d', by rw [h1]; simp [Nat.add_assoc, Nat.add_comm 1], by simpa using h2⟩

theorem createdFrom_nodup (id : Bytes) (h : Nat) (cb : Bool) (n : Nat) (outs : List TxOut) :
    ((createdFrom id h cb n outs).map (·.1)).Nodup := by
  induction outs generalizing n with
  | nil => simp [createdFrom]
  | cons o rest ih =>
    cases o with
    | spendable a d =>
      simp only [createdFrom, List.map_cons, List.nodup_cons]
      refine ⟨?_, ih _⟩
      intro hm
      obtain ⟨kv, h1, h2⟩ := List.mem_map.mp hm
      obtain ⟨j, a', d', h3, _⟩ := mem_createdFrom h1
      rw [h3] at h2
      simp at h2
      omega
    | burnData b p => exact ih _

theorem createdFrom_value (id : Bytes) (h : Nat) (cb : Bool) (n : Nat) (outs : List TxOut) :
    utxoValue (createdFrom id h cb n outs) + totalBurn outs = totalOut outs := by
  induction outs generalizing n with
  | nil => simp [createdFrom, utxoValue, totalBurn, totalOut]
  | cons o rest ih =>
    cases o with
    | spendable a d =>
      have := ih (n + 1)
      simp only [utxoValue, totalBurn, totalOut, createdFrom, List.map_cons, List.sum_cons,
        burnAtoms, outAtoms] at this ⊢
      omega
    | burnData b p =>
      have := ih (n + 1)
      simp only [utxoValue, totalBurn, totalOut, createdFrom, List.map_cons, List.sum_cons,
        burnAtoms, outAtoms] at this ⊢
      omega

theorem allFresh_iff (u new : Utxo) :
    allFresh u new = true ↔ ∀ kv ∈ new, lookup u kv.1 = none := by
  simp [allFresh]

theorem keys_append_nodup {u new : Utxo} (hu : (u.map (·.1)).Nodup) (hn : (new.map (·.1)).Nodup)
    (hf : ∀ kv ∈ new, lookup u kv.1 = none) : ((u ++ new).map (·.1)).Nodup := by
  rw [List.map_append, List.nodup_append]
  refine ⟨hu, hn, ?_⟩
  intro a ha b hb hab
  obtain ⟨kv, h1, h2⟩ := List.mem_map.mp hb
  exact (lookup_none_iff u kv.1).mp (hf kv h1) (by rw [h2, ← hab]; exact ha)

/-! ## Exactness -/

theorem ageOk_iff (h : Nat) (i : TxIn) (e : UtxoEntry) :
    ageOk h i e = true ↔ e.createHeight + i.minInputAge ≤ h ∧
      (e.isCoinbase = true → e.createHeight + COINBASE_MATURITY ≤ h) := by
  cases he : e.isCoinbase <;> simp [ageOk, he]

theorem zip_all_iff {α β} (l : List α) (m : List β) (p : α → β → Bool) :
    ((l.zip m).all fun (a, b) => p a b) = true ↔
      ∀ (i : Nat) (a : α) (b : β), l[i]? = some a → m[i]? = some b → p a b = true := by
  rw [List.all_eq_true]
  constructor
  · intro h i a b ha hb
    exact h (a, b) (List.mem_of_getElem? (i := i) (by simp [List.getElem?_zip_eq_some, ha, hb]))
  · intro h x hx
    obtain ⟨i, hi⟩ := List.getElem?_of_mem hx
    rw [List.getElem?_zip_eq_some] at hi
    exact h i x.1 x.2 hi.1 hi.2

theorem zipIdx_all_iff {α β} (l : List α) (m : List β) (p : α → β → Nat → Bool) :
    ((l.zip m).zipIdx.all fun ((a, b), i) => p a b i) = true ↔
      ∀ (i : Nat) (a : α) (b : β), l[i]? = some a → m[i]? = some b → p a b i = true := by
  rw [List.all_eq_true]
  constructor
  · intro h i a b ha hb
    exact h ((a, b), i) (List.mem_zipIdx_iff_getElem?.mpr
      (by simp [List.getElem?_zip_eq_some, ha, hb]))
  · intro h x hx
    have hi := List.mem_zipIdx_iff_getElem?.mp hx
    rw [List.getElem?_zip_eq_some] at hi
    exact h x.2 x.1.1 x.1.2 hi.1 hi.2

theorem spendRules_iff (env : Env) (h : Nat) (u : Utxo) (s : SpendBase)
    (wits : List InputWitness) (prev : List UtxoEntry) (fee : Nat) :
    SpendRules env h u s wits prev fee ↔
      resolve u s.inputs = some prev ∧ spendOk env h s wits prev = true ∧
        allFresh (removeSpent u (prevouts s)) (created env h (.spend s)) = true ∧
        fee = totalIn prev - totalOut s.outputs := by
  have hz := zipIdx_all_iff prev wits (fun e w i => authorized env s prev i e w)
  simp only [spendOk, Bool.and_eq_true, hz]
  simp only [spendShape, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true',
    List.isEmpty_eq_false_iff, zip_all_iff, allFresh_iff, resolve_iff, ageOk_iff,
    authorized]
  simp only [List.all_eq_true, prevouts, lockingDigest]
  constructor
  · intro r
    have hw : ∀ (i : Nat) (inp : TxIn), s.inputs[i]? = some inp → ∃ w, wits[i]? = some w := by
      intro i inp hi
      have := (List.getElem?_eq_some_iff.mp hi).1
      exact ⟨wits[i]'(by rw [r.witness_count]; exact this), by simp⟩
    have hs : ∀ (i : Nat) (e : UtxoEntry), prev[i]? = some e →
        ∃ inp, s.inputs[i]? = some inp := by
      intro i e hi
      have := (List.getElem?_eq_some_iff.mp hi).1
      exact ⟨s.inputs[i]'(by rw [← r.prev_count]; exact this), by simp⟩
    refine ⟨⟨r.prev_count, ?_⟩, ?_, r.fresh, by have := r.conservation; omega⟩
    · intro i inp e hi he
      obtain ⟨w, hw⟩ := hw i inp hi
      exact (r.inputs i inp e w hi he hw).unspent
    · refine ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨r.inputs_nonempty, r.outputs_nonempty⟩, r.witness_count⟩, r.amounts⟩,
        r.distinct_inputs⟩, r.max_in⟩, r.max_out⟩, by have := r.conservation; omega⟩,
        r.absolute_lock⟩, ?_⟩, ?_⟩
      · intro i inp e hi he
        obtain ⟨w, hw⟩ := hw i inp hi
        have := r.inputs i inp e w hi he hw
        exact ⟨this.relative_lock, this.maturity⟩
      · intro i e w he hw
        obtain ⟨inp, hi⟩ := hs i e he
        have := r.inputs i inp e w hi he hw
        exact ⟨this.key_commitment, this.signature⟩
  · rintro ⟨⟨hl, hr⟩, ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩, h11⟩, hf, hfee⟩
    exact {
      inputs_nonempty := h1, outputs_nonempty := h2, witness_count := h3, prev_count := hl
      amounts := h4, distinct_inputs := h5, max_in := h6, max_out := h7
      conservation := by omega
      absolute_lock := h9
      inputs := fun i inp e w hi he hw => {
        unspent := hr i inp e hi he
        relative_lock := (h10 i inp e hi he).1
        maturity := (h10 i inp e hi he).2
        key_commitment := (h11 i e w he hw).1
        signature := (h11 i e w he hw).2 }
      fresh := hf }

theorem spend_exact : SpendExactStmt := by
  intro env h u s wits u' fee
  simp only [rules, applySpend, spendRules_iff]
  cases hr : resolve u s.inputs with
  | none => simp
  | some prev =>
    simp only [Option.some.injEq]
    constructor
    · intro hh
      split at hh
      · next hc =>
        rw [Bool.and_eq_true] at hc
        simp only [Option.some.injEq, Prod.mk.injEq] at hh
        exact ⟨prev, ⟨rfl, hc.1, hc.2, hh.2.symm⟩, hh.1.symm⟩
      · simp at hh
    · rintro ⟨p, ⟨rfl, h1, h2, h3⟩, h4⟩
      simp [h1, h2, h3, h4]

theorem block_exact : BlockExactStmt := by
  intro env h u b u'
  simp only [rules]
  constructor
  · intro hh
    unfold connectBlock at hh
    split at hh
    · next c wits rest =>
      split at hh
      · simp at hh
      · next mid fees hrun =>
        simp only at hh
        split at hh
        · next hc =>
          simp only [Bool.and_eq_true, decide_eq_true_eq, coinbaseShape, List.isEmpty_iff,
            allFresh_iff, List.all_eq_true] at hc
          obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3, h4⟩, h5⟩, h6⟩, h7⟩ := hc
          subst h3
          exact ⟨c, rest, mid, fees, rfl, h1, h2, h4, hrun, h5, h6, h7, by simpa using hh.symm⟩
        · simp at hh
    · simp at hh
  · rintro ⟨c, rest, mid, fees, rfl, h1, h2, h4, hrun, h5, h6, h7, rfl⟩
    have h4' : (c.outputs.all fun o => isSpendable o && outAmountOk o) = true := by
      simpa [List.all_eq_true] using h4
    simp [connectBlock, hrun, h1, h2, coinbaseShape, h4', h5, h6, (allFresh_iff _ _).mpr h7]

/-! ## Conservation -/

theorem spend_accept {env : Env} {h : Nat} {u u' : Utxo} {s : SpendBase}
    {wits : List InputWitness} {fee : Nat} (ha : applySpend env h u s wits = some (u', fee)) :
    ∃ prev, resolve u s.inputs = some prev ∧ SpendRules env h u s wits prev fee ∧
      u' = removeSpent u (prevouts s) ++ created env h (.spend s) := by
  obtain ⟨prev, h1, h2⟩ := (spend_exact env h u s wits u' fee).mp ha
  exact ⟨prev, ((spendRules_iff ..).mp h1).1, h1, h2⟩

theorem spend_step {env : Env} {h : Nat} {u u' : Utxo} {s : SpendBase}
    {wits : List InputWitness} {fee : Nat} (hu : (u.map (·.1)).Nodup)
    (ha : applySpend env h u s wits = some (u', fee)) :
    (u'.map (·.1)).Nodup ∧ utxoValue u' + totalBurn s.outputs + fee = utxoValue u := by
  obtain ⟨prev, hr, r, rfl⟩ := spend_accept ha
  refine ⟨keys_append_nodup (keys_removeSpent_nodup _ hu) (createdFrom_nodup ..) r.fresh, ?_⟩
  have h1 := value_removeSpent hu r.distinct_inputs hr
  have h2 := createdFrom_value (env.txid (.spend s)) h false 0 s.outputs
  have h3 := r.conservation
  rw [utxoValue_append]
  simp only [prevouts, created, BaseTx.outputs, BaseTx.isCoinbase] at *
  omega

theorem spend_conserves : SpendConservesStmt :=
  fun _ _ _ _ _ _ _ hu ha => (spend_step hu ha).2

/-- Cases of a successful `runSpends` on a non-empty list. -/
theorem runSpends_cons {env : Env} {h : Nat} {u u₂ : Utxo} {t : Tx} {rest : List Tx} {f : Nat}
    (hr : runSpends env h u (t :: rest) = some (u₂, f)) :
    ∃ s wits u₁ fee fees, t = ⟨.spend s, wits⟩ ∧ applySpend env h u s wits = some (u₁, fee) ∧
      runSpends env h u₁ rest = some (u₂, fees) ∧ f = fee + fees := by
  obtain ⟨b, wits⟩ := t
  cases b with
  | coinbase c => simp [runSpends] at hr
  | spend s =>
    simp only [runSpends] at hr
    split at hr
    · simp at hr
    · next u₁ fee h1 =>
      split at hr
      · simp at hr
      · next u₃ fees h2 =>
        simp only [Option.some.injEq, Prod.mk.injEq] at hr
        exact ⟨s, wits, u₁, fee, fees, rfl, h1, by rw [h2, hr.1], hr.2.symm⟩

theorem runSpends_step {env : Env} {h : Nat} {txs : List Tx} {u u' : Utxo} {f : Nat}
    (hu : (u.map (·.1)).Nodup) (hr : runSpends env h u txs = some (u', f)) :
    (u'.map (·.1)).Nodup ∧ utxoValue u' + blockBurn txs + f = utxoValue u := by
  induction txs generalizing u f with
  | nil => simp [runSpends] at hr; simp [← hr.1, ← hr.2, blockBurn, hu]
  | cons t rest ih =>
    obtain ⟨s, wits, u₁, fee, fees, rfl, h1, h2, rfl⟩ := runSpends_cons hr
    have h3 := spend_step hu h1
    have h4 := ih h3.1 h2
    refine ⟨h4.1, ?_⟩
    simp only [blockBurn, List.map_cons, List.sum_cons, BaseTx.outputs] at h4 ⊢
    omega

theorem block_conserves : BlockConservesStmt := by
  intro env h u b u' hu hb
  obtain ⟨c, rest, mid, fees, rfl, _, _, _, hrun, _, hclaim, hf, rfl⟩ :=
    (block_exact env h u b u').mp hb
  have h1 := runSpends_step hu hrun
  have h2 := createdFrom_value (env.txid (.coinbase c)) h true 0 c.outputs
  refine ⟨keys_append_nodup h1.1 (createdFrom_nodup ..) hf, ?_⟩
  rw [utxoValue_append]
  simp only [blockBurn, List.map_cons, List.sum_cons, BaseTx.outputs, created,
    BaseTx.isCoinbase] at h1 ⊢
  omega

/-! ## Induction along a chain -/

theorem connectFrom_append {r : Rules} {env : Env} {h : Nat} {u u' : Utxo} {xs : List Block}
    {b : Block} : connectFrom r env h u (xs ++ [b]) = some u' ↔
      ∃ u₁, connectFrom r env h u xs = some u₁ ∧ r.block env (h + xs.length) u₁ b = some u' := by
  induction xs generalizing h u with
  | nil =>
    simp only [List.nil_append, connectFrom, List.length_nil, Nat.add_zero, Option.some.injEq,
      exists_eq_left']
    cases r.block env h u b <;> simp
  | cons x xs ih =>
    simp only [List.cons_append, connectFrom, List.length_cons]
    cases r.block env h u x with
    | none => simp
    | some v => simp only [ih]; rw [show h + 1 + xs.length = h + (xs.length + 1) by omega]

/-- Prove a property of every valid chain by adding one block at a time. -/
theorem chain_induction {env : Env} {P : List Block → Utxo → Prop} (h0 : P [] [])
    (step : ∀ bs u b u', connectChain rules env bs = some u → P bs u →
      connectBlock env (bs.length + 1) u b = some u' → P (bs ++ [b]) u') :
    ∀ bs u, connectChain rules env bs = some u → P bs u := by
  intro bs
  induction hn : bs.length generalizing bs with
  | zero =>
    intro u h
    have : bs = [] := List.length_eq_zero_iff.mp hn
    subst this
    simp [connectChain, connectFrom] at h
    subst h; exact h0
  | succ n ih =>
    intro u h
    have hne : bs ≠ [] := by intro h; simp [h] at hn
    rw [← List.dropLast_concat_getLast hne] at h ⊢
    obtain ⟨u₁, h1, h2⟩ := connectFrom_append.mp h
    refine step _ u₁ _ u h1 (ih _ (by simp [hn]) u₁ h1) ?_
    rw [Nat.add_comm]; exact h2

theorem chain_supply : ChainSupplyStmt := by
  intro env bs u h
  refine (chain_induction (P := fun bs u => (u.map (·.1)).Nodup ∧
    utxoValue u + (bs.map blockBurn).sum ≤ issued env bs.length) ?_ ?_ bs u h).2
  · simp [utxoValue, issued]
  · intro bs u b u' _ ⟨hn, hv⟩ hb
    have := block_conserves env _ u b u' hn hb
    refine ⟨this.1, ?_⟩
    simp only [List.map_append, List.sum_append, List.length_append, List.map_cons, List.map_nil,
      List.sum_cons, List.sum_nil, List.length_cons, List.length_nil, issued, Nat.zero_add]
    omega

/-! ## Where entries come from

`hist` is every transaction applied so far, with the height it was applied at.
-/

abbrev Hist := List (Nat × Tx)

/-- Invariant of the set after applying `hist`. -/
structure Inv (env : Env) (hist : Hist) (u : Utxo) : Prop where
  origin : ∀ kv ∈ u, ∃ p ∈ hist, kv.1.txid = env.txid p.2.base ∧
    p.2.base.outputs[kv.1.vout]? = some (.spendable kv.2.amount kv.2.lockingDigest) ∧
    kv.2.createHeight = p.1 ∧ kv.2.isCoinbase = p.2.base.isCoinbase

/-- The stronger invariant without a `txid` collision in `hist`. -/
structure Uniq (env : Env) (hist : Hist) (u : Utxo) : Prop where
  distinct : (hist.map (·.2.base)).Nodup
  spent_nodup : (hist.flatMap fun p => txSpent p.2).Nodup
  spent_gone : ∀ op ∈ hist.flatMap fun p => txSpent p.2, lookup u op = none
  spent_known : ∀ op ∈ hist.flatMap fun p => txSpent p.2, ∃ p ∈ hist, op.txid = env.txid p.2.base
  nonempty : ∀ p ∈ hist, ∀ s, p.2.base = .spend s → s.inputs ≠ []

theorem Inv.mono {env : Env} {hist : Hist} {u v : Utxo} (h : Inv env hist u) (hs : ∀ kv ∈ v, kv ∈ u) :
    Inv env hist v := ⟨fun kv hk => h.origin kv (hs kv hk)⟩

theorem Inv.add {env : Env} {hist : Hist} {u : Utxo} (h : Inv env hist u) (ht : Nat) (t : Tx) :
    Inv env (hist ++ [(ht, t)]) (u ++ created env ht t.base) := by
  constructor
  intro kv hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨p, hp, hh⟩ := h.origin kv hk
    exact ⟨p, List.mem_append_left _ hp, hh⟩
  · obtain ⟨j, a, d, rfl, h2⟩ := mem_createdFrom hk
    exact ⟨(ht, t), by simp, rfl, by simpa using h2, rfl, rfl⟩

theorem Inv.known {env : Env} {hist : Hist} {u : Utxo} (h : Inv env hist u) {op : OutPoint}
    (hl : lookup u op ≠ none) : ∃ p ∈ hist, op.txid = env.txid p.2.base := by
  cases he : lookup u op with
  | none => exact absurd he hl
  | some e =>
    obtain ⟨p, hp, h1, _⟩ := h.origin _ (mem_of_lookup he)
    exact ⟨p, hp, h1⟩

/-- A transaction not in `hist` creates only fresh `OutPoint`s, or collides. -/
theorem fresh_or_collision {env : Env} {hist : Hist} {u : Utxo} (h : Inv env hist u)
    {b : BaseTx} (hb : b ∉ hist.map (·.2.base)) :
    (∀ n, lookup u ⟨env.txid b, n⟩ = none) ∨
      TxidCollision env (hist.map (·.2.base) ++ [b]) := by
  by_cases hc : TxidCollision env (hist.map (·.2.base) ++ [b])
  · exact .inr hc
  · refine .inl fun n => Classical.byContradiction fun hl => hc ?_
    obtain ⟨p, hp, h1⟩ := h.known hl
    have hm : p.2.base ∈ hist.map (·.2.base) := List.mem_map_of_mem (f := fun p => p.2.base) hp
    exact ⟨b, by simp, p.2.base, List.mem_append_left _ hm, fun he => hb (he ▸ hm), h1⟩

theorem TxidCollision.mono {env : Env} {l m : List BaseTx} (h : TxidCollision env l)
    (hs : ∀ a ∈ l, a ∈ m) : TxidCollision env m := by
  obtain ⟨a, ha, b, hb, h1, h2⟩ := h
  exact ⟨a, hs a ha, b, hs b hb, h1, h2⟩

/-- A spend whose inputs are unspent was not applied before. -/
theorem Uniq.spend_new {env : Env} {hist : Hist} {u : Utxo} (h : Uniq env hist u) {s : SpendBase}
    (hne : s.inputs ≠ []) (hl : ∀ i ∈ s.inputs, lookup u i.prevout ≠ none) :
    .spend s ∉ hist.map (·.2.base) := by
  intro hm
  obtain ⟨p, hp, hb⟩ := List.mem_map.mp hm
  obtain ⟨i, hi⟩ := List.exists_mem_of_ne_nil _ hne
  refine hl i hi (h.spent_gone _ (List.mem_flatMap.mpr ⟨p, hp, ?_⟩))
  simp only [txSpent, hb, prevouts]
  exact List.mem_map_of_mem hi

/-- One applied transaction preserves the invariants, or collides. -/
theorem Uniq.add {env : Env} {hist : Hist} {u : Utxo} (hi : Inv env hist u) (h : Uniq env hist u)
    (ht : Nat) (t : Tx) (hnew : t.base ∉ hist.map (·.2.base))
    (hun : ∀ op ∈ txSpent t, lookup u op ≠ none) (hnd : (txSpent t).Nodup)
    (hne : ∀ s, t.base = .spend s → s.inputs ≠ []) :
    Uniq env (hist ++ [(ht, t)]) (removeSpent u (txSpent t) ++ created env ht t.base) ∨
      TxidCollision env ((hist ++ [(ht, t)]).map (·.2.base)) := by
  by_cases hc : TxidCollision env ((hist ++ [(ht, t)]).map (·.2.base))
  · exact .inr hc
  refine .inl ?_
  have hknown : ∀ op ∈ (hist ++ [(ht, t)]).flatMap (fun p => txSpent p.2),
      ∃ p ∈ hist, op.txid = env.txid p.2.base := by
    intro op hop
    simp only [List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil,
      List.mem_append] at hop
    rcases hop with hop | hop
    · exact h.spent_known op hop
    · exact hi.known (hun op hop)
  constructor
  · rw [List.map_append, List.nodup_append]
    refine ⟨h.distinct, by simp, ?_⟩
    intro a ha b hb hab
    simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb
    exact hnew (hb ▸ hab ▸ ha)
  · simp only [List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    rw [List.nodup_append]
    exact ⟨h.spent_nodup, hnd, fun a ha b hb hab => hun b hb (hab ▸ h.spent_gone a ha)⟩
  · intro op hop
    obtain ⟨p, hp, hid⟩ := hknown op hop
    rw [lookup_append, lookup_removeSpent]
    have h1 : (if op ∈ txSpent t then none else lookup u op) = none := by
      split
      · rfl
      · next hno =>
        simp only [List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil,
          List.mem_append] at hop
        exact h.spent_gone op (hop.resolve_right hno)
    rw [h1, Option.none_or, lookup_none_iff]
    intro hm
    obtain ⟨kv, hk, hkv⟩ := List.mem_map.mp hm
    obtain ⟨j, a, d, rfl, _⟩ := mem_createdFrom hk
    have hm' : p.2.base ∈ hist.map (·.2.base) := List.mem_map_of_mem (f := fun p => p.2.base) hp
    refine hc ⟨t.base, by simp, p.2.base, ?_, fun he => hnew (he ▸ hm'), ?_⟩
    · rw [List.map_append]; exact List.mem_append_left _ hm'
    · rw [← hid, ← hkv]
  · intro op hop
    obtain ⟨p, hp, hid⟩ := hknown op hop
    exact ⟨p, List.mem_append_left _ hp, hid⟩
  · intro p hp s hs
    rcases List.mem_append.mp hp with hp | hp
    · exact h.nonempty p hp s hs
    · simp only [List.mem_singleton] at hp; subst hp; exact hne s hs

/-- The transactions of a chain, with heights starting at `h`. -/
def histFrom : Nat → List Block → Hist
  | _, [] => []
  | h, b :: rest => b.map (fun t => (h, t)) ++ histFrom (h + 1) rest

theorem histFrom_append (h : Nat) (xs : List Block) (b : Block) :
    histFrom h (xs ++ [b]) = histFrom h xs ++ b.map fun t => (h + xs.length, t) := by
  induction xs generalizing h with
  | nil => simp [histFrom]
  | cons x xs ih =>
    simp only [List.cons_append, histFrom, ih, List.length_cons, List.append_assoc]
    rw [show h + 1 + xs.length = h + (xs.length + 1) by omega]

theorem histFrom_bases (h : Nat) (xs : List Block) :
    (histFrom h xs).map (·.2.base) = basesOf xs := by
  induction xs generalizing h with
  | nil => rfl
  | cons x xs ih =>
    simp only [histFrom, List.map_append, ih, List.map_map, basesOf, List.flatten_cons]
    rfl

theorem histFrom_spent (h : Nat) (xs : List Block) :
    ((histFrom h xs).flatMap fun p => txSpent p.2) = xs.flatMap blockSpent := by
  induction xs generalizing h with
  | nil => rfl
  | cons x xs ih =>
    simp only [histFrom, List.flatMap_append, ih, List.flatMap_cons, List.flatMap_map]
    rfl

theorem mem_histFrom {h : Nat} {xs : List Block} {p : Nat × Tx} (hp : p ∈ histFrom h xs) :
    ∃ m b, xs[m]? = some b ∧ p.2 ∈ b ∧ p.1 = h + m := by
  induction xs generalizing h with
  | nil => simp [histFrom] at hp
  | cons x xs ih =>
    rcases List.mem_append.mp hp with hp | hp
    · obtain ⟨t, h1, h2⟩ := List.mem_map.mp hp
      exact ⟨0, x, by simp, by rw [← h2]; exact h1, by rw [← h2]; simp⟩
    · obtain ⟨m, b, h1, h2, h3⟩ := ih hp
      exact ⟨m + 1, b, by simpa using h1, h2, by omega⟩

theorem spend_unspent {env : Env} {h : Nat} {u u' : Utxo} {s : SpendBase}
    {wits : List InputWitness} {fee : Nat} (ha : applySpend env h u s wits = some (u', fee)) :
    ∀ i ∈ s.inputs, lookup u i.prevout ≠ none := by
  obtain ⟨prev, hr, r, _⟩ := spend_accept ha
  intro i hi
  obtain ⟨n, hn⟩ := List.getElem?_of_mem hi
  have hlt : n < prev.length := by
    rw [r.prev_count]; exact (List.getElem?_eq_some_iff.mp hn).1
  rw [(resolve_iff.mp hr).2 n i prev[n] hn (by simp)]
  simp

/-- What `InputProvenanceStmt` says about one applied transaction. -/
def Sourced (env : Env) (hist : Hist) (h : Nat) (t : Tx) : Prop :=
  ∀ s wits, t = ⟨.spend s, wits⟩ → ∀ (i : Nat) (inp : TxIn), s.inputs[i]? = some inp →
    ∃ p ∈ hist, ∃ a d w, env.txid p.2.base = inp.prevout.txid ∧
      p.2.base.outputs[inp.prevout.vout]? = some (.spendable a d) ∧
      p.1 + inp.minInputAge ≤ h ∧ (p.2.base.isCoinbase = true → p.1 + COINBASE_MATURITY ≤ h) ∧
      wits[i]? = some w ∧ env.hash (lockingPreimage w.scheme w.pubkey) = d

theorem spend_sourced {env : Env} {hist : Hist} {h : Nat} {u u' : Utxo} {s : SpendBase}
    {wits : List InputWitness} {fee : Nat} (hi : Inv env hist u)
    (ha : applySpend env h u s wits = some (u', fee)) : Sourced env hist h ⟨.spend s, wits⟩ := by
  obtain ⟨prev, hr, r, _⟩ := spend_accept ha
  intro s' wits' heq i inp hinp
  cases heq
  have hlt := (List.getElem?_eq_some_iff.mp hinp).1
  have he : prev[i]? = some (prev[i]'(by rw [r.prev_count]; exact hlt)) := by simp
  have hw : wits[i]? = some (wits[i]'(by rw [r.witness_count]; exact hlt)) := by simp
  have ir := r.inputs i inp _ _ hinp he hw
  obtain ⟨p, hp, h1, h2, h3, h4⟩ := hi.origin _ (mem_of_lookup ir.unspent)
  refine ⟨p, hp, _, _, _, h1.symm, h2, ?_, ?_, hw, ir.key_commitment⟩
  · rw [← h3]; exact ir.relative_lock
  · intro hc; rw [← h3]; exact ir.maturity (by rw [h4]; exact hc)

/-- Running spends preserves both invariants, and each spend is sourced. -/
theorem runSpends_inv {env : Env} {h : Nat} {txs : List Tx} {hist : Hist} {u u' : Utxo} {f : Nat}
    (hi : Inv env hist u) (hr : runSpends env h u txs = some (u', f)) :
    Inv env (hist ++ txs.map fun t => (h, t)) u' ∧
      (∀ t ∈ txs, Sourced env (hist ++ txs.map fun t => (h, t)) h t) ∧
      (Uniq env hist u → Uniq env (hist ++ txs.map fun t => (h, t)) u' ∨
        TxidCollision env ((hist ++ txs.map fun t => (h, t)).map (·.2.base))) := by
  induction txs generalizing hist u f with
  | nil => simp [runSpends] at hr; simp [← hr.1, hi]; exact fun h => .inl h
  | cons t rest ih =>
    obtain ⟨s, wits, u₁, fee, fees, rfl, h1, h2, rfl⟩ := runSpends_cons hr
    obtain ⟨prev, hres, r, hu1⟩ := spend_accept h1
    have hi1 : Inv env (hist ++ [(h, ⟨.spend s, wits⟩)]) u₁ := by
      rw [hu1]
      exact (hi.mono (fun kv hk => (mem_removeSpent.mp hk).1)).add h ⟨.spend s, wits⟩
    have hl : (hist ++ (⟨.spend s, wits⟩ :: rest).map fun t => (h, t)) =
        (hist ++ [(h, ⟨.spend s, wits⟩)]) ++ rest.map fun t => (h, t) := by simp
    obtain ⟨g1, g2, g3⟩ := ih hi1 h2
    rw [hl]
    refine ⟨g1, ?_, ?_⟩
    · intro t ht
      rcases List.mem_cons.mp ht with ht | ht
      · subst ht
        intro s' w' heq i inp hinp
        obtain ⟨p, hp, hh⟩ := spend_sourced hi h1 s' w' heq i inp hinp
        exact ⟨p, List.mem_append_left _ (List.mem_append_left _ hp), hh⟩
      · exact g2 t ht
    · intro hq
      have hun := spend_unspent h1
      rcases hq.add hi h ⟨.spend s, wits⟩ (hq.spend_new r.inputs_nonempty hun)
        (by
          intro op hop
          obtain ⟨i, hi', rfl⟩ := List.mem_map.mp (show op ∈ prevouts s from hop)
          exact hun i hi')
        r.distinct_inputs (by intro s' hs'; cases hs'; exact r.inputs_nonempty) with hq1 | hc
      · exact g3 (by rw [hu1]; exact hq1)
      · refine .inr (hc.mono ?_)
        intro a ha
        rw [List.map_append]
        exact List.mem_append_left _ ha

/-- Every `Coinbase` applied so far carries its height. -/
def CbHeights (hist : Hist) : Prop :=
  ∀ p ∈ hist, ∀ c, p.2.base = .coinbase c → c.blockHeight = p.1

theorem coinbase_new {hist : Hist} {h : Nat} (hh : CbHeights hist) (hlt : ∀ p ∈ hist, ∀ c,
    p.2.base = .coinbase c → p.1 < h) {c : Coinbase} (hc : c.blockHeight = h) :
    .coinbase c ∉ hist.map (·.2.base) := by
  intro hm
  obtain ⟨p, hp, hb⟩ := List.mem_map.mp hm
  have h1 := hh p hp c hb
  have h2 := hlt p hp c hb
  omega

/-- Everything known about a valid chain. -/
structure ChainInv (env : Env) (bs : List Block) (u : Utxo) : Prop where
  inv : Inv env (histFrom 1 bs) u
  sourced : ∀ n b t, bs[n]? = some b → t ∈ b →
    ∃ hist, (∀ p ∈ hist, p ∈ histFrom 1 bs ∧ p.1 ≤ n + 1) ∧ Sourced env hist (n + 1) t
  heights : CbHeights (histFrom 1 bs)
  uniq : Uniq env (histFrom 1 bs) u ∨ TxidCollision env (basesOf bs)

theorem hist_height_le {bs : List Block} : ∀ p ∈ histFrom 1 bs, p.1 ≤ bs.length := by
  intro p hp
  obtain ⟨m, b, h1, _, h3⟩ := mem_histFrom hp
  have := (List.getElem?_eq_some_iff.mp h1).1
  omega

/-- After the spends `pre` of the block at height `h`, no applied coinbase has
height `h`. -/
theorem no_coinbase_at {env : Env} {h : Nat} {txs : List Tx} {u u' : Utxo} {f : Nat}
    (hr : runSpends env h u txs = some (u', f)) : ∀ t ∈ txs, ∀ c, t.base ≠ .coinbase c := by
  induction txs generalizing u f with
  | nil => simp
  | cons t rest ih =>
    obtain ⟨s, wits, u₁, fee, fees, rfl, _, h2, _⟩ := runSpends_cons hr
    intro t ht c
    rcases List.mem_cons.mp ht with ht | ht
    · subst ht; simp
    · exact ih h2 t ht c

theorem coinbase_facts {env : Env} {bs : List Block} {u mid : Utxo} {pre : List Tx} {f : Nat}
    (hh : CbHeights (histFrom 1 bs))
    (hr : runSpends env (bs.length + 1) u pre = some (mid, f)) :
    CbHeights (histFrom 1 bs ++ pre.map fun t => (bs.length + 1, t)) ∧
      ∀ p ∈ histFrom 1 bs ++ pre.map fun t => (bs.length + 1, t), ∀ c,
        p.2.base = .coinbase c → p.1 < bs.length + 1 := by
  have hno := no_coinbase_at hr
  constructor
  · intro p hp c hc
    rcases List.mem_append.mp hp with hp | hp
    · exact hh p hp c hc
    · obtain ⟨t, ht, rfl⟩ := List.mem_map.mp hp
      exact absurd hc (hno t ht c)
  · intro p hp c hc
    rcases List.mem_append.mp hp with hp | hp
    · have := hist_height_le p hp; omega
    · obtain ⟨t, ht, rfl⟩ := List.mem_map.mp hp
      exact absurd hc (hno t ht c)

theorem chain_inv {env : Env} : ∀ bs u, connectChain rules env bs = some u →
    ChainInv env bs u := by
  apply chain_induction
  · exact {
      inv := ⟨by simp⟩, sourced := by simp, heights := by intro p hp; simp [histFrom] at hp
      uniq := .inl ⟨by simp [histFrom], by simp [histFrom], by simp [histFrom],
        by simp [histFrom], by simp [histFrom]⟩ }
  · intro bs u b u' _ ci hb
    obtain ⟨c, rest, mid, fees, rfl, _, hch, _, hrun, _, _, _, rfl⟩ :=
      (block_exact env _ u b u').mp hb
    obtain ⟨g1, g2, g3⟩ := runSpends_inv ci.inv hrun
    obtain ⟨k1, k2⟩ := coinbase_facts ci.heights hrun
    -- The coinbase is written first in the block and applied last.
    have hperm : ∀ p, p ∈ (histFrom 1 bs ++ rest.map fun t => (bs.length + 1, t)) ++
        [(bs.length + 1, (⟨.coinbase c, []⟩ : Tx))] ↔
        p ∈ histFrom 1 (bs ++ [⟨.coinbase c, []⟩ :: rest]) := by
      intro p
      rw [histFrom_append, Nat.add_comm 1]
      simp only [List.mem_append, List.map_cons, List.mem_cons, List.not_mem_nil, or_false]
      constructor
      · rintro ((h | h) | h)
        · exact .inl h
        · exact .inr (.inr h)
        · exact .inr (.inl h)
      · rintro (h | h | h)
        · exact .inl (.inl h)
        · exact .inr h
        · exact .inl (.inr h)
    have hi := g1.add (bs.length + 1) ⟨.coinbase c, []⟩
    refine { inv := ⟨?_⟩, sourced := ?_, heights := ?_, uniq := ?_ }
    · intro kv hk
      obtain ⟨p, hp, hh⟩ := hi.origin kv hk
      exact ⟨p, (hperm p).mp hp, hh⟩
    · intro n b t hn ht
      by_cases hlt : n < bs.length
      · rw [List.getElem?_append_left hlt] at hn
        obtain ⟨hist, h1, h2⟩ := ci.sourced n b t hn ht
        refine ⟨hist, fun p hp => ⟨?_, (h1 p hp).2⟩, h2⟩
        rw [histFrom_append]
        exact List.mem_append_left _ (h1 p hp).1
      · rw [List.getElem?_append_right (by omega)] at hn
        have hn0 : n = bs.length := by
          have := (List.getElem?_eq_some_iff.mp hn).1
          simp at this; omega
        subst hn0
        simp at hn
        subst hn
        rcases List.mem_cons.mp ht with ht | ht
        · subst ht
          exact ⟨[], by simp, by intro s w he; simp at he⟩
        · refine ⟨_, ?_, g2 t ht⟩
          intro p hp
          have hp' := (hperm p).mp (List.mem_append_left _ hp)
          refine ⟨hp', ?_⟩
          have := hist_height_le p hp'
          simpa using this
    · intro p hp c' hc'
      rcases List.mem_append.mp ((hperm p).mpr hp) with hp | hp
      · exact k1 p hp c' hc'
      · simp only [List.mem_singleton] at hp
        subst hp
        simp only [BaseTx.coinbase.injEq] at hc'
        subst hc'; exact hch
    · have hbases : ∀ a, a ∈ ((histFrom 1 bs ++ rest.map fun t => (bs.length + 1, t)) ++
          [(bs.length + 1, (⟨.coinbase c, []⟩ : Tx))]).map (·.2.base) →
          a ∈ basesOf (bs ++ [⟨.coinbase c, []⟩ :: rest]) := by
        intro a ha
        obtain ⟨p, hp, rfl⟩ := List.mem_map.mp ha
        rw [← histFrom_bases 1]
        exact List.mem_map_of_mem (f := fun p => p.2.base) ((hperm p).mp hp)
      rcases ci.uniq with hq | hc
      · rcases g3 hq with hq | hc
        · rcases hq.add g1 (bs.length + 1) ⟨.coinbase c, []⟩ (coinbase_new k1 k2 hch)
            (by simp [txSpent]) (by simp [txSpent]) (by simp) with hq | hc
          · refine .inl ?_
            have hp : ((histFrom 1 bs ++ rest.map fun t => (bs.length + 1, t)) ++
                [(bs.length + 1, (⟨.coinbase c, []⟩ : Tx))]).Perm
                (histFrom 1 (bs ++ [⟨.coinbase c, []⟩ :: rest])) := by
              rw [histFrom_append, Nat.add_comm 1, List.append_assoc]
              exact List.Perm.append_left _ (List.perm_append_singleton _ _)
            simp only [txSpent, removeSpent_nil] at hq
            exact {
              distinct := (hp.map _).nodup_iff.mp hq.distinct
              spent_nodup := (hp.flatMap_right _).nodup_iff.mp hq.spent_nodup
              spent_gone := fun op ho =>
                hq.spent_gone op ((hp.flatMap_right _).mem_iff.mpr ho)
              spent_known := fun op ho => by
                obtain ⟨p, h1, h2⟩ := hq.spent_known op ((hp.flatMap_right _).mem_iff.mpr ho)
                exact ⟨p, hp.mem_iff.mp h1, h2⟩
              nonempty := fun p h1 => hq.nonempty p (hp.mem_iff.mpr h1) }
          · exact .inr (hc.mono hbases)
        · refine .inr (hc.mono fun a ha => hbases a ?_)
          rw [List.map_append]; exact List.mem_append_left _ ha
      · refine .inr (hc.mono fun a ha => ?_)
        simp only [basesOf, List.flatten_append, List.map_append] at ha ⊢
        exact List.mem_append_left _ ha

theorem no_double_spend : NoDoubleSpendStmt := by
  intro env bs u h
  rcases (chain_inv bs u h).uniq with hq | hc
  · refine .inl ⟨?_, ?_⟩
    · rw [← histFrom_spent 1]; exact hq.spent_nodup
    · intro op ho; rw [← histFrom_spent 1] at ho; exact hq.spent_gone op ho
  · exact .inr hc

theorem input_provenance : InputProvenanceStmt := by
  intro env bs u h n b s wits hn ht i inp hi
  obtain ⟨hist, h1, h2⟩ := (chain_inv bs u h).sourced n b _ hn ht
  obtain ⟨p, hp, a, d, w, k1, k2, k3, k4, k5, k6⟩ := h2 s wits rfl i inp hi
  obtain ⟨hp1, hp2⟩ := h1 p hp
  obtain ⟨m, b', j1, j2, j3⟩ := mem_histFrom hp1
  refine ⟨m, b', p.2, a, d, w, by omega, j1, j2, k1, k2, by omega, ?_, k5, k6⟩
  intro hc
  have := k4 hc
  omega

theorem created_fresh : CreatedFreshStmt := by
  intro env bs u pre mid fees h hrun b hb
  have ci := chain_inv bs u h
  obtain ⟨g1, _, g3⟩ := runSpends_inv ci.inv hrun
  have hbases : (histFrom 1 bs ++ pre.map fun t => (bs.length + 1, t)).map (·.2.base) =
      basesOf bs ++ pre.map (·.base) := by
    rw [List.map_append, histFrom_bases, List.map_map]; rfl
  have key : TxidCollision env (basesOf bs ++ pre.map (·.base)) →
      TxidCollision env (basesOf bs ++ pre.map (·.base) ++ [b]) :=
    fun hc => hc.mono fun a ha => List.mem_append_left _ ha
  rcases ci.uniq with hq | hc
  · rcases g3 hq with hq | hc
    · rw [← hbases]
      apply fresh_or_collision g1
      cases b with
      | spend s =>
        refine hq.spend_new hb.1 fun i hi hn => ?_
        have := hb.2 i hi
        rw [hn] at this; simp at this
      | coinbase c =>
        obtain ⟨k1, k2⟩ := coinbase_facts ci.heights hrun
        exact coinbase_new k1 k2 hb
    · exact .inr (key (hbases ▸ hc))
  · exact .inr (key (hc.mono fun a ha => List.mem_append_left _ ha))

/-! ## Key binding -/

theorem lockingPreimage_inj {s₁ s₂ : SchemeId} {p₁ p₂ : Bytes}
    (h : lockingPreimage s₁ p₁ = lockingPreimage s₂ p₂) : s₁ = s₂ ∧ p₁ = p₂ := by
  simp only [lockingPreimage, List.cons.injEq, true_and] at h
  refine ⟨?_, h.2⟩
  cases s₁ <;> cases s₂ <;> simp_all [SchemeId.byte]

theorem key_binding : KeyBindingStmt := by
  intro env h u s wits u' fee ha
  obtain ⟨prev, hr, r, _⟩ := spend_accept ha
  refine ⟨prev, hr, fun i e scheme pubkey he hd => ?_⟩
  have hlt := (List.getElem?_eq_some_iff.mp he).1
  have hi : s.inputs[i]? = some (s.inputs[i]'(by rw [← r.prev_count]; exact hlt)) := by simp
  have hw : wits[i]? = some (wits[i]'(by rw [r.witness_count, ← r.prev_count]; exact hlt)) := by
    simp
  have ir := r.inputs i _ e _ hi he hw
  refine ⟨_, hw, ?_⟩
  by_cases hp : lockingPreimage (wits[i]'(by rw [r.witness_count, ← r.prev_count]; exact hlt)).scheme
      (wits[i]'(by rw [r.witness_count, ← r.prev_count]; exact hlt)).pubkey =
      lockingPreimage scheme pubkey
  · obtain ⟨h1, h2⟩ := lockingPreimage_inj hp
    have := ir.signature
    rw [h1, h2] at this
    exact .inl ⟨h1, h2, this⟩
  · exact .inr ⟨hp, by rw [ir.key_commitment, hd]; rfl⟩

theorem mismatch_rejects {env : Env} {h : Nat} {u : Utxo} {s : SpendBase}
    {wits : List InputWitness} {prev : List UtxoEntry} {i : Nat} {e : UtxoEntry} {w : InputWitness}
    (hr : resolve u s.inputs = some prev) (he : prev[i]? = some e) (hw : wits[i]? = some w)
    (hd : lockingDigest env w.scheme w.pubkey ≠ e.lockingDigest) :
    applySpend env h u s wits = none := by
  cases ha : applySpend env h u s wits with
  | none => rfl
  | some x =>
    obtain ⟨prev', hr', r, _⟩ := spend_accept ha
    rw [hr] at hr'; cases hr'
    have hlt := (List.getElem?_eq_some_iff.mp he).1
    have hi : s.inputs[i]? = some (s.inputs[i]'(by rw [← r.prev_count]; exact hlt)) := by simp
    exact absurd (r.inputs i _ e w hi he hw).key_commitment hd

theorem wrong_key_rejects : WrongKeyRejectsStmt := by
  intro env h u s wits prev i e w scheme pkA hr he hw hd hs _ hne _
  exact mismatch_rejects hr he hw (by rw [hd, hs]; exact hne)

theorem cross_scheme_rejects : CrossSchemeRejectsStmt := by
  intro env h u s wits prev i e w pk hr he hw hd hs hp hne _
  exact mismatch_rejects hr he hw (by rw [hd, hs, hp]; exact hne)

end ConsensusRules.Spend

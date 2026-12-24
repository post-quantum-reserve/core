import ConsensusRules.SpendSpec
import MonetaryInvariants.EmissionProofs

/-!
Proofs of the statements locked in `SpendSpec.lean`, and the refutations that
show each of them rules something out (`L-261216-qzii`).
-/

namespace ConsensusRules.Spend

open WireCodec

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
    (h : lookup u op = some e) : utxoValue (removeSpent u [op]) + e.atoms = utxoValue u := by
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

theorem toU32_val {n : Nat} (h : n < 2 ^ 32) : (toU32 n).1 = n :=
  Nat.mod_eq_of_lt (by simpa using h)

theorem toU64_val {n : Nat} (h : n < 2 ^ 64) : (toU64 n).1 = n :=
  Nat.mod_eq_of_lt (by simpa using h)

theorem mem_createdFrom {id : Hash32} {h : Nat} {cb : Bool} {n : Nat} {outs : List TxOut}
    {kv : OutPoint × UtxoEntry} (hk : kv ∈ createdFrom id h cb n outs) :
    ∃ j o, kv = (⟨id, toU32 (n + j)⟩, ⟨o, h, cb⟩) ∧ outs[j]? = some (.spendable o) := by
  induction outs generalizing n with
  | nil => simp [createdFrom] at hk
  | cons o rest ih =>
    cases o with
    | spendable o =>
      simp only [createdFrom, List.mem_cons] at hk
      rcases hk with hk | hk
      · exact ⟨0, o, hk, by simp⟩
      · obtain ⟨j, o', h1, h2⟩ := ih hk
        exact ⟨j + 1, o', by rw [h1, Nat.add_assoc, Nat.add_comm 1], by simpa using h2⟩
    | burnData b =>
      obtain ⟨j, o', h1, h2⟩ := ih hk
      exact ⟨j + 1, o', by rw [h1, Nat.add_assoc, Nat.add_comm 1], by simpa using h2⟩

theorem createdFrom_nodup (id : Hash32) (h : Nat) (cb : Bool) (n : Nat) (outs : List TxOut)
    (hb : n + outs.length ≤ 2 ^ 32) : ((createdFrom id h cb n outs).map (·.1)).Nodup := by
  induction outs generalizing n with
  | nil => simp [createdFrom]
  | cons o rest ih =>
    simp only [List.length_cons] at hb
    cases o with
    | spendable o =>
      simp only [createdFrom, List.map_cons, List.nodup_cons]
      refine ⟨?_, ih _ (by omega)⟩
      intro hm
      obtain ⟨kv, h1, h2⟩ := List.mem_map.mp hm
      obtain ⟨j, o', h3, h4⟩ := mem_createdFrom h1
      have hj := (List.getElem?_eq_some_iff.mp h4).1
      rw [h3] at h2
      have h5 := congrArg (fun op : OutPoint => op.vout.1) h2
      simp only at h5
      rw [toU32_val (by omega), toU32_val (by omega)] at h5
      omega
    | burnData b => exact ih _ (by omega)

theorem createdFrom_value (id : Hash32) (h : Nat) (cb : Bool) (n : Nat) (outs : List TxOut) :
    utxoValue (createdFrom id h cb n outs) + totalBurn outs = totalOut outs := by
  induction outs generalizing n with
  | nil => simp [createdFrom, utxoValue, totalBurn, totalOut]
  | cons o rest ih =>
    have := ih (n + 1)
    cases o <;>
      simp only [utxoValue, totalBurn, totalOut, createdFrom, List.map_cons, List.sum_cons,
        burnAtoms, outAtoms, UtxoEntry.atoms] at this ⊢ <;> omega

theorem outputsOf_length (b : BaseTx) : (outputsOf b).length ≤ 1024 := by
  cases b with
  | coinbase c => exact c.outputs.2.2
  | spend s => exact s.outputs.2.2

theorem mem_created {env : Env} {h : Nat} {b : BaseTx} {kv : OutPoint × UtxoEntry}
    (hk : kv ∈ created env h b) : kv.1.txid = txid env.hash b ∧
      (outputsOf b)[kv.1.vout.1]? = some (.spendable kv.2.output) ∧
      kv.2.createHeight = h ∧ kv.2.isCoinbase = isCoinbaseTx b := by
  obtain ⟨j, o, rfl, h2⟩ := mem_createdFrom hk
  have h3 := (List.getElem?_eq_some_iff.mp h2).1
  have h4 := outputsOf_length b
  refine ⟨rfl, ?_, rfl, rfl⟩
  simp only
  rw [toU32_val (by omega), Nat.zero_add]
  exact h2

theorem created_nodup (env : Env) (h : Nat) (b : BaseTx) :
    ((created env h b).map (·.1)).Nodup :=
  createdFrom_nodup _ _ _ _ _ (by have := outputsOf_length b; omega)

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
    ageOk h i e = true ↔ e.createHeight + i.minAge.1 ≤ h ∧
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

theorem totalIn_eq (prev : List UtxoEntry) :
    ((prev.map (·.output)).map (·.amount.1.1)).sum = totalIn prev := by
  simp only [List.map_map, totalIn]; rfl

/-- The message of an input, when the sums and the index are in range. -/
theorem inputMessage_iff {env : Env} {s : Spend} {prev : List UtxoEntry} {fee i : Nat}
    {scheme : SchemeId} (hl : (prev.map (·.output)).length = s.inputs.1.length)
    (hi : i < s.inputs.1.length) (hm : totalIn prev ≤ MAX_SUPPLY_ATOMS)
    (hf : fee = totalIn prev - totalOut s.outputs.1) (p : Hash32 → Prop) :
    (∃ x : SignedSpend, x.genesisId = env.genesisId ∧ x.spend = s ∧
      x.spent.1 = prev.map (·.output) ∧ x.totalInputAtoms.1 = totalIn prev ∧
      x.feeAtoms.1 = fee ∧ x.inputIndex.1 = i ∧ x.scheme = scheme ∧ p (x.message env.hash)) ↔
      p (inputMessage env s ⟨_, hl⟩ i scheme) := by
  have h1 := s.inputs.2.2
  have h2 : MAX_TX_INPUTS = 1024 := rfl
  have h3 : MAX_SUPPLY_ATOMS < 2 ^ 64 := by decide
  have ht : (toU64 (totalIn prev)).1 = totalIn prev := toU64_val (by omega)
  have hfe : (toU64 fee).1 = fee := toU64_val (by omega)
  have hix : (toU32 i).1 = i := toU32_val (by omega)
  simp only [inputMessage, totalIn_eq, ← hf]
  constructor
  · rintro ⟨⟨g, s', ⟨ps, hps⟩, t, f, ix, sc⟩, rfl, rfl, hp, e1, e2, e3, rfl, hx⟩
    simp only at hp e1 e2 e3
    subst hp
    have e1' : t = toU64 (totalIn prev) := Subtype.ext (by rw [e1, ht])
    have e2' : f = toU64 fee := Subtype.ext (by rw [e2, hfe])
    have e3' : ix = toU32 i := Subtype.ext (by rw [e3, hix])
    subst e1' e2' e3'
    exact hx
  · intro hx
    exact ⟨_, rfl, rfl, rfl, ht, hfe, hix, rfl, hx⟩

theorem spendOk_iff (env : Env) (h : Nat) (s : Spend) (wits : List InputWitness)
    (prev : List UtxoEntry) : spendOk env h s wits prev = true ↔
      wits.length = s.inputs.1.length ∧ (prevouts s).Nodup ∧ totalIn prev ≤ MAX_SUPPLY_ATOMS ∧
      totalOut s.outputs.1 ≤ MAX_SUPPLY_ATOMS ∧ totalOut s.outputs.1 ≤ totalIn prev ∧
      s.minSpendHeight.1 ≤ h ∧ burnCount s.outputs.1 ≤ MAX_BURN_OUTPUTS ∧
      (∀ (i : Nat) inp e, s.inputs.1[i]? = some inp → prev[i]? = some e → ageOk h inp e = true) ∧
      ∃ hl : (prev.map (·.output)).length = s.inputs.1.length,
        ∀ (i : Nat) e w, prev[i]? = some e → wits[i]? = some w →
          authorized env s ⟨_, hl⟩ i e w = true := by
  by_cases hl : (prev.map (·.output)).length = s.inputs.1.length
  · have hz := zipIdx_all_iff prev wits (fun e w i => authorized env s ⟨_, hl⟩ i e w)
    simp only [spendOk, Bool.and_eq_true, decide_eq_true_eq, zip_all_iff, dite_eq_left hl, hz,
      and_assoc, exists_prop_of_true hl]
  · constructor
    · intro hh
      simp only [spendOk, dite_eq_right hl, Bool.and_false] at hh
      cases hh
    · rintro ⟨_, _, _, _, _, _, _, _, hl', _⟩
      exact absurd hl' hl

theorem spendRules_iff (env : Env) (h : Nat) (u : Utxo) (s : Spend)
    (wits : List InputWitness) (prev : List UtxoEntry) (fee : Nat) :
    SpendRules env h u s wits prev fee ↔
      resolve u s.inputs.1 = some prev ∧ spendOk env h s wits prev = true ∧
        allFresh (removeSpent u (prevouts s)) (created env h (.spend s)) = true ∧
        fee = totalIn prev - totalOut s.outputs.1 := by
  rw [spendOk_iff, allFresh_iff, resolve_iff]
  constructor
  · intro r
    have hfee : fee = totalIn prev - totalOut s.outputs.1 := by have := r.conservation; omega
    have hw : ∀ (i : Nat), i < s.inputs.1.length → ∃ w, wits[i]? = some w := fun i hi =>
      ⟨wits[i]'(by rw [r.witness_count]; exact hi), by simp⟩
    refine ⟨⟨r.prev_count, ?_⟩, ⟨r.witness_count, r.distinct_inputs, r.max_in, r.max_out,
      by have := r.conservation; omega, r.absolute_lock, r.one_burn, ?_, by simp [r.prev_count], ?_⟩,
      r.fresh, hfee⟩
    · intro i inp e hi he
      obtain ⟨w, hw⟩ := hw i (List.getElem?_eq_some_iff.mp hi).1
      exact (r.inputs i inp e w hi he hw).unspent
    · intro i inp e hi he
      obtain ⟨w, hw⟩ := hw i (List.getElem?_eq_some_iff.mp hi).1
      have := r.inputs i inp e w hi he hw
      exact (ageOk_iff ..).mpr ⟨this.relative_lock, this.maturity⟩
    · intro i e w he hw
      have hlt : i < s.inputs.1.length := by
        rw [← r.prev_count]; exact (List.getElem?_eq_some_iff.mp he).1
      have := r.inputs i s.inputs.1[i] e w (by simp) he hw
      simp only [authorized, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨this.key_commitment, (inputMessage_iff _ hlt r.max_in hfee
        (fun m => env.verify w.scheme w.pubkey m w.signature = true)).mp this.signature⟩
  · rintro ⟨⟨hl, hr⟩, ⟨h1, h2, h3, h4, h5, h6, hb, h7, hl', h8⟩, hf, hfee⟩
    exact {
      witness_count := h1, prev_count := hl, distinct_inputs := h2, max_in := h3, max_out := h4
      conservation := by omega
      absolute_lock := h6
      one_burn := hb
      inputs := fun i inp e w hi he hw => by
        have ha := (ageOk_iff ..).mp (h7 i inp e hi he)
        have hk := h8 i e w he hw
        simp only [authorized, Bool.and_eq_true, decide_eq_true_eq] at hk
        exact {
          unspent := hr i inp e hi he
          relative_lock := ha.1
          maturity := ha.2
          key_commitment := hk.1
          signature := (inputMessage_iff _ (List.getElem?_eq_some_iff.mp hi).1 h3 hfee
            (fun m => env.verify w.scheme w.pubkey m w.signature = true)).mpr hk.2 }
      fresh := hf }

theorem spend_exact : SpendExactStmt := by
  intro env h u s wits u' fee
  simp only [rules, applySpend, spendRules_iff]
  cases hr : resolve u s.inputs.1 with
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
      rw [h4, ite_eq_left (by rw [h1, h2]; rfl), h3]; rfl

theorem block_exact : BlockExactStmt := by
  intro env h u b u'
  simp only [rules]
  constructor
  · intro hh
    cases b with
    | nil => simp [connectBlock] at hh
    | cons t rest =>
      simp only [connectBlock] at hh
      split at hh
      · simp at hh
      · next c hc =>
        split at hh
        · simp at hh
        · next mid fees hrun =>
          split at hh
          · next hk =>
            simp only [Bool.and_eq_true, decide_eq_true_eq, allFresh_iff] at hk
            obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := hk
            exact ⟨t, rest, c, mid, fees, rfl, hc, h1, h2, hrun, h3, h4, h5,
              by simpa using hh.symm⟩
          · simp at hh
  · rintro ⟨t, rest, c, mid, fees, rfl, hc, h1, h2, hrun, h3, h4, h5, rfl⟩
    simp [connectBlock, hc, hrun, h1, h2, h3, h4, (allFresh_iff _ _).mpr h5]

/-! ## Conservation -/

theorem spend_accept {env : Env} {h : Nat} {u u' : Utxo} {s : Spend}
    {wits : List InputWitness} {fee : Nat} (ha : applySpend env h u s wits = some (u', fee)) :
    ∃ prev, resolve u s.inputs.1 = some prev ∧ SpendRules env h u s wits prev fee ∧
      u' = removeSpent u (prevouts s) ++ created env h (.spend s) := by
  obtain ⟨prev, h1, h2⟩ := (spend_exact env h u s wits u' fee).mp ha
  exact ⟨prev, ((spendRules_iff ..).mp h1).1, h1, h2⟩

theorem spend_step {env : Env} {h : Nat} {u u' : Utxo} {s : Spend}
    {wits : List InputWitness} {fee : Nat} (hu : (u.map (·.1)).Nodup)
    (ha : applySpend env h u s wits = some (u', fee)) :
    (u'.map (·.1)).Nodup ∧ utxoValue u' + totalBurn s.outputs.1 + fee = utxoValue u := by
  obtain ⟨prev, hr, r, rfl⟩ := spend_accept ha
  refine ⟨keys_append_nodup (keys_removeSpent_nodup _ hu) (created_nodup ..) r.fresh, ?_⟩
  have h1 := value_removeSpent hu r.distinct_inputs hr
  have h2 := createdFrom_value (txid env.hash (.spend s)) h false 0 s.outputs.1
  have h3 := r.conservation
  rw [utxoValue_append]
  simp only [prevouts, created, outputsOf, isCoinbaseTx] at *
  omega

theorem spend_conserves : SpendConservesStmt :=
  fun _ _ _ _ _ _ _ hu ha => (spend_step hu ha).2

/-- Cases of a successful `runSpends` on a non-empty list. -/
theorem runSpends_cons {env : Env} {h : Nat} {u u₂ : Utxo} {t : Transaction} {rest : BlockTxs}
    {f : Nat} (hr : runSpends env h u (t :: rest) = some (u₂, f)) :
    ∃ s u₁ fee fees, t.base = .spend s ∧ applySpend env h u s t.witness.1 = some (u₁, fee) ∧
      runSpends env h u₁ rest = some (u₂, fees) ∧ f = fee + fees := by
  simp only [runSpends] at hr
  split at hr
  · simp at hr
  · next s hs =>
    split at hr
    · simp at hr
    · next u₁ fee h1 =>
      split at hr
      · simp at hr
      · next u₃ fees h2 =>
        simp only [Option.some.injEq, Prod.mk.injEq] at hr
        exact ⟨s, u₁, fee, fees, hs, h1, by rw [h2, hr.1], hr.2.symm⟩

theorem runSpends_step {env : Env} {h : Nat} {txs : BlockTxs} {u u' : Utxo} {f : Nat}
    (hu : (u.map (·.1)).Nodup) (hr : runSpends env h u txs = some (u', f)) :
    (u'.map (·.1)).Nodup ∧ utxoValue u' + blockBurn txs + f = utxoValue u := by
  induction txs generalizing u f with
  | nil => simp [runSpends] at hr; simp [← hr.1, ← hr.2, blockBurn, hu]
  | cons t rest ih =>
    obtain ⟨s, u₁, fee, fees, hb, h1, h2, rfl⟩ := runSpends_cons hr
    have h3 := spend_step hu h1
    have h4 := ih h3.1 h2
    refine ⟨h4.1, ?_⟩
    simp only [blockBurn, List.map_cons, List.sum_cons, hb, outputsOf] at h4 ⊢
    omega

theorem block_conserves : BlockConservesStmt := by
  intro env h u b u' hu hb
  obtain ⟨t, rest, c, mid, fees, rfl, hc, _, _, hrun, _, hclaim, hf, rfl⟩ :=
    (block_exact env h u b u').mp hb
  have h1 := runSpends_step hu hrun
  have h2 := createdFrom_value (txid env.hash (.coinbase c)) h true 0 c.outputs.1
  refine ⟨keys_append_nodup h1.1 (created_nodup ..) hf, mid, fees,
    MonetaryInvariants.subsidyAtHeight h + fees - totalOut c.outputs.1, hrun, ?_, ?_⟩
  · simp only [blockClaim, List.take_succ_cons, List.take_zero, List.map_cons, List.map_nil,
      List.sum_cons, List.sum_nil, hc, outputsOf]
    omega
  · rw [utxoValue_append]
    simp only [blockBurn, List.map_cons, List.sum_cons, hc, outputsOf, created, isCoinbaseTx]
      at h1 ⊢
    omega

/-! ## The shared definitions -/

theorem measures_exact : MeasuresStmt where
  outputs_coinbase _ := rfl
  outputs_spend _ := rfl
  is_coinbase _ := rfl
  is_spend _ := rfl
  spent_coinbase _ := rfl
  spent_spend _ := rfl
  out_nil := rfl
  out_spendable _ _ := List.sum_cons
  out_burn _ _ := List.sum_cons
  burn_nil := rfl
  burn_spendable _ _ := List.sum_cons.trans (Nat.zero_add _)
  burn_burn _ _ := List.sum_cons
  count_nil := rfl
  count_spendable _ _ := by simp [measures, burnCount]
  count_burn _ _ := by simp [measures, burnCount]
  in_nil := rfl
  in_cons _ _ := List.sum_cons
  value_nil := rfl
  value_cons _ _ _ := List.sum_cons
  block_spent_nil := rfl
  block_spent_cons _ _ := by simp [measures, blockSpent]
  block_burn_nil := rfl
  block_burn_cons _ _ := List.sum_cons
  block_bytes_nil := rfl
  block_bytes_cons t b := by
    simp only [measures, blockBurnBytes, List.map_cons, List.sum_cons]
    congr 2
  claim_nil := rfl
  claim_cons t b := by simp [measures, blockClaim]
  bases_nil := rfl
  bases_cons b l := by simp [measures, basesOf]
  collision_iff _ _ := by simp only [measures, TxidCollision]; grind

theorem lookup_of_mem {u : Utxo} {op : OutPoint} {e : UtxoEntry} (hn : (u.map (·.1)).Nodup)
    (h : (op, e) ∈ u) : lookup u op = some e := by
  induction u with
  | nil => simp at h
  | cons kv rest ih =>
    obtain ⟨k, e'⟩ := kv
    simp only [List.map_cons, List.nodup_cons] at hn
    rcases List.mem_cons.mp h with h | h
    · cases h; simp [lookup]
    · have : k ≠ op := fun hk => hn.1 (hk ▸ List.mem_map_of_mem (f := (·.1)) h)
      simp only [lookup, ite_eq_right this]
      exact ih hn.2 h

theorem createdFrom_mem {id : Hash32} {h : Nat} {cb : Bool} {n j : Nat} {outs : List TxOut}
    {o : Spendable} (hj : outs[j]? = some (.spendable o)) :
    (⟨id, toU32 (n + j)⟩, ⟨o, h, cb⟩) ∈ createdFrom id h cb n outs := by
  induction outs generalizing n j with
  | nil => simp at hj
  | cons x rest ih =>
    cases j with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hj
      subst hj
      simp [createdFrom]
    | succ j =>
      have := ih (n := n + 1) (j := j) (by simpa using hj)
      rw [show n + 1 + j = n + (j + 1) by omega] at this
      cases x with
      | spendable x => exact List.mem_cons_of_mem _ this
      | burnData b => exact this

theorem set_ops : SetOpsStmt where
  lookup_iff _ _ _ hn := ⟨mem_of_lookup, lookup_of_mem hn⟩
  remove_iff _ _ _ := mem_removeSpent
  remove_nodup _ ops hn := keys_removeSpent_nodup ops hn
  created_nodup := created_nodup
  resolve_iff u ins prev := by
    show resolve u ins = some prev ↔ prev.map some = ins.map fun i => lookup u i.prevout
    induction ins generalizing prev with
    | nil => cases prev <;> simp [resolve]
    | cons i rest ih =>
      cases prev with
      | nil => simp only [resolve]; split <;> simp
      | cons e es =>
        simp only [resolve, List.map_cons, List.cons.injEq, ← ih es]
        cases lookup u i.prevout <;> cases resolve u rest <;> simp [eq_comm]
  unmarked_iff u op e := by
    simp only [setOps, unmarked, List.mem_map, Prod.mk.injEq]
    constructor
    · rintro ⟨⟨k, e'⟩, h, rfl, rfl⟩
      exact ⟨rfl, e'.isCoinbase, h⟩
    · rintro ⟨h1, cb, h2⟩
      refine ⟨_, h2, rfl, ?_⟩
      cases e; simp_all
  created_iff env h b op e := by
    constructor
    · exact mem_created
    · rintro ⟨h1, h2, h3, h4⟩
      have h5 := createdFrom_mem (id := txid env.hash b) (h := h) (cb := isCoinbaseTx b) (n := 0) h2
      have h6 : toU32 (0 + op.vout.1) = op.vout := by
        apply Subtype.ext
        rw [Nat.zero_add]
        exact toU32_val (by simpa using op.vout.2)
      rw [h6] at h5
      obtain ⟨id, v⟩ := op
      obtain ⟨o, ht, cb⟩ := e
      simp only at h1 h3 h4 h5
      subst h1 h3 h4
      exact h5

theorem message_exact : MessageStmt := by
  rintro env ⟨g, s, ⟨ps, hps⟩, t, f, ix, sc⟩ hg ht hf
  simp only at hg ht hf
  subst hg
  have e1 : toU64 (ps.map (·.amount.1.1)).sum = t :=
    Subtype.ext (by rw [← ht]; exact toU64_val (by simpa using t.2))
  have e2 : toU64 ((ps.map (·.amount.1.1)).sum - totalOut s.outputs.1) = f :=
    Subtype.ext (by
      rw [← ht, hf, Nat.add_sub_cancel_left]; exact toU64_val (by simpa using f.2))
  have e3 : toU32 ix.1 = ix := Subtype.ext (toU32_val (by simpa using ix.2))
  simp only [inputMessage, e1, e2, e3]

/-! ## One `BurnData` output -/

theorem countP_le_one {α} {p : α → Bool} {l : List α} (h : l.countP p ≤ 1) {i j : Nat} {a b : α}
    (hi : l[i]? = some a) (hj : l[j]? = some b) (ha : p a = true) (hb : p b = true) : i = j := by
  induction l generalizing i j with
  | nil => simp at hi
  | cons x l ih =>
    have pos : ∀ {k : Nat} {c : α}, l[k]? = some c → p c = true → 0 < l.countP p :=
      fun hk hc => List.countP_pos_iff.mpr ⟨_, List.mem_of_getElem? hk, hc⟩
    rw [List.countP_cons] at h
    cases i with
    | zero =>
      cases j with
      | zero => rfl
      | succ j =>
        simp only [List.getElem?_cons_zero, Option.some.injEq, List.getElem?_cons_succ] at hi hj
        subst hi
        have := pos hj hb
        simp only [ha, ite_true] at h
        omega
    | succ i =>
      cases j with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq, List.getElem?_cons_succ] at hi hj
        subst hj
        have := pos hi ha
        simp only [hb, ite_true] at h
        omega
      | succ j =>
        simp only [List.getElem?_cons_succ] at hi hj
        rw [ih (by omega) hi hj]

theorem runSpends_burns {env : Env} {h : Nat} {txs : BlockTxs} {u u' : Utxo} {f : Nat}
    (hr : runSpends env h u txs = some (u', f)) :
    ∀ t ∈ txs, burnCount (outputsOf t.base) ≤ 1 := by
  induction txs generalizing u f with
  | nil => simp
  | cons t rest ih =>
    obtain ⟨s, u₁, fee, fees, hb, h1, h2, _⟩ := runSpends_cons hr
    obtain ⟨_, _, r, _⟩ := spend_accept h1
    intro t' ht
    rcases List.mem_cons.mp ht with ht | ht
    · subst ht; rw [hb]; exact r.one_burn
    · exact ih h2 t' ht

theorem one_burn : OneBurnStmt := by
  intro env h u b u' hb t ht i j x y hi hj
  obtain ⟨t₀, rest, c, mid, fees, rfl, hc, _, _, hrun, _⟩ := (block_exact env h u b u').mp hb
  rcases List.mem_cons.mp ht with ht | ht
  · subst ht
    rw [hc] at hi
    have := c.outputsOk
    simp only [coinbaseOutputsOk, Bool.and_eq_true, List.all_eq_true] at this
    have := this.1 _ (List.mem_of_getElem? hi)
    simp [TxOut.isSpendable] at this
  · exact countP_le_one (runSpends_burns hrun t ht) hi hj rfl rfl

theorem burnBytes_le (outs : List TxOut) :
    (outs.map burnBytes).sum ≤ 80 * burnCount outs := by
  induction outs with
  | nil => simp
  | cons o outs ih =>
    cases o with
    | spendable o => simpa [burnBytes, burnCount] using ih
    | burnData b =>
      have : b.payload.1.length ≤ 80 := b.payload.2.2
      simp only [List.map_cons, List.sum_cons, burnBytes, burnCount, List.countP_cons, ite_true]
        at ih ⊢
      omega

theorem runSpends_burnBytes {env : Env} {h : Nat} {txs : BlockTxs} {u u' : Utxo} {f : Nat}
    (hr : runSpends env h u txs = some (u', f)) :
    blockBurnBytes txs ≤ 80 * (txs.map fun t => t.witness.1.length).sum := by
  induction txs generalizing u f with
  | nil => simp [blockBurnBytes]
  | cons t rest ih =>
    obtain ⟨s, u₁, fee, fees, hb, h1, h2, _⟩ := runSpends_cons hr
    obtain ⟨_, _, r, _⟩ := spend_accept h1
    have h3 := ih h2
    have h4 := burnBytes_le s.outputs.1
    have h5 : burnCount s.outputs.1 ≤ 1 := r.one_burn
    have h6 := s.inputs.2.1
    have h7 := r.witness_count
    simp only [blockBurnBytes, List.map_cons, List.sum_cons, hb, outputsOf] at h3 ⊢
    omega

theorem burn_bytes : BurnBytesStmt := by
  intro env h u b u' hb
  obtain ⟨t₀, rest, c, mid, fees, rfl, hc, _, _, hrun, _⟩ := (block_exact env h u b u').mp hb
  have h1 := runSpends_burnBytes hrun
  have h2 := c.outputsOk
  simp only [coinbaseOutputsOk, Bool.and_eq_true, List.all_eq_true] at h2
  have h3 : (c.outputs.1.map burnBytes).sum = 0 := by
    have : ∀ outs : List TxOut, (∀ o ∈ outs, o.isSpendable = true) →
        (outs.map burnBytes).sum = 0 := by
      intro outs
      induction outs with
      | nil => simp
      | cons o outs ih =>
        intro ho
        have h4 := ih fun o' h' => ho o' (List.mem_cons_of_mem _ h')
        have h5 := ho o List.mem_cons_self
        cases o with
        | spendable o => simpa [burnBytes] using h4
        | burnData b => simp [TxOut.isSpendable] at h5
    exact this _ h2.1
  simp only [blockBurnBytes, List.map_cons, List.sum_cons, hc, outputsOf] at h1 ⊢
  omega

/-! ## Coinbase maturity -/

theorem lookup_unmarked (u : Utxo) (op : OutPoint) :
    lookup (unmarked u) op = (lookup u op).map fun e => { e with isCoinbase := false } := by
  induction u with
  | nil => rfl
  | cons kv u ih =>
    obtain ⟨k, e⟩ := kv
    simp only [unmarked, List.map_cons, lookup] at ih ⊢
    split
    · rfl
    · exact ih

theorem resolve_unmarked (u : Utxo) (ins : List TxIn) :
    resolve (unmarked u) ins =
      (resolve u ins).map (List.map fun e => { e with isCoinbase := false }) := by
  induction ins with
  | nil => rfl
  | cons i ins ih =>
    simp only [resolve, lookup_unmarked, ih]
    cases lookup u i.prevout <;> cases resolve u ins <;> rfl

theorem fresh_unmarked (u : Utxo) (ops : List OutPoint) (op : OutPoint) :
    lookup (removeSpent (unmarked u) ops) op = none ↔ lookup (removeSpent u ops) op = none := by
  rw [lookup_removeSpent, lookup_removeSpent, lookup_unmarked]
  split <;> simp

theorem maturity : MaturityStmt := by
  intro env h u s wits
  have some_iff : ∀ v, ((rules.spend env h v s wits).isSome = true ↔
      ∃ prev fee, SpendRules env h v s wits prev fee) := by
    intro v
    rw [Option.isSome_iff_exists]
    constructor
    · rintro ⟨⟨u', fee⟩, hr⟩
      obtain ⟨prev, h1, _⟩ := (spend_exact env h v s wits u' fee).mp hr
      exact ⟨prev, fee, h1⟩
    · rintro ⟨prev, fee, h1⟩
      exact ⟨_, (spend_exact env h v s wits _ fee).mpr ⟨prev, h1, rfl⟩⟩
  have hout : ∀ prev : List UtxoEntry,
      (prev.map fun e => { e with isCoinbase := false }).map (·.output) = prev.map (·.output) := by
    intro prev; rw [List.map_map]; rfl
  have hin : ∀ prev : List UtxoEntry,
      totalIn (prev.map fun e => { e with isCoinbase := false }) = totalIn prev := by
    intro prev; rw [totalIn, List.map_map]; rfl
  rw [some_iff, some_iff]
  constructor
  · rintro ⟨prev, fee, r⟩
    refine ⟨⟨prev.map fun e => { e with isCoinbase := false }, fee, ?_⟩, ?_⟩
    · exact {
        witness_count := r.witness_count, prev_count := by rw [List.length_map]; exact r.prev_count
        distinct_inputs := r.distinct_inputs, max_in := by rw [hin]; exact r.max_in
        max_out := r.max_out, conservation := by rw [hin]; exact r.conservation
        absolute_lock := r.absolute_lock, one_burn := r.one_burn
        inputs := fun i inp e w hi he hw => by
          rw [List.getElem?_map, Option.map_eq_some_iff] at he
          obtain ⟨e₀, he, rfl⟩ := he
          have q := r.inputs i inp e₀ w hi he hw
          exact {
            unspent := by rw [lookup_unmarked, q.unspent]; rfl
            relative_lock := q.relative_lock
            maturity := by simp
            key_commitment := q.key_commitment
            signature := by rw [hout, hin]; exact q.signature }
        fresh := fun kv hk => (fresh_unmarked ..).mpr (r.fresh kv hk) }
    · intro inp hi e he hcb
      obtain ⟨i, hi⟩ := List.getElem?_of_mem hi
      have hlt := (List.getElem?_eq_some_iff.mp hi).1
      have q := r.inputs i inp (prev[i]'(by rw [r.prev_count]; exact hlt))
        (wits[i]'(by rw [r.witness_count]; exact hlt)) hi (by simp) (by simp)
      obtain rfl := Option.some.inj (he.symm.trans q.unspent)
      exact q.maturity hcb
  · rintro ⟨⟨prev', fee, r⟩, hm⟩
    have hres := ((spendRules_iff ..).mp r).1
    rw [resolve_unmarked, Option.map_eq_some_iff] at hres
    obtain ⟨prev, hres, rfl⟩ := hres
    refine ⟨prev, fee, ?_⟩
    exact {
      witness_count := r.witness_count, prev_count := resolve_length hres
      distinct_inputs := r.distinct_inputs, max_in := by rw [← hin]; exact r.max_in
      max_out := r.max_out, conservation := by rw [← hin]; exact r.conservation
      absolute_lock := r.absolute_lock, one_burn := r.one_burn
      inputs := fun i inp e w hi he hw => by
        have q := r.inputs i inp { e with isCoinbase := false } w hi
          (by rw [List.getElem?_map, he]; rfl) hw
        have hu := (resolve_iff.mp hres).2 i inp e hi he
        exact {
          unspent := hu
          relative_lock := q.relative_lock
          maturity := fun hc => hm inp (List.mem_of_getElem? hi) e hu hc
          key_commitment := q.key_commitment
          signature := by have := q.signature; rw [hout, hin] at this; exact this }
      fresh := fun kv hk => (fresh_unmarked ..).mp (r.fresh kv hk) }

/-! ## Induction along a chain -/

theorem connectFrom_append {r : Rules} {env : Env} {h : Nat} {u u' : Utxo} {xs : List BlockTxs}
    {b : BlockTxs} : connectFrom r env h u (xs ++ [b]) = some u' ↔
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
theorem chain_induction {env : Env} {P : List BlockTxs → Utxo → Prop} (h0 : P [] [])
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

theorem replay_steps : ReplayStmt where
  spends_nil _ _ _ := rfl
  spends_cons env h u t b u' fees := by
    constructor
    · exact runSpends_cons
    · rintro ⟨s, u₁, f₁, f₂, h1, h2, h3, rfl⟩
      simp only [replay, rules] at h2 h3 ⊢
      simp [runSpends, h1, h2, h3]
  chain_nil _ := rfl
  chain_snoc env blocks b u' := by
    simp only [replay, connectChain, connectFrom_append]
    rw [Nat.add_comm 1]

theorem scheduled_step (n : Nat) : MonetaryInvariants.scheduledSupplyAfter n +
    MonetaryInvariants.subsidyAtHeight (n + 1) = MonetaryInvariants.scheduledSupplyAfter (n + 1) :=
  Nat.add_sub_cancel' (MonetaryInvariants.supply_monotone n (n + 1) (Nat.le_succ n))

theorem chain_supply : ChainSupplyStmt := by
  intro env bs u h
  have key : utxoValue u + (bs.map blockBurn).sum ≤
      MonetaryInvariants.scheduledSupplyAfter bs.length := by
    refine (chain_induction (P := fun bs u => (u.map (·.1)).Nodup ∧
      utxoValue u + (bs.map blockBurn).sum ≤
        MonetaryInvariants.scheduledSupplyAfter bs.length) ?_ ?_ bs u h).2
    · simp [utxoValue]
    · intro bs u b u' _ ⟨hn, hv⟩ hb
      obtain ⟨hn', _, _, _, _, _, h1⟩ := block_conserves env _ u b u' hn hb
      have h2 := scheduled_step bs.length
      refine ⟨hn', ?_⟩
      simp only [List.map_append, List.sum_append, List.length_append, List.map_cons,
        List.map_nil, List.sum_cons, List.sum_nil, List.length_cons, List.length_nil, Nat.zero_add]
      omega
  exact ⟨key, Nat.lt_of_le_of_lt key (MonetaryInvariants.supply_strict_cap _)⟩

/-! ## Where entries come from

`hist` is every transaction applied so far, with the height it was applied at.
-/

abbrev Hist := List (Nat × Transaction)

/-- Invariant of the set after applying `hist`. -/
structure Inv (env : Env) (hist : Hist) (u : Utxo) : Prop where
  origin : ∀ kv ∈ u, ∃ p ∈ hist, kv.1.txid = txid env.hash p.2.base ∧
    (outputsOf p.2.base)[kv.1.vout.1]? = some (.spendable kv.2.output) ∧
    kv.2.createHeight = p.1 ∧ kv.2.isCoinbase = isCoinbaseTx p.2.base

/-- The stronger invariant without a `txid` collision in `hist`. -/
structure Uniq (env : Env) (hist : Hist) (u : Utxo) : Prop where
  distinct : (hist.map (·.2.base)).Nodup
  spent_nodup : (hist.flatMap fun p => txSpent p.2.base).Nodup
  spent_gone : ∀ op ∈ hist.flatMap fun p => txSpent p.2.base, lookup u op = none
  spent_known : ∀ op ∈ hist.flatMap fun p => txSpent p.2.base, ∃ p ∈ hist, op.txid = txid env.hash p.2.base

theorem Inv.mono {env : Env} {hist : Hist} {u v : Utxo} (h : Inv env hist u) (hs : ∀ kv ∈ v, kv ∈ u) :
    Inv env hist v := ⟨fun kv hk => h.origin kv (hs kv hk)⟩

theorem Inv.add {env : Env} {hist : Hist} {u : Utxo} (h : Inv env hist u) (ht : Nat) (t : Transaction) :
    Inv env (hist ++ [(ht, t)]) (u ++ created env ht t.base) := by
  constructor
  intro kv hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨p, hp, hh⟩ := h.origin kv hk
    exact ⟨p, List.mem_append_left _ hp, hh⟩
  · exact ⟨(ht, t), by simp, mem_created hk⟩

theorem Inv.known {env : Env} {hist : Hist} {u : Utxo} (h : Inv env hist u) {op : OutPoint}
    (hl : lookup u op ≠ none) : ∃ p ∈ hist, op.txid = txid env.hash p.2.base := by
  cases he : lookup u op with
  | none => exact absurd he hl
  | some e =>
    obtain ⟨p, hp, h1, _⟩ := h.origin _ (mem_of_lookup he)
    exact ⟨p, hp, h1⟩

/-- A transaction not in `hist` creates only fresh `OutPoint`s, or collides. -/
theorem fresh_or_collision {env : Env} {hist : Hist} {u : Utxo} (h : Inv env hist u)
    {b : BaseTx} (hb : b ∉ hist.map (·.2.base)) :
    (∀ n, lookup u ⟨txid env.hash b, n⟩ = none) ∨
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
theorem Uniq.spend_new {env : Env} {hist : Hist} {u : Utxo} (h : Uniq env hist u) {s : Spend}
    (hl : ∀ i ∈ s.inputs.1, lookup u i.prevout ≠ none) :
    .spend s ∉ hist.map (·.2.base) := by
  intro hm
  obtain ⟨p, hp, hb⟩ := List.mem_map.mp hm
  obtain ⟨i, hi⟩ := List.exists_mem_of_length_pos s.inputs.2.1
  refine hl i hi (h.spent_gone _ (List.mem_flatMap.mpr ⟨p, hp, ?_⟩))
  simp only [txSpent, hb, prevouts]
  exact List.mem_map_of_mem hi

/-- One applied transaction preserves the invariants, or collides. -/
theorem Uniq.add {env : Env} {hist : Hist} {u : Utxo} (hi : Inv env hist u) (h : Uniq env hist u)
    (ht : Nat) (t : Transaction) (hnew : t.base ∉ hist.map (·.2.base))
    (hun : ∀ op ∈ txSpent t.base, lookup u op ≠ none) (hnd : (txSpent t.base).Nodup) :
    Uniq env (hist ++ [(ht, t)]) (removeSpent u (txSpent t.base) ++ created env ht t.base) ∨
      TxidCollision env ((hist ++ [(ht, t)]).map (·.2.base)) := by
  by_cases hc : TxidCollision env ((hist ++ [(ht, t)]).map (·.2.base))
  · exact .inr hc
  refine .inl ?_
  have hknown : ∀ op ∈ (hist ++ [(ht, t)]).flatMap (fun p => txSpent p.2.base),
      ∃ p ∈ hist, op.txid = txid env.hash p.2.base := by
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
    have h1 : (if op ∈ txSpent t.base then none else lookup u op) = none := by
      split
      · rfl
      · next hno =>
        simp only [List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil,
          List.mem_append] at hop
        exact h.spent_gone op (hop.resolve_right hno)
    rw [h1, Option.none_or, lookup_none_iff]
    intro hm
    obtain ⟨kv, hk, hkv⟩ := List.mem_map.mp hm
    have hk1 := (mem_created hk).1
    have hm' : p.2.base ∈ hist.map (·.2.base) := List.mem_map_of_mem (f := fun p => p.2.base) hp
    refine hc ⟨t.base, by simp, p.2.base, ?_, fun he => hnew (he ▸ hm'), ?_⟩
    · rw [List.map_append]; exact List.mem_append_left _ hm'
    · rw [← hid, ← hkv, hk1]
  · intro op hop
    obtain ⟨p, hp, hid⟩ := hknown op hop
    exact ⟨p, List.mem_append_left _ hp, hid⟩

/-- The transactions of a chain, with heights starting at `h`. -/
def histFrom : Nat → List BlockTxs → Hist
  | _, [] => []
  | h, b :: rest => b.map (fun t => (h, t)) ++ histFrom (h + 1) rest

theorem histFrom_append (h : Nat) (xs : List BlockTxs) (b : BlockTxs) :
    histFrom h (xs ++ [b]) = histFrom h xs ++ b.map fun t => (h + xs.length, t) := by
  induction xs generalizing h with
  | nil => simp [histFrom]
  | cons x xs ih =>
    simp only [List.cons_append, histFrom, ih, List.length_cons, List.append_assoc]
    rw [show h + 1 + xs.length = h + (xs.length + 1) by omega]

theorem histFrom_bases (h : Nat) (xs : List BlockTxs) :
    (histFrom h xs).map (·.2.base) = basesOf xs := by
  induction xs generalizing h with
  | nil => rfl
  | cons x xs ih =>
    simp only [histFrom, List.map_append, ih, List.map_map, basesOf, List.flatten_cons]
    rfl

theorem histFrom_spent (h : Nat) (xs : List BlockTxs) :
    ((histFrom h xs).flatMap fun p => txSpent p.2.base) = xs.flatMap blockSpent := by
  induction xs generalizing h with
  | nil => rfl
  | cons x xs ih =>
    simp only [histFrom, List.flatMap_append, ih, List.flatMap_cons, List.flatMap_map]
    rfl

theorem mem_histFrom {h : Nat} {xs : List BlockTxs} {p : Nat × Transaction} (hp : p ∈ histFrom h xs) :
    ∃ m b, xs[m]? = some b ∧ p.2 ∈ b ∧ p.1 = h + m := by
  induction xs generalizing h with
  | nil => simp [histFrom] at hp
  | cons x xs ih =>
    rcases List.mem_append.mp hp with hp | hp
    · obtain ⟨t, h1, h2⟩ := List.mem_map.mp hp
      exact ⟨0, x, by simp, by rw [← h2]; exact h1, by rw [← h2]; simp⟩
    · obtain ⟨m, b, h1, h2, h3⟩ := ih hp
      exact ⟨m + 1, b, by simpa using h1, h2, by omega⟩

theorem spend_unspent {env : Env} {h : Nat} {u u' : Utxo} {s : Spend}
    {wits : List InputWitness} {fee : Nat} (ha : applySpend env h u s wits = some (u', fee)) :
    ∀ i ∈ s.inputs.1, lookup u i.prevout ≠ none := by
  obtain ⟨prev, hr, r, _⟩ := spend_accept ha
  intro i hi
  obtain ⟨n, hn⟩ := List.getElem?_of_mem hi
  have hlt : n < prev.length := by
    rw [r.prev_count]; exact (List.getElem?_eq_some_iff.mp hn).1
  rw [(resolve_iff.mp hr).2 n i prev[n] hn (by simp)]
  simp

/-- What `InputProvenanceStmt` says about one applied transaction. -/
def Sourced (env : Env) (hist : Hist) (h : Nat) (t : Transaction) : Prop :=
  ∀ s, t.base = .spend s → ∀ (i : Nat) (inp : TxIn), s.inputs.1[i]? = some inp →
    ∃ p ∈ hist, ∃ (o : Spendable) (w : InputWitness), txid env.hash p.2.base = inp.prevout.txid ∧
      (outputsOf p.2.base)[inp.prevout.vout.1]? = some (.spendable o) ∧
      p.1 + inp.minAge.1 ≤ h ∧ (isCoinbaseTx p.2.base = true → p.1 + COINBASE_MATURITY ≤ h) ∧
      t.witness.1[i]? = some w ∧ singleSigLockingDigest env.hash w.scheme w.pubkey = o.lockingDigest

theorem spend_sourced {env : Env} {hist : Hist} {h : Nat} {u u' : Utxo} {t : Transaction}
    {s : Spend} {fee : Nat} (hi : Inv env hist u) (hb : t.base = .spend s)
    (ha : applySpend env h u s t.witness.1 = some (u', fee)) : Sourced env hist h t := by
  obtain ⟨prev, hr, r, _⟩ := spend_accept ha
  intro s' hb' i inp hinp
  rw [hb] at hb'; cases hb'
  have hlt := (List.getElem?_eq_some_iff.mp hinp).1
  have he : prev[i]? = some (prev[i]'(by rw [r.prev_count]; exact hlt)) := by simp
  have hw : t.witness.1[i]? = some (t.witness.1[i]'(by rw [r.witness_count]; exact hlt)) := by simp
  have ir := r.inputs i inp _ _ hinp he hw
  obtain ⟨p, hp, h1, h2, h3, h4⟩ := hi.origin _ (mem_of_lookup ir.unspent)
  refine ⟨p, hp, _, _, h1.symm, h2, ?_, ?_, hw, ir.key_commitment⟩
  · rw [← h3]; exact ir.relative_lock
  · intro hc; rw [← h3]; exact ir.maturity (by rw [h4]; exact hc)

/-- Running spends preserves both invariants, and each spend is sourced. -/
theorem runSpends_inv {env : Env} {h : Nat} {txs : BlockTxs} {hist : Hist} {u u' : Utxo} {f : Nat}
    (hi : Inv env hist u) (hr : runSpends env h u txs = some (u', f)) :
    Inv env (hist ++ txs.map fun t => (h, t)) u' ∧
      (∀ k t, txs[k]? = some t → Sourced env (hist ++ (txs.take k).map fun t => (h, t)) h t) ∧
      (Uniq env hist u → Uniq env (hist ++ txs.map fun t => (h, t)) u' ∨
        TxidCollision env ((hist ++ txs.map fun t => (h, t)).map (·.2.base))) := by
  induction txs generalizing hist u f with
  | nil => simp [runSpends] at hr; simp [← hr.1, hi]; exact fun h => .inl h
  | cons t rest ih =>
    obtain ⟨s, u₁, fee, fees, hb, h1, h2, rfl⟩ := runSpends_cons hr
    obtain ⟨prev, hres, r, hu1⟩ := spend_accept h1
    have hsp : txSpent t.base = prevouts s := by rw [hb]; rfl
    have hi1 : Inv env (hist ++ [(h, t)]) u₁ := by
      rw [hu1, ← hb]
      exact (hi.mono (fun kv hk => (mem_removeSpent.mp hk).1)).add h t
    have hl : (hist ++ (t :: rest).map fun t => (h, t)) =
        (hist ++ [(h, t)]) ++ rest.map fun t => (h, t) := by simp
    obtain ⟨g1, g2, g3⟩ := ih hi1 h2
    rw [hl]
    refine ⟨g1, ?_, ?_⟩
    · intro k t' ht
      cases k with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at ht
        subst ht
        simpa using spend_sourced hi hb h1
      | succ k =>
        have := g2 k t' (by simpa using ht)
        simpa using this
    · intro hq
      have hun := spend_unspent h1
      rcases hq.add hi h t (by rw [hb]; exact hq.spend_new hun)
        (by
          intro op hop
          rw [hsp] at hop
          obtain ⟨i, hi', rfl⟩ := List.mem_map.mp hop
          exact hun i hi')
        (by rw [hsp]; exact r.distinct_inputs) with hq1 | hc
      · exact g3 (by rw [hu1, ← hsp, ← hb]; exact hq1)
      · refine .inr (hc.mono ?_)
        intro a ha
        rw [List.map_append]
        exact List.mem_append_left _ ha

/-- Every `Coinbase` applied so far carries its height. -/
def CbHeights (hist : Hist) : Prop :=
  ∀ p ∈ hist, ∀ c, p.2.base = .coinbase c → c.blockHeight.1 = p.1

theorem coinbase_new {hist : Hist} {h : Nat} (hh : CbHeights hist) (hlt : ∀ p ∈ hist, ∀ c,
    p.2.base = .coinbase c → p.1 < h) {c : Coinbase} (hc : c.blockHeight.1 = h) :
    .coinbase c ∉ hist.map (·.2.base) := by
  intro hm
  obtain ⟨p, hp, hb⟩ := List.mem_map.mp hm
  have h1 := hh p hp c hb
  have h2 := hlt p hp c hb
  omega

/-- `p` was applied before position `k` of the block at index `n`. -/
def Before (bs : List BlockTxs) (n k : Nat) (p : Nat × Transaction) : Prop :=
  ∃ m b' k', bs[m]? = some b' ∧ b'[k']? = some p.2 ∧ p.1 = m + 1 ∧ (m < n ∨ m = n ∧ k' < k)

/-- Everything known about a valid chain. -/
structure ChainInv (env : Env) (bs : List BlockTxs) (u : Utxo) : Prop where
  inv : Inv env (histFrom 1 bs) u
  sourced : ∀ n b k t, bs[n]? = some b → b[k]? = some t →
    ∃ hist, (∀ p ∈ hist, Before bs n k p) ∧ Sourced env hist (n + 1) t
  heights : CbHeights (histFrom 1 bs)
  uniq : Uniq env (histFrom 1 bs) u ∨ TxidCollision env (basesOf bs)

theorem hist_height_le {bs : List BlockTxs} : ∀ p ∈ histFrom 1 bs, p.1 ≤ bs.length := by
  intro p hp
  obtain ⟨m, b, h1, _, h3⟩ := mem_histFrom hp
  have := (List.getElem?_eq_some_iff.mp h1).1
  omega

/-- After the spends `pre` of the block at height `h`, no applied coinbase has
height `h`. -/
theorem no_coinbase_at {env : Env} {h : Nat} {txs : BlockTxs} {u u' : Utxo} {f : Nat}
    (hr : runSpends env h u txs = some (u', f)) : ∀ t ∈ txs, ∀ c, t.base ≠ .coinbase c := by
  induction txs generalizing u f with
  | nil => simp
  | cons t rest ih =>
    obtain ⟨s, u₁, fee, fees, hb, _, h2, _⟩ := runSpends_cons hr
    intro t' ht c
    rcases List.mem_cons.mp ht with ht | ht
    · subst ht; simp [hb]
    · exact ih h2 t' ht c

theorem coinbase_facts {env : Env} {bs : List BlockTxs} {u mid : Utxo} {pre : BlockTxs} {f : Nat}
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
        by simp [histFrom]⟩ }
  · intro bs u b u' _ ci hb
    obtain ⟨t₀, rest, c, mid, fees, rfl, hc₀, _, hch, hrun, _, _, _, rfl⟩ :=
      (block_exact env _ u b u').mp hb
    obtain ⟨g1, g2, g3⟩ := runSpends_inv ci.inv hrun
    obtain ⟨k1, k2⟩ := coinbase_facts ci.heights hrun
    -- The coinbase is written first in the block and applied last.
    have hperm : ∀ p, p ∈ (histFrom 1 bs ++ rest.map fun t => (bs.length + 1, t)) ++
        [(bs.length + 1, t₀)] ↔
        p ∈ histFrom 1 (bs ++ [t₀ :: rest]) := by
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
    have hi := g1.add (bs.length + 1) t₀
    rw [hc₀] at hi
    refine { inv := ⟨?_⟩, sourced := ?_, heights := ?_, uniq := ?_ }
    · intro kv hk
      obtain ⟨p, hp, hh⟩ := hi.origin kv hk
      exact ⟨p, (hperm p).mp hp, hh⟩
    · intro n b k t hn ht
      by_cases hlt : n < bs.length
      · rw [List.getElem?_append_left hlt] at hn
        obtain ⟨hist, h1, h2⟩ := ci.sourced n b k t hn ht
        refine ⟨hist, fun p hp => ?_, h2⟩
        obtain ⟨m, b', k', j1, j2⟩ := h1 p hp
        have := (List.getElem?_eq_some_iff.mp j1).1
        exact ⟨m, b', k', by rw [List.getElem?_append_left this]; exact j1, j2⟩
      · rw [List.getElem?_append_right (by omega)] at hn
        have hn0 : n = bs.length := by
          have := (List.getElem?_eq_some_iff.mp hn).1
          simp at this; omega
        subst hn0
        simp at hn
        subst hn
        cases k with
        | zero =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at ht
          subst ht
          exact ⟨[], by simp, by intro s he; simp [hc₀] at he⟩
        | succ k =>
          refine ⟨_, ?_, g2 k t (by simpa using ht)⟩
          intro p hp
          rcases List.mem_append.mp hp with hp | hp
          · obtain ⟨m, b', j1, j2, j3⟩ := mem_histFrom hp
            obtain ⟨k', hk'⟩ := List.getElem?_of_mem j2
            have hm := (List.getElem?_eq_some_iff.mp j1).1
            exact ⟨m, b', k', by rw [List.getElem?_append_left hm]; exact j1, hk', by omega,
              .inl hm⟩
          · obtain ⟨t', ht', rfl⟩ := List.mem_map.mp hp
            obtain ⟨k', hk'⟩ := List.getElem?_of_mem ht'
            rw [List.getElem?_take] at hk'
            split at hk'
            · next hlt' =>
              exact ⟨bs.length, t₀ :: rest, k' + 1, by simp, by simpa using hk', rfl,
                .inr ⟨rfl, by omega⟩⟩
            · simp at hk'
    · intro p hp c' hc'
      rcases List.mem_append.mp ((hperm p).mpr hp) with hp | hp
      · exact k1 p hp c' hc'
      · simp only [List.mem_singleton] at hp
        subst hp
        simp only [hc₀, BaseTx.coinbase.injEq] at hc'
        subst hc'; exact hch
    · have hbases : ∀ a, a ∈ ((histFrom 1 bs ++ rest.map fun t => (bs.length + 1, t)) ++
          [(bs.length + 1, t₀)]).map (·.2.base) →
          a ∈ basesOf (bs ++ [t₀ :: rest]) := by
        intro a ha
        obtain ⟨p, hp, rfl⟩ := List.mem_map.mp ha
        rw [← histFrom_bases 1]
        exact List.mem_map_of_mem (f := fun p => p.2.base) ((hperm p).mp hp)
      rcases ci.uniq with hq | hc
      · rcases g3 hq with hq | hc
        · rcases hq.add g1 (bs.length + 1) t₀ (by rw [hc₀]; exact coinbase_new k1 k2 hch)
            (by simp [hc₀, txSpent]) (by simp [hc₀, txSpent]) with hq | hc
          · refine .inl ?_
            have hp : ((histFrom 1 bs ++ rest.map fun t => (bs.length + 1, t)) ++
                [(bs.length + 1, t₀)]).Perm
                (histFrom 1 (bs ++ [t₀ :: rest])) := by
              rw [histFrom_append, Nat.add_comm 1, List.append_assoc]
              exact List.Perm.append_left _ (List.perm_append_singleton _ _)
            simp only [hc₀, txSpent, removeSpent_nil] at hq
            exact {
              distinct := (hp.map _).nodup_iff.mp hq.distinct
              spent_nodup := (hp.flatMap_right _).nodup_iff.mp hq.spent_nodup
              spent_gone := fun op ho =>
                hq.spent_gone op ((hp.flatMap_right _).mem_iff.mpr ho)
              spent_known := fun op ho => by
                obtain ⟨p, h1, h2⟩ := hq.spent_known op ((hp.flatMap_right _).mem_iff.mpr ho)
                exact ⟨p, hp.mem_iff.mp h1, h2⟩ }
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
  intro env bs u h n b k t s hn ht hs i inp hi
  obtain ⟨hist, h1, h2⟩ := (chain_inv bs u h).sourced n b k t hn ht
  obtain ⟨p, hp, o, w, k1, k2, k3, k4, k5, k6⟩ := h2 s hs i inp hi
  obtain ⟨m, b', k', j1, j2, j3, j4⟩ := h1 p hp
  refine ⟨m, b', k', p.2, o, w, j1, j2, j4, k1, k2, by omega, ?_, k5, k6⟩
  rintro ⟨c, hc⟩
  have := k4 (by rw [hc]; rfl)
  simp only [COINBASE_MATURITY] at this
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
        refine hq.spend_new fun i hi hn => ?_
        have := hb i hi
        rw [hn] at this; simp at this
      | coinbase c =>
        obtain ⟨k1, k2⟩ := coinbase_facts ci.heights hrun
        exact coinbase_new k1 k2 hb
    · exact .inr (key (hbases ▸ hc))
  · exact .inr (key (hc.mono fun a ha => List.mem_append_left _ ha))

/-! ## Key binding -/

theorem key_binding : KeyBindingStmt := by
  intro env h u s wits u' fee ha
  obtain ⟨prev, hr, r, _⟩ := spend_accept ha
  have hfee := ((spendRules_iff ..).mp r).2.2.2
  have hl : (prev.map (·.output)).length = s.inputs.1.length := by simp [r.prev_count]
  refine ⟨prev, hr, hl, fun i e scheme pubkey he hd => ?_⟩
  have hlt : i < s.inputs.1.length := by
    rw [← r.prev_count]; exact (List.getElem?_eq_some_iff.mp he).1
  obtain ⟨w, hw⟩ : ∃ w, wits[i]? = some w :=
    ⟨wits[i]'(by rw [r.witness_count]; exact hlt), by simp⟩
  have ir := r.inputs i s.inputs.1[i] e w (by simp) he hw
  have hsig := (inputMessage_iff hl hlt r.max_in hfee
    (fun m => env.verify w.scheme w.pubkey m w.signature = true)).mp ir.signature
  refine ⟨w, hw, ?_⟩
  by_cases hp : w.scheme = scheme ∧ w.pubkey = pubkey
  · obtain ⟨rfl, rfl⟩ := hp
    exact .inl ⟨rfl, rfl, hsig⟩
  · refine .inr ⟨fun hc => hp (by simpa using hc), ?_⟩
    exact ir.key_commitment.trans hd

theorem mismatch_rejects {env : Env} {h : Nat} {u : Utxo} {s : Spend}
    {wits : List InputWitness} {prev : List UtxoEntry} {i : Nat} {e : UtxoEntry} {w : InputWitness}
    (hr : resolve u s.inputs.1 = some prev) (he : prev[i]? = some e) (hw : wits[i]? = some w)
    (hd : singleSigLockingDigest env.hash w.scheme w.pubkey ≠ e.output.lockingDigest) :
    applySpend env h u s wits = none := by
  cases ha : applySpend env h u s wits with
  | none => rfl
  | some x =>
    obtain ⟨prev', hr', r, _⟩ := spend_accept ha
    rw [hr] at hr'; cases hr'
    have hlt : i < s.inputs.1.length := by
      rw [← r.prev_count]; exact (List.getElem?_eq_some_iff.mp he).1
    exact absurd (r.inputs i s.inputs.1[i] e w (by simp) he hw).key_commitment hd

theorem wrong_key_rejects : WrongKeyRejectsStmt := by
  intro env h u s wits prev i e w pkA hr _ he hw hd _ hne _
  exact mismatch_rejects hr he hw (by rw [hd]; exact hne)

theorem cross_scheme_rejects : CrossSchemeRejectsStmt := by
  intro env h u s wits prev i e w hr _ he hw hs hd hne _
  exact mismatch_rejects hr he hw (by rw [hd, hs]; exact hne)

end ConsensusRules.Spend

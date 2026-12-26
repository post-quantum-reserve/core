import AegisChecker.RulesSpec
import AegisChecker.Vectors

/-!
Proofs of the statements at the end of `RulesSpec.lean`. They say what a MATCH
from `check` guarantees, so a reviewer can judge the rules by these consequences
as well as by their text.
-/
namespace Aegis.Checker

theorem need_nil {b : Bool} {f : Finding} : need b f = [] ↔ b = true := by
  cases b <;> simp [need]

theorem verdict_matched {fs : List Finding} : verdict fs = .matched ↔ fs = [] := by
  unfold verdict
  cases fs with
  | nil => simp
  | cons f fs => split <;> (try split) <;> simp

theorem severity_cases (f : Finding) :
    f.severity = .reject ∨ f.severity = .hold ∨ f.severity = .wait := by
  cases f <;> simp [Finding.severity]

theorem verdict_wait {fs : List Finding} :
    verdict fs = .wait ↔ fs ≠ [] ∧ ∀ f ∈ fs, f.severity = .wait := by
  unfold verdict
  by_cases hr : fs.any (fun f => f.severity == .reject) = true
  · obtain ⟨f, hf, hs⟩ := List.any_eq_true.mp hr
    simp only [beq_iff_eq] at hs
    simp only [hr, ite_true, reduceCtorEq, false_iff, not_and]
    exact fun _ hall => by have := hall f hf; rw [hs] at this; cases this
  · by_cases hh : fs.any (fun f => f.severity == .hold) = true
    · obtain ⟨f, hf, hs⟩ := List.any_eq_true.mp hh
      simp only [beq_iff_eq] at hs
      simp only [hr, hh, ite_true, Bool.false_eq_true, ite_false, reduceCtorEq, false_iff,
        not_and]
      exact fun _ hall => by have := hall f hf; rw [hs] at this; cases this
    · simp only [hr, hh, Bool.false_eq_true, ite_false]
      simp only [List.any_eq_true, beq_iff_eq, not_exists, not_and] at hr hh
      have hw : ∀ f ∈ fs, f.severity = .wait := fun f hf => by
        rcases severity_cases f with h | h | h
        · exact absurd h (hr f hf)
        · exact absurd h (hh f hf)
        · exact h
      cases fs with
      | nil => simp
      | cons g gs => simpa using hw

theorem verdict_reject {fs : List Finding} {f : Finding} (h : f ∈ fs)
    (hs : f.severity = .reject) : verdict fs = .reject := by
  have hany : fs.any (fun f => f.severity == .reject) = true :=
    List.any_eq_true.mpr ⟨f, h, by simp [hs]⟩
  simp [verdict, hany]

theorem match_iff_no_findings : MatchIffNoFindingsStmt := fun _ _ => verdict_matched

theorem reject_dominates : RejectDominatesStmt := fun _ _ _ h hs => verdict_reject h hs

theorem wait_only : WaitOnlyStmt := fun _ _ => verdict_wait

theorem waiver : WaiverStmt := by
  intro ctx p c hw
  unfold waived holdFor at hw
  cases hh : ctx.hold with
  | none => simp [hh] at hw
  | some h =>
    by_cases ht : h.txid = p.txid
    · simp only [hh, ht, ite_true, Bool.and_eq_true, decide_eq_true_eq] at hw
      obtain ⟨⟨⟨hc, hs⟩, hn⟩, hm⟩ := hw
      refine ⟨h, rfl, ht, ?_, hs, hn, hm⟩
      unfold covers at hc
      obtain ⟨⟨k, v⟩, hmem, hkv⟩ := List.any_eq_true.mp hc
      simp only [Bool.and_eq_true, beq_iff_eq] at hkv
      obtain ⟨rfl, hl⟩ := hkv
      refine ⟨v, hmem, ?_⟩
      cases hlim : capLimit ctx k with
      | none => rw [hlim] at hl; simp at hl
      | some l => rw [hlim] at hl; exact ⟨l, rfl, by simpa using hl⟩
    · simp [hh, ht] at hw

/-- The pieces of `findings` that a MATCH forces empty. -/
theorem nil_parts {ctx : Context} {p : Psbt} (h : check ctx p = .matched) :
    txFindings ctx p = [] ∧
    intendedFindings ctx p = [] ∧
    duplicateFindings p = [] ∧
    rangeFindings ctx p = [] ∧
    payeeCapFindings ctx p = [] ∧
    (∀ i ∈ p.inputs, inputFindings ctx p i = []) ∧
    (∀ o ∈ p.outputs, outputFindings ctx p o = []) ∧
    (match fundingAll ctx p with
     | some fs => amountFindings ctx p fs
     | none => partialAmountFindings ctx p) = [] := by
  have h' := (match_iff_no_findings ctx p).mp h
  simp only [findings, List.append_eq_nil_iff, List.flatMap_eq_nil_iff] at h'
  exact ⟨h'.1.1.1.1.1.1.1.1, h'.1.1.1.1.1.1.2, h'.1.1.1.1.1.2, h'.1.1.1.1.2, h'.1.1.1.2,
    h'.1.1.2, h'.1.2, h'.2⟩

theorem locate_some {a : Account} {s : Bytes} {k : DerivedKey} (h : locate a s = some k) :
    k ∈ a.keys ∧ k.script = s ∧ k.index < bound a k.chain := by
  have hp := List.find?_some h
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hp
  exact ⟨List.mem_of_find?_eq_some h, hp.1, hp.2⟩

theorem payeeOf_some {ctx : Context} {s : Bytes} {e : Payee} (h : payeeOf ctx s = some e) :
    e ∈ ctx.payees ∧ s ∈ e.scripts := by
  have hp := List.find?_some h
  simp only [List.contains_iff_mem] at hp
  exact ⟨List.mem_of_find?_eq_some h, hp⟩

theorem isPayee_false {ctx : Context} {p : Psbt} {o : Output} (h : isPayee ctx p o = false) :
    payeeOf ctx o.txout.script = none := by
  unfold isPayee classify at h
  cases hp : payeeOf ctx o.txout.script with
  | none => rfl
  | some e => simp [hp] at h

theorem fresh_true {ctx : Context} {p : Psbt} {c : Chain} {s : Bytes} (h : fresh ctx p c s = true) :
    s ∉ ctx.chain.used ∧ (c = .internal ∨ reservedElsewhere ctx p s = false) ∧ s ∉ spentScripts ctx p := by
  simp [fresh] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

theorem classify_cases (ctx : Context) (p : Psbt) (o : Output) :
    (∃ e, classify ctx p o = .payee e ∧ payeeOf ctx o.txout.script = some e) ∨
    (∃ k, classify ctx p o = .change k ∧ locate ctx.account o.txout.script = some k ∧
      fresh ctx p k.chain o.txout.script = true ∧ k.chain = .internal) ∨
    (∃ k, classify ctx p o = .self k ∧ locate ctx.account o.txout.script = some k ∧
      fresh ctx p k.chain o.txout.script = true ∧ k.chain = .external) ∨
    classify ctx p o = .unknown := by
  unfold classify
  split
  · rename_i e he; exact Or.inl ⟨e, rfl, he⟩
  · split
    · rename_i k hk
      split
      · rename_i hf
        split
        · rename_i hc; exact Or.inr (Or.inl ⟨k, rfl, hk, hf, hc⟩)
        · rename_i hc; exact Or.inr (Or.inr (Or.inl ⟨k, rfl, hk, hf, hc⟩))
      · exact Or.inr (Or.inr (Or.inr rfl))
    · exact Or.inr (Or.inr (Or.inr rfl))

theorem match_outputs : MatchOutputsStmt := by
  intro ctx p h o ho
  have hnil := (nil_parts h).2.2.2.2.2.2.1 o ho
  unfold outputFindings at hnil
  simp only [List.append_eq_nil_iff] at hnil
  obtain ⟨⟨⟨_, _⟩, hcls⟩, _⟩ := hnil
  rcases classify_cases ctx p o with ⟨e, hc, hp⟩ | ⟨k, hc, hl, hf, hch⟩ | ⟨k, hc, hl, hf, hch⟩ | hc
  · rw [hc] at hcls
    simp only [List.append_eq_nil_iff, need_nil, decide_eq_true_eq] at hcls
    exact Or.inl ⟨e, (payeeOf_some hp).1, (payeeOf_some hp).2, hcls.1⟩
  · obtain ⟨hk, hks, hki⟩ := locate_some hl
    obtain ⟨hu, hr, hs⟩ := fresh_true hf
    exact Or.inr ⟨k, hk, hks, hki, hu, hr, hs, Or.inl hch⟩
  · obtain ⟨hk, hks, hki⟩ := locate_some hl
    obtain ⟨hu, hr, hs⟩ := fresh_true hf
    rw [hc] at hcls
    simp only [List.append_eq_nil_iff, need_nil, Bool.not_eq_true'] at hcls
    refine Or.inr ⟨k, hk, hks, hki, hu, hr, hs, Or.inr ?_⟩
    intro o' ho'
    apply isPayee_false
    have hall := hcls.1
    unfold hasPayee at hall
    simp only [List.any_eq_false] at hall
    simpa using hall o' ho'
  · rw [hc] at hcls
    simp at hcls

theorem fundingAll_some {ctx : Context} {p : Psbt} {fs : List TxOut}
    (h : fundingAll ctx p = some fs) :
    fs = p.inputs.filterMap (funding ctx p) := by
  unfold fundingAll at h
  split at h
  · exact (Option.some.inj h).symm
  · contradiction

theorem nodup_of_no_duplicates {p : Psbt} (h : duplicateFindings p = []) :
    (p.inputs.map Input.prevout).Nodup := by
  unfold duplicateFindings at h
  simp only [List.map_eq_nil_iff, List.filter_eq_nil_iff, decide_eq_true_eq, Nat.not_lt] at h
  rw [List.nodup_iff_count]
  intro a
  by_cases ha : a ∈ p.inputs.map Input.prevout
  · exact h a ha
  · rw [List.count_eq_zero_of_not_mem ha]; exact Nat.zero_le _

theorem match_amounts : MatchAmountsStmt := by
  intro ctx p h
  obtain ⟨htx, _, hdup, _, hpc, hin, _, hamt⟩ := nil_parts h
  have hall : p.inputs.all (fun i => (funding ctx p i).isSome) = true := by
    rw [List.all_eq_true]
    intro i hi
    have := hin i hi
    unfold inputFindings at this
    simp only [List.append_eq_nil_iff, need_nil] at this
    exact this.1.1.1.1.2
  have hf : fundingAll ctx p = some (p.inputs.filterMap (funding ctx p)) := by
    simp only [fundingAll, hall, ite_true]
  rw [hf] at hamt
  refine ⟨_, hf, ?_, ?_⟩
  · intro t ht
    rw [List.mem_filterMap] at ht
    obtain ⟨i, hi, hfi⟩ := ht
    have := hin i hi
    unfold inputFindings at this
    simp only [List.append_eq_nil_iff, hfi] at this
    have h3 := this.1.1.1.2
    cases hl : locate ctx.account t.script with
    | none => simp [hl] at h3
    | some k => rfl
  · simp only at hamt
    unfold amountFindings at hamt
    dsimp only at hamt
    split at hamt
    · rename_i hg
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hg
      split at hamt
      · rename_i hle
        simp only [List.append_eq_nil_iff, need_nil, decide_eq_true_eq] at hamt
        obtain ⟨hfee, hdc⟩ := hamt
        unfold feeLimit at hfee
        unfold payeeCapFindings at hpc
        simp only [List.append_eq_nil_iff, List.map_eq_nil_iff, List.filter_eq_nil_iff] at hpc
        obtain ⟨⟨hpayee, hpd⟩, hpm⟩ := hpc
        unfold txFindings at htx
        simp only [List.append_eq_nil_iff, need_nil] at htx
        obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, _⟩, _⟩, _⟩, hni⟩, hno⟩, _⟩, _⟩, _⟩, _⟩, _⟩ := htx
        refine ⟨hle, hg.1.2, Nat.le_trans hfee (Nat.min_le_right _ _),
          Nat.le_trans hfee (Nat.min_le_left _ _), ?_, nodup_of_no_duplicates hdup,
          by simpa using hni, by simpa using hno, ?_, ?_, ?_⟩
        · unfold debitCapFindings at hdc
          cases ho : ownerOnly ctx p
          · simp only [ho, Bool.false_eq_true, ite_false, List.append_eq_nil_iff, need_nil,
              Bool.or_eq_true, decide_eq_true_eq] at hdc
            obtain ⟨⟨hpay, hday⟩, hmonth⟩ := hdc
            exact Or.inr ⟨hpay, hday, hmonth⟩
          · exact Or.inl rfl
        · intro e he c hc
          have := hpayee e he
          cases hw : waived ctx p (.payee e.name)
          · simp only [hc, hw] at this
            exact Or.inl (by simpa using this)
          · exact Or.inr rfl
        · intro e he c hc
          have := hpd e he
          cases hw : waived ctx p (.payeeDay e.name)
          · simp only [hc, hw, Bool.not_false, Bool.and_true, Bool.and_eq_true,
              decide_eq_true_eq, not_and, Nat.not_lt] at this
            simp only [Bool.false_eq_true, or_false]
            omega
          · exact Or.inr (Or.inr rfl)
        · intro e he c hc
          have := hpm e he
          cases hw : waived ctx p (.payeeMonth e.name)
          · simp only [hc, hw, Bool.not_false, Bool.and_true, Bool.and_eq_true,
              decide_eq_true_eq, not_and, Nat.not_lt] at this
            simp only [Bool.false_eq_true, or_false]
            omega
          · exact Or.inr (Or.inr rfl)
      · simp at hamt
    · simp at hamt

theorem sum_filter_le {α : Type} (f : α → Nat) {a b : α → Bool} (h : ∀ x, a x = true → b x = true) :
    ∀ l : List α, ((l.filter a).map f).sum ≤ ((l.filter b).map f).sum
  | [] => Nat.le_refl _
  | x :: xs => by
    have ih := sum_filter_le f h xs
    by_cases ha : a x = true
    · simp only [List.filter_cons, ha, h x ha, ite_true, List.map_cons, List.sum_cons]; omega
    · by_cases hb : b x = true
      · simp only [List.filter_cons, ha, hb, ite_true, List.map_cons, List.sum_cons,
          Bool.false_eq_true, ite_false]; omega
      · simpa only [List.filter_cons, ha, hb, Bool.false_eq_true, ite_false] using ih

theorem sum_map_le {α : Type} {f g : α → Nat} (h : ∀ x, f x ≤ g x) :
    ∀ l : List α, (l.map f).sum ≤ (l.map g).sum
  | [] => Nat.le_refl _
  | x :: xs => by
    have := sum_map_le h xs
    have := h x
    simp only [List.map_cons, List.sum_cons]; omega

theorem onName_of_mem {ctx : Context} {e : Payee} (he : e ∈ ctx.payees) (s : Bytes)
    (h : e.scripts.contains s = true) : onName ctx e s = true :=
  List.any_eq_true.mpr ⟨e, he, by rw [h]; simp⟩

theorem paysTo_le {ctx : Context} {e : Payee} (he : e ∈ ctx.payees) (p : Psbt) :
    paysTo p e.scripts ≤ paidTo ctx p e := by
  simp only [paysTo, paidTo, sumValues, List.map_map]
  exact sum_filter_le _ (fun o h => onName_of_mem he _ h) _

theorem approvedTo_le {ctx : Context} {e : Payee} (he : e ∈ ctx.payees) (p : Psbt) (len : Nat) :
    approvedTo ctx p e.scripts len ≤ payeeWindowTotal ctx p e len := by
  unfold approvedTo payeeWindowTotal counted
  refine sum_map_le (fun h => ?_) _
  refine sum_filter_le Paid.amount (fun q hq => ?_) h.paid
  exact Bool.or_eq_true_iff.mpr (Or.inr (onName_of_mem he _ hq))

theorem match_address_caps : MatchAddressCapsStmt := by
  intro ctx p hm e he hpos
  obtain ⟨_, -, -, -, -, -, -, -, -, -, -, -, hday, hmonth⟩ := match_amounts ctx p hm
  have h1 := paysTo_le he p
  have h2 := approvedTo_le he p day
  have h3 := approvedTo_le he p (30 * day)
  refine ⟨fun c hc => ?_, fun c hc => ?_⟩
  · rcases hday e he c hc with h | h | h
    · omega
    · exact Or.inl (by omega)
    · exact Or.inr h
  · rcases hmonth e he c hc with h | h | h
    · omega
    · exact Or.inl (by omega)
    · exact Or.inr h

theorem relativeLock_ok {ctx : Context} {i : Input} (h : relativeLockFindings ctx i = [])
    (hf : relativeLock i.sequence = true → ctx.now ≤ ctx.chain.syncedAt + 3600) :
    relativeLockSatisfied ctx i = true := by
  unfold relativeLockFindings at h
  unfold relativeLockSatisfied
  cases hr : relativeLock i.sequence
  · simp
  · rw [hr] at h
    simp only [ite_true] at h
    cases ht : timeBased i.sequence
    · rw [ht] at h
      simp only [Bool.false_eq_true, ite_false] at h
      cases hc : ctx.chain.confirmations.lookup i.prevout with
      | none => rw [hc] at h; simp at h
      | some c =>
        rw [hc] at h
        simp only [need_nil, Bool.or_eq_true, decide_eq_true_eq] at h
        have := hf hr
        simp only [Bool.not_true, Bool.false_or, Bool.not_false, Bool.true_and, decide_eq_true_eq]
        omega
    · rw [ht] at h
      simp at h

theorem match_silent_fields : MatchSilentFieldsStmt := by
  intro ctx p h
  obtain ⟨htx, _, _, _, _, hin, _, _⟩ := nil_parts h
  unfold txFindings at htx
  simp only [List.append_eq_nil_iff, need_nil, beq_iff_eq] at htx
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, _⟩, _⟩, hstale⟩, _⟩, _⟩, _⟩, hver⟩, hlt⟩, hrbf⟩, hsplit⟩ := htx
  refine ⟨hver, hlt, ?_, ?_, ?_⟩
  · intro i hi
    have := hin i hi
    unfold inputFindings at this
    simp only [List.append_eq_nil_iff, need_nil] at this
    refine ⟨relativeLock_ok this.2 (fun hr => ?_), this.1.2⟩
    simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hstale
    rcases hstale with ⟨⟨_, hany⟩, _⟩ | hfr
    · have : p.inputs.any (fun i => relativeLock i.sequence) = true :=
        List.any_eq_true.mpr ⟨i, hi, hr⟩
      simp_all
    · exact hfr
  · simpa using hsplit
  · intro hr
    simpa [hr] using hrbf

theorem match_payee_amounts : MatchPayeeAmountsStmt := by
  intro ctx p h
  obtain ⟨_, hint, _, _, _, _, hout, _⟩ := nil_parts h
  refine ⟨?_, ?_⟩
  · intro o ho
    have hnil := hout o ho
    unfold outputFindings at hnil
    simp only [List.append_eq_nil_iff, need_nil, decide_eq_true_eq] at hnil
    exact hnil.1.1.2
  · intro i hi
    unfold intendedFindings at hint
    rw [hi] at hint
    simp only [List.append_eq_nil_iff, List.map_eq_nil_iff, List.filter_eq_nil_iff] at hint
    obtain ⟨⟨⟨hfind, hcount⟩, hscript⟩, hother⟩ := hint
    refine ⟨?_, by simpa [need_nil] using hcount, ?_⟩
    · cases hf : ctx.payees.find? (fun e => e.name == i.payee) with
      | none => rw [hf] at hfind; simp at hfind
      | some e =>
        rw [hf] at hfind
        simp only [need_nil, beq_iff_eq] at hfind
        have hp := List.find?_some hf
        simp only [beq_iff_eq] at hp
        exact ⟨e, List.mem_of_find?_eq_some hf, hp, hfind⟩
    · intro o ho e he
      have := hother o ho
      simp only [he, bne_iff_ne, ne_eq, Decidable.not_not] at this
      refine ⟨this, fun s hs => ?_⟩
      rw [hs] at hscript
      simp only [need_nil, List.all_eq_true, List.mem_filter, beq_iff_eq] at hscript
      exact hscript o ⟨ho, by simp [he]⟩

/-! ## Non-vacuity (lesson L-261216-qzii)

Each statement's hypothesis is reachable, and a permissive candidate fails it:
the accept-all checker for the checker-parameterised statements, and the
always-true waiver for `WaiverFor`. The counterexamples are vector fixtures. -/

section NonVacuity

open Vectors

/-- The permissive candidate: MATCH for everything. -/
def acceptAll : Context → Psbt → Decision := fun _ _ => .matched

theorem match_reachable : check ctx baseline = .matched := by decide +kernel

theorem wait_reachable : check r_day_cap.ctx r_day_cap.psbt = .wait := by decide +kernel

theorem reject_reachable :
    Finding.feeOverCap 9000 3525 ∈ findings ctx p01_06.psbt ∧ check ctx p01_06.psbt = .reject := by
  decide +kernel

theorem waiver_reachable : waived (heldCtx heldDay) baseline .day = true := by decide +kernel

theorem acceptAll_fails_match_iff : ¬ MatchIffNoFindingsFor acceptAll := by
  intro h
  have := (h ctx p01_06.psbt).mp rfl
  revert this
  decide +kernel

theorem acceptAll_fails_reject_dominates : ¬ RejectDominatesFor acceptAll := by
  intro h
  have := h ctx p01_06.psbt (.feeOverCap 9000 3525) reject_reachable.1 rfl
  cases this

theorem acceptAll_fails_wait_only : ¬ WaitOnlyFor acceptAll := by
  intro h
  have := (h r_day_cap.ctx r_day_cap.psbt).mpr (by decide +kernel)
  cases this

theorem anyWaiver_fails_waiver : ¬ WaiverFor (fun _ _ _ => true) := by
  intro h
  obtain ⟨r, hr, -⟩ := h ctx baseline .payment rfl
  have hn : ctx.hold = none := rfl
  rw [hn] at hr
  cases hr

/-- An output to an address that is neither enrolled nor the owner's. -/
theorem acceptAll_fails_match_outputs : ¬ MatchOutputsFor acceptAll := by
  intro h
  have hm : pay 50000 attacker ∈ p01_01.psbt.outputs := List.mem_cons_self
  rcases h ctx p01_01.psbt rfl _ hm with ⟨e, he, hs, -⟩ | ⟨k, hk, hks, -⟩
  · have hp : e = payee := by simpa [Vectors.ctx] using he
    subst hp
    revert hs
    decide +kernel
  · have hall : ∀ k ∈ ctx.account.keys, k.script ≠ (pay 50000 attacker).txout.script := by
      decide +kernel
    exact hall k hk hks

/-- A fee of 9,000 over the 3,525 rate cap. -/
theorem acceptAll_fails_match_amounts : ¬ MatchAmountsFor acceptAll := by
  intro h
  obtain ⟨fs, hf, -, -, -, -, hrate, -⟩ := h ctx p01_06.psbt rfl
  have hc : fundingAll ctx p01_06.psbt = some fund1.outputs := by decide +kernel
  rw [hc] at hf
  cases hf
  revert hrate
  decide +kernel

/-- Transaction version 1. -/
theorem acceptAll_fails_match_silent_fields : ¬ MatchSilentFieldsFor acceptAll := by
  intro h
  have := (h ctx p01_29.psbt rfl).1
  revert this
  decide +kernel

/-- A 100-sat output, below the 294-sat P2WPKH dust threshold. -/
theorem acceptAll_fails_match_payee_amounts : ¬ MatchPayeeAmountsFor acceptAll := by
  intro h
  have hm : pay 100 ∈ (psbt [in0] [pay 100, change0 198900]).outputs := List.mem_cons_self
  have := (h ctx (psbt [in0] [pay 100, change0 198900]) rfl).1 _ hm
  revert this
  decide +kernel

/-! Conditional clauses: each is reached on MATCH, and refutes accept-all on its
own, on a fixture where the statement's other clauses hold, so weakening the
clause would break the refutation. -/

theorem intended_match_reachable : check ctxBip21 r_bip21_match.psbt = .matched := by decide +kernel

theorem rbf_off_match_reachable : check r_rbf_disallowed.ctx baseline = .matched := by decide +kernel

theorem payee_window_match_reachable :
    check ctxPayeeOverMonth r_payee_cap_uninvolved.psbt = .matched := by decide +kernel

/-- A BIP 21 request for `bobScript` paid to the payee's other address. -/
theorem acceptAll_fails_match_payee_amounts_intended : ¬ MatchPayeeAmountsFor acceptAll := by
  intro h
  have hm : pay 50000 ∈ baseline.outputs := List.mem_cons_self
  have hi := ((h ctxBip21 baseline rfl).2 _ rfl).2.2 _ hm
  have hp : payeeOf ctxBip21 (pay 50000).txout.script =
      some { payee with scripts := [payeeScript, bobScript] } := rfl
  have := (hi _ hp).2 bobScript rfl
  revert this
  decide +kernel

/-- RBF signalled with RBF turned off. -/
theorem acceptAll_fails_match_silent_fields_rbf : ¬ MatchSilentFieldsFor acceptAll := by
  intro h
  have := (h r_rbf_disallowed.ctx p01_21.psbt rfl).2.2.2.2 rfl
  revert this
  decide +kernel

/-- A payment to a payee already over its 30-day cap. -/
theorem acceptAll_fails_match_amounts_payee_window : ¬ MatchAmountsFor acceptAll := by
  intro h
  obtain ⟨_, -, -, -, -, -, -, -, -, -, -, -, -, hm⟩ := h ctxPayeeOverMonth baseline rfl
  have := hm _ List.mem_cons_self 100000 rfl
  revert this
  decide +kernel

/-- The rule before addresses were counted: earlier payments count by name only. -/
def checkByName (ctx : Context) (p : Psbt) : Decision :=
  check { ctx with history := ctx.history.map (fun h =>
    { h with paid := h.paid.map (fun q => { q with script := [] }) }) } p

/-- Under it, a payee added again under another name starts from zero. -/
theorem checkByName_fails_match_address_caps : ¬ MatchAddressCapsFor checkByName := by
  intro h
  have := (h r_payee_renamed_month_cap.ctx baseline (by decide +kernel) _ List.mem_cons_self
    (by decide +kernel)).2 129999 rfl
  revert this
  decide +kernel

theorem checkByName_fails_match_address_caps_day : ¬ MatchAddressCapsFor checkByName := by
  intro h
  have := (h r_payee_renamed_day_cap.ctx baseline (by decide +kernel) _ List.mem_cons_self
    (by decide +kernel)).1 129999 rfl
  revert this
  decide +kernel

theorem renamed_payee_match_reachable :
    check r_payee_renamed_day_cap_at.ctx baseline = .matched := by decide +kernel

/-- Every statement's hypothesis is reachable and a permissive candidate fails
it (one theorem, so the axiom audit covers all of them). -/
theorem statements_nonvacuous :
    check ctx baseline = .matched ∧ check r_day_cap.ctx r_day_cap.psbt = .wait ∧
    check ctx p01_06.psbt = .reject ∧ waived (heldCtx heldDay) baseline .day = true ∧
    ¬ MatchIffNoFindingsFor acceptAll ∧ ¬ RejectDominatesFor acceptAll ∧
    ¬ WaitOnlyFor acceptAll ∧ ¬ WaiverFor (fun _ _ _ => true) ∧
    ¬ MatchOutputsFor acceptAll ∧ ¬ MatchAmountsFor acceptAll ∧
    ¬ MatchSilentFieldsFor acceptAll ∧ ¬ MatchPayeeAmountsFor acceptAll ∧
    check ctxBip21 r_bip21_match.psbt = .matched ∧ check r_rbf_disallowed.ctx baseline = .matched ∧
    check ctxPayeeOverMonth r_payee_cap_uninvolved.psbt = .matched ∧
    ¬ MatchPayeeAmountsFor acceptAll ∧ ¬ MatchSilentFieldsFor acceptAll ∧
    ¬ MatchAmountsFor acceptAll ∧ ¬ MatchAddressCapsFor checkByName ∧
    check r_payee_renamed_day_cap_at.ctx baseline = .matched :=
  ⟨match_reachable, wait_reachable, reject_reachable.2, waiver_reachable,
   acceptAll_fails_match_iff, acceptAll_fails_reject_dominates, acceptAll_fails_wait_only,
   anyWaiver_fails_waiver, acceptAll_fails_match_outputs, acceptAll_fails_match_amounts,
   acceptAll_fails_match_silent_fields, acceptAll_fails_match_payee_amounts,
   intended_match_reachable, rbf_off_match_reachable, payee_window_match_reachable,
   acceptAll_fails_match_payee_amounts_intended, acceptAll_fails_match_silent_fields_rbf,
   acceptAll_fails_match_amounts_payee_window, checkByName_fails_match_address_caps,
   renamed_payee_match_reachable⟩

end NonVacuity

end Aegis.Checker

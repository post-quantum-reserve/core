import AegisChecker.AccountingSpec
import AegisChecker.ApprovalProofs
import AegisChecker.RulesProofs
import AegisChecker.Vectors

namespace Aegis.Accounting

open Aegis.Checker
open Aegis.Approval

theorem not_mem_of_contains_false {α : Type} [BEq α] [LawfulBEq α] {l : List α} {x : α}
    (h : l.contains x = false) : x ∉ l := by
  intro hm
  have hc : l.contains x = true := List.contains_iff_mem.mpr hm
  rw [h] at hc; cases hc

theorem applySetting_approvals (st : State) (s : Setting) :
    (st.applySetting s).approvals = st.approvals := by
  cases s with
  | window c _ => cases c <;> rfl
  | _ => rfl

theorem applySetting_spent (st : State) (s : Setting) :
    (st.applySetting s).spent = st.spent := by
  cases s with
  | window c _ => cases c <;> rfl
  | _ => rfl

theorem foldl_applySetting_approvals (due : List (Nat × Setting)) (st : State) :
    (due.foldl (fun acc (_, s) => acc.applySetting s) st).approvals = st.approvals := by
  induction due generalizing st with
  | nil => rfl
  | cons hd tl ih => simp only [List.foldl_cons]; rw [ih, applySetting_approvals]

theorem foldl_applySetting_spent (due : List (Nat × Setting)) (st : State) :
    (due.foldl (fun acc (_, s) => acc.applySetting s) st).spent = st.spent := by
  induction due generalizing st with
  | nil => rfl
  | cons hd tl ih => simp only [List.foldl_cons]; rw [ih, applySetting_spent]

theorem settled_approvals (st : State) (clocks : Clocks) :
    (st.settled clocks).approvals = st.approvals :=
  foldl_applySetting_approvals _ _

theorem settled_spent (st : State) (clocks : Clocks) :
    (st.settled clocks).spent = st.spent :=
  foldl_applySetting_spent _ _

theorem settled_wf {st : State} (clocks : Clocks) (hwf : st.WF) :
    (st.settled clocks).WF := by
  unfold State.WF at hwf ⊢
  rw [settled_approvals, settled_spent]
  exact hwf

theorem approval?_some_mem {st : State} {txid : Txid} {a : ApprovalRecord}
    (h : st.approval? txid = some a) : a ∈ st.approvals ∧ a.txid = txid := by
  unfold State.approval? at h
  have hp := List.find?_some h
  simp only [beq_iff_eq] at hp
  exact ⟨List.mem_of_find?_eq_some h, hp⟩

theorem nodup_unique_approval {l : List ApprovalRecord}
    (hnd : (l.map ApprovalRecord.txid).Nodup) {a b : ApprovalRecord}
    (ha : a ∈ l) (hb : b ∈ l) (ht : a.txid = b.txid) : a = b := by
  induction l with
  | nil => cases ha
  | cons hd tl ih =>
    simp only [List.map_cons, List.nodup_cons] at hnd
    rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
    · rfl
    · exfalso; apply hnd.1; rw [ht]; exact List.mem_map.mpr ⟨b, hb', rfl⟩
    · exfalso; apply hnd.1; rw [← ht]; exact List.mem_map.mpr ⟨a, ha', rfl⟩
    · exact ih hnd.2 ha' hb'

theorem step_stay_held_only {s : Status} {ev : Event}
    (h : step s ev = some (.stay .held)) : s = .held := by
  cases s <;> cases ev <;> simp [step] at h ⊢

/-! ### `applyEvent` keeps the state well formed -/

theorem applyEventRecords_tomb_false_of_not_mem (txid : Txid) (ev : Event) :
    ∀ (l : List ApprovalRecord), txid ∉ l.map ApprovalRecord.txid →
      (applyEventRecords txid ev l).2.2 = false
  | [], _ => rfl
  | b :: bs, hnm => by
    simp only [List.map_cons, List.mem_cons, not_or] at hnm
    have ih := applyEventRecords_tomb_false_of_not_mem txid ev bs hnm.2
    have hbne : (b.txid != txid) = true := bne_iff_ne.mpr (Ne.symm hnm.1)
    simp only [applyEventRecords, hbne, ite_true, ih]

/-- Every record left by an event comes from one with the same identity and hold,
and a record that is still held was held before. -/
theorem applyEventRecords_origin (txid : Txid) (ev : Event) :
    ∀ (l : List ApprovalRecord), ∀ a' ∈ (applyEventRecords txid ev l).1,
      ∃ b ∈ l, a'.txid = b.txid ∧ a'.hold = b.hold ∧ a'.confirmedAt = b.confirmedAt ∧
        (a'.status = .held → b.status = .held)
  | [], a', h => by simp [applyEventRecords] at h
  | b :: bs, a', h => by
    have ih := applyEventRecords_origin txid ev bs a'
    have lift : a' ∈ (applyEventRecords txid ev bs).1 →
        ∃ c ∈ b :: bs, a'.txid = c.txid ∧ a'.hold = c.hold ∧ a'.confirmedAt = c.confirmedAt ∧
          (a'.status = .held → c.status = .held) := fun hm => by
      obtain ⟨c, hc, hrest⟩ := ih hm
      exact ⟨c, List.mem_cons_of_mem _ hc, hrest⟩
    simp only [applyEventRecords] at h
    split at h
    · rcases List.mem_cons.mp h with rfl | h
      · exact ⟨a', List.mem_cons_self, rfl, rfl, rfl, id⟩
      · exact lift h
    · split at h
      · rcases List.mem_cons.mp h with rfl | h
        · exact ⟨a', List.mem_cons_self, rfl, rfl, rfl, id⟩
        · exact lift h
      · rename_i s hs
        rcases List.mem_cons.mp h with rfl | h
        · refine ⟨b, List.mem_cons_self, rfl, rfl, rfl, fun hst => ?_⟩
          dsimp only at hst
          subst hst
          exact step_stay_held_only hs
        · exact lift h
      · exact lift h
      · exact lift h

theorem applyEventRecords_txids_sublist (txid : Txid) (ev : Event) :
    ∀ (l : List ApprovalRecord),
      ((applyEventRecords txid ev l).1.map ApprovalRecord.txid).Sublist
        (l.map ApprovalRecord.txid)
  | [] => by simp [applyEventRecords]
  | b :: bs => by
    have ih := applyEventRecords_txids_sublist txid ev bs
    simp only [applyEventRecords]
    split
    · exact ih.cons_cons _
    · split
      · exact ih.cons_cons _
      · exact ih.cons_cons _
      · exact ih.cons _
      · exact ih.cons _

theorem applyEventRecords_tomb_removes (txid : Txid) (ev : Event) :
    ∀ (l : List ApprovalRecord), (l.map ApprovalRecord.txid).Nodup →
      (applyEventRecords txid ev l).2.2 = true →
      txid ∉ (applyEventRecords txid ev l).1.map ApprovalRecord.txid
  | [], _, h => by simp [applyEventRecords] at h
  | b :: bs, hnd, h => by
    simp only [List.map_cons, List.nodup_cons] at hnd
    have ih := applyEventRecords_tomb_removes txid ev bs hnd.2
    have hsub := (applyEventRecords_txids_sublist txid ev bs).subset
    by_cases hb : b.txid = txid
    · have hrest : txid ∉ bs.map ApprovalRecord.txid := hb ▸ hnd.1
      have hf := applyEventRecords_tomb_false_of_not_mem txid ev bs hrest
      have hbne : (b.txid != txid) = false := by simp [hb]
      simp only [applyEventRecords, hbne, Bool.false_eq_true, ite_false] at h ⊢
      split at h
      · rw [hf] at h; cases h
      · rw [hf] at h; cases h
      · exact fun hm => hrest (hsub hm)
      · exact fun hm => hrest (hsub hm)
    · have hbne : (b.txid != txid) = true := bne_iff_ne.mpr hb
      simp only [applyEventRecords, hbne, ite_true] at h ⊢
      simp only [List.map_cons, List.mem_cons, not_or]
      exact ⟨fun hh => hb hh.symm, ih h⟩

theorem nodup_append_singleton {α : Type} {l : List α} {x : α}
    (hnd : l.Nodup) (hnot : x ∉ l) : (l ++ [x]).Nodup := by
  rw [List.nodup_append]
  refine ⟨hnd, by simp, ?_⟩
  intro a ha b hb hab
  rw [List.mem_singleton] at hb
  exact hnot (hb ▸ hab ▸ ha)

theorem applyEvent_spent_sub (st : State) (txid : Txid) (ev : Event) {t : Txid}
    (ht : t ∈ st.spent) : t ∈ (st.applyEvent txid ev).1.spent := by
  simp only [State.applyEvent]
  split
  · exact List.mem_append.mpr (Or.inl ht)
  · exact ht

theorem applyEvent_wf {st : State} (txid : Txid) (ev : Event) (hwf : st.WF) :
    (st.applyEvent txid ev).1.WF := by
  obtain ⟨hnd, hsp, hdisj, hhold⟩ := hwf
  have hsub := applyEventRecords_txids_sublist txid ev st.approvals
  have horig := applyEventRecords_origin txid ev st.approvals
  have htomb := applyEventRecords_tomb_removes txid ev st.approvals hnd
  refine ⟨hsub.nodup hnd, ?_, ?_, ?_⟩
  · simp only [State.applyEvent]
    split
    · rename_i hc
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hc
      exact nodup_append_singleton hsp (not_mem_of_contains_false hc.2)
    · exact hsp
  · intro a ha
    simp only [State.applyEvent] at ha ⊢
    obtain ⟨b, hb, hbt, -⟩ := horig a ha
    have hnot : a.txid ∉ st.spent := hbt ▸ hdisj b hb
    split
    · rename_i hc
      simp only [Bool.and_eq_true] at hc
      simp only [List.mem_append, List.mem_singleton, not_or]
      exact ⟨hnot, fun heq => htomb hc.1 (List.mem_map.mpr ⟨a, ha, heq⟩)⟩
    · exact hnot
  · intro a ha hst
    simp only [State.applyEvent] at ha
    obtain ⟨b, hb, hbt, hbh, hbc, hbs⟩ := horig a ha
    obtain ⟨h, h1, h2, h3⟩ := hhold b hb (hbs hst)
    exact ⟨h, hbh.trans h1, h2.trans hbt.symm, h3.trans hbc.symm⟩

theorem foldl_applyEvent_wf (evs : List (Txid × Event)) :
    ∀ {st : State}, st.WF →
      (evs.foldl (fun acc (t, ev) => (acc.applyEvent t ev).1) st).WF := by
  induction evs with
  | nil => intro _ h; exact h
  | cons hd tl ih => intro _ h; exact ih (applyEvent_wf hd.1 hd.2 h)

theorem foldl_applyEvent_spent_sub (evs : List (Txid × Event)) :
    ∀ {st : State} {x : Txid}, x ∈ st.spent →
      x ∈ (evs.foldl (fun acc (t, ev) => (acc.applyEvent t ev).1) st).spent := by
  induction evs with
  | nil => intro _ _ h; exact h
  | cons hd tl ih => intro st _ h; exact ih (applyEvent_spent_sub st hd.1 hd.2 h)

theorem foldl_cancel_wf (ts : List Txid) :
    ∀ {st : State}, st.WF →
      (ts.foldl (fun acc t => (acc.applyEvent t .cancel).1) st).WF := by
  induction ts with
  | nil => intro _ h; exact h
  | cons hd tl ih => intro _ h; exact ih (applyEvent_wf hd .cancel h)

theorem foldl_cancel_spent_sub (ts : List Txid) :
    ∀ {st : State} {x : Txid}, x ∈ st.spent →
      x ∈ (ts.foldl (fun acc t => (acc.applyEvent t .cancel).1) st).spent := by
  induction ts with
  | nil => intro _ _ h; exact h
  | cons hd tl ih => intro st _ h; exact ih (applyEvent_spent_sub st hd .cancel h)

/-! ### What each operation can return -/

/-- An operation that never authorizes anything: it refuses without a change, finds
nothing to do, or commits a well-formed next state that keeps every tombstone. -/
inductive Quiet (store : StoreResult) (st : State) : State × Outcome → Prop
  | refuse (e : StateError) : Quiet store st (st, .err e)
  | noop : Quiet store st (st, .ok)
  | write (next : State) (out : Outcome) (hwf : st.WF → next.WF)
      (hsp : ∀ t ∈ st.spent, t ∈ next.spent)
      (hqr : ∀ t, out ≠ .showQr t) (hheld : ∀ t r, out ≠ .held t r) :
      Quiet store st (commitWith store st next out)

theorem finishSetRule_quiet (store : StoreResult) (st : State) (s : Setting)
    (clocks : Clocks) : Quiet store st (finishSetRule store st s clocks) := by
  unfold finishSetRule
  dsimp only
  split
  · split
    · exact .refuse _
    · refine .write _ _ (fun h => ?_) (fun t ht => ?_) (fun _ => by simp) (fun _ _ => by simp)
      · exact settled_wf clocks h
      · dsimp only; rw [settled_spent]; exact ht
  · refine .write _ _ (fun h => ?_) (fun t ht => ?_) (fun _ => by simp) (fun _ _ => by simp)
    · have hs := settled_wf clocks h
      unfold State.WF at hs ⊢
      rw [applySetting_approvals, applySetting_spent]
      exact hs
    · rw [applySetting_spent, settled_spent]; exact ht

theorem setRule_cases (store : StoreResult) (st : State) (s : Setting) (clocks : Clocks) :
    (∃ e, stepOp store st (.setRule s clocks) = (st, .err e)) ∨
    stepOp store st (.setRule s clocks) = finishSetRule store st s clocks := by
  simp only [stepOp]
  split
  · split
    · exact Or.inl ⟨_, rfl⟩
    · split
      · split
        · exact Or.inl ⟨_, rfl⟩
        · exact Or.inr rfl
      · exact Or.inr rfl
  · split
    · split
      · exact Or.inl ⟨_, rfl⟩
      · exact Or.inr rfl
    · exact Or.inr rfl

theorem quiet_of_not_authorizing (store : StoreResult) (st : State) (op : Op)
    (hc : ∀ ext p, op ≠ .confirm ext p) (hr : ∀ ext p, op ≠ .release ext p) :
    Quiet store st (stepOp store st op) := by
  cases op with
  | confirm ext p => exact absurd rfl (hc ext p)
  | release ext p => exact absurd rfl (hr ext p)
  | cancel txid =>
    simp only [stepOp]
    split
    · exact .refuse _
    · exact .write _ _ (applyEvent_wf txid .cancel)
        (fun _ => applyEvent_spent_sub st txid .cancel) (fun _ => by simp) (fun _ _ => by simp)
  | observeSpends spends clocks =>
    simp only [stepOp]
    split
    · exact .noop
    · refine .write _ _ (fun h => foldl_applyEvent_wf _ (settled_wf clocks h)) (fun t ht => ?_)
        (fun _ => by simp) (fun _ _ => by simp)
      apply foldl_applyEvent_spent_sub
      rw [settled_spent]
      exact ht
  | setRule s clocks =>
    rcases setRule_cases store st s clocks with ⟨e, h⟩ | h
    · rw [h]; exact .refuse e
    · rw [h]; exact finishSetRule_quiet store st s clocks
  | addPayee account name script method coolingOff clocks =>
    simp only [stepOp]
    split
    · exact .refuse _
    · split
      · exact .refuse _
      · split
        · exact .refuse _
        · split
          · exact .refuse _
          · refine .write _ _ (fun h => settled_wf clocks h) (fun t ht => ?_)
              (fun _ => by simp) (fun _ _ => by simp)
            dsimp only; rw [settled_spent]; exact ht
  | addAddress account name script method clocks =>
    simp only [stepOp]
    split
    · exact .refuse _
    · split
      · exact .refuse _
      · split
        · exact .refuse _
        · refine .write _ _ (fun h => settled_wf clocks h) (fun t ht => ?_)
            (fun _ => by simp) (fun _ _ => by simp)
          dsimp only; rw [settled_spent]; exact ht
  | removePayee name =>
    simp only [stepOp]
    split
    · exact .refuse _
    · exact .write _ _ (fun h => foldl_cancel_wf _ h) (fun _ h => foldl_cancel_spent_sub _ h)
        (fun _ => by simp) (fun _ _ => by simp)

/-- `a` records exactly what `p` pays and reserves under `ctx`. -/
def Records (ctx : Context) (p : Psbt) (a : ApprovalRecord) : Prop :=
  ∃ t, tally ctx p = some t ∧
    a.debit = t.debit ∧ a.paid = t.paid ∧ a.reserved = t.ownerScripts

theorem sameTally_ok {st : State} {ctx : Context} {p : Psbt} {a : ApprovalRecord}
    (hex : st.approval? p.txid = some a) (h : sameTally st ctx p = .ok ()) :
    Records ctx p a := by
  simp only [sameTally, hex] at h
  split at h
  · rename_i t ht
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, beq_iff_eq] at hc
      exact ⟨t, ht, hc.1.1.symm, hc.1.2.symm, hc.2.symm⟩
    · cases h
  · cases h

/-- Everything `confirm` can do. -/
inductive ConfirmCase (store : StoreResult) (st : State) (ext : External) (p : Psbt) :
    State × Outcome → Prop
  | refuse (e : StateError) : ConfirmCase store st ext p (st, .err e)
  | stillHeld (a : ApprovalRecord) (r : Nat) (hex : st.approval? p.txid = some a)
      (hst : a.status = .held) : ConfirmCase store st ext p (st, .held p.txid r)
  | reshow (a : ApprovalRecord) (hex : st.approval? p.txid = some a)
      (hst : a.status = .released) (hsp : p.txid ∉ st.spent)
      (hchk : check (st.context ext p) p = .matched)
      (hrec : Records (st.context ext p) p a) :
      ConfirmCase store st ext p (st, .showQr p.txid)
  | fresh (a : ApprovalRecord) (r : Nat) (hex : st.approval? p.txid = none)
      (hsp : p.txid ∉ st.spent) (htx : a.txid = p.txid)
      (hinit : initial (check (st.context ext p) p) = some a.status)
      (hdate : (ext.clocks.date?).isSome = true)
      (hhold : a.status = .held →
        ∃ h, a.hold = some h ∧ h.txid = a.txid ∧ h.confirmedAt = a.confirmedAt)
      (hrec : Records (st.context ext p) p a) :
      ConfirmCase store st ext p
        (commitWith store st
          { st.settled ext.clocks with approvals := (st.settled ext.clocks).approvals ++ [a] }
          (if a.status == .held then .held p.txid r else .showQr p.txid))

theorem released_of_unsettled_not_held {s : Status}
    (hset : s.settled = false) (hnh : s ≠ .held) : s = .released := by
  cases s <;> simp_all [Status.settled]

theorem confirm_cases (store : StoreResult) (st : State) (ext : External) (p : Psbt) :
    ConfirmCase store st ext p (stepOp store st (.confirm ext p)) := by
  cases hex : st.approval? p.txid with
  | some a =>
    simp only [stepOp, hex]
    split
    · exact .refuse _
    · rename_i hnsp
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hnsp
      split
      · exact .refuse _
      · split
        · rename_i hh
          split
          · exact .stillHeld a _ hex (by simpa using hh)
          · exact .refuse _
        · rename_i hh
          split
          · exact .refuse _
          · rename_i hd
            split
            · rename_i htal
              exact .reshow a hex (released_of_unsettled_not_held hnsp.2 (by simpa using hh))
                (not_mem_of_contains_false hnsp.1) (by simpa [check] using hd)
                (sameTally_ok hex htal)
            · exact .refuse _
  | none =>
    simp only [stepOp, hex]
    split
    · exact .refuse _
    · rename_i hnsp
      simp only [Bool.or_false, Bool.not_eq_true] at hnsp
      split
      · exact .refuse _
      · split
        · exact .refuse _
        · rename_i status hinit
          split
          · exact .refuse _
          · rename_i start hdate
            split
            · exact .refuse _
            · rename_i t htal
              refine .fresh
                { txid := p.txid, confirmedAt := start.val, debit := t.debit, paid := t.paid,
                  reserved := t.ownerScripts, inputs := p.inputs.map Input.prevout,
                  status := status, hold := _, releaseAt := _, intended := ext.intended } _
                hex (not_mem_of_contains_false hnsp) rfl hinit (by simp [hdate]) ?_
                ⟨t, htal, rfl, rfl, rfl⟩
              intro hst
              dsimp only at hst
              subst hst
              exact ⟨_, rfl, rfl, rfl⟩

/-- Everything `release` can do. -/
inductive ReleaseCase (store : StoreResult) (st : State) (ext : External) (p : Psbt) :
    State × Outcome → Prop
  | refuse (e : StateError)
      (hearly : ∀ r, e = .tooEarly r →
        check (st.context ext p) p ≠ .reject ∧ check (st.context ext p) p ≠ .hold) :
      ReleaseCase store st ext p (st, .err e)
  | show (a : ApprovalRecord) (hex : st.approval? p.txid = some a) (hst : a.status = .held)
      (hchk : check (st.context ext p) p = .matched)
      (hreach : ext.clocks.rule.reached (st.releaseTime (st.context ext p) p.txid) = true)
      (hrec : Records (st.context ext p) p a)
      (hint : ext.intended = none ∨ ext.intended = a.intended) :
      ReleaseCase store st ext p
        (commitWith store st ((st.settled ext.clocks).applyEvent p.txid .release).1
          (.showQr p.txid))

theorem sameIntent_some {st : State} {txid : Txid} {i : Option Intended} {a : ApprovalRecord}
    (hex : st.approval? txid = some a) (h : ¬(!sameIntent st txid i) = true) :
    i = none ∨ i = a.intended := by
  cases i with
  | none => exact Or.inl rfl
  | some j => exact Or.inr (by simpa [sameIntent, hex] using h)

theorem release_cases (store : StoreResult) (st : State) (ext : External) (p : Psbt) :
    ReleaseCase store st ext p (stepOp store st (.release ext p)) := by
  simp only [stepOp]
  split
  · exact .refuse _ (fun _ h => by cases h)
  · rename_i a hex
    split
    · exact .refuse _ (fun _ h => by cases h)
    · rename_i hstep
      have hheld : a.status = .held := by
        cases hs : a.status <;> simp [hs, step] at hstep ⊢
      split
      · exact .refuse _ (fun _ h => by cases h)
      · rename_i hint
        split
        · exact .refuse _ (fun _ h => by cases h)
        · rename_i hrh
          simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hrh
          split
          · exact .refuse _ (fun _ _ => hrh)
          · rename_i htal
            split
            · split
              · exact .refuse _ (fun _ _ => hrh)
              · exact .refuse _ (fun _ h => by cases h)
            · rename_i hreach
              split
              · exact .refuse _ (fun _ h => by cases h)
              · rename_i hd
                split
                · exact .refuse _ (fun _ h => by cases h)
                · exact .show a hex hheld (by simpa [check] using hd) (by simpa using hreach)
                    (sameTally_ok hex htal) (sameIntent_some hex hint)

/-! ### The locked statements -/

theorem approval?_none_not_mem {st : State} {txid : Txid} (h : st.approval? txid = none) :
    ∀ a ∈ st.approvals, a.txid ≠ txid := by
  intro a ha ht
  have := List.find?_eq_none.mp h a ha
  simp [ht] at this

theorem fresh_wf {st : State} {clocks : Clocks} {a : ApprovalRecord} (hwf : st.WF)
    (hex : st.approval? a.txid = none) (hsp : a.txid ∉ st.spent)
    (hhold : a.status = .held →
      ∃ h, a.hold = some h ∧ h.txid = a.txid ∧ h.confirmedAt = a.confirmedAt) :
    ({ st.settled clocks with approvals := (st.settled clocks).approvals ++ [a] } : State).WF := by
  obtain ⟨h1, h2, h3, h4⟩ := hwf
  unfold State.WF
  dsimp only
  rw [settled_approvals, settled_spent]
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [List.map_append]
    refine nodup_append_singleton h1 (fun hm => ?_)
    obtain ⟨b, hb, hbt⟩ := List.mem_map.mp hm
    exact approval?_none_not_mem hex b hb hbt
  · exact h2
  · intro b hb
    rcases List.mem_append.mp hb with hb | hb
    · exact h3 b hb
    · rw [List.mem_singleton.mp hb]; exact hsp
  · intro b hb
    rcases List.mem_append.mp hb with hb | hb
    · exact h4 b hb
    · rw [List.mem_singleton.mp hb]; exact hhold

theorem op_cases (op : Op) :
    (∃ ext p, op = .confirm ext p) ∨ (∃ ext p, op = .release ext p) ∨
      ((∀ ext p, op ≠ .confirm ext p) ∧ (∀ ext p, op ≠ .release ext p)) := by
  cases op with
  | confirm ext p => exact Or.inl ⟨ext, p, rfl⟩
  | release ext p => exact Or.inr (Or.inl ⟨ext, p, rfl⟩)
  | _ => exact Or.inr (Or.inr ⟨fun _ _ h => (by cases h), fun _ _ h => (by cases h)⟩)

/-- What a failed commit can return: nothing changes, and only an approval that is
already recorded is shown again or reported as held. -/
theorem commitErr_result (st : State) (op : Op) :
    (stepOp .commitErr st op).1 = st ∧
    (∀ t, (stepOp .commitErr st op).2 = .showQr t →
      ∃ a ∈ st.approvals, a.txid = t ∧ a.status = .released) ∧
    (∀ t r, (stepOp .commitErr st op).2 = .held t r →
      ∃ a ∈ st.approvals, a.txid = t ∧ a.status = .held) := by
  rcases op_cases op with ⟨ext, p, rfl⟩ | ⟨ext, p, rfl⟩ | ⟨hc, hr⟩
  · have hq := confirm_cases .commitErr st ext p
    generalize stepOp .commitErr st (.confirm ext p) = res at hq ⊢
    cases hq with
    | refuse e => exact ⟨rfl, fun _ h => (by cases h), fun _ _ h => (by cases h)⟩
    | stillHeld a r hex hst =>
      refine ⟨rfl, fun _ h => (by cases h), fun t r' h => ?_⟩
      simp only [Outcome.held.injEq] at h
      obtain ⟨hm, ht⟩ := approval?_some_mem hex
      exact ⟨a, hm, ht.trans h.1, hst⟩
    | reshow a hex hst =>
      refine ⟨rfl, fun t h => ?_, fun _ _ h => (by cases h)⟩
      simp only [Outcome.showQr.injEq] at h
      obtain ⟨hm, ht⟩ := approval?_some_mem hex
      exact ⟨a, hm, ht.trans h, hst⟩
    | fresh => exact ⟨rfl, fun _ h => (by cases h), fun _ _ h => (by cases h)⟩
  · have hq := release_cases .commitErr st ext p
    generalize stepOp .commitErr st (.release ext p) = res at hq ⊢
    cases hq <;> exact ⟨rfl, fun _ h => (by cases h), fun _ _ h => (by cases h)⟩
  · have hq := quiet_of_not_authorizing .commitErr st op hc hr
    generalize stepOp .commitErr st op = res at hq ⊢
    cases hq <;> exact ⟨rfl, fun _ h => (by cases h), fun _ _ h => (by cases h)⟩

theorem commitOk_wf {st : State} (op : Op) (hwf : st.WF) : (stepOp .commitOk st op).1.WF := by
  rcases op_cases op with ⟨ext, p, rfl⟩ | ⟨ext, p, rfl⟩ | ⟨hc, hr⟩
  · have hq := confirm_cases .commitOk st ext p
    generalize stepOp .commitOk st (.confirm ext p) = res at hq ⊢
    cases hq with
    | fresh a r hex hsp htx hinit hdate hhold hrec =>
      exact fresh_wf hwf (htx ▸ hex) (htx ▸ hsp) hhold
    | _ => exact hwf
  · have hq := release_cases .commitOk st ext p
    generalize stepOp .commitOk st (.release ext p) = res at hq ⊢
    cases hq with
    | refuse => exact hwf
    | «show» => exact applyEvent_wf _ _ (settled_wf _ hwf)
  · have hq := quiet_of_not_authorizing .commitOk st op hc hr
    generalize stepOp .commitOk st op = res at hq ⊢
    cases hq with
    | write next out hw => exact hw hwf
    | _ => exact hwf

theorem commitOk_spent {st : State} (op : Op) {t : Txid} (ht : t ∈ st.spent) :
    t ∈ (stepOp .commitOk st op).1.spent := by
  rcases op_cases op with ⟨ext, p, rfl⟩ | ⟨ext, p, rfl⟩ | ⟨hc, hr⟩
  · have hq := confirm_cases .commitOk st ext p
    generalize stepOp .commitOk st (.confirm ext p) = res at hq ⊢
    cases hq with
    | fresh => dsimp only [commitWith]; rw [settled_spent]; exact ht
    | _ => exact ht
  · have hq := release_cases .commitOk st ext p
    generalize stepOp .commitOk st (.release ext p) = res at hq ⊢
    cases hq with
    | refuse => exact ht
    | «show» => exact applyEvent_spent_sub _ _ _ (by rw [settled_spent]; exact ht)
  · have hq := quiet_of_not_authorizing .commitOk st op hc hr
    generalize stepOp .commitOk st op = res at hq ⊢
    cases hq with
    | write next out hw hsp => exact hsp t ht
    | _ => exact ht

/-- With a failing store an operation reports that, or had nothing to save. -/
theorem commitErr_or_same (st : State) (op : Op) :
    stepOp .commitErr st op = (st, .err .storeErr) ∨
    (stepOp .commitErr st op = stepOp .commitOk st op ∧ (stepOp .commitOk st op).1 = st) := by
  cases op with
  | setRule s clocks =>
    simp only [stepOp, finishSetRule, commitWith]
    repeat' split
    all_goals first | exact Or.inl rfl | exact Or.inr ⟨rfl, rfl⟩
  | _ =>
    simp only [stepOp, commitWith]
    repeat' split
    all_goals first | exact Or.inl rfl | exact Or.inr ⟨rfl, rfl⟩

theorem store_atomicity_and_invariants : StoreAtomicityAndInvariantsStmt := by
  refine ⟨fun st op => (commitErr_result st op).1, fun st op => (commitErr_result st op).2.1,
    fun st op => (commitErr_result st op).2.2, ?_, ?_, commitErr_or_same⟩
  · intro store st op hwf
    cases store with
    | commitOk => exact commitOk_wf op hwf
    | commitErr => rw [(commitErr_result st op).1]; exact hwf
  · intro store st op t ht
    cases store with
    | commitOk => exact commitOk_spent op ht
    | commitErr => rw [(commitErr_result st op).1]; exact ht

theorem applyEventRecords_release_mem {txid : Txid} {a : ApprovalRecord}
    (ht : a.txid = txid) (hst : a.status = .held) :
    ∀ {l : List ApprovalRecord}, a ∈ l →
      { a with status := .released } ∈ (applyEventRecords txid .release l).1
  | b :: bs, h => by
    simp only [applyEventRecords]
    rcases List.mem_cons.mp h with rfl | h
    · simp [ht, hst, step]
    · have ih := applyEventRecords_release_mem ht hst h
      split
      · exact List.mem_cons_of_mem _ ih
      · split
        · exact List.mem_cons_of_mem _ ih
        · exact List.mem_cons_of_mem _ ih
        · exact ih
        · exact ih

theorem status_of_approval {st : State} (hwf : st.WF) {a : ApprovalRecord} {t : Txid}
    (hex : st.approval? t = some a) : ∀ b ∈ st.approvals, b.txid = t → b = a := by
  intro b hb hbt
  obtain ⟨hm, ht⟩ := approval?_some_mem hex
  exact nodup_unique_approval hwf.1 hb hm (hbt.trans ht.symm)

theorem show_qr_soundness : ShowQrSoundnessStmt := by
  intro store st op st' txid hwf hrun
  rcases op_cases op with ⟨ext, p, rfl⟩ | ⟨ext, p, rfl⟩ | ⟨hc, hr⟩
  · have hq := confirm_cases store st ext p
    rw [hrun] at hq
    generalize hres : (st', Outcome.showQr txid) = res at hq
    cases hq with
    | refuse => simp at hres
    | stillHeld => simp at hres
    | reshow a hex hst hsp hchk hrec =>
      simp only [Prod.mk.injEq, Outcome.showQr.injEq] at hres
      obtain ⟨rfl, rfl⟩ := hres
      refine ⟨hsp, ?_, ext, p, Or.inl rfl, rfl, hchk, a, (approval?_some_mem hex).1,
        (approval?_some_mem hex).2, hst, hrec⟩
      intro b hb hbt
      rw [status_of_approval hwf hex b hb hbt, hst]; rfl
    | fresh a r hex hsp htx hinit hdate hhold hrec =>
      cases store with
      | commitErr => simp [commitWith] at hres
      | commitOk =>
        simp only [commitWith, Prod.mk.injEq] at hres
        obtain ⟨rfl, hout⟩ := hres
        have hne : a.status ≠ .held := by
          intro h
          rw [h] at hout
          simp at hout
        have hrel : a.status = .released := by
          revert hinit hne
          cases check (st.context ext p) p <;> cases a.status <;> simp [initial]
        have htx' : txid = p.txid := by
          rw [hrel] at hout
          simpa using hout
        subst htx'
        refine ⟨hsp, fun b hb hbt => absurd hbt (approval?_none_not_mem hex b hb), ext, p,
          Or.inl rfl, rfl, (initial_gate.1 _).mp (hrel ▸ hinit), a,
          List.mem_append.mpr (Or.inr (List.mem_singleton.mpr rfl)), htx, hrel, hrec⟩
  · have hq := release_cases store st ext p
    rw [hrun] at hq
    generalize hres : (st', Outcome.showQr txid) = res at hq
    cases hq with
    | refuse => simp at hres
    | «show» a hex hst hchk hreach hrec =>
      cases store with
      | commitErr => simp [commitWith] at hres
      | commitOk =>
        simp only [commitWith, Prod.mk.injEq, Outcome.showQr.injEq] at hres
        obtain ⟨rfl, rfl⟩ := hres
        obtain ⟨hm, ht⟩ := approval?_some_mem hex
        refine ⟨ht ▸ hwf.2.2.1 a hm, ?_, ext, p, Or.inr rfl, rfl, hchk,
          { a with status := .released }, ?_, ht, rfl, hrec⟩
        · intro b hb hbt
          rw [status_of_approval hwf hex b hb hbt, hst]; rfl
        · exact applyEventRecords_release_mem ht hst (by rw [settled_approvals]; exact hm)
  · have hq := quiet_of_not_authorizing store st op hc hr
    rw [hrun] at hq
    generalize hres : (st', Outcome.showQr txid) = res at hq
    cases hq with
    | refuse => simp at hres
    | noop => simp at hres
    | write next out hw hsp hqr =>
      cases store with
      | commitErr => simp [commitWith] at hres
      | commitOk =>
        simp only [commitWith, Prod.mk.injEq] at hres
        exact absurd hres.2.symm (hqr txid)

theorem wait_hold_and_precedence : WaitHoldAndPrecedenceStmt := by
  refine ⟨?_, ?_, ?_⟩
  · intro store st ext p st' out _ hex hwait hrun
    have hq := confirm_cases store st ext p
    rw [hrun] at hq
    generalize hres : (st', out) = res at hq
    cases hq with
    | refuse =>
      simp only [Prod.mk.injEq] at hres
      obtain ⟨-, rfl⟩ := hres
      exact ⟨fun _ h => (by cases h), fun _ _ h => (by cases h)⟩
    | stillHeld a r hex' => rw [hex] at hex'; cases hex'
    | reshow a hex' => rw [hex] at hex'; cases hex'
    | fresh a r hex' hsp htx hinit hdate hhold hrec =>
      have hst : a.status = .held := by
        rw [hwait] at hinit
        exact (Option.some.inj hinit).symm
      cases store with
      | commitErr =>
        simp only [commitWith, Prod.mk.injEq] at hres
        obtain ⟨-, rfl⟩ := hres
        exact ⟨fun _ h => (by cases h), fun _ _ h => (by cases h)⟩
      | commitOk =>
        simp only [commitWith, hst, beq_self_eq_true, ite_true, Prod.mk.injEq] at hres
        obtain ⟨rfl, rfl⟩ := hres
        refine ⟨fun _ h => (by cases h), fun t r' h => ?_⟩
        simp only [Outcome.held.injEq] at h
        obtain ⟨hd, hhd, -⟩ := hhold hst
        exact ⟨rfl, h.1.symm, hdate, a,
          List.mem_append.mpr (Or.inr (List.mem_singleton.mpr rfl)), htx, hst,
          by rw [hhd]; rfl, hrec⟩
  · intro store st ext p st' txid _ hrun
    have hq := release_cases store st ext p
    rw [hrun] at hq
    generalize hres : (st', Outcome.showQr txid) = res at hq
    cases hq with
    | refuse => simp at hres
    | «show» a hex hst hchk hreach hrec =>
      cases store with
      | commitErr => simp [commitWith] at hres
      | commitOk =>
        simp only [commitWith, Prod.mk.injEq, Outcome.showQr.injEq] at hres
        rw [hres.2]
        exact ⟨hreach, hchk⟩
  · intro store st ext p r hbad h
    have hq := release_cases store st ext p
    generalize stepOp store st (.release ext p) = res at hq h
    cases hq with
    | refuse e hearly =>
      simp only [Outcome.err.injEq] at h
      obtain ⟨h1, h2⟩ := hearly r h
      exact hbad.elim h1 h2
    | «show» => cases store <;> simp [commitWith] at h

theorem finishSetRule_looser {st : State} {s : Setting} {clocks : Clocks}
    {st' : State} {atTime : Nat} (hloose : (st.settled clocks).looser s = true)
    (hrun : finishSetRule .commitOk st s clocks = (st', .effectiveAt atTime)) :
    st'.rules = (st.settled clocks).rules ∧
    st'.window = (st.settled clocks).window ∧
    st'.payees = (st.settled clocks).payees ∧
    (atTime, s) ∈ st'.pending ∧
    ∃ d, clocks.date? = some d ∧ atTime = d.after loosenDelay := by
  unfold finishSetRule at hrun
  dsimp only at hrun
  split at hrun
  case isFalse h => exact absurd hloose h
  split at hrun
  · simp at hrun
  · rename_i d hd
    simp only [commitWith, Prod.mk.injEq, Outcome.effectiveAt.injEq] at hrun
    obtain ⟨rfl, rfl⟩ := hrun
    exact ⟨rfl, rfl, rfl, List.mem_append.mpr (Or.inr (List.mem_singleton.mpr rfl)), d, hd, rfl⟩

theorem rolling_accounting_and_loosening : RollingAccountingAndLooseningStmt := by
  refine ⟨?_, ?_, ?_⟩
  · intro store st ext p hex
    have hq := confirm_cases store st ext p
    generalize stepOp store st (.confirm ext p) = res at hq ⊢
    cases hq with
    | fresh a r hex' => rw [hex'] at hex; cases hex
    | _ => exact Nat.le_refl _
  · intro st spends clocks hshallow hunexp
    have hdeep : ∀ (a : ApprovalRecord) (q : Txid → Bool), (spends.any fun (o, byTx, n) =>
        (decide (releaseConfirmations ≤ n) && a.inputs.contains o) && q byTx) = false := by
      intro a q
      rw [List.any_eq_false]
      rintro ⟨o, byTx, n⟩ hm
      have : ¬ releaseConfirmations ≤ n := Nat.not_le_of_lt (hshallow _ hm)
      simp [this]
    have hnil : ∀ f : ApprovalRecord → List (Txid × Event),
        (∀ a ∈ (st.settled clocks).approvals, f a = []) →
        (st.settled clocks).approvals.flatMap f = [] :=
      fun f h => List.flatMap_eq_nil_iff.mpr h
    simp only [stepOp]
    rw [hnil _ (fun a ha => ?_)]
    · dsimp only [List.foldl]
      by_cases heq : stateEq (st.settled clocks) st = true
      · simp only [heq, ite_true]; rw [settled_approvals]
      · simp only [heq]; rfl
    · have h1 := hdeep a (fun b => b == a.txid)
      have h2 := hdeep a (fun b => b != a.txid)
      dsimp only at h1 h2
      simp only [h1, h2, hunexp a ha, Bool.false_eq_true, ite_false, List.append_nil]
  · intro st s clocks st' atTime hloose hrun
    rcases setRule_cases .commitOk st s clocks with ⟨e, h⟩ | h
    · rw [h] at hrun; simp at hrun
    · rw [h] at hrun
      exact finishSetRule_looser hloose hrun

/-! ### The exact effect of each operation -/

theorem filterMap_congr_mem {α β : Type} {f g : α → Option β} :
    ∀ {l : List α}, (∀ a ∈ l, f a = g a) → l.filterMap f = l.filterMap g
  | [], _ => rfl
  | a :: l, h => by
    rw [List.filterMap_cons, List.filterMap_cons, h a List.mem_cons_self,
      filterMap_congr_mem (fun b hb => h b (List.mem_cons_of_mem _ hb))]

/-- What one event leaves of one record. -/
def stepRecord (t : Txid) (ev : Event) (b : ApprovalRecord) : Option ApprovalRecord :=
  if b.txid != t then some b
  else match step b.status ev with
    | none => some b
    | some (.stay s) => some { b with status := s }
    | some .drop => none
    | some .tombstone => none

theorem applyEventRecords_eq (t : Txid) (ev : Event) :
    ∀ l, (applyEventRecords t ev l).1 = l.filterMap (stepRecord t ev)
  | [] => rfl
  | b :: bs => by
    have ih := applyEventRecords_eq t ev bs
    simp only [applyEventRecords, List.filterMap_cons, stepRecord]
    by_cases hb : (b.txid != t) = true
    · simp only [hb, ite_true, ih]
    · simp only [hb]
      cases step b.status ev with
      | none => simp [ih]
      | some x => cases x <;> simp [ih]

theorem applyEventRecords_tomb (t : Txid) (ev : Event) :
    ∀ l, (applyEventRecords t ev l).2.2 = true ↔
      ∃ b ∈ l, b.txid = t ∧ step b.status ev = some .tombstone
  | [] => by simp [applyEventRecords]
  | b :: bs => by
    have ih := applyEventRecords_tomb t ev bs
    simp only [applyEventRecords, List.mem_cons, exists_eq_or_imp]
    rw [← ih]
    by_cases hb : b.txid = t
    · simp only [hb, bne_self_eq_false, Bool.false_eq_true, ite_false]
      cases step b.status ev with
      | none => simp
      | some x => cases x <;> simp
    · simp [hb]

theorem applyEventRecords_applied (t : Txid) (ev : Event) :
    ∀ l, (applyEventRecords t ev l).2.1 = true →
      ∃ b ∈ l, b.txid = t ∧ (step b.status ev).isSome = true
  | [], h => by simp [applyEventRecords] at h
  | b :: bs, h => by
    have ih := applyEventRecords_applied t ev bs
    by_cases hb : b.txid = t
    · cases hs : step b.status ev with
      | none =>
        simp only [applyEventRecords, hb, bne_self_eq_false, Bool.false_eq_true, ite_false, hs] at h
        obtain ⟨c, hc, h2⟩ := ih h
        exact ⟨c, List.mem_cons_of_mem _ hc, h2⟩
      | some x => exact ⟨b, List.mem_cons_self, hb, by simp [hs]⟩
    · have hne : (b.txid != t) = true := bne_iff_ne.mpr hb
      simp only [applyEventRecords, hne, ite_true] at h
      obtain ⟨c, hc, h2⟩ := ih h
      exact ⟨c, List.mem_cons_of_mem _ hc, h2⟩

theorem applyEvent_eq (st : State) (t : Txid) (ev : Event) :
    (st.applyEvent t ev).1 =
      { st with approvals := st.approvals.filterMap (stepRecord t ev)
                spent := (st.applyEvent t ev).1.spent } := by
  simp only [State.applyEvent, applyEventRecords_eq]

theorem applyEvent_spent_iff (st : State) (t : Txid) (ev : Event) (x : Txid) :
    x ∈ (st.applyEvent t ev).1.spent ↔ x ∈ st.spent ∨
      ∃ b ∈ st.approvals, b.txid = x ∧ x = t ∧ step b.status ev = some .tombstone := by
  have ht := applyEventRecords_tomb t ev st.approvals
  simp only [State.applyEvent]
  split
  · rename_i hc
    simp only [Bool.and_eq_true] at hc
    obtain ⟨b, hb, hbt, hs⟩ := ht.mp hc.1
    simp only [List.mem_append, List.mem_singleton]
    constructor
    · rintro (h | rfl)
      · exact Or.inl h
      · exact Or.inr ⟨b, hb, hbt, rfl, hs⟩
    · rintro (h | ⟨_, _, _, rfl, _⟩)
      · exact Or.inl h
      · exact Or.inr rfl
  · rename_i hc
    constructor
    · exact Or.inl
    · rintro (h | ⟨b, hb, hbt, rfl, hs⟩)
      · exact h
      · have h1 := ht.mpr ⟨b, hb, hbt, hs⟩
        simp only [h1, Bool.true_and, Bool.not_eq_true', Bool.not_eq_false] at hc
        exact List.contains_iff_mem.mp hc

/-- What a list of events leaves of one record. -/
def stepAll (evs : List (Txid × Event)) (o : Option ApprovalRecord) : Option ApprovalRecord :=
  evs.foldl (fun o q => o.bind (stepRecord q.1 q.2)) o

theorem stepAll_none : ∀ evs, stepAll evs none = none
  | [] => rfl
  | _ :: tl => stepAll_none tl

theorem stepRecord_txid {t : Txid} {ev : Event} {b c : ApprovalRecord}
    (h : stepRecord t ev b = some c) : c.txid = b.txid := by
  unfold stepRecord at h
  repeat' split at h
  all_goals first | (cases h; done) | (cases h; rfl)

theorem stepRecord_skip {t : Txid} {ev : Event} {b : ApprovalRecord} (h : b.txid ≠ t) :
    stepRecord t ev b = some b := by
  simp [stepRecord, h]

theorem stepAll_txid : ∀ {evs : List (Txid × Event)} {b c : ApprovalRecord},
    stepAll evs (some b) = some c → c.txid = b.txid
  | [], _, _, h => by cases h; rfl
  | (t, ev) :: tl, b, c, h => by
    change stepAll tl (stepRecord t ev b) = some c at h
    cases hs : stepRecord t ev b with
    | none => rw [hs, stepAll_none] at h; cases h
    | some d => rw [hs] at h; exact (stepAll_txid h).trans (stepRecord_txid hs)

theorem stepAll_skip : ∀ {evs : List (Txid × Event)} {b : ApprovalRecord},
    (∀ q ∈ evs, q.1 ≠ b.txid) → stepAll evs (some b) = some b
  | [], _, _ => rfl
  | (t, ev) :: tl, b, h => by
    change stepAll tl (stepRecord t ev b) = some b
    rw [stepRecord_skip (h (t, ev) List.mem_cons_self).symm]
    exact stepAll_skip (fun q hq => h q (List.mem_cons_of_mem _ hq))

theorem stepAll_append (xs ys : List (Txid × Event)) (o : Option ApprovalRecord) :
    stepAll (xs ++ ys) o = stepAll ys (stepAll xs o) := by
  simp [stepAll, List.foldl_append]

/-- With distinct txids, only a record's own events reach it. -/
theorem stepAll_flatMap {evs : ApprovalRecord → List (Txid × Event)}
    (hev : ∀ a, ∀ q ∈ evs a, q.1 = a.txid) :
    ∀ {l : List ApprovalRecord}, (l.map ApprovalRecord.txid).Nodup →
      ∀ b ∈ l, stepAll (l.flatMap evs) (some b) = stepAll (evs b) (some b)
  | hd :: tl, hnd, b, hb => by
    simp only [List.map_cons, List.nodup_cons] at hnd
    rw [List.flatMap_cons, stepAll_append]
    rcases List.mem_cons.mp hb with rfl | hb
    · cases hs : stepAll (evs b) (some b) with
      | none => exact stepAll_none _
      | some c =>
        refine stepAll_skip (fun q hq heq => hnd.1 ?_)
        obtain ⟨a, ha, hqa⟩ := List.mem_flatMap.mp hq
        exact List.mem_map.mpr ⟨a, ha, (hev a q hqa).symm.trans (heq.trans (stepAll_txid hs))⟩
    · rw [stepAll_skip (fun q hq heq => hnd.1 (List.mem_map.mpr
        ⟨b, hb, heq.symm.trans (hev hd q hq)⟩))]
      exact stepAll_flatMap hev hnd.2 b hb

theorem foldl_applyEvent_eq : ∀ (evs : List (Txid × Event)) (st : State),
    evs.foldl (fun acc (t, ev) => (acc.applyEvent t ev).1) st =
      { st with approvals := st.approvals.filterMap (fun b => stepAll evs (some b))
                spent := (evs.foldl (fun acc (t, ev) => (acc.applyEvent t ev).1) st).spent }
  | [], st => by simp [stepAll]
  | (t, ev) :: tl, st => by
    simp only [List.foldl_cons]
    rw [foldl_applyEvent_eq tl]
    have h := applyEvent_eq st t ev
    generalize (st.applyEvent t ev).1 = s1 at h ⊢
    rw [h]
    simp only [List.filterMap_filterMap]
    congr 1
    congr 1
    funext b
    change _ = stepAll tl (stepRecord t ev b)
    cases stepRecord t ev b with
    | none => rw [stepAll_none]; rfl
    | some => rfl

theorem stepRecord_none_iff {t : Txid} {ev : Event} (hev : ev ≠ .cancel) {b : ApprovalRecord} :
    stepRecord t ev b = none ↔ b.txid = t ∧ step b.status ev = some .tombstone := by
  unfold stepRecord
  by_cases hb : b.txid = t
  · simp only [hb, bne_self_eq_false, Bool.false_eq_true, ite_false, true_and]
    cases hs : b.status <;> cases ev <;> simp [step] at hev ⊢
  · simp [hb]

theorem foldl_applyEvent_spent_iff : ∀ (evs : List (Txid × Event)) (st : State) (x : Txid),
    (∀ q ∈ evs, q.2 ≠ .cancel) →
    (x ∈ (evs.foldl (fun acc (t, ev) => (acc.applyEvent t ev).1) st).spent ↔
      x ∈ st.spent ∨ ∃ b ∈ st.approvals, b.txid = x ∧ stepAll evs (some b) = none)
  | [], st, x, _ => by simp [stepAll]
  | (t, ev) :: tl, st, x, hev => by
    have hc := hev _ List.mem_cons_self
    simp only [List.foldl_cons]
    rw [foldl_applyEvent_spent_iff tl _ x (fun q hq => hev q (List.mem_cons_of_mem _ hq)),
      applyEvent_spent_iff]
    have happ : (st.applyEvent t ev).1.approvals = st.approvals.filterMap (stepRecord t ev) := by
      rw [applyEvent_eq]
    rw [happ]
    have hcons : ∀ b, stepAll ((t, ev) :: tl) (some b) = stepAll tl (stepRecord t ev b) :=
      fun _ => rfl
    constructor
    · rintro ((h | ⟨b, hb, hbx, hxt, hs⟩) | ⟨c, hcm, hcx, hs⟩)
      · exact Or.inl h
      · refine Or.inr ⟨b, hb, hbx, ?_⟩
        rw [hcons, (stepRecord_none_iff hc).mpr ⟨hbx.trans hxt, hs⟩, stepAll_none]
      · obtain ⟨b, hb, hbc⟩ := List.mem_filterMap.mp hcm
        exact Or.inr ⟨b, hb, (stepRecord_txid hbc).symm.trans hcx, by rw [hcons, hbc]; exact hs⟩
    · rintro (h | ⟨b, hb, hbx, hs⟩)
      · exact Or.inl (Or.inl h)
      · rw [hcons] at hs
        cases hr : stepRecord t ev b with
        | none =>
          obtain ⟨h1, h2⟩ := (stepRecord_none_iff hc).mp hr
          exact Or.inl (Or.inr ⟨b, hb, hbx, hbx.symm.trans h1, h2⟩)
        | some c =>
          rw [hr] at hs
          exact Or.inr ⟨c, List.mem_filterMap.mpr ⟨b, hb, hr⟩, (stepRecord_txid hr).trans hbx, hs⟩

theorem holdEq_eq {a b : Option HoldRecord} (h : holdEq a b = true) : a = b := by
  cases a <;> cases b <;> simp only [holdEq] at h
  · rfl
  · cases h
  · cases h
  · rename_i a b
    cases a; cases b
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    simp [h.1.1.1, h.1.1.2, h.1.2, h.2]

theorem recordEq_eq {a b : ApprovalRecord} (h : recordEq a b = true) : a = b := by
  cases a; cases b
  simp only [recordEq, Bool.and_eq_true, beq_iff_eq] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩ := h
  simp only [ApprovalRecord.mk.injEq]
  exact ⟨h1, h2, h3, h4, h5, h6, h7, holdEq_eq h8, h9, h10⟩

theorem listEqBy_eq {α : Type} {eq : α → α → Bool} (heq : ∀ {x y}, eq x y = true → x = y) :
    ∀ {l r : List α}, listEqBy eq l r = true → l = r
  | [], [], _ => rfl
  | [], _ :: _, h => by cases h
  | _ :: _, [], h => by cases h
  | x :: xs, y :: ys, h => by
    simp only [listEqBy, Bool.and_eq_true] at h
    rw [heq h.1, listEqBy_eq heq h.2]

theorem rulesEq_true {a b : Rules} (h : rulesEq a b = true) : a = b := by
  cases a; cases b
  simp only [rulesEq, Bool.and_eq_true, beq_iff_eq] at h
  simp only [Rules.mk.injEq]
  exact ⟨h.1.1.1.1.1, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

theorem stateEq_eq {a b : State} (h : stateEq a b = true) : a = b := by
  cases a; cases b
  simp only [stateEq, Bool.and_eq_true, beq_iff_eq] at h
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := h
  simp only [State.mk.injEq]
  exact ⟨h1, rulesEq_true h2, h3, h4, listEqBy_eq recordEq_eq h5, h6⟩

/-- The events `observeSpends` raises for one record. -/
def spendEvents (spends : List (OutPoint × Txid × Nat)) (rt : RuleTime) (a : ApprovalRecord) :
    List (Txid × Event) :=
  (if deeplySpent spends a true then [(a.txid, Event.spentBySelf)]
    else if deeplySpent spends a false then [(a.txid, Event.spentByOther)]
    else []) ++
  (if rt.reached (a.confirmedAt + month) then [(a.txid, Event.expire)] else [])

theorem spendEvents_observed (spends : List (OutPoint × Txid × Nat)) (rt : RuleTime)
    (a : ApprovalRecord) : stepAll (spendEvents spends rt a) (some a) = observed spends rt a := by
  unfold spendEvents observed
  obtain ⟨t, c, d, pa, re, i, s, h, r, n⟩ := a
  generalize deeplySpent spends _ true = own
  generalize deeplySpent spends _ false = other
  dsimp only
  generalize rt.reached (c + month) = late
  cases own <;> cases other <;> cases late <;> cases s <;>
    simp [stepAll, stepRecord, step, Status.settled]

theorem observeSpends_eq (st : State) (spends : List (OutPoint × Txid × Nat)) (clocks : Clocks) :
    stepOp .commitOk st (.observeSpends spends clocks) =
      (((st.settled clocks).approvals.flatMap (spendEvents spends clocks.rule)).foldl
        (fun acc (t, ev) => (acc.applyEvent t ev).1) (st.settled clocks), .ok) := by
  have hown : ∀ a : ApprovalRecord, (spends.any fun (o, byTx, n) =>
      (decide (releaseConfirmations ≤ n) && a.inputs.contains o) && byTx == a.txid) =
      deeplySpent spends a true := by
    intro a; simp [deeplySpent]
  have hoth : ∀ a : ApprovalRecord, (spends.any fun (o, byTx, n) =>
      (decide (releaseConfirmations ≤ n) && a.inputs.contains o) && byTx != a.txid) =
      deeplySpent spends a false := by
    intro a; simp [deeplySpent, bne]
  simp only [stepOp, hown, hoth]
  change (if stateEq (((st.settled clocks).approvals.flatMap (spendEvents spends clocks.rule)).foldl
      (fun acc (t, ev) => (acc.applyEvent t ev).1) (st.settled clocks)) st = true then _ else _) = _
  split
  · rename_i h
    rw [stateEq_eq h]
  · rfl

theorem observeSpends_effect {st : State} (hwf : st.WF)
    (spends : List (OutPoint × Txid × Nat)) (clocks : Clocks) :
    Effect st (.observeSpends spends clocks)
      (stepOp .commitOk st (.observeSpends spends clocks)).1
      (stepOp .commitOk st (.observeSpends spends clocks)).2 := by
  rw [observeSpends_eq]
  have hev : ∀ a : ApprovalRecord, ∀ q ∈ spendEvents spends clocks.rule a,
      q.1 = a.txid ∧ q.2 ≠ .cancel := by
    intro a q hq
    unfold spendEvents at hq
    repeat' split at hq
    all_goals simp at hq
    all_goals first | (rcases hq with rfl | rfl <;> simp; done) | (subst hq; simp)
  have hall : ∀ b ∈ st.approvals,
      stepAll ((st.settled clocks).approvals.flatMap (spendEvents spends clocks.rule)) (some b) =
        observed spends clocks.rule b := by
    intro b hb
    rw [settled_approvals, stepAll_flatMap (fun a q hq => (hev a q hq).1) hwf.1 b hb,
      spendEvents_observed]
  refine ⟨rfl, fun t => ?_, ?_⟩
  · rw [foldl_applyEvent_spent_iff _ _ _ (fun q hq => by
      obtain ⟨a, -, ha⟩ := List.mem_flatMap.mp hq
      exact (hev a q ha).2), settled_spent]
    constructor
    · rintro (h | ⟨b, hb, h1, h2⟩)
      · exact Or.inl h
      · rw [settled_approvals] at hb
        exact Or.inr ⟨b, hb, h1, hall b hb ▸ h2⟩
    · rintro (h | ⟨b, hb, h1, h2⟩)
      · exact Or.inl h
      · exact Or.inr ⟨b, by rw [settled_approvals]; exact hb, h1, (hall b hb).trans h2⟩
  · dsimp only
    conv => lhs; rw [foldl_applyEvent_eq]
    congr 1
    rw [settled_approvals] at hall ⊢
    exact filterMap_congr_mem hall

theorem capEntries_iff (ctx : Context) (fs : List Finding) (k : CapKind) (l : Nat) :
    (k, l) ∈ (fs.filterMap capKind?).filterMap (fun k => (capLimit ctx k).map (fun l => (k, l))) ↔
      (∃ f ∈ fs, capKind? f = some k) ∧ capLimit ctx k = some l := by
  simp only [List.mem_filterMap, Option.map_eq_some_iff, Prod.mk.injEq]
  constructor
  · rintro ⟨k', hk, l', hl, rfl, rfl⟩
    exact ⟨hk, hl⟩
  · rintro ⟨hk, hl⟩
    exact ⟨k, hk, l, hl, rfl, rfl⟩

theorem confirm_effect (st : State) (ext : External) (p : Psbt) :
    (∃ e, stepOp .commitOk st (.confirm ext p) = (st, .err e)) ∨
    Effect st (.confirm ext p) (stepOp .commitOk st (.confirm ext p)).1
      (stepOp .commitOk st (.confirm ext p)).2 := by
  cases hex : st.approval? p.txid with
  | some a =>
    simp only [Effect, stepOp, hex]
    split
    · exact Or.inl ⟨_, rfl⟩
    · rename_i hnsp
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hnsp
      split
      · exact Or.inl ⟨_, rfl⟩
      · rename_i hint
        have hint := sameIntent_some hex hint
        split
        · rename_i hh
          split
          · exact Or.inr ⟨rfl, hint, Or.inl ⟨by simpa using hh, rfl⟩⟩
          · exact Or.inl ⟨_, rfl⟩
        · rename_i hh
          split
          · exact Or.inl ⟨_, rfl⟩
          · split
            · exact Or.inr ⟨rfl, hint, Or.inr
                ⟨released_of_unsettled_not_held hnsp.2 (by simpa using hh), rfl⟩⟩
            · exact Or.inl ⟨_, rfl⟩
  | none =>
    simp only [Effect, stepOp, hex]
    split
    · exact Or.inl ⟨_, rfl⟩
    · split
      · exact Or.inl ⟨_, rfl⟩
      · split
        · exact Or.inl ⟨_, rfl⟩
        · rename_i status hinit
          split
          · exact Or.inl ⟨_, rfl⟩
          · rename_i d hdate
            split
            · exact Or.inl ⟨_, rfl⟩
            · rename_i t htal
              refine Or.inr ⟨?a, ?rec, ?next, ?shown⟩
              case next =>
                simp only [commitWith, settled_approvals]
                rfl
              case rec =>
                refine ⟨d, t, _, hdate, htal, capEntries_iff _ _, hinit,
                  rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
                · cases status <;> rfl
                · simp only [List.isEmpty_iff, Dated.after]
              case shown => cases status <;> rfl

theorem release_effect {st : State} (hwf : st.WF) (ext : External) (p : Psbt) :
    (∃ e, stepOp .commitOk st (.release ext p) = (st, .err e)) ∨
    Effect st (.release ext p) (stepOp .commitOk st (.release ext p)).1
      (stepOp .commitOk st (.release ext p)).2 := by
  have hq := release_cases .commitOk st ext p
  generalize stepOp .commitOk st (.release ext p) = res at hq ⊢
  cases hq with
  | refuse e => exact Or.inl ⟨e, rfl⟩
  | «show» a hex hst _ _ _ hint =>
    obtain ⟨hm, ht⟩ := approval?_some_mem hex
    have huniq := status_of_approval hwf hex
    refine Or.inr ⟨rfl, ⟨a, hm, ht, hst, hint⟩, ?_⟩
    simp only [commitWith]
    have hspent : ((st.settled ext.clocks).applyEvent p.txid .release).1.spent =
        (st.settled ext.clocks).spent := by
      simp only [State.applyEvent]
      split
      · rename_i hc
        simp only [Bool.and_eq_true] at hc
        obtain ⟨b, -, -, hs⟩ := (applyEventRecords_tomb _ _ _).mp hc.1
        cases hb : b.status <;> simp [hb, step] at hs
      · rfl
    have happ : st.approvals.filterMap (stepRecord p.txid .release) =
        st.approvals.map (fun a =>
          if a.txid = p.txid then { a with status := .released } else a) := by
      rw [← List.filterMap_eq_map]
      refine filterMap_congr_mem (fun b hb => ?_)
      by_cases hbt : b.txid = p.txid
      · have hbh : b.status = .held := by rw [huniq b hb hbt]; exact hst
        simp [stepRecord, hbt, hbh, step]
      · simp [stepRecord, hbt]
    rw [applyEvent_eq, hspent, settled_approvals, happ]

theorem cancel_step_held {s : Status} (h : (step s .cancel).isSome = true) : s = .held := by
  cases s <;> simp [step] at h ⊢

theorem cancel_spent (st : State) (t : Txid) : (st.applyEvent t .cancel).1.spent = st.spent := by
  simp only [State.applyEvent]
  split
  · rename_i hc
    simp only [Bool.and_eq_true] at hc
    obtain ⟨b, -, -, hs⟩ := (applyEventRecords_tomb _ _ _).mp hc.1
    cases hb : b.status <;> simp [hb, step] at hs
  · rfl

theorem cancel_effect {st : State} (hwf : st.WF) (t : Txid) :
    (∃ e, stepOp .commitOk st (.cancel t) = (st, .err e)) ∨
    Effect st (.cancel t) (stepOp .commitOk st (.cancel t)).1
      (stepOp .commitOk st (.cancel t)).2 := by
  simp only [stepOp]
  split
  · exact Or.inl ⟨_, rfl⟩
  · rename_i happ
    obtain ⟨a, ha, hat, hs⟩ := applyEventRecords_applied t .cancel st.approvals
      (by simpa [State.applyEvent] using happ)
    have hheld := cancel_step_held hs
    refine Or.inr ⟨rfl, ⟨a, ha, hat, hheld⟩, ?_⟩
    simp only [commitWith]
    rw [applyEvent_eq, cancel_spent]
    congr 1
    rw [← List.filterMap_eq_filter]
    refine filterMap_congr_mem (fun b hb => ?_)
    by_cases hbt : b.txid = t
    · have : b = a := nodup_unique_approval hwf.1 hb ha (hbt.trans hat.symm)
      subst this
      simp [stepRecord, hbt, hheld, step, Option.guard]
    · simp [stepRecord, hbt, Option.guard]

theorem foldl_cancel_eq : ∀ (ts : List Txid) (st : State),
    ts.foldl (fun acc t => (acc.applyEvent t .cancel).1) st =
      { st with
        approvals := st.approvals.filter (fun a => !(a.status == .held && ts.contains a.txid)) }
  | [], st => by
    rw [List.filter_eq_self.mpr (by simp)]; rfl
  | t :: ts, st => by
    simp only [List.foldl_cons]
    rw [foldl_cancel_eq ts, applyEvent_eq, cancel_spent]
    congr 1
    dsimp only
    induction st.approvals with
    | nil => rfl
    | cons b bs ih =>
      by_cases hbt : b.txid = t
      · cases hb : b.status <;>
          simpa [List.filterMap_cons, stepRecord, hbt, hb, step, List.filter_cons] using ih
      · simp only [List.filterMap_cons, stepRecord, bne_iff_ne.mpr hbt, ite_true,
          List.filter_cons, ih]
        simp [hbt]

theorem removePayee_effect {st : State} (hwf : st.WF) (name : String) :
    (∃ e, stepOp .commitOk st (.removePayee name) = (st, .err e)) ∨
    Effect st (.removePayee name) (stepOp .commitOk st (.removePayee name)).1
      (stepOp .commitOk st (.removePayee name)).2 := by
  simp only [stepOp]
  split
  · exact Or.inl ⟨_, rfl⟩
  · have hstep : ∀ a : ApprovalRecord, (step a.status .cancel).isSome = (a.status == .held) := by
      intro a; cases a.status <;> rfl
    refine Or.inr ⟨by simp only [commitWith, hstep], ?_⟩
    simp only [commitWith, hstep]
    rw [foldl_cancel_eq]
    congr 1
    refine List.filter_congr (fun a ha => ?_)
    cases hs : a.status == .held with
    | false => simp
    | true =>
      simp only [Bool.true_and]
      congr 1
      rw [Bool.eq_iff_iff, List.contains_iff_mem]
      constructor
      · intro hm
        obtain ⟨b, hb, hbt⟩ := List.mem_map.mp hm
        obtain ⟨hb1, hb2⟩ := List.mem_filter.mp hb
        rw [← nodup_unique_approval hwf.1 hb1 ha hbt]
        simp only [Bool.and_eq_true] at hb2
        exact hb2.2
      · intro hp
        exact List.mem_map.mpr ⟨a, List.mem_filter.mpr ⟨ha, by simp [hs, hp]⟩, rfl⟩

theorem finishSetRule_effect (st : State) (s : Setting) (clocks : Clocks) :
    (∃ e, finishSetRule .commitOk st s clocks = (st, .err e)) ∨
    Effect st (.setRule s clocks) (finishSetRule .commitOk st s clocks).1
      (finishSetRule .commitOk st s clocks).2 := by
  have hl : ∀ q, ({ st.settled clocks with pending := q } : State).looser s =
      (st.settled clocks).looser s := fun _ => rfl
  simp only [finishSetRule, Effect, hl]
  cases (st.settled clocks).looser s with
  | false => exact Or.inr ⟨rfl, rfl⟩
  | true =>
    cases hd : clocks.date? with
    | none => exact Or.inl ⟨_, rfl⟩
    | some d => exact Or.inr ⟨d, rfl, rfl, rfl⟩

theorem addPayee_effect (st : State) (acc : Account) (name : String) (script : Bytes)
    (m : Method) (cool : Nat) (clocks : Clocks) :
    let r := stepOp .commitOk st (.addPayee acc name script m cool clocks)
    (∃ e, r = (st, .err e)) ∨ Effect st (.addPayee acc name script m cool clocks) r.1 r.2 := by
  simp only [stepOp]
  split
  · exact Or.inl ⟨_, rfl⟩
  · rename_i hc
    split
    · exact Or.inl ⟨_, rfl⟩
    · rename_i hn
      split
      · exact Or.inl ⟨_, rfl⟩
      · rename_i hs
        split
        · exact Or.inl ⟨_, rfl⟩
        · rename_i d hd
          refine Or.inr ⟨rfl, Nat.le_of_not_lt hc, fun e he hne => hn ?_, hs, d, hd, rfl⟩
          exact List.any_eq_true.mpr ⟨e, he, by simp [hne]⟩

theorem addAddress_effect (st : State) (acc : Account) (name : String) (script : Bytes)
    (m : Method) (clocks : Clocks) :
    let r := stepOp .commitOk st (.addAddress acc name script m clocks)
    (∃ e, r = (st, .err e)) ∨ Effect st (.addAddress acc name script m clocks) r.1 r.2 := by
  simp only [stepOp]
  split
  · exact Or.inl ⟨_, rfl⟩
  · rename_i hs
    split
    · exact Or.inl ⟨_, rfl⟩
    · split
      · exact Or.inl ⟨_, rfl⟩
      · rename_i d hd
        exact Or.inr ⟨rfl, hs, d, hd, rfl⟩

theorem applyEventRecords_applied_of_held {t : Txid} {a : ApprovalRecord}
    (hat : a.txid = t) (hst : a.status = .held) :
    ∀ {l : List ApprovalRecord}, a ∈ l → (applyEventRecords t .cancel l).2.1 = true
  | b :: bs, h => by
    simp only [applyEventRecords]
    rcases List.mem_cons.mp h with rfl | h
    · simp [hat, hst, step]
    · have ih := applyEventRecords_applied_of_held hat hst h
      split
      · exact ih
      · split <;> first | exact ih | rfl

theorem setRule_allowed {st : State} {s : Setting} {clocks : Clocks} (h : s.Allowed st) :
    stepOp .commitOk st (.setRule s clocks) = finishSetRule .commitOk st s clocks := by
  obtain ⟨h1, h2, h3⟩ := h
  have hany : ∀ n, s.payee? = some n → st.payees.any (fun e => e.name == n) = true := by
    intro n hn
    obtain ⟨e, he, hen⟩ := h1 n hn
    exact List.any_eq_true.mpr ⟨e, he, by simp [hen]⟩
  cases s with
  | coolingOff n v =>
    simp [stepOp, Setting.payee?, hany n rfl, Nat.not_lt.mpr (h2 n v rfl)]
  | window c v => simp [stepOp, Setting.payee?, Nat.not_lt.mpr (h3 c v rfl)]
  | payeeCap n v => simp [stepOp, Setting.payee?, hany n rfl]
  | payeeDayCap n v => simp [stepOp, Setting.payee?, hany n rfl]
  | payeeMonthCap n v => simp [stepOp, Setting.payee?, hany n rfl]
  | _ => rfl

theorem operation_effects : OperationEffectsStmt := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  rotate_left
  · intro st a _ ha hst
    have happ : (st.applyEvent a.txid .cancel).2 = true := by
      simp only [State.applyEvent]
      exact applyEventRecords_applied_of_held rfl hst ha
    simp only [stepOp, happ, Bool.not_true, Bool.false_eq_true, ite_false, commitWith]
  · intro st e _ he
    simp only [stepOp]
    split
    · rename_i hlen
      have hall : ∀ x ∈ st.payees, ¬ x.name = e.name := by simpa using hlen
      exact absurd rfl (hall e he)
    · exact ⟨_, rfl⟩
  · intro st spends clocks _
    rw [observeSpends_eq]
  · intro st s clocks _ hs hl
    rw [setRule_allowed hs]
    have hl' : ∀ q, ({ st.settled clocks with pending := q } : State).looser s = false :=
      fun _ => hl
    simp only [finishSetRule, hl', Bool.false_eq_true, ite_false, commitWith]
  intro st op st' out hwf hrun
  have key : (∃ e, stepOp .commitOk st op = (st, .err e)) ∨
      Effect st op (stepOp .commitOk st op).1 (stepOp .commitOk st op).2 := by
    cases op with
    | confirm ext p => exact confirm_effect st ext p
    | release ext p => exact release_effect hwf ext p
    | cancel t => exact cancel_effect hwf t
    | observeSpends spends clocks => exact Or.inr (observeSpends_effect hwf spends clocks)
    | setRule s clocks =>
      rcases setRule_cases .commitOk st s clocks with ⟨e, h⟩ | h
      · exact Or.inl ⟨e, h⟩
      · rw [h]; exact finishSetRule_effect st s clocks
    | addPayee acc name script m cool clocks => exact addPayee_effect st acc name script m cool clocks
    | addAddress acc name script m clocks => exact addAddress_effect st acc name script m clocks
    | removePayee name => exact removePayee_effect hwf name
  rw [hrun] at key
  rcases key with ⟨e, h⟩ | h
  · simp only [Prod.mk.injEq] at h
    exact Or.inl ⟨e, h.2, h.1⟩
  · exact Or.inr h

section NonVacuity

open Vectors

def basePayeeEntry : PayeeEntry :=
  { name := "payee"
    addresses := [{ script := payeeScript, addedAt := now - 30 * day, method := .scanned }]
    coolingOff := day
    cap := some 100000, dayCap := none, monthCap := none }

def baseState : State := { (State.init rules) with payees := [basePayeeEntry] }
def waitState : State := { baseState with rules := { rules with paymentCap := 40000 } }
def baseExt : External := { now := now, account := wAccount, chain := chainState, intended := none }

theorem baseState_wf : baseState.WF := by
  refine ⟨List.nodup_nil, List.nodup_nil, ?_, ?_⟩ <;> (intro a ha; cases ha)

theorem waitState_wf : waitState.WF := by
  refine ⟨List.nodup_nil, List.nodup_nil, ?_, ?_⟩ <;> (intro a ha; cases ha)

theorem confirm_match_reachable :
    (stepOp .commitOk baseState (.confirm baseExt baseline)).2 = .showQr baseline.txid := by
  decide +kernel

theorem confirm_wait_reachable :
    (stepOp .commitOk waitState (.confirm baseExt baseline)).2 =
      .held baseline.txid (now + day) := by
  decide +kernel

def runIgnoreStoreErr : Runner := fun _ st op => stepOp .commitOk st op
def runUncheckedShow : Runner := fun _ st _ => (st, .showQr (txid 0xAA))
def runShowOnWait : Runner := fun store st op =>
  match op with
  | .confirm _ p => (st, .showQr p.txid)
  | _ => stepOp store st op
/-- Reports "too early" for a payment the rules reject. -/
def runEarlyFirst : Runner := fun store st op =>
  match op with
  | .release _ _ => (st, .err (.tooEarly 0))
  | _ => stepOp store st op
/-- Forgets tombstones, so a settled txid could be confirmed again. -/
def runForgetSpent : Runner := fun store st op =>
  ({ (stepOp store st op).1 with spent := [] }, (stepOp store st op).2)
/-- Starts a hold that records no debit, so it would not count in the caps. -/
def runHoldWithoutDebit : Runner := fun store st op =>
  match op with
  | .confirm _ p =>
    ({ st with approvals := [
        { txid := p.txid
          confirmedAt := 0
          debit := 0
          paid := []
          reserved := []
          inputs := []
          status := .held
          hold := some { txid := p.txid, confirmedAt := 0, tipAtConfirm := 0, caps := [] }
          releaseAt := 0
          intended := none }] }, .held p.txid 0)
  | _ => stepOp store st op
/-- Schedules a loosening that is due at once. -/
def runLoosenDueNow : Runner := fun _ st op =>
  match op with
  | .setRule s clocks =>
    ({ (st.settled clocks) with pending := (st.settled clocks).pending ++ [(clocks.phone, s)] },
      .effectiveAt clocks.phone)
  | _ => stepOp .commitOk st op
def runImmediateLoosen : Runner := fun _ st op =>
  match op with
  | .setRule s clocks => ((st.settled clocks).applySetting s, .effectiveAt clocks.phone)
  | _ => stepOp .commitOk st op

/-- Changes the committed result of `stepOp` by `f`, keeping its answer. -/
def runThen (f : State → Op → State → State) : Runner := fun store st op =>
  (f st op (stepOp store st op).1, (stepOp store st op).2)

/-- A new approval erases every earlier one, so their debits leave the caps. -/
def runForgetHistory : Runner := runThen fun _ op next =>
  match op with
  | .confirm _ p => { next with approvals := next.approvals.filter (fun a => a.txid == p.txid) }
  | _ => next
/-- Dates new approvals 0, so a hold ends as soon as it starts. -/
def runBackdateHold : Runner := runThen fun _ op next =>
  match op with
  | .confirm _ _ => { next with approvals := next.approvals.map (fun a =>
      { a with confirmedAt := 0, hold := a.hold.map (fun h => { h with confirmedAt := 0 }) }) }
  | _ => next
/-- Records no inputs, so no spend is ever matched to an approval. -/
def runForgetInputs : Runner := runThen fun _ op next =>
  match op with
  | .confirm _ _ => { next with approvals := next.approvals.map (fun a => { a with inputs := [] }) }
  | _ => next
/-- Cancels an approval in any state. -/
def runCancelAny : Runner := fun store st op =>
  match op with
  | .cancel t => ({ st with approvals := st.approvals.filter (fun a => a.txid != t) }, .ok)
  | _ => stepOp store st op
/-- Raises the payment cap when a payee is removed. -/
def runRemoveRaisesCap : Runner := runThen fun _ op next =>
  match op with
  | .removePayee _ => { next with rules := { next.rules with paymentCap := maxMoney } }
  | _ => next
/-- Dates a new payee's address 0, so its cooling-off is over at once. -/
def runBackdatePayee : Runner := runThen fun _ op next =>
  match op with
  | .addPayee .. => { next with payees := next.payees.map (fun e =>
      { e with addresses := e.addresses.map (fun a => { a with addedAt := 0 }) }) }
  | _ => next

/-- Reports a Cancel as done although the store failed. -/
def runHideFailedCancel : Runner := fun store st op =>
  match store, op with
  | .commitErr, .cancel _ => (st, .ok)
  | _, _ => stepOp store st op
/-- Refuses every Cancel. -/
def runRefuseCancel : Runner := fun store st op =>
  match op with
  | .cancel _ => (st, .err .notHeld)
  | _ => stepOp store st op
/-- Shows an approved payment again whatever instruction it is now checked for. -/
def runIgnoreInstruction : Runner := fun store st op =>
  match op with
  | .confirm ext p =>
    if (st.approval? p.txid).isSome then stepOp store st (.confirm { ext with intended := none } p)
    else stepOp store st op
  | _ => stepOp store st op

/-- An approval of another transaction that was shown an hour ago. -/
def earlierApproval : ApprovalRecord :=
  { txid := txid 0x99, confirmedAt := now - 3600, debit := 700000, paid := [], reserved := []
    inputs := [], status := .released, hold := none, releaseAt := 0, intended := none }
def historyState : State := { baseState with approvals := [earlierApproval] }

theorem historyState_wf : historyState.WF := by
  refine ⟨by simp [historyState], List.nodup_nil, ?_, ?_⟩ <;> intro a ha
  · exact List.not_mem_nil
  · rw [List.mem_singleton.mp ha]; intro h; cases h

/-- What a runner that keeps `OperationEffectsFor` does on a first Confirm that
is not refused. -/
theorem effects_confirm {run : Runner} (h : OperationEffectsFor run) {st : State} {ext : External}
    {p : Psbt} (hwf : st.WF) (hnew : st.approval? p.txid = none)
    (hok : ∀ e, (run .commitOk st (.confirm ext p)).2 ≠ .err e) :
    ∃ a, NewRecord st ext p a ∧
      (run .commitOk st (.confirm ext p)).1.approvals = st.approvals ++ [a] := by
  rcases h.1 st (.confirm ext p) _ _ hwf rfl with ⟨e, he, -⟩ | h
  · exact absurd he (hok e)
  · simp only [Effect, hnew] at h
    obtain ⟨a, ha, hs, -⟩ := h
    exact ⟨a, ha, by rw [hs]⟩

theorem forget_history_refuted : ¬ OperationEffectsFor runForgetHistory := by
  intro h
  have hout : (runForgetHistory .commitOk historyState (.confirm baseExt baseline)).2 =
      .held baseline.txid (now + day) := by decide +kernel
  obtain ⟨a, -, hs⟩ := effects_confirm h historyState_wf (by rfl)
    (ext := baseExt) (p := baseline) (fun e he => by rw [hout] at he; cases he)
  have hl := congrArg List.length hs
  have hone : (runForgetHistory .commitOk historyState
      (.confirm baseExt baseline)).1.approvals.length = 1 := by decide +kernel
  rw [hone] at hl
  simp [historyState] at hl

theorem backdate_hold_refuted : ¬ OperationEffectsFor runBackdateHold := by
  intro h
  have hout : (runBackdateHold .commitOk waitState (.confirm baseExt baseline)).2 =
      .held baseline.txid (now + day) := by decide +kernel
  obtain ⟨a, ⟨d, _, _, hd, -, -, -, -, hat, -⟩, hs⟩ := effects_confirm h waitState_wf (by rfl)
    (ext := baseExt) (p := baseline) (fun e he => by rw [hout] at he; cases he)
  have hc := congrArg (List.map ApprovalRecord.confirmedAt) hs
  have hz : (runBackdateHold .commitOk waitState (.confirm baseExt baseline)).1.approvals.map
      ApprovalRecord.confirmedAt = [0] := by decide +kernel
  have hdate : baseExt.clocks.date? = some ⟨now⟩ := by decide +kernel
  rw [hdate] at hd
  cases hd
  rw [hz] at hc
  simp only [waitState, baseState, State.init, List.nil_append, List.map_cons, List.map_nil,
    List.cons.injEq, and_true] at hc
  rw [hat] at hc
  exact absurd hc (by decide +kernel)

theorem forget_inputs_refuted : ¬ OperationEffectsFor runForgetInputs := by
  intro h
  have hout : (runForgetInputs .commitOk waitState (.confirm baseExt baseline)).2 =
      .held baseline.txid (now + day) := by decide +kernel
  obtain ⟨a, ⟨_, _, _, -, -, -, -, -, -, -, -, -, hin, -⟩, hs⟩ := effects_confirm h waitState_wf
    (by rfl) (ext := baseExt) (p := baseline) (fun e he => by rw [hout] at he; cases he)
  have hc := congrArg (List.map ApprovalRecord.inputs) hs
  have hz : (runForgetInputs .commitOk waitState (.confirm baseExt baseline)).1.approvals.map
      ApprovalRecord.inputs = [[]] := by decide +kernel
  rw [hz] at hc
  simp only [waitState, baseState, State.init, List.nil_append, List.map_cons, List.map_nil,
    List.cons.injEq, and_true] at hc
  rw [hin] at hc
  exact absurd hc (by decide +kernel)

theorem cancel_any_refuted : ¬ OperationEffectsFor runCancelAny := by
  intro h
  rcases h.1 historyState (.cancel (txid 0x99)) _ _ historyState_wf rfl with
    ⟨e, he, -⟩ | ⟨-, ⟨a, ha, -, hst⟩, -⟩
  · cases he
  · rw [List.mem_singleton.mp ha] at hst; cases hst

theorem remove_raises_cap_refuted : ¬ OperationEffectsFor runRemoveRaisesCap := by
  intro h
  have hout : (runRemoveRaisesCap .commitOk baseState (.removePayee "payee")).2 =
      .cancelled [] := by decide +kernel
  rcases h.1 baseState (.removePayee "payee") _ _ baseState_wf rfl with ⟨e, he, -⟩ | ⟨-, hs⟩
  · cases hout.symm.trans he
  · have hr := congrArg (fun s : State => s.rules.paymentCap) hs
    exact absurd hr (by decide +kernel)

theorem backdate_payee_refuted : ¬ OperationEffectsFor runBackdatePayee := by
  intro h
  let clocks : Clocks := ⟨now, now⟩
  let op : Op := .addPayee wAccount "new" [0xAA] .scanned day clocks
  have hout : (stepOp .commitOk (State.init rules) op).2 = .ok := by decide +kernel
  have hwf : (State.init rules).WF := by
    refine ⟨List.nodup_nil, List.nodup_nil, ?_, ?_⟩ <;> (intro a ha; cases ha)
  rcases h.1 (State.init rules) op _ _ hwf rfl with ⟨e, he, -⟩ | ⟨-, -, -, -, d, hd, hs⟩
  · rw [hout] at he; cases he
  · have hdate : clocks.date? = some ⟨now⟩ := by decide +kernel
    rw [hdate] at hd
    cases hd
    have hr := congrArg (fun s : State =>
      s.payees.map (fun e => e.addresses.map PayeeAddress.addedAt)) hs
    have hz : (runBackdatePayee .commitOk (State.init rules) op).1.payees.map
        (fun e => e.addresses.map PayeeAddress.addedAt) = [[0]] := by decide +kernel
    have hn : ((State.init rules).settled clocks).payees = [] := by decide +kernel
    rw [show (runBackdatePayee .commitOk (State.init rules) op).1 = _ from hs, hn] at hz
    exact absurd hz (by simp [now])

theorem hide_failed_cancel_refuted : ¬ StoreAtomicityAndInvariantsFor runHideFailedCancel := by
  intro h
  rcases h.2.2.2.2.2 baseState (.cancel (txid 0xAA)) with h | ⟨h, -⟩
  · cases congrArg Prod.snd h
  · have hok : (runHideFailedCancel .commitOk baseState (.cancel (txid 0xAA))).2 =
        .err .notHeld := by decide +kernel
    rw [← h] at hok
    cases hok

def heldRecord : ApprovalRecord :=
  { earlierApproval with
    status := .held
    hold := some { txid := txid 0x99, confirmedAt := now - 3600, tipAtConfirm := 0, caps := [] } }

theorem refuse_cancel_refuted : ¬ OperationEffectsFor runRefuseCancel := by
  intro h
  have hwf : ({ baseState with approvals := [heldRecord] } : State).WF := by
    refine ⟨by simp, List.nodup_nil, ?_, ?_⟩ <;> intro a ha
    · exact List.not_mem_nil
    · rw [List.mem_singleton.mp ha]; exact fun _ => ⟨_, rfl, rfl, rfl⟩
  cases h.2.1 _ heldRecord hwf List.mem_cons_self rfl

theorem ignore_instruction_refuted : ¬ OperationEffectsFor runIgnoreInstruction := by
  intro h
  let st := (stepOp .commitOk baseState (.confirm baseExt baseline)).1
  let ext : External :=
    { baseExt with intended := some { payee := "someone else", amount := 1, script := none } }
  have hout : (stepOp .commitOk st (.confirm { ext with intended := none } baseline)).2 =
      .showQr baseline.txid := by decide +kernel
  have hrun : runIgnoreInstruction .commitOk st (.confirm ext baseline) =
      stepOp .commitOk st (.confirm { ext with intended := none } baseline) := by
    have hs : (st.approval? baseline.txid).isSome = true := by decide +kernel
    simp only [runIgnoreInstruction, hs, ite_true]
  have hwf : st.WF := commitOk_wf _ baseState_wf
  generalize stepOp .commitOk st (.confirm { ext with intended := none } baseline) = res
    at hout hrun
  obtain ⟨st', out⟩ := res
  rcases h.1 st (.confirm ext baseline) st' out hwf hrun with ⟨e, he, -⟩ | h
  · rw [show out = _ from hout] at he; cases he
  · have hi : (st.approval? baseline.txid).map ApprovalRecord.intended = some none := by
      decide +kernel
    cases ha : st.approval? baseline.txid with
    | none => rw [ha] at hi; cases hi
    | some a =>
      rw [ha] at hi
      simp only [Effect, ha] at h
      have hn : a.intended = none := by simpa using hi
      rw [hn] at h
      rcases h.2.1 with h | h <;> cases h

theorem ignore_store_err_refuted : ¬ StoreAtomicityAndInvariantsFor runIgnoreStoreErr := by
  intro h
  obtain ⟨a, ha, -⟩ := h.2.1 baseState (.confirm baseExt baseline) baseline.txid confirm_match_reachable
  cases ha

theorem unchecked_show_refuted : ¬ ShowQrSoundnessFor runUncheckedShow := by
  intro h
  obtain ⟨-, -, _, _, hop, -⟩ :=
    h .commitOk baseState (.cancel (txid 0xAA)) baseState (txid 0xAA) baseState_wf rfl
  rcases hop with h | h <;> cases h

theorem show_on_wait_refuted : ¬ WaitHoldAndPrecedenceFor runShowOnWait := by
  intro h
  have hwait : check (waitState.context baseExt baseline) baseline = .wait := by decide +kernel
  exact (h.1 .commitOk waitState baseExt baseline waitState (.showQr baseline.txid)
    waitState_wf rfl hwait rfl).1 baseline.txid rfl

theorem immediate_loosen_refuted : ¬ RollingAccountingAndLooseningFor runImmediateLoosen := by
  intro h
  let clocks : Clocks := ⟨now, now⟩
  let s : Setting := .paymentCap 500000
  have hloose : (baseState.settled clocks).looser s = true := by decide +kernel
  have hmem := (h.2.2 baseState s clocks ((baseState.settled clocks).applySetting s)
    now hloose rfl).2.2.2.1
  exact absurd hmem (by decide +kernel)

theorem early_first_refuted : ¬ WaitHoldAndPrecedenceFor runEarlyFirst := by
  intro h
  have hrej : check (baseState.context baseExt { baseline with inputs := [] })
      { baseline with inputs := [] } = .reject := by decide +kernel
  exact h.2.2 .commitOk baseState baseExt { baseline with inputs := [] } 0 (Or.inl hrej) rfl

theorem forget_spent_refuted : ¬ StoreAtomicityAndInvariantsFor runForgetSpent := by
  intro h
  exact absurd (h.2.2.2.2.1 .commitOk { baseState with spent := [txid 0xAA] }
    (.cancel (txid 0xAA)) (txid 0xAA) List.mem_cons_self) List.not_mem_nil

theorem hold_without_debit_refuted : ¬ WaitHoldAndPrecedenceFor runHoldWithoutDebit := by
  intro h
  have hwait : check (waitState.context baseExt baseline) baseline = .wait := by decide +kernel
  obtain ⟨-, -, -, a, ha, -, -, -, t, ht, hd, -⟩ :=
    (h.1 .commitOk waitState baseExt baseline _ _ waitState_wf rfl hwait rfl).2 _ _ rfl
  rw [List.mem_singleton.mp ha] at hd
  have hpos : (tally (waitState.context baseExt baseline) baseline).map Tally.debit ≠ some 0 := by
    decide +kernel
  rw [ht] at hpos
  exact hpos (congrArg some hd.symm)

theorem loosen_due_now_refuted : ¬ RollingAccountingAndLooseningFor runLoosenDueNow := by
  intro h
  let clocks : Clocks := ⟨now, now⟩
  let s : Setting := .paymentCap 500000
  have hloose : (baseState.settled clocks).looser s = true := by decide +kernel
  obtain ⟨d, hd, hat⟩ := (h.2.2 baseState s clocks _ now hloose rfl).2.2.2.2
  have hdate : clocks.date? = some ⟨now⟩ := by decide +kernel
  rw [hdate] at hd
  cases hd
  exact absurd hat (by decide +kernel)

theorem accounting_statements_nonvacuous :
    (stepOp .commitOk baseState (.confirm baseExt baseline)).2 = .showQr baseline.txid ∧
    (stepOp .commitOk waitState (.confirm baseExt baseline)).2 = .held baseline.txid (now + day) ∧
    ¬ StoreAtomicityAndInvariantsFor runIgnoreStoreErr ∧
    ¬ ShowQrSoundnessFor runUncheckedShow ∧
    ¬ WaitHoldAndPrecedenceFor runShowOnWait ∧
    ¬ RollingAccountingAndLooseningFor runImmediateLoosen ∧
    ¬ StoreAtomicityAndInvariantsFor runForgetSpent ∧
    ¬ WaitHoldAndPrecedenceFor runHoldWithoutDebit ∧
    ¬ WaitHoldAndPrecedenceFor runEarlyFirst ∧
    ¬ RollingAccountingAndLooseningFor runLoosenDueNow ∧
    ¬ OperationEffectsFor runForgetHistory ∧
    ¬ OperationEffectsFor runBackdateHold ∧
    ¬ OperationEffectsFor runForgetInputs ∧
    ¬ OperationEffectsFor runCancelAny ∧
    ¬ OperationEffectsFor runRemoveRaisesCap ∧
    ¬ OperationEffectsFor runBackdatePayee ∧
    ¬ StoreAtomicityAndInvariantsFor runHideFailedCancel ∧
    ¬ OperationEffectsFor runRefuseCancel ∧
    ¬ OperationEffectsFor runIgnoreInstruction :=
  ⟨confirm_match_reachable, confirm_wait_reachable,
   ignore_store_err_refuted, unchecked_show_refuted,
   show_on_wait_refuted, immediate_loosen_refuted,
   forget_spent_refuted, hold_without_debit_refuted, early_first_refuted, loosen_due_now_refuted,
   forget_history_refuted, backdate_hold_refuted, forget_inputs_refuted, cancel_any_refuted,
   remove_raises_cap_refuted, backdate_payee_refuted, hide_failed_cancel_refuted,
   refuse_cancel_refuted, ignore_instruction_refuted⟩

end NonVacuity

end Aegis.Accounting

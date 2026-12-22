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
      (hrec : Records (st.context ext p) p a) :
      ReleaseCase store st ext p
        (commitWith store st ((st.settled ext.clocks).applyEvent p.txid .release).1
          (.showQr p.txid))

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
      · split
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
                    (sameTally_ok hex htal)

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

theorem store_atomicity_and_invariants : StoreAtomicityAndInvariantsStmt := by
  refine ⟨fun st op => (commitErr_result st op).1, fun st op => (commitErr_result st op).2.1,
    fun st op => (commitErr_result st op).2.2, ?_, ?_⟩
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
  exact absurd (h.2.2.2.2 .commitOk { baseState with spent := [txid 0xAA] }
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
    ¬ RollingAccountingAndLooseningFor runLoosenDueNow :=
  ⟨confirm_match_reachable, confirm_wait_reachable,
   ignore_store_err_refuted, unchecked_show_refuted,
   show_on_wait_refuted, immediate_loosen_refuted,
   forget_spent_refuted, hold_without_debit_refuted, early_first_refuted, loosen_due_now_refuted⟩

end NonVacuity

end Aegis.Accounting

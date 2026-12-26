import AegisChecker.PersistenceSpec
import AegisChecker.AccountingProofs

namespace Aegis.Persistence

open Aegis.Checker
open Aegis.Approval
open Aegis.Accounting

theorem hasNoDupBytes_nodup : ∀ {l : List Txid}, hasNoDupBytes l = true → l.Nodup
  | [], _ => by simp
  | t :: ts, h => by
    unfold hasNoDupBytes at h; simp only [Bool.and_eq_true] at h
    have hnot : t ∉ ts := by
      cases hc : ts.contains t
      · exact not_mem_of_contains_false hc
      · rw [hc] at h; simp at h
    exact List.nodup_cons.mpr ⟨hnot, hasNoDupBytes_nodup h.2⟩

theorem zip_map_fst_snd {α β : Type} :
    ∀ (l : List (α × β)), (l.map Prod.fst).zip (l.map Prod.snd) = l
  | [] => rfl
  | ⟨_, _⟩ :: tl => by simp [zip_map_fst_snd tl]

/-- What `decodePair` guarantees about the record and extra it returns. -/
structure PairOk (ver : Nat) (r : RawApprovalEntry) (x : RawExtraEntry) (a : ApprovalRecord) (e : DecodedExtra) :
    Prop where
  flags : ver ≠ 1 → r.voidedFlag = none ∧ r.minedFlag = none
  txid : a.txid = r.txid
  extra : e.txid = r.txid
  held : (a.status = .held ∨ a.status = .onChain ∨ a.status = .cancelled) → e.exposed = false ∧
    ∃ h, a.hold = some h ∧ h.txid = a.txid ∧ h.confirmedAt = a.confirmedAt
  shown : (a.status = .released ∨ a.status = .voided) → e.exposed = true ∧ e.cancelOnly = false
  cancel : e.cancelOnly = true → e.exposed = false ∧ a.status ≠ .released ∧ a.status ≠ .voided
  stored : StoredPairDecodes ver r x a e

theorem parseStatus_noFlags {ver : Nat} {name : String} {vf mf : Option Bool} {st : Status}
    (h : parseStatus ver name vf mf = .ok st) (hv : ver ≠ 1) : vf = none ∧ mf = none := by
  cases vf <;> cases mf <;> simp [parseStatus, hv] at h ⊢
  all_goals (split at h <;> cases h)

theorem verifyExposure_ok {t : Txid} {st : Status} {hold : Option HoldRecord}
    {x : RawExtraEntry} {exp : Bool} (h : verifyExposure t st hold x = .ok exp) :
    ((st = .held ∨ st = .onChain ∨ st = .cancelled) → hold.isSome = true ∧ exp = false) ∧
    ((st = .released ∨ st = .voided) → exp = true) := by
  cases st <;> simp only [verifyExposure] at h <;> split at h <;>
    simp_all

theorem verifyExposure_stored {t : Txid} {st : Status} {hold : Option HoldRecord}
    {x : RawExtraEntry} {exp : Bool} (h : verifyExposure t st hold x = .ok exp) :
    (exp = true → x.relayTxid = some t ∧ x.approvedTxid = some t) ∧
    (exp = false → x.relayTxid = none ∧ x.approvedTxid = none) := by
  cases st <;> simp only [verifyExposure] at h <;> (repeat' split at h) <;>
    simp_all

/-- The instruction step of `decodePair`, on its own. -/
def intentStep (r : RawApprovalEntry) (x : RawExtraEntry) (_status : Status) (exposed : Bool) :
    Except String (Option Intended × Bool) :=
  match r.intent with
  | .none => .ok (none, false)
  | .valid i =>
    if intentMatches r x i then .ok (some i, false)
    else if !exposed then .ok (none, true)
    else .error "inconsistent instruction on exposed approval"
  | .unavailable =>
    if !exposed then .ok (none, true)
    else .error "unreadable instruction on exposed approval"

theorem intentStep_ok {r : RawApprovalEntry} {x : RawExtraEntry} {st : Status} {exp : Bool}
    {i : Option Intended} {co : Bool} (h : intentStep r x st exp = .ok (i, co)) :
    co = true → exp = false := by
  intro hco
  subst hco
  unfold intentStep at h
  repeat' split at h
  all_goals simp_all

theorem intentStep_stored {r : RawApprovalEntry} {x : RawExtraEntry} {st : Status} {exp : Bool}
    {i : Option Intended} {co : Bool} (h : intentStep r x st exp = .ok (i, co)) :
    (∀ j, i = some j → r.intent = .valid j ∧ intentMatches r x j = true ∧ co = false) ∧
    (i = none → co = false → r.intent = .none) ∧
    (co = true → r.intent ≠ .none ∧ ∀ j, r.intent = .valid j → intentMatches r x j = false) := by
  unfold intentStep at h
  repeat' split at h
  all_goals simp_all
  all_goals (obtain ⟨rfl, rfl⟩ := h; simp_all)

theorem intentMatches_iff (r : RawApprovalEntry) (x : RawExtraEntry) (i : Intended) :
    intentMatches r x i = true ↔ Describes r x i := by
  simp only [intentMatches, Describes, Bool.and_eq_true, beq_iff_eq]
  cases i.script <;> simp

theorem decodePair_ok {ver : Nat} {r : RawApprovalEntry} {x : RawExtraEntry}
    {a : ApprovalRecord} {e : DecodedExtra} (h : decodePair ver r x = .ok (a, e)) :
    PairOk ver r x a e := by
  simp only [decodePair, bind, Except.bind, pure, Except.pure, throw, throwThe,
    MonadExceptOf.throw] at h
  split at h
  · cases h
  · rename_i hx
    split at h
    · cases h
    · rename_i hpsbt
      have hid : ∀ q, r.hold = some q → q.txid = r.txid ∧ q.confirmedAt = r.confirmedAt := by
        intro q hq
        simp only [hq] at h
        split at h
        · cases h
        · rename_i hc
          simpa using hc
      have tail : ∃ st exp i co, parseStatus ver r.statusName r.voidedFlag r.minedFlag = .ok st ∧
          verifyExposure r.txid st r.hold x = .ok exp ∧ intentStep r x st exp = .ok (i, co) ∧
          a = { txid := r.txid, confirmedAt := r.confirmedAt, debit := r.debit, paid := r.paid,
                reserved := r.reserved, inputs := r.inputs, status := st, hold := r.hold,
                releaseAt := r.releaseAt, intended := i } ∧
          e = { txid := r.txid, exposed := exp, cancelOnly := co } := by
        clear hid hx hpsbt
        cases hp : parseStatus ver r.statusName r.voidedFlag r.minedFlag with
        | error => simp only [hp] at h; (repeat' split at h) <;> cases h
        | ok st =>
          cases hv : verifyExposure r.txid st r.hold x with
          | error => simp only [hp, hv] at h; (repeat' split at h) <;> cases h
          | ok exp =>
            simp only [hp, hv] at h
            refine ⟨st, exp, ?_⟩
            (repeat' split at h) <;> first
              | (cases h; done)
              | (simp only [Except.ok.injEq, Prod.mk.injEq] at h
                 obtain ⟨rfl, rfl⟩ := h
                 exact ⟨_, _, rfl, hv, by simp [intentStep, *], rfl, rfl⟩)
      obtain ⟨st, exp, i, co, hp, hv, hi, rfl, rfl⟩ := tail
      have hvx := verifyExposure_ok hv
      have hco := intentStep_ok hi
      refine ⟨fun hv => parseStatus_noFlags hp hv, rfl, rfl, fun hst => ?_, fun hst => ?_, fun hc => ⟨hco hc, ?_, ?_⟩, ?_⟩
      · obtain ⟨hs, he⟩ := hvx.1 hst
        obtain ⟨q, hq⟩ := Option.isSome_iff_exists.mp hs
        exact ⟨he, q, hq, hid q hq⟩
      · have he := hvx.2 hst
        refine ⟨he, ?_⟩
        cases co with
        | false => rfl
        | true => rw [he] at hco; cases hco rfl
      · exact fun hst => by have := hvx.2 (Or.inl hst); rw [hco hc] at this; cases this
      · exact fun hst => by have := hvx.2 (Or.inr hst); rw [hco hc] at this; cases this
      · obtain ⟨hs1, hs2⟩ := verifyExposure_stored hv
        obtain ⟨hi1, hi2, hi3⟩ := intentStep_stored hi
        exact ⟨(by simpa using hx : r.txid = x.txid).symm, by simpa using hpsbt, rfl, rfl, rfl, rfl, rfl, rfl,
          rfl, rfl, hp, hs1, hs2,
          fun j hj => ⟨(hi1 j hj).1, (intentMatches_iff r x j).mp (hi1 j hj).2.1, (hi1 j hj).2.2⟩,
          hi2, fun hco => ⟨(hi3 hco).1, fun j hj hd => by
            have := (hi3 hco).2 j hj
            rw [(intentMatches_iff r x j).mpr hd] at this
            cases this⟩⟩

/-- `mapM` over `Except` keeps the order and relates each result to its source. -/
theorem mapM_except_ok {α β γ : Type} {f : α → Except String β} {k : α → γ} {g : β → γ}
    (hk : ∀ x y, f x = .ok y → g y = k x) :
    ∀ {xs : List α} {ys : List β}, xs.mapM f = .ok ys →
      ys.map g = xs.map k ∧ (∀ x ∈ xs, ∃ y, f x = .ok y) ∧ (∀ y ∈ ys, ∃ x ∈ xs, f x = .ok y)
  | [], ys, h => by
    simp only [List.mapM_nil, pure, Except.pure, Except.ok.injEq] at h
    subst h
    simp
  | x :: xs, ys, h => by
    simp only [List.mapM_cons, bind, Except.bind] at h
    split at h
    · cases h
    · rename_i y hy
      split at h
      · cases h
      · rename_i ys' hys
        simp only [pure, Except.pure, Except.ok.injEq] at h
        subst h
        obtain ⟨h1, h2, h3⟩ := mapM_except_ok hk hys
        refine ⟨by simp [h1, hk x y hy], ?_, ?_⟩
        · intro z hz
          rcases List.mem_cons.mp hz with rfl | hz
          · exact ⟨y, hy⟩
          · exact h2 z hz
        · intro z hz
          rcases List.mem_cons.mp hz with rfl | hz
          · exact ⟨x, List.mem_cons_self, hy⟩
          · obtain ⟨w, hw, hf⟩ := h3 z hz
            exact ⟨w, List.mem_cons_of_mem _ hw, hf⟩

/-- `mapM` over `Except` relates each position to the same position of the source. -/
theorem mapM_except_zip {α β : Type} {f : α → Except String β} :
    ∀ {xs : List α} {ys : List β}, xs.mapM f = .ok ys → ∀ q ∈ xs.zip ys, f q.1 = .ok q.2
  | [], _, _ => by simp
  | x :: xs, ys, h => by
    simp only [List.mapM_cons, bind, Except.bind] at h
    split at h
    · cases h
    · rename_i y hy
      split at h
      · cases h
      · rename_i ys' hys
        simp only [pure, Except.pure, Except.ok.injEq] at h
        subst h
        intro q hq
        rcases List.mem_cons.mp hq with rfl | hq
        · exact hy
        · exact mapM_except_zip hys q hq

theorem mem_zip_of_eq_len {α β : Type} :
    ∀ {xs : List α} {ys : List β}, xs.length = ys.length →
      ∀ x ∈ xs, ∃ y, (x, y) ∈ xs.zip ys
  | x :: xs, y :: ys, h, x', hx' => by
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    rcases List.mem_cons.mp hx' with rfl | hx''
    · exact ⟨y, by simp⟩
    · obtain ⟨y', hy'⟩ := mem_zip_of_eq_len h x' hx''
      exact ⟨y', by simp [hy']⟩

theorem decodeGivenOut_ok {ver : Nat} {listed : Option (List Bytes)} {out : List Bytes}
    (h : decodeGivenOut ver listed = .ok out) :
    ((ver = 3 ∧ listed = some out) ∨ (ver ≠ 3 ∧ listed = none ∧ out = [])) ∧ out.Nodup := by
  unfold decodeGivenOut at h
  split at h
  · split at h
    · cases h
    rename_i hv
    split at h
    · cases h
    rename_i hd
    cases h
    exact ⟨Or.inl ⟨by simpa using hv, rfl⟩, hasNoDupBytes_nodup (by simpa using hd)⟩
  · split at h
    · cases h
    rename_i hv
    cases h
    exact ⟨Or.inr ⟨by simpa using hv, rfl, rfl⟩, List.nodup_nil⟩

theorem ledger_decoding_strictness : LedgerDecodingStrictnessStmt := by
  intro doc out hdec
  simp only [decodeLedger, bind, Except.bind, pure, Except.pure, throw, throwThe,
    MonadExceptOf.throw] at hdec
  split at hdec
  · cases hdec
  rename_i hver
  split at hdec
  · cases hdec
  rename_i hlen
  split at hdec
  · cases hdec
  rename_i pairs hmap
  split at hdec
  · cases hdec
  rename_i hnd
  split at hdec
  · cases hdec
  rename_i hsp
  split at hdec
  · cases hdec
  rename_i hdisj
  split at hdec
  · cases hdec
  rename_i hgiven
  simp only [Except.ok.injEq] at hdec
  subst hdec
  have hlen' : doc.approvals.length = doc.extras.length := by simpa using hlen
  obtain ⟨hids, hfwd, hbwd⟩ := mapM_except_ok (k := fun rx => rx.1.txid) (g := fun ae => ae.1.txid)
    (fun rx ae h => (decodePair_ok (a := ae.1) (e := ae.2) h).txid) hmap
  refine ⟨?_, ?_, ?_, rfl, hasNoDupBytes_nodup (by simpa using hnd),
    hasNoDupBytes_nodup (by simpa using hsp), ?_, by simp, ?_, hlen', ?_,
    (decodeGivenOut_ok hgiven).2, ?_⟩
  · simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at hver
    omega
  · intro h2 r hr
    obtain ⟨x, hrx⟩ := mem_zip_of_eq_len hlen' r hr
    obtain ⟨⟨a, e⟩, h⟩ := hfwd (r, x) hrx
    exact (decodePair_ok h).flags h2
  · have hz : (doc.approvals.zip doc.extras).map (fun rx => rx.1.txid) =
        doc.approvals.map RawApprovalEntry.txid := by
      have h1 : (doc.approvals.zip doc.extras).map Prod.fst = doc.approvals :=
        List.map_fst_zip (Nat.le_of_eq hlen')
      calc _ = ((doc.approvals.zip doc.extras).map Prod.fst).map RawApprovalEntry.txid := by
              rw [List.map_map]; rfl
        _ = _ := by rw [h1]
    rw [← hz, ← hids, List.map_map]
    rfl
  · intro a ha hm
    apply hdisj
    exact List.any_eq_true.mpr ⟨a.txid, hm, List.contains_iff_mem.mpr (List.mem_map.mpr ⟨a, ha, rfl⟩)⟩
  · rw [zip_map_fst_snd]
    rintro ⟨a, e⟩ hm
    obtain ⟨⟨r, x⟩, -, h⟩ := hbwd (a, e) hm
    have hp := decodePair_ok h
    exact ⟨hp.txid.trans hp.extra.symm, hp.held, hp.shown, hp.cancel⟩
  · exact (decodeGivenOut_ok hgiven).1
  · rw [zip_map_fst_snd]
    intro q hq
    exact (decodePair_ok (mapM_except_zip hmap q hq)).stored

/-- A decoded ledger is well formed, whatever config it is loaded beside, so the
accounting statements apply to the state after a restart. -/
theorem decoded_ledger_wf {doc : RawLedgerDoc} {out : DecodedLedger}
    (h : decodeLedger doc = .ok out) (st : State) :
    ({ st with approvals := out.approvals, spent := out.spent } : State).WF := by
  obtain ⟨-, -, -, -, h1, h2, h3, hlen, h4, -⟩ := ledger_decoding_strictness doc out h
  refine ⟨h1, h2, h3, fun a ha hst => ?_⟩
  obtain ⟨e, he⟩ := mem_zip_of_eq_len hlen a ha
  exact ((h4 (a, e) he).2.1 (Or.inl hst)).2

theorem rulesEq_refl (r : Rules) : rulesEq r r = true := by cases r; simp [rulesEq]
theorem configEq_refl (c : ConfigSnapshot) : configEq c c = true := by cases c; simp [configEq, rulesEq_refl]

theorem configEq_true {a b : ConfigSnapshot} (h : configEq a b = true) :
    a.enroll = b.enroll ∧ a.payees = b.payees ∧ rulesEq a.rules b.rules = true ∧
    a.window = b.window ∧ a.pending = b.pending := by
  unfold configEq at h; simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨h.1.1.1.1, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

theorem settled_empty_pending {st : State} (hp : st.pending = []) (c : Clocks) :
    st.settled c = st := by
  cases st; dsimp only at hp; subst hp; simp [State.settled]

theorem configEq_eq {a b : ConfigSnapshot} (h : configEq a b = true) : a = b := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := configEq_true h
  cases a; cases b
  simp only [ConfigSnapshot.mk.injEq]
  exact ⟨h1, h2, rulesEq_true h3, h4, h5⟩

theorem configUnchanged_sound {saved : ConfigSnapshot} {enroll : Option EnrollRecord}
    {st : State} {ruleNow : Nat} (h : configUnchanged saved enroll st ruleNow = true) :
    enroll = saved.enroll ∧
    (ConfigSnapshot.ofState enroll st = saved ∨
      ∃ t ∈ saved.pending.map Prod.fst ++ [ruleNow],
        ConfigSnapshot.ofState enroll st =
          ConfigSnapshot.ofState enroll (saved.toBaseState.settled { phone := t, mtp := t })) := by
  simp only [configUnchanged, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
  refine ⟨h.1.symm, h.2.imp configEq_eq (fun h => ?_)⟩
  obtain ⟨t, ht, heq⟩ := List.any_eq_true.mp h
  exact ⟨t, ht, configEq_eq heq⟩

theorem unauthenticated_commit_prefix : UnauthenticatedCommitPrefixStmt := by
  refine ⟨?_, ?_, ?_, fun _ _ _ _ => configUnchanged_sound⟩
  · intro saved st h _
    simp only [configUnchanged, h, configEq_refl, beq_self_eq_true, Bool.true_or, Bool.and_self]
  · intro saved t s ruleNow hmem
    have ht : t ∈ saved.pending.map Prod.fst ++ [ruleNow] :=
      List.mem_append.mpr (Or.inl (List.mem_map.mpr ⟨(t, s), hmem, rfl⟩))
    simp only [configUnchanged, beq_self_eq_true, Bool.true_and, Bool.or_eq_true]
    exact Or.inr (List.any_eq_true.mpr ⟨t, ht, configEq_refl _⟩)
  · intro saved enroll st ruleNow hp h
    obtain ⟨henr, hcase⟩ := configUnchanged_sound h
    subst henr
    have hbase : ∀ c, ConfigSnapshot.ofState saved.enroll (saved.toBaseState.settled c) = saved := by
      intro c
      rw [settled_empty_pending (show saved.toBaseState.pending = [] from hp)]
      rfl
    have heq : ConfigSnapshot.ofState saved.enroll st = saved := by
      rcases hcase with h | ⟨t, -, h⟩
      · exact h
      · rw [h, hbase]
    refine ⟨rfl, congrArg ConfigSnapshot.payees heq, congrArg ConfigSnapshot.window heq, ?_,
      (congrArg ConfigSnapshot.pending heq).trans hp⟩
    rw [show st.rules = saved.rules from congrArg ConfigSnapshot.rules heq]
    exact rulesEq_refl _

theorem resolvePending_keeps (v : VaultState) :
    (resolvePending v).frozen = v.frozen ∧ (resolvePending v).reimported = v.reimported := by
  unfold resolvePending
  split
  · exact ⟨rfl, rfl⟩
  · dsimp only; split <;> exact ⟨rfl, rfl⟩

theorem checkedVault_frozen {v : VaultState} (h : v.frozen = true) :
    checkedVault v = (resolvePending v, .froze) := by
  simp only [checkedVault, (resolvePending_keeps v).1, h, ite_true]

theorem resolvePending_disk (v : VaultState) : (resolvePending v).diskDigest = v.diskDigest := by
  unfold resolvePending
  split
  · rfl
  · dsimp only; split <;> rfl

/-- What opening can answer, by the resolved vault. -/
theorem checkedVault_cases (v : VaultState) :
    ((checkedVault v).2 = .froze ∧ (checkedVault v).1.frozen = true ∧
      (checkedVault v).1.diskDigest = v.diskDigest ∧
      (v.frozen = true ∨
        (resolvePending v).diskDigest ≠ (resolvePending v).committed.map Marker.digest)) ∨
    (∃ cm, checkedVault v = (resolvePending v, .ready cm.gen cm.digest) ∧ v.frozen = false ∧
      (resolvePending v).committed = some cm ∧ v.diskDigest = some cm.digest) ∨
    (checkedVault v = (resolvePending v, .cleanInstall) ∧ v.frozen = false ∧
      (resolvePending v).committed = none ∧ v.diskDigest = none) := by
  have hd := resolvePending_disk v
  have hf := (resolvePending_keeps v).1
  cases hfr : v.frozen with
  | true =>
    rw [checkedVault_frozen hfr]
    exact Or.inl ⟨rfl, hf.trans hfr, hd, Or.inl rfl⟩
  | false =>
    rw [hfr] at hf
    cases hc : (resolvePending v).committed with
    | none =>
      cases hk : v.diskDigest with
      | none => exact Or.inr (Or.inr ⟨by simp [checkedVault, hf, hc, hd, hk], rfl, rfl, rfl⟩)
      | some k => exact Or.inl (by simp [checkedVault, hf, hc, hd, hk])
    | some cm =>
      by_cases hk : v.diskDigest = some cm.digest
      · exact Or.inr (Or.inl ⟨cm, by simp [checkedVault, hf, hc, hd, hk], rfl, rfl, hk⟩)
      · exact Or.inl (by simp [checkedVault, hf, hc, hd, hk])

theorem resolvePending_pending (v : VaultState) : (resolvePending v).pending = none := by
  unfold resolvePending
  split
  · assumption
  · dsimp only; split <;> rfl

theorem checkedVault_opened (v : VaultState) :
    checkedVault v = (opened v, if (opened v).frozen then .froze else
      match (opened v).committed with
      | none => .cleanInstall
      | some cm => .ready cm.gen cm.digest) := by
  unfold checkedVault opened
  generalize resolvePending v = r
  obtain ⟨sk, com, pend, disk, fr, re⟩ := r
  cases fr
  · cases com with
    | none => cases disk <;> simp
    | some cm =>
      by_cases hk : disk = some cm.digest <;> simp [hk]
  · simp

theorem opened_pending (v : VaultState) : (opened v).pending = none := by
  have h := resolvePending_pending v
  unfold opened
  dsimp only
  split <;> exact h

theorem vault_effect (v : VaultState) (act : VaultAction) :
    VaultEffect v act (vaultStep v act).1 (vaultStep v act).2 := by
  have hp := opened_pending v
  cases act with
  | openOrCheck =>
    simp only [VaultEffect, vaultStep, checkedVault_opened]
    exact ⟨trivial, rfl⟩
  | importChain c => simp only [VaultEffect, vaultStep, checkedVault_opened, and_self]
  | «seal» d cut =>
    simp only [VaultEffect, vaultStep, checkedVault_opened]
    generalize opened v = o at hp ⊢
    obtain ⟨sk, com, pend, disk, fr, re⟩ := o
    dsimp only at hp
    subst hp
    cases fr <;> cases com <;> cases cut <;> simp
  | recover authed now reopenOk =>
    simp only [VaultEffect, vaultStep, checkedVault_opened]
    generalize opened v = o
    obtain ⟨sk, com, pend, disk, fr, re⟩ := o
    cases fr <;> cases authed <;> cases reopenOk <;> cases com <;> cases disk <;> cases re <;>
      simp
    rename_i cm dk c
    by_cases h : dk = cm.digest ∧ freshChain c now = true
    · obtain ⟨rfl, h2⟩ := h
      exact Or.inl ⟨cm, by simp [h2]⟩
    · refine Or.inr ?_
      simp only [h, ite_false]
      refine ⟨fun hd => ?_, trivial, trivial⟩
      simpa [hd] using h

theorem two_phase_vault_crash_and_rollback : TwoPhaseVaultCrashAndRollbackStmt := by
  refine ⟨fun _ => rfl, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, vault_effect⟩
  · intro v d cut hnf hnp hdisk
    obtain ⟨sk, com, pend, disk, fr, re⟩ := v
    dsimp only at hnf hnp hdisk
    subst hnf hnp
    cases com with
    | none =>
      dsimp only at hdisk
      subst hdisk
      cases cut <;> simp [vaultStep, checkedVault, resolvePending]
    | some cm =>
      dsimp only at hdisk
      subst hdisk
      cases cut <;> simp +contextual [vaultStep, checkedVault, resolvePending]
  · intro v hmis
    simp only [vaultStep]
    rcases checkedVault_cases v with ⟨h1, h2, -, -⟩ | ⟨cm, -, -, h1, h2⟩ | ⟨-, -, h1, h2⟩
    · exact ⟨h2, h1⟩
    · exact absurd (by rw [resolvePending_disk, h1, h2]; rfl) hmis
    · exact absurd (by rw [resolvePending_disk, h1, h2]; rfl) hmis
  · intro v act v' res hf hstep hnf'
    have hfr : (resolvePending v).frozen = true := (resolvePending_keeps v).1.trans hf
    cases act with
    | openOrCheck =>
      simp only [vaultStep, checkedVault_frozen hf, Prod.mk.injEq] at hstep
      rw [← hstep.1, hfr] at hnf'; cases hnf'
    | importChain c =>
      simp only [vaultStep, checkedVault_frozen hf, Prod.mk.injEq] at hstep
      rw [← hstep.1] at hnf'
      exact absurd hnf' (by simp [hfr])
    | «seal» d cut =>
      simp only [vaultStep, checkedVault_frozen hf, Prod.mk.injEq] at hstep
      rw [← hstep.1, hfr] at hnf'; cases hnf'
    | recover authed now reopenOk =>
      simp only [vaultStep, checkedVault_frozen hf, hfr, (resolvePending_keeps v).2] at hstep
      split at hstep
      · simp only [Prod.mk.injEq] at hstep
        rw [← hstep.1, hfr] at hnf'; cases hnf'
      · rename_i hflags
        split at hstep
        · rename_i cm disk chain hcm hdk hre
          split at hstep
          · rename_i hc
            simp only [Bool.and_eq_true, beq_iff_eq] at hc
            have hb : authed = true ∧ reopenOk = true := by
              cases authed <;> cases reopenOk <;> simp at hflags ⊢
            obtain ⟨rfl, rfl⟩ := hb
            exact ⟨now, cm, chain, rfl, hcm, by rw [hdk, hc.1], hre, hc.2⟩
          · simp only [Prod.mk.injEq] at hstep
            rw [← hstep.1, hfr] at hnf'; cases hnf'
        · simp only [Prod.mk.injEq] at hstep
          rw [← hstep.1, hfr] at hnf'; cases hnf'
  · intro v g d h
    simp only [vaultStep] at h
    rcases checkedVault_cases v with ⟨h1, -⟩ | ⟨cm, h1, h2, h3, h4⟩ | ⟨h1, -⟩
    · rw [h1] at h; cases h
    · rw [h1] at h
      simp only [VaultResult.ready.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨h2, h3, h4⟩
    · rw [h1] at h; cases h
  · intro v h
    simp only [vaultStep] at h
    rcases checkedVault_cases v with ⟨h1, -⟩ | ⟨cm, h1, -⟩ | ⟨-, h1⟩
    · rw [h1] at h; cases h
    · rw [h1] at h; cases h
    · exact h1
  · intro v hf
    simp only [vaultStep, checkedVault_frozen hf]
  · intro v d cut h
    simp only [vaultStep] at h
    rcases checkedVault_cases v with ⟨h1, h2, h3, -⟩ | ⟨cm, h1, -⟩ | ⟨h1, -⟩
    · simp only [vaultStep, h1]
      exact ⟨trivial, h2, h3⟩
    · rw [h1] at h; cases h
    · rw [h1] at h; cases h
  · intro v h
    have hc : (vaultStep v .openOrCheck).1.committed = (resolvePending v).committed := by
      simp only [vaultStep, checkedVault]
      split
      · rfl
      · split <;> split <;> rfl
    rw [hc] at h ⊢
    cases hp : v.pending with
    | none => simp [resolvePending, hp] at h
    | some pm =>
      simp only [resolvePending, hp] at h ⊢
      split at h
      · rename_i hcond
        simp only [Bool.and_eq_true, beq_iff_eq] at hcond
        exact ⟨pm, rfl, hcond.1, hcond.2, by simp [hcond.1, hcond.2]⟩
      · exact absurd rfl h

section NonVacuity

def sampleTxid : Txid := [0x11]
def sampleHold : HoldRecord := { txid := sampleTxid, confirmedAt := 100, tipAtConfirm := 10, caps := [] }

def validV2Doc : RawLedgerDoc :=
  { version := 2
    approvals := [{ txid := sampleTxid, confirmedAt := 100, debit := 5000,
                    paid := [⟨"alice", [0x01], 5000⟩], reserved := [], inputs := [],
                    statusName := "held", voidedFlag := none, minedFlag := none,
                    hold := some sampleHold, releaseAt := 86500, intent := .unavailable }]
    spent := []
    extras := [{ txid := sampleTxid, psbtTxid := some sampleTxid,
                 relayTxid := none, approvedTxid := none, psbtOutputs := [] }] }

/-- `validV2Doc` as version 3, with one receive script given out. -/
def validV3Doc : RawLedgerDoc := { validV2Doc with version := 3, givenOut := some [[0x01]] }

def decodeAllowTombstonedLive (_ : RawLedgerDoc) : Except String DecodedLedger :=
  .ok { approvals := [{ txid := sampleTxid, confirmedAt := 100, debit := 5000,
                        paid := [], reserved := [], inputs := [], status := .released,
                        hold := none, releaseAt := 100, intended := none }]
        spent := [sampleTxid]
        extras := [{ txid := sampleTxid, exposed := true, cancelOnly := false }] }

def decodeAllowExposedCancelOnly (_ : RawLedgerDoc) : Except String DecodedLedger :=
  .ok { approvals := [{ txid := sampleTxid, confirmedAt := 100, debit := 5000,
                        paid := [], reserved := [], inputs := [], status := .released,
                        hold := none, releaseAt := 100, intended := none }]
        spent := []
        extras := [{ txid := sampleTxid, exposed := true, cancelOnly := true }] }

/-- Decodes a ledger but loses every approval, so nothing would count in the caps. -/
def decodeDropApprovals (doc : RawLedgerDoc) : Except String DecodedLedger :=
  .ok { approvals := [], spent := doc.spent, extras := [] }

/-- `validV2Doc`, but with its Relay PSBT and approved transaction stored: this
held payment was shown, so the document must be refused. -/
def shownHeldDoc : RawLedgerDoc :=
  { validV2Doc with
    extras := [{ txid := sampleTxid, psbtTxid := some sampleTxid,
                 relayTxid := some sampleTxid, approvedTxid := some sampleTxid,
                 psbtOutputs := [] }] }

/-- What `decodeLedger` gives for `validV2Doc`, with a chosen debit and `cancelOnly`. -/
def heldLedger (debit : Nat) (cancelOnly : Bool) : DecodedLedger :=
  { approvals := [{ txid := sampleTxid, confirmedAt := 100, debit := debit,
                    paid := [⟨"alice", [0x01], 5000⟩], reserved := [], inputs := [], status := .held,
                    hold := some sampleHold, releaseAt := 86500, intended := none }]
    spent := []
    extras := [{ txid := sampleTxid, exposed := false, cancelOnly := cancelOnly }] }

/-- Ignores the stored Relay PSBT and approved transaction. -/
def decodeIgnoreExposure (_ : RawLedgerDoc) : Except String DecodedLedger := .ok (heldLedger 5000 true)
/-- Decodes every approval with no debit. -/
def decodeZeroDebit (_ : RawLedgerDoc) : Except String DecodedLedger := .ok (heldLedger 0 true)
/-- Reads an unreadable instruction as "no instruction". -/
def decodeForgetInstruction (_ : RawLedgerDoc) : Except String DecodedLedger :=
  .ok (heldLedger 5000 false)
/-- Forgets which receive scripts were given out, so one could be offered twice as new. -/
def decodeForgetGivenOut (doc : RawLedgerDoc) : Except String DecodedLedger :=
  (decodeLedger doc).map (fun out => { out with givenOut := [] })

/-- Accepts any config while a loosening is pending. -/
def unchangedWhilePending (saved : ConfigSnapshot) (enroll : Option EnrollRecord)
    (st : State) (ruleNow : Nat) : Bool :=
  saved.enroll == enroll && !saved.pending.isEmpty || configUnchanged saved enroll st ruleNow

def unchangedAllowAll (_ : ConfigSnapshot) (_ : Option EnrollRecord) (_ : State) (_ : Nat) : Bool := true

def unchangedExactOnly (saved : ConfigSnapshot) (enroll : Option EnrollRecord)
    (st : State) (_ : Nat) : Bool :=
  saved.enroll == enroll && configEq (ConfigSnapshot.ofState enroll st) saved

def vaultBrickOnCrash (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .openOrCheck => checkedVault { v0 with pending := none }
  | _ => vaultStep v0 act

def vaultUnauthedRecover (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .recover _ _ _ => ({ v0 with frozen := false }, .recovered 1 [0x01])
  | _ => vaultStep v0 act

/-- Opens an older file when a pending marker was left beside it. -/
def vaultTrustLeftoverMarker (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .openOrCheck =>
    if (checkedVault v0).2 == .froze && v0.pending.isSome then (v0, .ready 0 []) else checkedVault v0
  | _ => vaultStep v0 act

/-- Adopts a pending marker of any generation, so an old one beside the older file
it names rolls the vault back. -/
def vaultAdoptAnyGeneration (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act, v0.pending with
  | .openOrCheck, some pm =>
    if v0.diskDigest == some pm.digest then
      ({ v0 with committed := some pm, pending := none }, .ready pm.gen pm.digest)
    else checkedVault v0
  | _, _ => vaultStep v0 act

/-- Opens a frozen vault once the right file is back, without the owner. -/
def vaultReopenOnMatch (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .openOrCheck =>
    if v0.frozen && v0.committed.map Marker.digest == v0.diskDigest then (v0, .ready 0 [])
    else checkedVault v0
  | _ => vaultStep v0 act

/-- Importing a chain into a frozen vault makes the file on disk the committed one,
so a recovery would then open a rolled-back file. -/
def vaultImportAdoptsFile (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .importChain _ =>
    let w := (vaultStep v0 act).1
    if w.frozen then ({ w with committed := w.diskDigest.map (fun d => ⟨1, d⟩) }, .imported)
    else (w, .imported)
  | _ => vaultStep v0 act

/-- Keeps a chain that was imported before the freeze. -/
def vaultKeepEarlyImport (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .importChain c => ({ (vaultStep v0 act).1 with reimported := some c }, .imported)
  | .openOrCheck =>
    ({ (vaultStep v0 act).1 with reimported := v0.reimported }, (vaultStep v0 act).2)
  | _ => vaultStep v0 act

/-- Refuses to save while frozen, but writes the file anyway. -/
def vaultWriteWhileFrozen (v0 : VaultState) (act : VaultAction) : VaultState × VaultResult :=
  match act with
  | .seal d _ => if v0.frozen then ({ v0 with diskDigest := some d }, .froze) else vaultStep v0 act
  | _ => vaultStep v0 act

theorem decode_valid_v2_reachable : (decodeLedger validV2Doc).isOk = true := by decide +kernel
theorem decode_valid_v3_reachable : (decodeLedger validV3Doc).isOk = true := by decide +kernel

theorem decode_tombstoned_live_refuted : ¬ LedgerDecodingStrictnessFor decodeAllowTombstonedLive := by
  intro h
  obtain ⟨-, -, -, hsp, -⟩ := h validV2Doc _ rfl
  cases hsp

/-- The document whose tombstone is also live, to refute on that clause itself. -/
theorem decode_tombstoned_live_disjoint_refuted :
    ¬ LedgerDecodingStrictnessFor decodeAllowTombstonedLive := by
  intro h
  obtain ⟨-, -, -, -, -, -, hdisj, -⟩ := h { validV2Doc with spent := [sampleTxid] } _ rfl
  exact hdisj _ List.mem_cons_self List.mem_cons_self

theorem decode_exposed_cancel_only_refuted :
    ¬ LedgerDecodingStrictnessFor decodeAllowExposedCancelOnly := by
  intro h
  obtain ⟨-, -, -, -, -, -, -, -, hp, -⟩ := h validV2Doc _ rfl
  cases ((hp _ List.mem_cons_self).2.2.2 rfl).1

theorem decode_drop_approvals_refuted : ¬ LedgerDecodingStrictnessFor decodeDropApprovals := by
  intro h
  obtain ⟨-, -, hids, -⟩ := h validV2Doc _ rfl
  cases hids

theorem decode_ignore_exposure_refuted : ¬ LedgerDecodingStrictnessFor decodeIgnoreExposure := by
  intro h
  obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, hp⟩ := h shownHeldDoc _ rfl
  obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, hx, -⟩ := hp _ List.mem_cons_self
  cases (hx rfl).1

theorem decode_zero_debit_refuted : ¬ LedgerDecodingStrictnessFor decodeZeroDebit := by
  intro h
  obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, hp⟩ := h validV2Doc _ rfl
  obtain ⟨-, -, -, -, hd, -⟩ := hp _ List.mem_cons_self
  cases hd

theorem decode_forget_instruction_refuted :
    ¬ LedgerDecodingStrictnessFor decodeForgetInstruction := by
  intro h
  obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, hp⟩ := h validV2Doc _ rfl
  obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, -, -, hn, -⟩ := hp _ List.mem_cons_self
  cases hn rfl rfl

theorem decode_forget_given_out_refuted : ¬ LedgerDecodingStrictnessFor decodeForgetGivenOut := by
  intro h
  cases hd : decodeLedger validV3Doc with
  | error e =>
    have := decode_valid_v3_reachable
    rw [hd] at this
    cases this
  | ok out =>
    obtain ⟨-, -, -, -, -, -, -, -, -, -, hg, -⟩ :=
      h validV3Doc { out with givenOut := [] } (by simp only [decodeForgetGivenOut, hd]; rfl)
    rcases hg with ⟨-, hg⟩ | ⟨hv, -⟩
    · cases hg
    · exact hv rfl

theorem unchanged_while_pending_refuted :
    ¬ UnauthenticatedCommitPrefixFor unchangedWhilePending := by
  intro h
  let r1 : Rules := { feeRateCap := 10, feeCap := 1000, paymentCap := 1000,
                      dayCap := 1000, monthCap := 1000, allowRbf := false }
  let saved : ConfigSnapshot :=
    { enroll := none, payees := [], rules := r1,
      window := { external := 20, internal := 20 },
      pending := [(1000, .paymentCap 5000)] }
  obtain ⟨-, hc⟩ := h.2.2.2 saved none (State.init { r1 with feeCap := 999999 }) 0 rfl
  have hfee : ∀ c : ConfigSnapshot, ConfigSnapshot.ofState none
      (State.init { r1 with feeCap := 999999 }) = c → c.rules.feeCap = 999999 := by
    rintro c rfl; rfl
  rcases hc with hc | ⟨t, ht, hc⟩
  · exact absurd (hfee _ hc) (by decide +kernel)
  · have := hfee _ hc
    simp only [saved, List.map_cons, List.map_nil, List.cons_append, List.nil_append,
      List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl <;> exact absurd this (by decide +kernel)

theorem unchanged_allow_all_refuted : ¬ UnauthenticatedCommitPrefixFor unchangedAllowAll := by
  intro h
  let r1 : Rules := { feeRateCap := 10, feeCap := 1000, paymentCap := 1000,
                      dayCap := 1000, monthCap := 1000, allowRbf := false }
  let r2 : Rules := { r1 with paymentCap := 999999 }
  let saved := ConfigSnapshot.ofState none (State.init r1)
  have hrul := (h.2.2.1 saved none (State.init r2) 0 rfl rfl).2.2.2.1
  revert hrul; decide +kernel

theorem unchanged_exact_only_refuted : ¬ UnauthenticatedCommitPrefixFor unchangedExactOnly := by
  intro h
  let r1 : Rules := { feeRateCap := 10, feeCap := 1000, paymentCap := 1000,
                      dayCap := 1000, monthCap := 1000, allowRbf := false }
  let saved : ConfigSnapshot :=
    { enroll := none, payees := [], rules := r1,
      window := { external := 20, internal := 20 },
      pending := [(1000, .paymentCap 5000), (2000, .dayCap 9000)] }
  have hok := h.2.1 saved 1000 (.paymentCap 5000) 0 List.mem_cons_self
  revert hok; decide +kernel

theorem vault_brick_on_crash_refuted : ¬ TwoPhaseVaultCrashAndRollbackFor vaultBrickOnCrash := by
  intro h
  let v0 : VaultState := { sealKeyExists := false, committed := none, pending := none,
                           diskDigest := none, frozen := false, reimported := none }
  cases (h.2.1 v0 [0xAA] .afterFileBeforeCommit rfl rfl rfl).1 (Or.inl rfl)

theorem vault_unauthed_recover_refuted : ¬ TwoPhaseVaultCrashAndRollbackFor vaultUnauthedRecover := by
  intro h
  let vFrz : VaultState := { sealKeyExists := true, committed := some ⟨1, [0xAA]⟩, pending := none,
                             diskDigest := some [0xBB], frozen := true, reimported := none }
  obtain ⟨_, _, _, hact, -⟩ :=
    h.2.2.2.1 vFrz (.recover false 5000 false) { vFrz with frozen := false }
      (.recovered 1 [0x01]) rfl rfl rfl
  cases hact

theorem vault_trust_leftover_marker_refuted :
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultTrustLeftoverMarker := by
  intro h
  let v : VaultState := { sealKeyExists := true, committed := some ⟨2, [2]⟩, pending := some ⟨3, [3]⟩,
                          diskDigest := some [1], frozen := false, reimported := none }
  cases (h.2.2.1 v (by decide)).2

theorem vault_adopt_any_generation_refuted :
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultAdoptAnyGeneration := by
  intro h
  let v : VaultState := { sealKeyExists := true, committed := some ⟨5, [2]⟩, pending := some ⟨3, [1]⟩,
                          diskDigest := some [1], frozen := false, reimported := none }
  obtain ⟨pm, hp, hg, -⟩ := h.2.2.2.2.2.2.2.2.1 v (by decide +kernel)
  cases hp
  cases hg

theorem vault_reopen_on_match_refuted :
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultReopenOnMatch := by
  intro h
  let v : VaultState := { sealKeyExists := true, committed := some ⟨2, [2]⟩, pending := none,
                          diskDigest := some [2], frozen := true, reimported := none }
  cases h.2.2.2.2.2.2.1 v rfl

theorem vault_write_while_frozen_refuted :
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultWriteWhileFrozen := by
  intro h
  let v : VaultState := { sealKeyExists := true, committed := some ⟨2, [2]⟩, pending := none,
                          diskDigest := some [2], frozen := true, reimported := none }
  cases (h.2.2.2.2.2.2.2.1 v [9] .complete rfl).2.2

theorem vault_import_adopts_file_refuted :
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultImportAdoptsFile := by
  intro h
  let v : VaultState := { sealKeyExists := true, committed := some ⟨2, [2]⟩, pending := none,
                          diskDigest := some [1], frozen := true, reimported := none }
  have hs := congrArg VaultState.committed (h.2.2.2.2.2.2.2.2.2 v (.importChain ⟨100, 100⟩)).1
  exact absurd hs (by decide +kernel)

theorem vault_keep_early_import_refuted :
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultKeepEarlyImport := by
  intro h
  let v : VaultState := { sealKeyExists := true, committed := some ⟨2, [2]⟩, pending := none,
                          diskDigest := some [2], frozen := false, reimported := none }
  have hs := congrArg VaultState.reimported (h.2.2.2.2.2.2.2.2.2 v (.importChain ⟨100, 100⟩)).1
  exact absurd hs (by decide +kernel)

theorem persistence_statements_nonvacuous :
    (decodeLedger validV2Doc).isOk = true ∧
    (decodeLedger validV3Doc).isOk = true ∧
    ¬ LedgerDecodingStrictnessFor decodeAllowTombstonedLive ∧
    ¬ LedgerDecodingStrictnessFor decodeAllowExposedCancelOnly ∧
    ¬ UnauthenticatedCommitPrefixFor unchangedAllowAll ∧
    ¬ UnauthenticatedCommitPrefixFor unchangedExactOnly ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultBrickOnCrash ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultUnauthedRecover ∧
    ¬ LedgerDecodingStrictnessFor decodeDropApprovals ∧
    ¬ UnauthenticatedCommitPrefixFor unchangedWhilePending ∧
    ¬ LedgerDecodingStrictnessFor decodeIgnoreExposure ∧
    ¬ LedgerDecodingStrictnessFor decodeZeroDebit ∧
    ¬ LedgerDecodingStrictnessFor decodeForgetInstruction ∧
    ¬ LedgerDecodingStrictnessFor decodeForgetGivenOut ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultTrustLeftoverMarker ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultReopenOnMatch ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultWriteWhileFrozen ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultImportAdoptsFile ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultKeepEarlyImport ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultAdoptAnyGeneration :=
  ⟨decode_valid_v2_reachable, decode_valid_v3_reachable,
   decode_tombstoned_live_refuted, decode_exposed_cancel_only_refuted,
   unchanged_allow_all_refuted, unchanged_exact_only_refuted,
   vault_brick_on_crash_refuted, vault_unauthed_recover_refuted,
   decode_drop_approvals_refuted, unchanged_while_pending_refuted,
   decode_ignore_exposure_refuted, decode_zero_debit_refuted, decode_forget_instruction_refuted,
   decode_forget_given_out_refuted,
   vault_trust_leftover_marker_refuted, vault_reopen_on_match_refuted,
   vault_write_while_frozen_refuted, vault_import_adopts_file_refuted,
   vault_keep_early_import_refuted, vault_adopt_any_generation_refuted⟩

end NonVacuity

end Aegis.Persistence

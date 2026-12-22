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
structure PairOk (ver : Nat) (r : RawApprovalEntry) (a : ApprovalRecord) (e : DecodedExtra) :
    Prop where
  flags : ver = 2 → r.voidedFlag = none ∧ r.minedFlag = none
  txid : a.txid = r.txid
  extra : e.txid = r.txid
  held : a.status = .held → e.exposed = false ∧
    ∃ h, a.hold = some h ∧ h.txid = a.txid ∧ h.confirmedAt = a.confirmedAt
  shown : (a.status = .released ∨ a.status = .voided) → e.exposed = true ∧ e.cancelOnly = false
  cancel : e.cancelOnly = true → e.exposed = false ∧ (a.status = .held ∨ a.status = .mined)

theorem parseStatus_v2 {name : String} {vf mf : Option Bool} {st : Status}
    (h : parseStatus 2 name vf mf = .ok st) : vf = none ∧ mf = none := by
  cases vf <;> cases mf <;> simp [parseStatus] at h ⊢

theorem verifyExposure_ok {t : Txid} {st : Status} {hold : Option HoldRecord}
    {x : RawExtraEntry} {exp : Bool} (h : verifyExposure t st hold x = .ok exp) :
    (st = .held → hold.isSome = true ∧ exp = false) ∧
    ((st = .released ∨ st = .voided) → exp = true) := by
  cases st <;> simp only [verifyExposure] at h <;> split at h <;>
    simp_all

/-- The instruction step of `decodePair`, on its own. -/
def intentStep (r : RawApprovalEntry) (x : RawExtraEntry) (status : Status) (exposed : Bool) :
    Except String (Option Intended × Bool) :=
  match r.intent with
  | .none => .ok (none, false)
  | .valid i =>
    if intentMatches r x i then .ok (some i, false)
    else if !exposed && (status == .held || status == .mined) then .ok (none, true)
    else .error "inconsistent instruction on exposed approval"
  | .unavailable =>
    if !exposed && (status == .held || status == .mined) then .ok (none, true)
    else .error "unreadable instruction on exposed approval"

theorem intentStep_ok {r : RawApprovalEntry} {x : RawExtraEntry} {st : Status} {exp : Bool}
    {i : Option Intended} {co : Bool} (h : intentStep r x st exp = .ok (i, co)) :
    co = true → exp = false ∧ (st = .held ∨ st = .mined) := by
  intro hco
  subst hco
  unfold intentStep at h
  repeat' split at h
  all_goals simp_all

theorem decodePair_ok {ver : Nat} {r : RawApprovalEntry} {x : RawExtraEntry}
    {a : ApprovalRecord} {e : DecodedExtra} (h : decodePair ver r x = .ok (a, e)) :
    PairOk ver r a e := by
  simp only [decodePair, bind, Except.bind, pure, Except.pure, throw, throwThe,
    MonadExceptOf.throw] at h
  split at h
  · cases h
  · split at h
    · cases h
    · have hid : ∀ q, r.hold = some q → q.txid = r.txid ∧ q.confirmedAt = r.confirmedAt := by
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
        clear hid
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
      refine ⟨fun h2 => parseStatus_v2 (h2 ▸ hp), rfl, rfl, fun hst => ?_, fun hst => ?_, hco⟩
      · obtain ⟨hs, he⟩ := hvx.1 hst
        obtain ⟨q, hq⟩ := Option.isSome_iff_exists.mp hs
        exact ⟨he, q, hq, hid q hq⟩
      · have he := hvx.2 hst
        refine ⟨he, ?_⟩
        cases co with
        | false => rfl
        | true => rw [he] at hco; cases (hco rfl).1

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

theorem mem_zip_of_eq_len {α β : Type} :
    ∀ {xs : List α} {ys : List β}, xs.length = ys.length →
      ∀ x ∈ xs, ∃ y, (x, y) ∈ xs.zip ys
  | x :: xs, y :: ys, h, x', hx' => by
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    rcases List.mem_cons.mp hx' with rfl | hx''
    · exact ⟨y, by simp⟩
    · obtain ⟨y', hy'⟩ := mem_zip_of_eq_len h x' hx''
      exact ⟨y', by simp [hy']⟩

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
  simp only [Except.ok.injEq] at hdec
  subst hdec
  have hlen' : doc.approvals.length = doc.extras.length := by simpa using hlen
  obtain ⟨hids, hfwd, hbwd⟩ := mapM_except_ok (k := fun rx => rx.1.txid) (g := fun ae => ae.1.txid)
    (fun rx ae h => (decodePair_ok (a := ae.1) (e := ae.2) h).txid) hmap
  refine ⟨?_, ?_, ?_, rfl, hasNoDupBytes_nodup (by simpa using hnd),
    hasNoDupBytes_nodup (by simpa using hsp), ?_, by simp, ?_⟩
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

/-- A decoded ledger is well formed, whatever config it is loaded beside, so the
accounting statements apply to the state after a restart. -/
theorem decoded_ledger_wf {doc : RawLedgerDoc} {out : DecodedLedger}
    (h : decodeLedger doc = .ok out) (st : State) :
    ({ st with approvals := out.approvals, spent := out.spent } : State).WF := by
  obtain ⟨-, -, -, -, h1, h2, h3, hlen, h4⟩ := ledger_decoding_strictness doc out h
  refine ⟨h1, h2, h3, fun a ha hst => ?_⟩
  obtain ⟨e, he⟩ := mem_zip_of_eq_len hlen a ha
  exact ((h4 (a, e) he).2.1 hst).2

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

theorem rulesEq_true {a b : Rules} (h : rulesEq a b = true) : a = b := by
  cases a; cases b
  simp only [rulesEq, Bool.and_eq_true, beq_iff_eq] at h
  simp only [Rules.mk.injEq]
  exact ⟨h.1.1.1.1.1, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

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

theorem two_phase_vault_crash_and_rollback : TwoPhaseVaultCrashAndRollbackStmt := by
  refine ⟨fun _ => rfl, ?_, ?_, ?_⟩
  · intro v d hnf hnp hdisk
    obtain ⟨sk, com, pend, disk, fr, re⟩ := v
    dsimp only at hnf hnp hdisk
    subst hnf hnp
    cases com with
    | none =>
      dsimp only at hdisk
      subst hdisk
      simp [vaultStep, checkedVault, resolvePending]
    | some cm =>
      dsimp only at hdisk
      subst hdisk
      simp [vaultStep, checkedVault, resolvePending]
  · intro v cm hc hnp hmis
    have hrp : resolvePending v = v := by simp [resolvePending, hnp]
    simp only [vaultStep]
    cases hf : v.frozen with
    | true => rw [checkedVault_frozen hf, hrp]; exact ⟨hf, rfl⟩
    | false => simp [checkedVault, hrp, hf, hc, hmis]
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

section NonVacuity

def sampleTxid : Txid := [0x11]
def sampleHold : HoldRecord := { txid := sampleTxid, confirmedAt := 100, tipAtConfirm := 10, caps := [] }

def validV2Doc : RawLedgerDoc :=
  { version := 2
    approvals := [{ txid := sampleTxid, confirmedAt := 100, debit := 5000,
                    paid := [("alice", 5000)], reserved := [], inputs := [],
                    statusName := "held", voidedFlag := none, minedFlag := none,
                    hold := some sampleHold, releaseAt := 86500, intent := .unavailable }]
    spent := []
    extras := [{ txid := sampleTxid, psbtTxid := some sampleTxid,
                 relayTxid := none, approvedTxid := none, psbtOutputs := [] }] }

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

theorem decode_valid_v2_reachable : (decodeLedger validV2Doc).isOk = true := by decide +kernel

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
  obtain ⟨-, -, -, -, -, -, -, -, hp⟩ := h validV2Doc _ rfl
  cases ((hp _ List.mem_cons_self).2.2.2 rfl).1

theorem decode_drop_approvals_refuted : ¬ LedgerDecodingStrictnessFor decodeDropApprovals := by
  intro h
  obtain ⟨-, -, hids, -⟩ := h validV2Doc _ rfl
  cases hids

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
  cases h.2.1 v0 [0xAA] rfl rfl rfl

theorem vault_unauthed_recover_refuted : ¬ TwoPhaseVaultCrashAndRollbackFor vaultUnauthedRecover := by
  intro h
  let vFrz : VaultState := { sealKeyExists := true, committed := some ⟨1, [0xAA]⟩, pending := none,
                             diskDigest := some [0xBB], frozen := true, reimported := none }
  obtain ⟨_, _, _, hact, -⟩ :=
    h.2.2.2 vFrz (.recover false 5000 false) { vFrz with frozen := false }
      (.recovered 1 [0x01]) rfl rfl rfl
  cases hact

theorem persistence_statements_nonvacuous :
    (decodeLedger validV2Doc).isOk = true ∧
    ¬ LedgerDecodingStrictnessFor decodeAllowTombstonedLive ∧
    ¬ LedgerDecodingStrictnessFor decodeAllowExposedCancelOnly ∧
    ¬ UnauthenticatedCommitPrefixFor unchangedAllowAll ∧
    ¬ UnauthenticatedCommitPrefixFor unchangedExactOnly ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultBrickOnCrash ∧
    ¬ TwoPhaseVaultCrashAndRollbackFor vaultUnauthedRecover ∧
    ¬ LedgerDecodingStrictnessFor decodeDropApprovals ∧
    ¬ UnauthenticatedCommitPrefixFor unchangedWhilePending :=
  ⟨decode_valid_v2_reachable,
   decode_tombstoned_live_refuted, decode_exposed_cancel_only_refuted,
   unchanged_allow_all_refuted, unchanged_exact_only_refuted,
   vault_brick_on_crash_refuted, vault_unauthed_recover_refuted,
   decode_drop_approvals_refuted, unchanged_while_pending_refuted⟩

end NonVacuity

end Aegis.Persistence

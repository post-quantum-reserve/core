import AegisChecker.ApprovalSpec

namespace Aegis.Approval

open Aegis.Checker

theorem initial_gate : InitialGateStmt := by
  refine ⟨?_, ?_, ?_⟩ <;> intro d <;> cases d <;> simp [initial]

theorem transition_safety : TransitionSafetyStmt := by
  refine ⟨?_, ?_, ?_, rfl, ?_, ?_, ?_, ?_, ?_, ?_, rfl, rfl, rfl, rfl⟩
  · intro s ev
    cases s <;> cases ev <;> simp [step]
  · intro s ev hst hne
    cases s <;> cases ev <;> simp [step] at hst hne ⊢
  · intro s ev hev
    rcases hev with rfl | rfl <;> cases s <;> simp [step]
  · intro s s' ev hset hst
    cases s <;> cases s' <;> cases ev <;> simp [step, Status.settled] at hset hst ⊢
  · intro s
    cases s <;> rfl
  · intro ev hev
    cases ev <;> simp [step] at hev ⊢
  · intro s
    cases s <;> rfl
  · intro s ev
    cases s <;> cases ev <;> simp [step, Status.settled]
  · intro s
    cases s <;> rfl

theorem clock_discipline : ClockDisciplineStmt := by
  refine ⟨?_, ?_, ?_⟩
  · intro c d
    cases d with
    | mk dv =>
      unfold Clocks.date?
      by_cases h : c.phone ≤ c.mtp + maxClockAhead
      · simp only [h, ite_true, Option.some.injEq, Dated.mk.injEq, true_and]
        exact eq_comm
      · simp [h]
  · intro c d hd
    unfold Clocks.date? at hd
    by_cases h : c.phone ≤ c.mtp + maxClockAhead
    · simp only [h, ite_true, Option.some.injEq] at hd
      subst hd
      unfold Clocks.rule
      dsimp only
      omega
    · simp [h] at hd
  · intro c d later secs hd hr
    unfold Clocks.date? at hd
    by_cases h : c.phone ≤ c.mtp + maxClockAhead
    · simp only [h, ite_true, Option.some.injEq] at hd
      subst hd
      unfold Clocks.rule RuleTime.reached Dated.after at hr
      simp only [decide_eq_true_eq] at hr
      dsimp only
      omega
    · simp [h] at hd

section NonVacuity

def initWaitReleases : Decision → Option Status
  | .matched | .wait => some .released
  | .hold | .reject => none

def initHoldCreatesRecord : Decision → Option Status
  | .matched => some .released
  | .wait | .hold => some .held
  | .reject => none

def stepMinedVoided (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .mined, .spentByOther => some (.stay .voided)
  | _, _ => step s ev

def stepExpireDrops (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .voided, .expire => some .drop
  | _, _ => step s ev

def stepCancelTombstones (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .held, .cancel => some .tombstone
  | _, _ => step s ev

/-- Forgets a cancelled payment at once, so it never counts if it was mined (F-37). -/
def stepCancelDrops (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .held, .cancel => some .drop
  | _, _ => step s ev

/-- Keeps a cancelled payment out of the limits although it is in a block. -/
def stepCancelledStays (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .cancelled, .inBlock => some (.stay .cancelled)
  | _, _ => step s ev

def stepConflictReleases (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .held, .spentByOther => some (.stay .released)
  | _, _ => step s ev

/-- Puts a payment that was shown back in `Held`, from where Cancel drops it. -/
def stepConflictReholds (s : Status) (ev : Event) : Option After :=
  match s, ev with
  | .released, .spentByOther => some (.stay .held)
  | _, _ => step s ev

def dateUncheckedSkew (c : Clocks) : Option Dated :=
  some ⟨max c.phone c.mtp⟩

def datePhoneOnly (c : Clocks) : Option Dated :=
  if c.phone ≤ c.mtp + maxClockAhead then some ⟨c.phone⟩ else none

theorem initial_wait_releases_refuted : ¬ InitialGateFor initWaitReleases := by
  intro h; have := (h.1 .wait).mp rfl; cases this

theorem initial_hold_records_refuted : ¬ InitialGateFor initHoldCreatesRecord := by
  intro h; have := (h.2.1 .hold).mp rfl; cases this

theorem step_mined_voided_refuted : ¬ TransitionSafetyFor stepMinedVoided := by
  intro h
  rcases h.2.2.2.2.2.2.1 .spentByOther (by decide) with h1 | h1 <;> cases h1

theorem step_expire_drops_refuted : ¬ TransitionSafetyFor stepExpireDrops := by
  intro h; cases ((h.1 .voided .expire).mp rfl).1

theorem step_cancel_tombstones_refuted : ¬ TransitionSafetyFor stepCancelTombstones := by
  intro h; have := h.2.2.2.1; cases this

theorem step_cancel_drops_refuted : ¬ TransitionSafetyFor stepCancelDrops := by
  intro h; cases ((h.1 .held .cancel).mp rfl).1

theorem step_cancelled_stays_refuted : ¬ TransitionSafetyFor stepCancelledStays := by
  intro h; cases h.2.2.2.2.2.2.2.2.2.1 .cancelled

theorem step_conflict_releases_refuted : ¬ TransitionSafetyFor stepConflictReleases := by
  intro h; have := (h.2.1 .held .spentByOther rfl (by decide)).2; cases this

theorem step_conflict_reholds_refuted : ¬ TransitionSafetyFor stepConflictReholds := by
  intro h; cases h.2.2.2.2.2.2.2.2.2.2.2.1

theorem date_unchecked_skew_refuted : ¬ ClockDisciplineFor dateUncheckedSkew := by
  intro h
  have h1 := (h.1 ⟨1000 + maxClockAhead + 1, 1000⟩ ⟨1000 + maxClockAhead + 1⟩).mp rfl
  have : ¬ (1000 + maxClockAhead + 1 ≤ 1000 + maxClockAhead) := by
    unfold maxClockAhead; omega
  exact this h1.1

theorem date_phone_only_refuted : ¬ ClockDisciplineFor datePhoneOnly := by
  intro h
  have hd : datePhoneOnly ⟨500, 1000⟩ = some ⟨500⟩ := by
    unfold datePhoneOnly maxClockAhead; rfl
  have heq := ((h.1 ⟨500, 1000⟩ ⟨500⟩).mp hd).2
  exact absurd heq (by decide)

theorem approval_statements_nonvacuous :
    initial .matched = some .released ∧
    initial .wait = some .held ∧
    step .held .release = some (.stay .released) ∧
    step .voided .expire = some .tombstone ∧
    Clocks.date? ⟨1000 + maxClockAhead, 1000⟩ = some ⟨1000 + maxClockAhead⟩ ∧
    Clocks.date? ⟨1000 + maxClockAhead + 1, 1000⟩ = none ∧
    ¬ InitialGateFor initWaitReleases ∧
    ¬ InitialGateFor initHoldCreatesRecord ∧
    ¬ TransitionSafetyFor stepMinedVoided ∧
    ¬ TransitionSafetyFor stepExpireDrops ∧
    ¬ TransitionSafetyFor stepCancelTombstones ∧
    ¬ TransitionSafetyFor stepCancelDrops ∧
    ¬ TransitionSafetyFor stepCancelledStays ∧
    ¬ TransitionSafetyFor stepConflictReleases ∧
    ¬ TransitionSafetyFor stepConflictReholds ∧
    ¬ ClockDisciplineFor dateUncheckedSkew ∧
    ¬ ClockDisciplineFor datePhoneOnly :=
  ⟨rfl, rfl, rfl, rfl, by decide +kernel, by decide +kernel,
   initial_wait_releases_refuted, initial_hold_records_refuted,
   step_mined_voided_refuted, step_expire_drops_refuted,
   step_cancel_tombstones_refuted, step_cancel_drops_refuted, step_cancelled_stays_refuted,
   step_conflict_releases_refuted,
   step_conflict_reholds_refuted,
   date_unchecked_skew_refuted, date_phone_only_refuted⟩

end NonVacuity

end Aegis.Approval

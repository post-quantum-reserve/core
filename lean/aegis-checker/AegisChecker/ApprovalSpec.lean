import AegisChecker.RulesSpec

/-!
# Aegis phone verifier: dual-clock discipline and approval transition table

Models `crates/aegis-check/src/time.rs` (`Clocks`, `RuleTime`, `Dated`,
`MAX_CLOCK_AHEAD`, lesson `L-261220-t1sx`) and the single-record approval
lifecycle in `crates/aegis-check/src/state.rs` (`Status`, `Event`, `After`,
`initial`, `step`, lesson `L-261220-luwn`).
-/
namespace Aegis.Approval

open Aegis.Checker

/-- Maximum seconds the phone clock may run ahead of the synced tip's median
time past when dating a new approval, payee address, or rule loosening (§3.1). -/
def maxClockAhead : Nat := 2 * 3600

/-- Paired phone clock and synced chain tip median time past (Unix seconds). -/
structure Clocks where
  phone : Nat
  mtp : Nat
  deriving DecidableEq, Repr

/-- Deadline-evaluation clock: the earlier of the phone clock and tip MTP. -/
structure RuleTime where
  val : Nat
  deriving DecidableEq, Repr

/-- New-record timestamp: the later of the two clocks, constructible only when
`phone ≤ mtp + maxClockAhead`. -/
structure Dated where
  val : Nat
  deriving DecidableEq, Repr

namespace Clocks

/-- Earlier clock (`min phone mtp`): advancing one clock alone shortens no wait. -/
def rule (c : Clocks) : RuleTime :=
  ⟨min c.phone c.mtp⟩

/-- Later clock (`max phone mtp`), refused when `phone > mtp + maxClockAhead`. -/
def date? (c : Clocks) : Option Dated :=
  if c.phone ≤ c.mtp + maxClockAhead then
    some ⟨max c.phone c.mtp⟩
  else
    none

/-- Both `phone` and `syncedAt` are phone-clock readings (§5.5). -/
def syncedWithin (c : Clocks) (syncedAt secs : Nat) : Bool :=
  decide (c.phone ≤ syncedAt + secs)

end Clocks

def RuleTime.reached (t : RuleTime) (deadline : Nat) : Bool :=
  decide (deadline ≤ t.val)

def Dated.after (d : Dated) (secs : Nat) : Nat :=
  d.val + secs

/-! ## Approval lifecycle (§5.2, §5.3, §5.6) -/

inductive Status where
  /-- In timed hold: no signing QR has been shown. -/
  | held
  /-- Signing QR shown; signer's returned transaction may be checked/broadcast. -/
  | released
  /-- Released, then an input was spent by another transaction at depth ≥ 6. -/
  | voided
  /-- This transaction itself confirmed at depth ≥ 6. -/
  | mined
  /-- Never shown by the phone, and in a block all the same (depth 1 to 5): it was
  signed without the phone. -/
  | onChain
  /-- Cancelled before its release. The record stays for the 30-day window, so that
  the payment counts again if it turns up on chain. -/
  | cancelled
  deriving DecidableEq, Repr

namespace Status

/-- Counted in rolling debit caps and holding change/self reservations. -/
def counted : Status → Bool
  | .voided | .cancelled => false
  | .held | .released | .mined | .onChain => true

/-- Settled on chain: never confirmed, released, or shown again. -/
def settled : Status → Bool
  | .voided | .mined | .onChain => true
  | .held | .released | .cancelled => false

end Status

inductive Event where
  | release
  | cancel
  | spentByOther
  | spentBySelf
  /-- This transaction itself is in a block, not yet at depth 6. -/
  | inBlock
  | expire
  deriving DecidableEq, Repr

inductive After where
  | stay (s : Status)
  /-- Removed without tombstone (nothing was shown; txid may be confirmed again). -/
  | drop
  /-- Removed and recorded in `spent` forever so it can never be confirmed again. -/
  | tombstone
  deriving DecidableEq, Repr

/-- Initial approval status at Confirm: only MATCH or WAIT creates a record. -/
def initial : Decision → Option Status
  | .matched => some .released
  | .wait => some .held
  | .hold | .reject => none

/-- The single post-Confirm transition table (`crates/aegis-check/src/state.rs`). -/
def step (fromState : Status) (ev : Event) : Option After :=
  match fromState, ev with
  | .held, .release => some (.stay .released)
  | .held, .cancel => some (.stay .cancelled)
  | _, .spentBySelf => some (.stay .mined)
  | .held, .inBlock | .cancelled, .inBlock | .onChain, .inBlock => some (.stay .onChain)
  | .released, .inBlock => some (.stay .released)
  | .voided, .inBlock => some (.stay .voided)
  | .mined, .inBlock => some (.stay .mined)
  | .held, .spentByOther | .cancelled, .spentByOther | .onChain, .spentByOther => some .tombstone
  | .released, .spentByOther => some (.stay .voided)
  | .voided, .spentByOther => some (.stay .voided)
  | .mined, .spentByOther => some (.stay .mined)
  | .voided, .expire => some .tombstone
  | .mined, .expire => some .tombstone
  | .onChain, .expire => some .tombstone
  | .cancelled, .expire => some .drop
  | .held, .expire => some (.stay .held)
  | .released, .expire => some (.stay .released)
  | .released, .release | .released, .cancel => none
  | .voided, .release | .voided, .cancel => none
  | .mined, .release | .mined, .cancel => none
  | .onChain, .release | .onChain, .cancel => none
  | .cancelled, .release | .cancelled, .cancel => none

/-! ## Locked statements proved in `ApprovalProofs.lean` -/

/-- Only MATCH starts `Released`, only WAIT starts `Held`, and HOLD/REJECT
never create an approval record. -/
def InitialGateFor (init : Decision → Option Status) : Prop :=
  (∀ d, init d = some .released ↔ d = .matched) ∧
  (∀ d, init d = some .held ↔ d = .wait) ∧
  (∀ d, init d = none ↔ (d = .hold ∨ d = .reject))

def InitialGateStmt : Prop := InitialGateFor initial

/-- The approval transition table: exposure, settlement, own-confirmation
dominance and tombstones (`L-261220-luwn`). Cancel keeps the record, and only a
cancelled one is ever dropped, at the end of its window. A payment that the phone
never showed counts from its first confirmation, cancelled or not. The clauses
after `Expire` fix the cells the general ones leave open, so a conflict on a
payment that was shown always gives `Voided`, never `Held`, and Release always
gives `Released`. -/
def TransitionSafetyFor (st : Status → Event → Option After) : Prop :=
  (∀ s ev, st s ev = some .drop ↔ s = .cancelled ∧ ev = .expire) ∧
  (∀ s ev, st s ev = some (.stay .released) → s ≠ .released →
    s = .held ∧ ev = .release) ∧
  (∀ s ev, (ev = .release ∨ ev = .cancel) → ((st s ev).isSome ↔ s = .held)) ∧
  st .held .cancel = some (.stay .cancelled) ∧
  (∀ s s' ev, s.settled = true → st s ev = some (.stay s') → s'.settled = true) ∧
  (∀ s, st s .spentBySelf = some (.stay .mined)) ∧
  (∀ ev, ev ≠ .expire → st .mined ev = some (.stay .mined) ∨ st .mined ev = none) ∧
  (∀ s, st s .expire =
    some (if s.settled then .tombstone else if s = .cancelled then .drop else .stay s)) ∧
  (∀ s ev, st s ev = some .tombstone ↔
    ((s = .held ∨ s = .cancelled ∨ s = .onChain) ∧ ev = .spentByOther) ∨
      (s.settled = true ∧ ev = .expire)) ∧
  (∀ s, st s .inBlock =
    some (.stay (if s = .held ∨ s = .cancelled then .onChain else s))) ∧
  st .held .release = some (.stay .released) ∧
  st .released .spentByOther = some (.stay .voided) ∧
  st .voided .spentByOther = some (.stay .voided) ∧
  st .mined .spentByOther = some (.stay .mined)

def TransitionSafetyStmt : Prop := TransitionSafetyFor step

/-- Dating refuses phone clocks more than 2h ahead of MTP and never dates a
record below `RuleTime`, preventing backdated holds or loosenings (`L-261220-t1sx`).
A delay counted from that date is over at a later reading only once both clocks
have run for the whole delay. -/
def ClockDisciplineFor (dateFn : Clocks → Option Dated) : Prop :=
  (∀ c d, dateFn c = some d ↔
    c.phone ≤ c.mtp + maxClockAhead ∧ d.val = max c.phone c.mtp) ∧
  (∀ c d, dateFn c = some d → c.rule.val ≤ d.val) ∧
  (∀ c d (later : Clocks) secs, dateFn c = some d → later.rule.reached (d.after secs) = true →
    c.phone + secs ≤ later.phone ∧ c.mtp + secs ≤ later.mtp ∧
    d.val + secs ≤ later.phone ∧ d.val + secs ≤ later.mtp)

def ClockDisciplineStmt : Prop := ClockDisciplineFor Clocks.date?

end Aegis.Approval

import AegisChecker.Vectors
import AegisChecker.ApprovalSpec
import AegisChecker.AccountingSpec
import AegisChecker.PersistenceSpec

/-!
# Lifecycle traces: approvals, holds, rules, stored documents and the vault

Each trace is a list of steps with the outcome and the whole state expected after
it. The expectations were worked out by hand from `aegis/phone-verifier.md` §4–§5.6
and the numbers below. They are written as literals, never as calls to `stepOp`,
`decodeLedger`, `configUnchanged` or `vaultStep`. `all_lifecycle_traces_pass` then
proves that the model agrees with every one, and `export-lifecycle-traces` prints
them for the Rust replays.

The fixture is the honest P01 payment of `Vectors.lean`: 200,000 in, 50,000 to
`payee`, 149,000 change to internal index 0, fee 1,000. The debit is
200,000 − 149,000 = 51,000. `payee` was enrolled 30 days before `now` with a one-day
cooling-off, so its cooling-off ended at `now − 29 days`.

With the payment cap lowered to 40,000 the same payment is a WAIT: 51,000 > 40,000.
Confirmed at `t`, its hold ends at `t + 1 day`.
-/
namespace Aegis.Checker.TraceVectors

open Aegis.Checker
open Aegis.Checker.Vectors
open Aegis.Approval
open Aegis.Accounting
open Aegis.Persistence

/-! ## Fixtures -/

def hour : Nat := 3600

def txA : Txid := txid 0xAA
def txB : Txid := txid 0xBB
def txC : Txid := txid 0xCC
def txD : Txid := txid 0xDD
/-- A transaction that is never one of ours. -/
def txOther : Txid := txid 0xEE

def coinA : OutPoint := ⟨txid 1, 0⟩
def coinB : OutPoint := ⟨txid 2, 0⟩

def changeScript (i : Nat) : Bytes := wpkh (tag .internal) i
def bobScript : Bytes := [0x00, 0x14] ++ List.replicate 20 0x77
def carolScript : Bytes := [0x00, 0x14] ++ List.replicate 20 0x78

def payeeEntry : PayeeEntry :=
  { name := "payee"
    addresses := [{ script := payeeScript, addedAt := now - 30 * day, method := .scanned }]
    coolingOff := day, cap := some 100000, dayCap := none, monthCap := none }

/-- No approvals yet, under the rules of `Vectors.rules`. -/
def base : State :=
  { payees := [payeeEntry], rules := rules, window := { external := 20, internal := 20 }
    pending := [], approvals := [], spent := [] }

/-- `base` with the payment cap at 40,000, so the fixture payment is a WAIT. -/
def tight : State := { base with rules := { rules with paymentCap := 40000 } }

/-- The phone clock and the tip's median time past, synced ten minutes ago. -/
def extAt (phone mtp : Nat) (intended : Option Intended := none) : External :=
  { now := phone, account := wAccount
    chain := { chainState with mtp := mtp, syncedAt := phone - 600 }
    intended := intended }

def at' (t : Nat) : External := extAt t t
def clk (t : Nat) : Clocks := ⟨t, t⟩

/-- The end of the payee's cooling-off: enrolled at `now − 30 d`, plus one day. -/
def coolingDone : Nat := now - 29 * day

/-- The fixture payment as recorded by a MATCH at `now`. -/
def released : ApprovalRecord :=
  { txid := txA, confirmedAt := now, debit := 51000, paid := [⟨"payee", payeeScript, 50000⟩]
    reserved := [changeScript 0], inputs := [coinA], status := .released
    hold := none, releaseAt := coolingDone, intended := none }

/-- The hold record of a WAIT at `t` over the 40,000 payment cap, at tip 200. -/
def holdAt (t : Nat) : HoldRecord :=
  { txid := txA, confirmedAt := t, tipAtConfirm := 200, caps := [(.payment, 40000)] }

/-- The fixture payment as recorded by a WAIT at `t`. -/
def heldAt (t : Nat) : ApprovalRecord :=
  { released with
    confirmedAt := t, status := .held, hold := some (holdAt t), releaseAt := t + day }

/-- The same record in another status. The hold record stays with it. -/
def as (a : ApprovalRecord) (s : Status) : ApprovalRecord := { a with status := s }

def withApprovals (st : State) (l : List ApprovalRecord) : State := { st with approvals := l }
def withSpent (st : State) (l : List Txid) : State := { st with spent := l }

def resA : List (Bytes × Bytes) := [(changeScript 0, txA)]

/-! ## State traces -/

structure TraceStep where
  store : StoreResult := .commitOk
  op : Op
  out : Outcome
  post : State
  /-- Address reservations a check would see after this step (§5.3). -/
  reserved : List (Bytes × Bytes)

structure StateTrace where
  name : String
  init : State
  steps : List TraceStep

/-- One step from the state expected before it. -/
def TraceStep.passes (st : State) (s : TraceStep) : Bool :=
  let (st', out) := stepOp s.store st s.op
  out == s.out && stateEq st' s.post &&
    (s.post.context (at' now) baseline).chain.reserved == s.reserved

def stepsPass : State → List TraceStep → Bool
  | _, [] => true
  | st, s :: rest => s.passes st && stepsPass s.post rest

def StateTrace.passes (t : StateTrace) : Bool := stepsPass t.init t.steps

/-! ### 1. A failed write changes nothing -/

def afterA : State := withApprovals base [released]
def heldA : State := withApprovals tight [heldAt now]
def releasedAfterHold : State := withApprovals tight [as (heldAt now) .released]

/-- Confirming again reads without writing, so it succeeds with a broken store. -/
def t1_confirm_match : StateTrace :=
  { name := "commit_err_confirm_match", init := base
    steps := [
      { store := .commitErr, op := .confirm (at' now) baseline, out := .err .storeErr
        post := base, reserved := [] },
      { op := .confirm (at' now) baseline, out := .showQr txA, post := afterA, reserved := resA },
      { store := .commitErr, op := .confirm (at' (now + hour)) baseline, out := .showQr txA
        post := afterA, reserved := resA }] }

def t1_confirm_wait_release : StateTrace :=
  { name := "commit_err_confirm_wait_and_release", init := tight
    steps := [
      { store := .commitErr, op := .confirm (at' now) baseline, out := .err .storeErr
        post := tight, reserved := [] },
      { op := .confirm (at' now) baseline, out := .held txA (now + day)
        post := heldA, reserved := resA },
      { store := .commitErr, op := .confirm (at' (now + hour)) baseline
        out := .held txA (now + day), post := heldA, reserved := resA },
      { store := .commitErr, op := .release (at' (now + day)) baseline, out := .err .storeErr
        post := heldA, reserved := resA },
      { op := .release (at' (now + day)) baseline, out := .showQr txA
        post := releasedAfterHold, reserved := resA },
      { store := .commitErr, op := .confirm (at' (now + day)) baseline, out := .showQr txA
        post := releasedAfterHold, reserved := resA }] }

/-- `heldA` after Cancel: the record stays, and holds no place in the limits. -/
def cancelledA : State := withApprovals tight [as (heldAt now) .cancelled]

def t1_cancel : StateTrace :=
  { name := "commit_err_cancel", init := heldA
    steps := [
      { store := .commitErr, op := .cancel txA, out := .err .storeErr
        post := heldA, reserved := resA },
      { op := .cancel txA, out := .ok, post := cancelledA, reserved := [] },
      { op := .cancel txA, out := .err .notHeld, post := cancelledA, reserved := [] }] }

def voidedA : State := withApprovals base [as released .voided]

def t1_observe : StateTrace :=
  { name := "commit_err_observe_spends", init := afterA
    steps := [
      { store := .commitErr, op := .observeSpends [(coinA, txOther, 6)] (clk now)
        out := .err .storeErr, post := afterA, reserved := resA },
      { op := .observeSpends [(coinA, txOther, 6)] (clk now), out := .ok
        post := voidedA, reserved := [] },
      { op := .confirm (at' now) baseline, out := .err .spent, post := voidedA, reserved := [] },
      { op := .cancel txA, out := .err .notHeld, post := voidedA, reserved := [] }] }

/-- 150,000 → 40,000 tightens now. 40,000 → 150,000 loosens, so it waits a day. -/
def t1_set_rule : StateTrace :=
  { name := "commit_err_set_rule", init := base
    steps := [
      { store := .commitErr, op := .setRule (.paymentCap 40000) (clk now), out := .err .storeErr
        post := base, reserved := [] },
      { op := .setRule (.paymentCap 40000) (clk now), out := .effectiveAt now
        post := tight, reserved := [] },
      { store := .commitErr, op := .setRule (.paymentCap 150000) (clk now), out := .err .storeErr
        post := tight, reserved := [] },
      { op := .setRule (.paymentCap 150000) (clk now), out := .effectiveAt (now + day)
        post := { tight with pending := [(now + day, .paymentCap 150000)] }, reserved := [] }] }

/-- Removing a payee cancels its held payment in the same write. -/
def t1_remove_payee : StateTrace :=
  { name := "commit_err_remove_payee", init := heldA
    steps := [
      { op := .removePayee "nobody", out := .err .unknownPayee, post := heldA, reserved := resA },
      { store := .commitErr, op := .removePayee "payee", out := .err .storeErr
        post := heldA, reserved := resA },
      { op := .removePayee "payee", out := .cancelled [txA]
        post := { cancelledA with payees := [] }, reserved := [] }] }

/-- The payee's address again, as a payee called "again", added at `now + 1 hour`. -/
def againEntry (monthCap : Option Nat) : PayeeEntry :=
  { name := "again"
    addresses := [{ script := payeeScript, addedAt := now + hour, method := .scanned }]
    coolingOff := day, cap := none, dayCap := none, monthCap := monthCap }
def again (monthCap : Option Nat) : State := { afterA with payees := [againEntry monthCap] }

/-- 40,000 to the same address from coin B, change to internal index 1. Debit 41,000. -/
def payAgain : Psbt :=
  { psbt [inp (wkey .external 1) (fund 2 (wkey .external 1) 200000)]
      [pay 40000, own 159000 (wkey .internal 1)] with txid := txB }

/-- The payment over the new payee's 30-day cap, held a day from Confirm. -/
def againHeld : ApprovalRecord :=
  { txid := txB, confirmedAt := now + hour + day, debit := 41000
    paid := [⟨"again", payeeScript, 40000⟩]
    reserved := [changeScript 1], inputs := [coinB], status := .held
    hold := some { txid := txB, confirmedAt := now + hour + day, tipAtConfirm := 200
                   caps := [(.payeeMonth "again", 89999)] }
    releaseAt := now + hour + 2 * day, intended := none }

/-- 50,000 was approved to the payee. Removing it and adding its address under another
name leaves that counted: 50,000 + 40,000 is over a 30-day cap of 89,999. -/
def t1_payee_again : StateTrace :=
  { name := "payee_added_again_keeps_its_total", init := afterA
    steps := [
      { op := .removePayee "payee", out := .cancelled []
        post := { afterA with payees := [] }, reserved := resA },
      { op := .addPayee wAccount "again" payeeScript .scanned day (clk (now + hour)), out := .ok
        post := again none, reserved := resA },
      { op := .setRule (.payeeMonthCap "again" (some 89999)) (clk (now + hour))
        out := .effectiveAt (now + hour), post := again (some 89999), reserved := resA },
      { op := .confirm (at' (now + hour + day)) payAgain
        out := .held txB (now + hour + 2 * day)
        post := withApprovals (again (some 89999)) [released, againHeld]
        reserved := resA ++ [(changeScript 1, txB)] }] }

/-- At 90,000 the same payment fits. -/
def t1_payee_again_at_cap : StateTrace :=
  { name := "payee_added_again_at_its_cap", init := again (some 90000)
    steps := [
      { op := .confirm (at' (now + hour + day)) payAgain, out := .showQr txB
        post := withApprovals (again (some 90000))
          [released, { againHeld with status := .released, hold := none, releaseAt := now + hour + day }]
        reserved := resA ++ [(changeScript 1, txB)] }] }

/-! ### 2. The two clocks -/

/-- Two hours: the furthest the phone may run ahead when something is dated. -/
def ahead : Nat := 7200

def t2_confirm : StateTrace :=
  { name := "clock_ahead_confirm", init := base
    steps := [
      { op := .confirm (extAt (now + 7201) now) baseline, out := .err .clockAhead
        post := base, reserved := [] },
      { op := .confirm (extAt (now + 7200) now) baseline, out := .showQr txA
        post := withApprovals base [{ released with confirmedAt := now + 7200 }]
        reserved := resA }] }

def bobEntry (t : Nat) : PayeeEntry :=
  { name := "bob", addresses := [{ script := bobScript, addedAt := t, method := .scanned }]
    coolingOff := day, cap := none, dayCap := none, monthCap := none }

def t2_add_payee : StateTrace :=
  { name := "clock_ahead_add_payee", init := base
    steps := [
      { op := .addPayee wAccount "bob" bobScript .scanned day ⟨now + 7201, now⟩
        out := .err .clockAhead, post := base, reserved := [] },
      { op := .addPayee wAccount "bob" bobScript .scanned day ⟨now + 7200, now⟩
        out := .ok, post := { base with payees := [payeeEntry, bobEntry (now + 7200)] }
        reserved := [] }] }

def t2_add_address : StateTrace :=
  { name := "clock_ahead_add_address", init := base
    steps := [
      { op := .addAddress wAccount "payee" bobScript .typedAndConfirmed ⟨now + 7201, now⟩
        out := .err .clockAhead, post := base, reserved := [] },
      { op := .addAddress wAccount "payee" bobScript .typedAndConfirmed ⟨now + 7200, now⟩
        out := .ok
        post := { base with payees := [{ payeeEntry with addresses := [
          { script := payeeScript, addedAt := now - 30 * day, method := .scanned },
          { script := bobScript, addedAt := now + 7200, method := .typedAndConfirmed }] }] }
        reserved := [] }] }

/-- Only a loosening is dated: tightening works however far ahead the phone is. -/
def t2_loosen : StateTrace :=
  { name := "clock_ahead_set_rule", init := base
    steps := [
      { op := .setRule (.paymentCap 200000) ⟨now + 7201, now⟩, out := .err .clockAhead
        post := base, reserved := [] },
      { op := .setRule (.dayCap 250000) ⟨now + 7201, now⟩, out := .effectiveAt (now + 7201)
        post := { base with rules := { rules with dayCap := 250000 } }, reserved := [] },
      { op := .setRule (.paymentCap 200000) ⟨now + 7200, now⟩
        out := .effectiveAt (now + 7200 + day)
        post := { base with
          rules := { rules with dayCap := 250000 }
          pending := [(now + 7200 + day, .paymentCap 200000)] }
        reserved := [] }] }

/-- A hold ends only when both clocks have reached its end. -/
def t2_release : StateTrace :=
  { name := "release_needs_both_clocks", init := heldA
    steps := [
      { op := .release (extAt (now + day) (now + day - 1)) baseline
        out := .err (.tooEarly (now + day)), post := heldA, reserved := resA },
      { op := .release (extAt (now + day - 1) (now + day)) baseline
        out := .err (.tooEarly (now + day)), post := heldA, reserved := resA },
      { op := .release (extAt (now + day) (now + day)) baseline, out := .showQr txA
        post := releasedAfterHold, reserved := resA }] }

/-- 50,000 to `bob`, change to internal index 1, spending coin B. Debit 51,000. -/
def payBob : Psbt :=
  { psbt [inp (wkey .external 1) (fund 2 (wkey .external 1) 200000)]
      [pay 50000 bobScript, own 149000 (wkey .internal 1)] with txid := txB }

def withBob : State := { base with payees := [payeeEntry, bobEntry now] }

def bobHeld : ApprovalRecord :=
  { txid := txB, confirmedAt := now + hour, debit := 51000, paid := [⟨"bob", bobScript, 50000⟩]
    reserved := [changeScript 1], inputs := [coinB], status := .held
    hold := some { txid := txB, confirmedAt := now + hour, tipAtConfirm := 200, caps := [] }
    releaseAt := now + day, intended := none }

/-- A new payee, no cap exceeded: the hold ends with the cooling-off, one day after
the payee was added, not one day after Confirm. -/
def t2_cooling : StateTrace :=
  { name := "new_payee_hold_ends_with_cooling_off", init := withBob
    steps := [
      { op := .confirm (at' (now + hour)) payBob, out := .held txB (now + day)
        post := withApprovals withBob [bobHeld], reserved := [(changeScript 1, txB)] },
      { op := .release (at' (now + day - 1)) payBob, out := .err (.tooEarly (now + day))
        post := withApprovals withBob [bobHeld], reserved := [(changeScript 1, txB)] },
      { op := .release (at' (now + day)) payBob, out := .showQr txB
        post := withApprovals withBob [as bobHeld .released]
        reserved := [(changeScript 1, txB)] }] }

/-! ### 3. Rules changed during a hold -/

/-- Tightened to 30,000 after Confirm at 40,000: the hold no longer covers the cap,
so waiting longer does not help and the answer is WAIT at once, not "too early". -/
def tighter : State :=
  withApprovals { base with rules := { rules with paymentCap := 30000 } } [heldAt now]

def t3_tightened : StateTrace :=
  { name := "cap_tightened_during_hold", init := heldA
    steps := [
      { op := .setRule (.paymentCap 30000) (clk (now + hour)), out := .effectiveAt (now + hour)
        post := tighter, reserved := resA },
      { op := .release (at' (now + hour)) baseline
        out := .err (.notApprovable .wait [.holdNotReleased, .paymentCapExceeded 51000])
        post := tighter, reserved := resA },
      { op := .release (at' (now + day)) baseline
        out := .err (.notApprovable .wait [.paymentCapExceeded 51000])
        post := tighter, reserved := resA }] }

/-- A loosening scheduled during a hold does not end it early. -/
def loosening : State :=
  { heldA with pending := [(now + hour + day, .paymentCap 60000)] }

def t3_loosening : StateTrace :=
  { name := "loosening_scheduled_during_hold", init := heldA
    steps := [
      { op := .setRule (.paymentCap 60000) (clk (now + hour))
        out := .effectiveAt (now + hour + day), post := loosening, reserved := resA },
      { op := .release (at' (now + hour)) baseline, out := .err (.tooEarly (now + day))
        post := loosening, reserved := resA },
      { op := .release (at' (now + day)) baseline, out := .showQr txA
        post := { releasedAfterHold with pending := [(now + hour + day, .paymentCap 60000)] }
        reserved := resA }] }

/-- Two loosenings are pending. Tightening the payment cap drops the one for that cap
for good, and the other still takes effect a day after it was asked for. -/
def twoPending : State :=
  { tight with pending := [(now + day, .paymentCap 150000), (now + day, .feeCap 900000)] }
def tightenedAgain : State := { base with rules := { rules with paymentCap := 30000 } }

def t3_replaces : StateTrace :=
  { name := "tightening_replaces_pending_loosening", init := twoPending
    steps := [
      { op := .setRule (.paymentCap 30000) (clk (now + hour)), out := .effectiveAt (now + hour)
        post := { tightenedAgain with pending := [(now + day, .feeCap 900000)] }, reserved := [] },
      { op := .observeSpends [] (clk (now + day)), out := .ok
        post := { base with rules := { rules with paymentCap := 30000, feeCap := 900000 } }
        reserved := [] }] }

/-! ### 4. Ways a hold ends without a QR -/

def t4_cancel : StateTrace :=
  { name := "held_cancel_then_confirm_again", init := heldA
    steps := [
      { op := .cancel txA, out := .ok, post := cancelledA, reserved := [] },
      { op := .confirm (at' (now + 60)) baseline, out := .held txA (now + 60 + day)
        post := withApprovals tight [heldAt (now + 60)], reserved := resA }] }

def t4_spent_by_other : StateTrace :=
  { name := "held_spent_by_other", init := heldA
    steps := [
      { op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour)), out := .ok
        post := withSpent tight [txA], reserved := [] },
      { op := .confirm (at' (now + hour)) baseline, out := .err .spent
        post := withSpent tight [txA], reserved := [] },
      { op := .release (at' (now + day)) baseline, out := .err .notHeld
        post := withSpent tight [txA], reserved := [] }] }

def minedA : State := withApprovals tight [as (heldAt now) .mined]

/-- Broadcast by someone else while held. It counts, and is never shown. -/
def t4_spent_by_self : StateTrace :=
  { name := "held_spent_by_self", init := heldA
    steps := [
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + hour)), out := .ok
        post := minedA, reserved := resA },
      { op := .confirm (at' (now + hour)) baseline, out := .err .spent
        post := minedA, reserved := resA },
      { op := .release (at' (now + day)) baseline, out := .err .notHeld
        post := minedA, reserved := resA },
      { op := .cancel txA, out := .err .notHeld, post := minedA, reserved := resA }] }

/-! A payment that waits can be signed without the phone and mined. Its own
transaction in a block, at any depth, puts it on chain, also after it was cancelled. -/

def onChainA : State := withApprovals tight [as (heldAt now) .onChain]

/-- Seen in a block while it waits: it counts, and Cancel comes too late. -/
def t4_on_chain_then_cancel : StateTrace :=
  { name := "held_seen_in_a_block_then_cancel", init := heldA
    steps := [
      { store := .commitErr, op := .observeSpends [(coinA, txA, 1)] (clk (now + hour))
        out := .err .storeErr, post := heldA, reserved := resA },
      { op := .observeSpends [(coinA, txA, 1)] (clk (now + hour)), out := .ok
        post := onChainA, reserved := resA },
      { op := .cancel txA, out := .err .notHeld, post := onChainA, reserved := resA },
      { op := .release (at' (now + day)) baseline, out := .err .notHeld
        post := onChainA, reserved := resA },
      { op := .confirm (at' (now + hour)) baseline, out := .err .spent
        post := onChainA, reserved := resA },
      { op := .removePayee "payee", out := .cancelled []
        post := { onChainA with payees := [] }, reserved := resA },
      { store := .commitErr, op := .observeSpends [(coinA, txA, 5)] (clk (now + day)), out := .ok
        post := { onChainA with payees := [] }, reserved := resA },
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + day)), out := .ok
        post := { minedA with payees := [] }, reserved := resA }] }

/-- Cancelled first and seen in a block later. A spend with no confirmation, a
shallow one of another transaction and one of another coin are not a sighting. -/
def t4_cancel_then_on_chain : StateTrace :=
  { name := "cancelled_then_seen_in_a_block", init := heldA
    steps := [
      { op := .cancel txA, out := .ok, post := cancelledA, reserved := [] },
      { store := .commitErr
        op := .observeSpends [(coinA, txA, 0), (coinA, txOther, 5), (coinB, txA, 5)]
          (clk (now + hour))
        out := .ok, post := cancelledA, reserved := [] },
      { op := .observeSpends [(coinA, txA, 1)] (clk (now + hour)), out := .ok
        post := onChainA, reserved := resA },
      { op := .confirm (at' (now + hour)) baseline, out := .err .spent
        post := onChainA, reserved := resA }] }

/-- The first sync after the payee was removed already has six confirmations. -/
def t4_remove_payee_then_mined : StateTrace :=
  { name := "payee_removed_then_mined", init := heldA
    steps := [
      { op := .removePayee "payee", out := .cancelled [txA]
        post := { cancelledA with payees := [] }, reserved := [] },
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + hour)), out := .ok
        post := { minedA with payees := [] }, reserved := resA }] }

/-- Another transaction took the coin: a cancelled payment, and one that was seen in a
block which a reorganisation removed, end in a tombstone. -/
def t4_cancelled_conflict : StateTrace :=
  { name := "cancelled_then_spent_by_other", init := cancelledA
    steps := [
      { op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour)), out := .ok
        post := withSpent tight [txA], reserved := [] },
      { op := .confirm (at' (now + hour)) baseline, out := .err .spent
        post := withSpent tight [txA], reserved := [] }] }
def t4_on_chain_conflict : StateTrace :=
  { name := "on_chain_then_spent_by_other", init := onChainA
    steps := [
      { store := .commitErr, op := .observeSpends [] (clk (now + hour)), out := .ok
        post := onChainA, reserved := resA },
      { op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour)), out := .ok
        post := withSpent tight [txA], reserved := [] }] }

/-! ### 5. Six confirmations, freed reservations, and our own confirmation -/

/-- Nothing changes at five confirmations, so nothing is written. -/
def t5_depth : StateTrace :=
  { name := "five_then_six_confirmations", init := afterA
    steps := [
      { store := .commitErr, op := .observeSpends [(coinA, txOther, 5)] (clk (now + hour))
        out := .ok, post := afterA, reserved := resA },
      { store := .commitErr, op := .observeSpends [(coinA, txA, 5)] (clk (now + hour))
        out := .ok, post := afterA, reserved := resA },
      { store := .commitErr, op := .observeSpends [(coinB, txOther, 6)] (clk (now + hour))
        out := .ok, post := afterA, reserved := resA },
      { op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour)), out := .ok
        post := voidedA, reserved := [] }] }

/-- A second payment of 50,000 to `payee` from coin B, change to internal index `i`. -/
def second (i : Nat) : Psbt :=
  { psbt [inp (wkey .external 1) (fund 2 (wkey .external 1) 200000)]
      [pay 50000, own 149000 (wkey .internal i)] with txid := txB }

/-- The 30-day cap at 100,000: one 51,000 debit fits, two (102,000) do not. -/
def lowMonth (l : List ApprovalRecord) : State :=
  { base with rules := { rules with monthCap := 100000 }, approvals := l }

def secondRecord (t i : Nat) : ApprovalRecord :=
  { txid := txB, confirmedAt := t, debit := 51000, paid := [⟨"payee", payeeScript, 50000⟩]
    reserved := [changeScript i], inputs := [coinB], status := .released
    hold := none, releaseAt := coolingDone, intended := none }

def secondHeld (t : Nat) : ApprovalRecord :=
  { secondRecord t 1 with
    status := .held
    hold := some { txid := txB, confirmedAt := t, tipAtConfirm := 200, caps := [(.month, 100000)] }
    releaseAt := t + day }

/-- While A is live, B is a WAIT over the 30-day cap, also when it pays its change
to index 0, which A reserved: the address is unused on chain, so B holds a second
reservation of it (§5.3). Voiding A frees the cap and A's reservation. -/
def t5_void_frees : StateTrace :=
  { name := "voided_frees_reservation_and_cap", init := lowMonth [released]
    steps := [
      { op := .confirm (at' (now + hour)) (second 1), out := .held txB (now + hour + day)
        post := lowMonth [released, secondHeld (now + hour)]
        reserved := [(changeScript 0, txA), (changeScript 1, txB)] },
      { op := .cancel txB, out := .ok
        post := lowMonth [released, as (secondHeld (now + hour)) .cancelled], reserved := resA },
      { op := .confirm (at' (now + hour)) (second 0)
        out := .held txB (now + hour + day)
        post := lowMonth [released, { secondHeld (now + hour) with reserved := [changeScript 0] }]
        reserved := [(changeScript 0, txA), (changeScript 0, txB)] },
      { op := .cancel txB, out := .ok
        post := lowMonth
          [released, { secondHeld (now + hour) with
            reserved := [changeScript 0], status := .cancelled }]
        reserved := resA },
      { op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour)), out := .ok
        post := lowMonth
          [as released .voided, { secondHeld (now + hour) with
            reserved := [changeScript 0], status := .cancelled }]
        reserved := [] },
      { store := .commitErr, op := .observeSpends [(coinA, txA, 5)] (clk (now + hour)), out := .ok
        post := lowMonth
          [as released .voided, { secondHeld (now + hour) with
            reserved := [changeScript 0], status := .cancelled }]
        reserved := [] },
      { op := .confirm (at' (now + hour)) (second 0), out := .showQr txB
        post := lowMonth [as released .voided, secondRecord (now + hour) 0]
        reserved := [(changeScript 0, txB)] }] }

/-- A mined payment still counts in the 30-day cap, where a voided one does not. -/
def t5_mined_counts : StateTrace :=
  { name := "mined_still_counts", init := lowMonth [released]
    steps := [
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + hour)), out := .ok
        post := lowMonth [as released .mined], reserved := resA },
      { op := .confirm (at' (now + hour)) (second 1), out := .held txB (now + hour + day)
        post := lowMonth [as released .mined, secondHeld (now + hour)]
        reserved := [(changeScript 0, txA), (changeScript 1, txB)] }] }

/-- F-37: A waits, is cancelled, and is mined without the phone. Until a sync shows it,
B has the 30-day cap to itself. Once it is seen, A's 51,000 counts again from the day
it was confirmed, and B's 51,000 has to wait. -/
def t5_cancelled_counts : StateTrace :=
  { name := "cancelled_payment_on_chain_counts", init := lowMonth [heldAt now]
    steps := [
      { op := .cancel txA, out := .ok, post := lowMonth [as (heldAt now) .cancelled]
        reserved := [] },
      { op := .confirm (at' (now + hour)) (second 1), out := .showQr txB
        post := lowMonth [as (heldAt now) .cancelled, secondRecord (now + hour) 1]
        reserved := [(changeScript 1, txB)] }] }
def t5_cancelled_seen_counts : StateTrace :=
  { name := "cancelled_payment_seen_counts", init := lowMonth [as (heldAt now) .cancelled]
    steps := [
      { op := .observeSpends [(coinA, txA, 1)] (clk (now + hour)), out := .ok
        post := lowMonth [as (heldAt now) .onChain], reserved := resA },
      { op := .confirm (at' (now + hour)) (second 1), out := .held txB (now + hour + day)
        post := lowMonth [as (heldAt now) .onChain, secondHeld (now + hour)]
        reserved := [(changeScript 0, txA), (changeScript 1, txB)] }] }

/-- Confirmed again after Cancel: the new record replaces the cancelled one and
stands last. -/
def t5_cancelled_again : StateTrace :=
  { name := "confirmed_again_after_cancel"
    init := withApprovals tight [as (heldAt now) .cancelled, secondRecord now 1]
    steps := [
      { op := .confirm (at' (now + 60)) baseline, out := .held txA (now + 60 + day)
        post := withApprovals tight [secondRecord now 1, heldAt (now + 60)]
        reserved := [(changeScript 1, txB), (changeScript 0, txA)] }] }

def ownMined : State := withApprovals base [as released .mined]

def t5_own_wins_together : StateTrace :=
  { name := "own_confirmation_wins_in_one_report", init := afterA
    steps := [
      { op := .observeSpends [(coinA, txOther, 6), (coinA, txA, 6)] (clk (now + hour))
        out := .ok, post := ownMined, reserved := resA }] }

def t5_own_wins_after : StateTrace :=
  { name := "own_confirmation_after_a_conflict", init := afterA
    steps := [
      { op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour)), out := .ok
        post := voidedA, reserved := [] },
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + hour)), out := .ok
        post := ownMined, reserved := resA }] }

def t5_own_wins_before : StateTrace :=
  { name := "conflict_after_own_confirmation", init := afterA
    steps := [
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + hour)), out := .ok
        post := ownMined, reserved := resA },
      { store := .commitErr, op := .observeSpends [(coinA, txOther, 6)] (clk (now + hour))
        out := .ok, post := ownMined, reserved := resA }] }

/-! ### 6. Thirty days -/

def expiry : Nat := now + 30 * 86400

def recVoided : ApprovalRecord := as released .voided
def recMined : ApprovalRecord :=
  { released with txid := txB, reserved := [changeScript 1], inputs := [coinB], status := .mined }
def recHeld : ApprovalRecord :=
  { heldAt now with
    txid := txC, reserved := [changeScript 2], inputs := [⟨txid 3, 0⟩]
    hold := some { holdAt now with txid := txC } }
def recReleased : ApprovalRecord :=
  { released with txid := txD, reserved := [changeScript 3], inputs := [⟨txid 4, 0⟩] }

def allFour : State := withApprovals base [recVoided, recMined, recHeld, recReleased]
def twoLeft : State := withSpent (withApprovals base [recHeld, recReleased]) [txA, txB]

def resFour : List (Bytes × Bytes) :=
  [(changeScript 1, txB), (changeScript 2, txC), (changeScript 3, txD)]

/-- Both clocks must pass the 30 days. Settled records then leave a tombstone.
Held and released ones stay, since their QR may still be used. -/
def t6_expiry : StateTrace :=
  { name := "thirty_day_expiry", init := allFour
    steps := [
      { store := .commitErr, op := .observeSpends [] ⟨expiry - 1, expiry - 1⟩, out := .ok
        post := allFour, reserved := resFour },
      { store := .commitErr, op := .observeSpends [] ⟨expiry, expiry - 1⟩, out := .ok
        post := allFour, reserved := resFour },
      { store := .commitErr, op := .observeSpends [] ⟨expiry - 1, expiry⟩, out := .ok
        post := allFour, reserved := resFour },
      { op := .observeSpends [] ⟨expiry, expiry⟩, out := .ok, post := twoLeft
        reserved := [(changeScript 2, txC), (changeScript 3, txD)] },
      { op := .confirm (at' expiry) baseline, out := .err .spent, post := twoLeft
        reserved := [(changeScript 2, txC), (changeScript 3, txD)] }] }

/-- After 30 days a cancelled payment is forgotten and may be confirmed again, while
one that was seen on chain leaves a tombstone. -/
def onChainB : ApprovalRecord :=
  { recMined with status := .onChain, hold := some { holdAt now with txid := txB } }
def t6_cancelled : StateTrace :=
  { name := "thirty_days_after_cancel"
    init := withApprovals tight [as (heldAt now) .cancelled, onChainB]
    steps := [
      { store := .commitErr, op := .observeSpends [] ⟨expiry, expiry - 1⟩, out := .ok
        post := withApprovals tight [as (heldAt now) .cancelled, onChainB]
        reserved := [(changeScript 1, txB)] },
      { op := .observeSpends [] ⟨expiry, expiry⟩, out := .ok
        post := withSpent tight [txB], reserved := [] },
      { op := .confirm (at' expiry) baseline, out := .held txA (expiry + day)
        post := withSpent (withApprovals tight [heldAt expiry]) [txB], reserved := resA }] }

/-- Two payments end together. Their tombstones follow the earlier ones in the order
the payments were approved, here B before A. -/
def t6_order : StateTrace :=
  { name := "tombstones_in_approval_order"
    init := withSpent (withApprovals base [recMined, recVoided]) [txD]
    steps := [
      { op := .observeSpends [] ⟨expiry, expiry⟩, out := .ok
        post := withSpent base [txD, txB, txA], reserved := [] }] }

/-- `base` with at most 40,000 to `payee` in 24 hours, so the fixture payment of
50,000 is a WAIT over that payee's cap alone. -/
def lowPayeeDay : State := { base with payees := [{ payeeEntry with dayCap := some 40000 }] }
def heldPayeeDay : ApprovalRecord :=
  { heldAt now with
    hold := some { txid := txA, confirmedAt := now, tipAtConfirm := 200
                   caps := [(.payeeDay "payee", 40000)] } }

/-- A payee's own cap holds the payment for a day. It is then shown, and confirms. -/
def t6_payee_cap : StateTrace :=
  { name := "payee_cap_hold_release_and_mined", init := lowPayeeDay
    steps := [
      { op := .confirm (at' now) baseline, out := .held txA (now + day)
        post := withApprovals lowPayeeDay [heldPayeeDay], reserved := resA },
      { op := .release (at' (now + day - 1)) baseline, out := .err (.tooEarly (now + day))
        post := withApprovals lowPayeeDay [heldPayeeDay], reserved := resA },
      { op := .release (at' (now + day)) baseline, out := .showQr txA
        post := withApprovals lowPayeeDay [as heldPayeeDay .released], reserved := resA },
      { op := .observeSpends [(coinA, txA, 6)] (clk (now + day + hour)), out := .ok
        post := withApprovals lowPayeeDay [as heldPayeeDay .mined], reserved := resA }] }

/-! ### 7. The same txid with something else changed -/

/-- The same unsigned txid, but the input now claims 199,500: fee 500, debit 50,500. -/
def tampered : Psbt :=
  psbt [inp (wkey .external 0) (fund 1 (wkey .external 0) 199500)] [pay 50000, change0]

def t7_tally : StateTrace :=
  { name := "changed_amounts_same_txid", init := afterA
    steps := [
      { op := .confirm (at' now) tampered, out := .err .changed, post := afterA
        reserved := resA }] }

def t7_tally_held : StateTrace :=
  { name := "changed_amounts_same_txid_held", init := heldA
    steps := [
      { op := .confirm (at' now) tampered, out := .err .changed, post := heldA, reserved := resA },
      { op := .release (at' (now + day)) tampered, out := .err .changed
        post := heldA, reserved := resA }] }

/-- The payee was removed and its address enrolled again under another name. -/
def renamed : State := { afterA with payees := [{ payeeEntry with name := "renamed" }] }
/-- The approval reserves another change address. -/
def otherReserved : State := withApprovals base [{ released with reserved := [changeScript 2] }]

/-- The debit is the recorded one, but the payee or the reserved address is not. -/
def t7_tally_payee : StateTrace :=
  { name := "changed_payee_same_txid", init := renamed
    steps := [
      { op := .confirm (at' now) baseline, out := .err .changed, post := renamed
        reserved := resA }] }
def t7_tally_reserved : StateTrace :=
  { name := "changed_reservation_same_txid", init := otherReserved
    steps := [
      { op := .confirm (at' now) baseline, out := .err .changed, post := otherReserved
        reserved := [(changeScript 2, txA)] }] }

def fifty : Intended := { payee := "payee", amount := 50000, script := none }
def notFifty : Intended := { payee := "payee", amount := 49999, script := none }

def intentState : State := withApprovals base [{ released with intended := some fifty }]

def t7_intent : StateTrace :=
  { name := "frozen_intent_on_reconfirm", init := base
    steps := [
      { op := .confirm (extAt now now (some fifty)) baseline, out := .showQr txA
        post := intentState, reserved := resA },
      { op := .confirm (at' now) baseline, out := .showQr txA, post := intentState
        reserved := resA },
      { op := .confirm (extAt now now (some fifty)) baseline, out := .showQr txA
        post := intentState, reserved := resA },
      { op := .confirm (extAt now now (some notFifty)) baseline, out := .err .changed
        post := intentState, reserved := resA }] }

def heldIntent : State := withApprovals tight [{ heldAt now with intended := some fifty }]

def t7_intent_release : StateTrace :=
  { name := "frozen_intent_on_release", init := heldIntent
    steps := [
      { op := .release (extAt (now + day) (now + day) (some notFifty)) baseline
        out := .err .changed, post := heldIntent, reserved := resA },
      { op := .release (at' (now + day)) baseline, out := .showQr txA
        post := withApprovals tight
          [{ as (heldAt now) .released with intended := some fifty }]
        reserved := resA }] }

/-- An approval confirmed without an instruction does not gain one later. -/
def t7_intent_added : StateTrace :=
  { name := "intent_added_later", init := heldA
    steps := [
      { op := .release (extAt (now + day) (now + day) (some fifty)) baseline
        out := .err .changed, post := heldA, reserved := resA }] }

/-! ### 8. Emergency transfer to the owner -/

/-- Everything but the fee to the owner's own receive index 9. -/
def toSelf : Psbt := psbt [in0] [own 199000 (wkey .external 9)]
def selfScript : Bytes := wpkh (tag .external) 9

/-- Every debit cap at 1,000. -/
def allTight : State :=
  { base with rules := { rules with paymentCap := 1000, dayCap := 1000, monthCap := 1000 } }

/-- Nothing leaves the wallet, so the debit is zero, no cap applies and there is no
payee to wait for. The address is still reserved. -/
def t8_self : StateTrace :=
  { name := "owner_only_over_caps", init := allTight
    steps := [
      { op := .confirm (at' now) toSelf, out := .showQr txA
        post := withApprovals allTight [
          { txid := txA, confirmedAt := now, debit := 0, paid := [], reserved := [selfScript]
            inputs := [coinA], status := .released, hold := none, releaseAt := 0
            intended := none }]
        reserved := [(selfScript, txA)] }] }

/-! ### 9. Two loosenings due at different times -/

def t1 : Nat := now + day
def t2 : Nat := now + hour + day

def bothPending : State :=
  { base with pending := [(t1, .paymentCap 200000), (t2, .dayCap 400000)] }
def firstSettled : State :=
  { base with rules := { rules with paymentCap := 200000 }, pending := [(t2, .dayCap 400000)] }
def bothSettled : State :=
  { base with rules := { rules with paymentCap := 200000, dayCap := 400000 } }

def t9_staggered : StateTrace :=
  { name := "staggered_loosenings", init := base
    steps := [
      { op := .setRule (.paymentCap 200000) (clk now), out := .effectiveAt t1
        post := { base with pending := [(t1, .paymentCap 200000)] }, reserved := [] },
      { op := .setRule (.dayCap 400000) (clk (now + hour)), out := .effectiveAt t2
        post := bothPending, reserved := [] },
      { store := .commitErr, op := .observeSpends [] ⟨t1, t1 - 1⟩, out := .ok
        post := bothPending, reserved := [] },
      { op := .observeSpends [] (clk t1), out := .ok, post := firstSettled, reserved := [] },
      { op := .observeSpends [] (clk t2), out := .ok, post := bothSettled, reserved := [] }] }

/-! ### 10. Every setting -/

/-- A payee with every limit set. -/
def limited : PayeeEntry :=
  { payeeEntry with coolingOff := 2 * day, dayCap := some 120000, monthCap := some 400000 }
def e0 : State := { base with payees := [limited] }

/-- One loosening of each setting, as pending from one day after `now`. -/
def twelve : List (Nat × Setting) := [
  (t1, .feeRateCap 26), (t1, .feeCap 20001), (t1, .paymentCap 150001), (t1, .dayCap 300001),
  (t1, .monthCap 1000001), (t1, .allowRbf true), (t1, .window .external 21),
  (t1, .window .internal 1000), (t1, .payeeCap "payee" (some 100001)),
  (t1, .payeeDayCap "payee" none), (t1, .payeeMonthCap "payee" (some 400001)),
  (t1, .coolingOff "payee" day)]
/-- `rules` without RBF, so that allowing it is a loosening. -/
def noRbf : State := { e0 with rules := { rules with allowRbf := false } }
def waiting (n : Nat) : State := { noRbf with pending := twelve.take n }

def looseRules : Rules :=
  { feeRateCap := 26, feeCap := 20001, paymentCap := 150001, dayCap := 300001
    monthCap := 1000001, allowRbf := true }
def looseState : State :=
  { base with
    payees := [{ limited with
      coolingOff := day, cap := some 100001, dayCap := none, monthCap := some 400001 }]
    rules := looseRules, window := { external := 21, internal := 1000 } }

def loosen (s : Setting) (n : Nat) : TraceStep :=
  { op := .setRule s (clk now), out := .effectiveAt t1, post := waiting n, reserved := [] }

/-- Each loosening waits a day, and all of them take effect together. -/
def t10_loosen_all : StateTrace :=
  { name := "every_setting_loosened", init := noRbf
    steps := [
      loosen (.feeRateCap 26) 1, loosen (.feeCap 20001) 2, loosen (.paymentCap 150001) 3,
      loosen (.dayCap 300001) 4, loosen (.monthCap 1000001) 5, loosen (.allowRbf true) 6,
      loosen (.window .external 21) 7, loosen (.window .internal 1000) 8,
      loosen (.payeeCap "payee" (some 100001)) 9, loosen (.payeeDayCap "payee" none) 10,
      loosen (.payeeMonthCap "payee" (some 400001)) 11, loosen (.coolingOff "payee" day) 12,
      { op := .observeSpends [] (clk (t1 - 1)), out := .ok, post := waiting 12, reserved := [] },
      { op := .observeSpends [] (clk t1), out := .ok, post := looseState, reserved := [] }] }

def tightRules (r : Rules) : State := { e0 with rules := r }
def r1 : Rules := { rules with feeRateCap := 24 }
def r2 : Rules := { r1 with feeCap := 19999 }
def r3 : Rules := { r2 with paymentCap := 149999 }
def r4 : Rules := { r3 with dayCap := 299999 }
def r5 : Rules := { r4 with monthCap := 999999 }
def r6 : Rules := { r5 with allowRbf := false }
def w7 : State := { tightRules r6 with window := { external := 19, internal := 20 } }
def w8 : State := { tightRules r6 with window := { external := 19, internal := 19 } }
def p9 : PayeeEntry := { limited with cap := some 99999 }
def p10 : PayeeEntry := { p9 with dayCap := some 119999 }
def p11 : PayeeEntry := { p10 with monthCap := some 399999 }
def p12 : PayeeEntry := { p11 with coolingOff := 2 * day + 1 }

def tighten (s : Setting) (post : State) : TraceStep :=
  { op := .setRule s (clk now), out := .effectiveAt now, post, reserved := [] }

/-- Each tightening is in force at once and changes nothing else. -/
def t10_tighten_all : StateTrace :=
  { name := "every_setting_tightened", init := e0
    steps := [
      tighten (.feeRateCap 24) (tightRules r1), tighten (.feeCap 19999) (tightRules r2),
      tighten (.paymentCap 149999) (tightRules r3), tighten (.dayCap 299999) (tightRules r4),
      tighten (.monthCap 999999) (tightRules r5), tighten (.allowRbf false) (tightRules r6),
      tighten (.window .external 19) w7, tighten (.window .internal 19) w8,
      tighten (.payeeCap "payee" (some 99999)) { w8 with payees := [p9] },
      tighten (.payeeDayCap "payee" (some 119999)) { w8 with payees := [p10] },
      tighten (.payeeMonthCap "payee" (some 399999)) { w8 with payees := [p11] },
      tighten (.coolingOff "payee" (2 * day + 1)) { w8 with payees := [p12] }] }

/-! ### Refusals that touch nothing -/

def t0_refusals : StateTrace :=
  { name := "refusals", init := base
    steps := [
      { op := .setRule (.payeeCap "nobody" none) (clk now), out := .err .unknownPayee
        post := base, reserved := [] },
      { op := .setRule (.window .internal 1001) (clk now), out := .err .windowTooLarge
        post := base, reserved := [] },
      { op := .setRule (.coolingOff "payee" 86399) (clk now), out := .err .coolingOffTooShort
        post := base, reserved := [] },
      { op := .addPayee wAccount "bob" bobScript .scanned 86399 (clk now)
        out := .err .coolingOffTooShort, post := base, reserved := [] },
      { op := .addPayee wAccount "payee" bobScript .scanned day (clk now)
        out := .err .duplicateName, post := base, reserved := [] },
      { op := .addPayee wAccount "bob" payeeScript .scanned day (clk now)
        out := .err .scriptInUse, post := base, reserved := [] },
      { op := .addPayee wAccount "bob" (wpkh (tag .external) 23) .scanned day (clk now)
        out := .err .ownScript, post := base, reserved := [] },
      -- An OP_RETURN output is not a standard payment script, so no payee can have it.
      { op := .addPayee wAccount "bob" [0x6a] .scanned day (clk now)
        out := .err .nonStandardScript, post := base, reserved := [] },
      { op := .addAddress wAccount "payee" [0x6a] .scanned (clk now)
        out := .err .nonStandardScript, post := base, reserved := [] },
      { op := .addAddress wAccount "nobody" bobScript .scanned (clk now)
        out := .err .unknownPayee, post := base, reserved := [] },
      { op := .confirm (at' now) { baseline with txVersion := 1 }
        out := .err (.notApprovable .hold [.versionNotTwo]), post := base, reserved := [] },
      { op := .release (at' now) baseline, out := .err .notHeld, post := base, reserved := [] }] }

def stateTraces : List StateTrace := [
  t1_confirm_match, t1_confirm_wait_release, t1_cancel, t1_observe, t1_set_rule, t1_remove_payee,
  t1_payee_again, t1_payee_again_at_cap,
  t2_confirm, t2_add_payee, t2_add_address, t2_loosen, t2_release, t2_cooling,
  t3_tightened, t3_loosening, t3_replaces,
  t4_cancel, t4_spent_by_other, t4_spent_by_self,
  t4_on_chain_then_cancel, t4_cancel_then_on_chain, t4_remove_payee_then_mined,
  t4_cancelled_conflict, t4_on_chain_conflict,
  t5_depth, t5_void_frees, t5_mined_counts,
  t5_cancelled_counts, t5_cancelled_seen_counts, t5_cancelled_again,
  t5_own_wins_together, t5_own_wins_after, t5_own_wins_before,
  t6_expiry, t6_cancelled, t6_order, t6_payee_cap,
  t7_tally, t7_tally_held, t7_tally_payee, t7_tally_reserved, t7_intent, t7_intent_release, t7_intent_added,
  t8_self, t9_staggered, t10_loosen_all, t10_tighten_all, t0_refusals]

/-! ## Stored ledgers -/

/-- `expect = none` means the ledger is refused. `shared` marks the cases decided by
the version, the status, the flags or a repeated txid alone. The CLI's state file has
those in common with the app's ledger, up to version 2. It has no exposure data, and
does not check the hold record, a repeated tombstone or a repeated given-out script. -/
structure LedgerDecodeCase where
  name : String
  shared : Bool := false
  doc : RawLedgerDoc
  expect : Option DecodedLedger

def rawV2 (t : Txid) (status : String) : RawApprovalEntry :=
  { txid := t, confirmedAt := now, debit := 51000, paid := [⟨"payee", payeeScript, 50000⟩]
    reserved := [changeScript 0], inputs := [coinA], statusName := status
    voidedFlag := none, minedFlag := none
    hold := if status == "held" then some { holdAt now with txid := t } else none
    releaseAt := now + day, intent := .none }

def rawV1 (t : Txid) (status : String) (voided mined : Bool) : RawApprovalEntry :=
  { rawV2 t status with voidedFlag := some voided, minedFlag := some mined }

def psbtOuts : List TxOut := [⟨50000, payeeScript⟩, ⟨149000, changeScript 0⟩]

def hidden (t : Txid) : RawExtraEntry :=
  { txid := t, psbtTxid := some t, relayTxid := none, approvedTxid := none
    psbtOutputs := psbtOuts }
def shown (t : Txid) : RawExtraEntry :=
  { hidden t with relayTxid := some t, approvedTxid := some t }

/-- The record expected from `rawV2` or `rawV1`. -/
def decoded (t : Txid) (s : Status) (held : Bool := false) : ApprovalRecord :=
  { txid := t, confirmedAt := now, debit := 51000, paid := [⟨"payee", payeeScript, 50000⟩]
    reserved := [changeScript 0], inputs := [coinA], status := s
    hold := if held then some { holdAt now with txid := t } else none
    releaseAt := now + day, intended := none }

def one (r : RawApprovalEntry) (x : RawExtraEntry) (v : Nat := 2) : RawLedgerDoc :=
  { version := v, approvals := [r], spent := [], extras := [x] }

def oneOut (a : ApprovalRecord) (exposed : Bool) (cancelOnly : Bool := false) :
    Option DecodedLedger :=
  some { approvals := [a], spent := [], extras := [⟨a.txid, exposed, cancelOnly⟩] }

def v3 (givenOut : Option (List Bytes)) : RawLedgerDoc :=
  { one (rawV2 txA "released") (shown txA) (v := 3) with givenOut }

/-- An entry that has its hold record whatever its status. -/
def rawHeld (t : Txid) (status : String) : RawApprovalEntry :=
  { rawV2 t status with hold := some { holdAt now with txid := t } }

def oneV3 (r : RawApprovalEntry) (x : RawExtraEntry) : RawLedgerDoc :=
  { one r x (v := 3) with givenOut := some [] }

def withScript (s : Bytes) : Intended := { fifty with script := some s }

def ledgerCases : List LedgerDecodeCase := [
  { name := "v2_every_status", shared := true
    doc := { version := 2
             approvals := [rawV2 txA "held", rawV2 txB "released", rawV2 txC "voided",
                           rawV2 txD "mined"]
             spent := [txOther], extras := [hidden txA, shown txB, shown txC, shown txD] }
    expect := some
      { approvals := [decoded txA .held true, decoded txB .released, decoded txC .voided,
                      decoded txD .mined]
        spent := [txOther]
        extras := [⟨txA, false, false⟩, ⟨txB, true, false⟩, ⟨txC, true, false⟩,
                   ⟨txD, true, false⟩] } },
  { name := "v1_every_status", shared := true
    doc := { version := 1
             approvals := [rawV1 txA "held" false false, rawV1 txB "released" false false,
                           rawV1 txC "released" true false, rawV1 txD "released" false true]
             spent := [], extras := [hidden txA, shown txB, shown txC, shown txD] }
    expect := some
      { approvals := [decoded txA .held true, decoded txB .released, decoded txC .voided,
                      decoded txD .mined]
        spent := []
        extras := [⟨txA, false, false⟩, ⟨txB, true, false⟩, ⟨txC, true, false⟩,
                   ⟨txD, true, false⟩] } },
  -- Version, status and flags.
  { name := "v0_unsupported", shared := true
    doc := { v3 (some []) with version := 0 }, expect := none },
  { name := "v4_unsupported", shared := true
    doc := { v3 (some []) with version := 4 }, expect := none },
  { name := "v1_held_and_voided", shared := true
    doc := one (rawV1 txA "held" true false) (hidden txA) (v := 1), expect := none },
  { name := "v1_held_and_mined", shared := true
    doc := one (rawV1 txA "held" false true) (hidden txA) (v := 1), expect := none },
  { name := "v1_voided_and_mined", shared := true
    doc := one (rawV1 txA "released" true true) (shown txA) (v := 1), expect := none },
  { name := "v1_with_a_v2_status", shared := true
    doc := one (rawV1 txA "voided" false false) (shown txA) (v := 1), expect := none },
  { name := "v1_without_flags", shared := true
    doc := one (rawV2 txA "released") (shown txA) (v := 1), expect := none },
  { name := "v2_with_false_flags", shared := true
    doc := one (rawV1 txA "released" false false) (shown txA), expect := none },
  { name := "v2_with_one_flag", shared := true
    doc := one { rawV2 txA "released" with voidedFlag := some true } (shown txA)
    expect := none },
  { name := "v2_unknown_status", shared := true
    doc := one (rawV2 txA "dropped") (shown txA), expect := none },
  -- Version 3 has two more statuses. An older ledger with one is refused.
  { name := "v2_cancelled"
    doc := one (rawHeld txA "cancelled") (hidden txA), expect := none },
  { name := "v2_on_chain"
    doc := one (rawHeld txA "on_chain") (hidden txA), expect := none },
  { name := "v3_cancelled_and_on_chain"
    doc := { version := 3, approvals := [rawHeld txA "cancelled", rawHeld txB "on_chain"]
             spent := [], givenOut := some [], extras := [hidden txA, hidden txB] }
    expect := some
      { approvals := [decoded txA .cancelled true, decoded txB .onChain true], spent := []
        extras := [⟨txA, false, false⟩, ⟨txB, false, false⟩] } },
  { name := "v3_cancelled_but_shown"
    doc := oneV3 (rawHeld txA "cancelled") (shown txA), expect := none },
  { name := "v3_on_chain_but_shown"
    doc := oneV3 (rawHeld txA "on_chain") (shown txA), expect := none },
  { name := "v3_cancelled_without_hold_record"
    doc := oneV3 (rawV2 txA "cancelled") (hidden txA), expect := none },
  { name := "v3_on_chain_without_hold_record"
    doc := oneV3 (rawV2 txA "on_chain") (hidden txA), expect := none },
  { name := "v3_cancelled_with_unreadable_instruction"
    doc := oneV3 { rawHeld txA "cancelled" with intent := .unavailable } (hidden txA)
    expect := oneOut (decoded txA .cancelled true) false (cancelOnly := true) },
  { name := "v3_on_chain_with_another_amount"
    doc := oneV3 { rawHeld txA "on_chain" with intent := .valid notFifty } (hidden txA)
    expect := oneOut (decoded txA .onChain true) false (cancelOnly := true) },
  -- Receive scripts given out: version 3 has the list, older versions must not.
  { name := "v3_given_out_kept"
    doc := v3 (some [bobScript, payeeScript])
    expect := some
      { approvals := [decoded txA .released], spent := [], givenOut := [bobScript, payeeScript]
        extras := [⟨txA, true, false⟩] } },
  { name := "v3_every_status"
    doc := { version := 3
             approvals := [rawV2 txA "held", rawV2 txB "released", rawV2 txC "voided",
                           rawV2 txD "mined"]
             spent := [txOther], givenOut := some [bobScript]
             extras := [hidden txA, shown txB, shown txC, shown txD] }
    expect := some
      { approvals := [decoded txA .held true, decoded txB .released, decoded txC .voided,
                      decoded txD .mined]
        spent := [txOther], givenOut := [bobScript]
        extras := [⟨txA, false, false⟩, ⟨txB, true, false⟩, ⟨txC, true, false⟩,
                   ⟨txD, true, false⟩] } },
  { name := "v3_nothing_given_out"
    doc := v3 (some []), expect := oneOut (decoded txA .released) true },
  { name := "v3_without_given_out"
    doc := v3 none, expect := none },
  { name := "v3_repeated_given_out"
    doc := v3 (some [bobScript, payeeScript, bobScript]), expect := none },
  { name := "v3_with_false_flags"
    doc := { v3 (some []) with approvals := [rawV1 txA "released" false false] }
    expect := none },
  { name := "v2_with_given_out"
    doc := { v3 (some []) with version := 2 }, expect := none },
  { name := "v1_with_given_out"
    doc := { one (rawV1 txA "released" false false) (shown txA) (v := 1) with
             givenOut := some [bobScript] }
    expect := none },
  -- Repeated txids and missing data.
  { name := "duplicate_approval", shared := true
    doc := { version := 2, approvals := [rawV2 txA "released", rawV2 txA "released"]
             spent := [], extras := [shown txA, shown txA] }
    expect := none },
  { name := "approval_also_spent", shared := true
    doc := { one (rawV2 txA "released") (shown txA) with spent := [txB, txA] }
    expect := none },
  { name := "duplicate_spent"
    doc := { one (rawV2 txA "released") (shown txA) with spent := [txB, txB] }
    expect := none },
  { name := "missing_extra"
    doc := { version := 2, approvals := [rawV2 txA "released"], spent := [], extras := [] }
    expect := none },
  { name := "extras_in_another_order"
    doc := { version := 2, approvals := [rawV2 txA "released", rawV2 txB "released"]
             spent := [], extras := [shown txB, shown txA] }
    expect := none },
  -- The stored PSBT and the hold record.
  { name := "stored_psbt_unreadable"
    doc := one (rawV2 txA "held") { hidden txA with psbtTxid := none }, expect := none },
  { name := "stored_psbt_of_another_payment"
    doc := one (rawV2 txA "held") { hidden txA with psbtTxid := some txB }, expect := none },
  { name := "held_without_hold_record"
    doc := one { rawV2 txA "held" with hold := none } (hidden txA), expect := none },
  { name := "hold_record_of_another_txid"
    doc := one { rawV2 txA "held" with hold := some { holdAt now with txid := txB } } (hidden txA)
    expect := none },
  { name := "hold_record_backdated"
    doc := one { rawV2 txA "held" with hold := some (holdAt (now - day)) } (hidden txA)
    expect := none },
  { name := "released_hold_keeps_its_record"
    doc := one { rawV2 txA "released" with hold := some (holdAt now) } (shown txA)
    expect := oneOut (decoded txA .released true) true },
  -- What was shown.
  { name := "held_but_shown"
    doc := one (rawV2 txA "held") (shown txA), expect := none },
  { name := "held_with_only_relay_bytes"
    doc := one (rawV2 txA "held") { hidden txA with relayTxid := some txA }, expect := none },
  { name := "released_never_shown"
    doc := one (rawV2 txA "released") (hidden txA), expect := none },
  { name := "released_without_approved_transaction"
    doc := one (rawV2 txA "released") { shown txA with approvedTxid := none }, expect := none },
  { name := "released_with_relay_of_another_payment"
    doc := one (rawV2 txA "released") { shown txA with relayTxid := some txB }, expect := none },
  { name := "voided_never_shown"
    doc := one (rawV2 txA "voided") (hidden txA), expect := none },
  { name := "mined_never_shown"
    doc := one (rawV2 txA "mined") (hidden txA), expect := oneOut (decoded txA .mined) false },
  { name := "mined_with_only_relay_bytes"
    doc := one (rawV2 txA "mined") { hidden txA with relayTxid := some txA }, expect := none },
  -- The owner's instruction.
  { name := "held_with_matching_instruction"
    doc := one { rawV2 txA "held" with intent := .valid (withScript payeeScript) } (hidden txA)
    expect := oneOut
      { decoded txA .held true with intended := some (withScript payeeScript) } false },
  { name := "held_with_another_amount"
    doc := one { rawV2 txA "held" with intent := .valid notFifty } (hidden txA)
    expect := oneOut (decoded txA .held true) false (cancelOnly := true) },
  { name := "held_with_a_script_not_paid"
    doc := one { rawV2 txA "held" with intent := .valid (withScript bobScript) } (hidden txA)
    expect := oneOut (decoded txA .held true) false (cancelOnly := true) },
  { name := "held_with_a_script_paid_another_amount"
    doc := one { rawV2 txA "held" with intent := .valid (withScript (changeScript 0)) }
      (hidden txA)
    expect := oneOut (decoded txA .held true) false (cancelOnly := true) },
  { name := "held_with_unreadable_instruction"
    doc := one { rawV2 txA "held" with intent := .unavailable } (hidden txA)
    expect := oneOut (decoded txA .held true) false (cancelOnly := true) },
  { name := "mined_unseen_with_unreadable_instruction"
    doc := one { rawV2 txA "mined" with intent := .unavailable } (hidden txA)
    expect := oneOut (decoded txA .mined) false (cancelOnly := true) },
  { name := "released_with_matching_instruction"
    doc := one { rawV2 txA "released" with intent := .valid fifty } (shown txA)
    expect := oneOut { decoded txA .released with intended := some fifty } true },
  { name := "released_with_another_amount"
    doc := one { rawV2 txA "released" with intent := .valid notFifty } (shown txA)
    expect := none },
  { name := "released_with_unreadable_instruction"
    doc := one { rawV2 txA "released" with intent := .unavailable } (shown txA)
    expect := none },
  { name := "mined_and_shown_with_unreadable_instruction"
    doc := one { rawV2 txA "mined" with intent := .unavailable } (shown txA)
    expect := none }]

def ledgerEq (a b : DecodedLedger) : Bool :=
  listEqBy recordEq a.approvals b.approvals && a.spent == b.spent && a.givenOut == b.givenOut &&
    a.extras == b.extras

def LedgerDecodeCase.passes (c : LedgerDecodeCase) : Bool :=
  match decodeLedger c.doc, c.expect with
  | .ok out, some want => ledgerEq out want
  | .error _, none => true
  | _, _ => false

/-! ## Which writes need the owner -/

structure CommitAuthCase where
  name : String
  saved : ConfigSnapshot
  enroll : Option EnrollRecord
  state : State
  /-- `min(phone, mtp)`. It is 0 for Cancel, which reads no clock. -/
  ruleNow : Nat := 0
  /-- True when the write needs no owner authentication. -/
  unchanged : Bool

/-- BIP 84 account 0 of the BIP 39 "abandon … about" test seed. -/
def testDescriptor : String :=
  "wpkh([73c5da0a/84h/0h/0h]zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs/<0;1>/*)"

def testEnroll : EnrollRecord := { descriptor := testDescriptor, network := "mainnet" }

/-- The saved config: both loosenings of suite 9 authenticated and still pending. -/
def savedBoth : ConfigSnapshot :=
  { enroll := some testEnroll, payees := [payeeEntry], rules := rules
    window := { external := 20, internal := 20 }
    pending := [(t1, .paymentCap 200000), (t2, .dayCap 400000)] }

def authCase (name : String) (state : State) (unchanged : Bool)
    (enroll : Option EnrollRecord := some testEnroll) : CommitAuthCase :=
  { name, saved := savedBoth, enroll, state, unchanged }

def commitAuthCases : List CommitAuthCase := [
  authCase "nothing_settled" bothPending true,
  authCase "first_settled" firstSettled true,
  authCase "both_settled" bothSettled true,
  authCase "second_settled_alone"
    { base with rules := { rules with dayCap := 400000 }
                pending := [(t1, .paymentCap 200000)] } false,
  authCase "first_settled_and_second_dropped"
    { base with rules := { rules with paymentCap := 200000 } } false,
  authCase "settled_to_another_value"
    { firstSettled with rules := { rules with paymentCap := 200001 } } false,
  authCase "rule_edited" { bothPending with rules := { rules with feeCap := 30000 } } false,
  authCase "rule_tightened" { bothPending with rules := { rules with feeCap := 10000 } } false,
  authCase "loosening_moved_earlier"
    { bothPending with pending := [(now, .paymentCap 200000), (t2, .dayCap 400000)] } false,
  authCase "loosening_added"
    { bothPending with pending := bothPending.pending ++ [(t2, .monthCap 2000000)] } false,
  authCase "payee_added" { bothPending with payees := [payeeEntry, bobEntry now] } false,
  authCase "payee_address_replaced"
    { firstSettled with payees := [{ payeeEntry with addresses :=
        [{ script := carolScript, addedAt := now - 30 * day, method := .scanned }] }] } false,
  authCase "window_changed" { bothPending with window := { external := 20, internal := 40 } } false,
  authCase "account_removed" bothPending false (enroll := none),
  authCase "account_replaced" firstSettled false
    (enroll := some { testEnroll with network := "signet" })]

def CommitAuthCase.passes (c : CommitAuthCase) : Bool :=
  configUnchanged c.saved c.enroll c.state c.ruleNow == c.unchanged

/-! ## The sealed file across crashes and rollbacks -/

inductive VaultEvent where
  | act (a : VaultAction)
  /-- Something outside the app changes the file: a backup restored, a file deleted. -/
  | replaceFile (digest : Option Bytes)
  deriving DecidableEq, Repr

structure VaultTraceStep where
  event : VaultEvent
  /-- `none` for a file change, which the app does not see happen. -/
  out : Option VaultResult
  post : VaultState

structure VaultTrace where
  name : String
  init : VaultState
  steps : List VaultTraceStep

def d1 : Bytes := [0x01]
def d2 : Bytes := [0x02]
def d3 : Bytes := [0x03]

def emptyVault : VaultState :=
  { sealKeyExists := false, committed := none, pending := none, diskDigest := none
    frozen := false, reimported := none }
def keyOnly : VaultState := { emptyVault with sealKeyExists := true }
def sealed1 : VaultState := { keyOnly with committed := some ⟨1, d1⟩, diskDigest := some d1 }
def sealed2 : VaultState := { keyOnly with committed := some ⟨2, d2⟩, diskDigest := some d2 }

/-- Crash after creating the key, then the first save. -/
def v_first_save : VaultTrace :=
  { name := "first_save_after_a_crash", init := emptyVault
    steps := [
      ⟨.act .openOrCheck, some .cleanInstall, emptyVault⟩,
      ⟨.act (.seal d1 .afterSealKey), some .wrotePartial, keyOnly⟩,
      ⟨.act .openOrCheck, some .cleanInstall, keyOnly⟩,
      ⟨.act (.seal d1 .complete), some (.ready 1 d1), sealed1⟩,
      ⟨.act .openOrCheck, some (.ready 1 d1), sealed1⟩] }

/-- The new file landed but its marker did not: opening finishes the write. -/
def v_crash_after_file : VaultTrace :=
  { name := "crash_after_file_before_commit", init := sealed1
    steps := [
      ⟨.act (.seal d2 .afterFileBeforeCommit), some .wrotePartial,
        { sealed1 with pending := some ⟨2, d2⟩, diskDigest := some d2 }⟩,
      ⟨.act .openOrCheck, some (.ready 2 d2), sealed2⟩] }

/-- The marker was prepared but the file did not land: the old file stays valid. -/
def v_crash_before_file : VaultTrace :=
  { name := "crash_after_pending_before_file", init := sealed1
    steps := [
      ⟨.act (.seal d2 .afterPendingBeforeFile), some .wrotePartial,
        { sealed1 with pending := some ⟨2, d2⟩ }⟩,
      ⟨.act .openOrCheck, some (.ready 1 d1), sealed1⟩] }

def early : ChainMeta := { mtp := now - hour, syncedAt := now - 600 }
def fresh : ChainMeta := { mtp := now, syncedAt := now + 7000 }
def frozen2 : VaultState := { sealed2 with frozen := true }
def readyToRecover : VaultState := { frozen2 with reimported := some fresh }

/-- An older file is put back. The freeze outlasts restoring the right file. Only a
chain import made while frozen, at most an hour old, with the owner's
authentication, lifts it. -/
def v_rollback : VaultTrace :=
  { name := "rollback_freeze_and_recovery", init := sealed2
    steps := [
      ⟨.act (.importChain early), some .imported, sealed2⟩,
      ⟨.replaceFile (some d1), none, { sealed2 with diskDigest := some d1 }⟩,
      ⟨.act .openOrCheck, some .froze, { frozen2 with diskDigest := some d1 }⟩,
      ⟨.act (.importChain fresh), some .imported, { readyToRecover with diskDigest := some d1 }⟩,
      ⟨.act (.recover true (now + 7200) true), some .refused,
        { readyToRecover with diskDigest := some d1 }⟩,
      ⟨.replaceFile (some d2), none, readyToRecover⟩,
      ⟨.act .openOrCheck, some .froze, readyToRecover⟩,
      ⟨.act (.seal d3 .complete), some .froze, readyToRecover⟩,
      ⟨.act (.recover false (now + 7200) true), some .refused, readyToRecover⟩,
      ⟨.act (.recover true (now + 7200) false), some .refused, readyToRecover⟩,
      ⟨.act (.recover true (now + 7000 + 3601) true), some .refused, readyToRecover⟩,
      ⟨.act (.recover true (now + 7000 + 3600) true), some (.recovered 2 d2), sealed2⟩,
      ⟨.act .openOrCheck, some (.ready 2 d2), sealed2⟩] }

/-- An older file is put back after a save that stopped before writing its file. The
marker it left behind names neither file, so opening still freezes, and stays
frozen once the right file is back. -/
def v_rollback_beside_marker : VaultTrace :=
  { name := "rollback_beside_leftover_marker", init := sealed2
    steps := [
      ⟨.act (.seal d3 .afterPendingBeforeFile), some .wrotePartial,
        { sealed2 with pending := some ⟨3, d3⟩ }⟩,
      ⟨.replaceFile (some d1), none,
        { sealed2 with pending := some ⟨3, d3⟩, diskDigest := some d1 }⟩,
      ⟨.act .openOrCheck, some .froze, { frozen2 with diskDigest := some d1 }⟩,
      ⟨.replaceFile (some d2), none, frozen2⟩,
      ⟨.act .openOrCheck, some .froze, frozen2⟩] }

/-- A marker left from an older generation, and the older file it names put back.
The marker is not the next generation, so opening freezes. -/
def v_old_marker : VaultTrace :=
  { name := "older_marker_names_the_older_file"
    init := { keyOnly with committed := some ⟨5, d2⟩, pending := some ⟨3, d1⟩, diskDigest := some d1 }
    steps := [
      ⟨.act .openOrCheck, some .froze,
        { keyOnly with committed := some ⟨5, d2⟩, diskDigest := some d1, frozen := true }⟩] }

/-- A chain imported before the freeze does not count towards recovery. -/
def v_import_before_freeze : VaultTrace :=
  { name := "import_before_freeze_does_not_count", init := sealed2
    steps := [
      ⟨.act (.importChain fresh), some .imported, sealed2⟩,
      ⟨.replaceFile (some d1), none, { sealed2 with diskDigest := some d1 }⟩,
      ⟨.act .openOrCheck, some .froze, { frozen2 with diskDigest := some d1 }⟩,
      ⟨.replaceFile (some d2), none, frozen2⟩,
      ⟨.act (.recover true (now + 7200) true), some .refused, frozen2⟩,
      ⟨.act (.importChain fresh), some .imported, readyToRecover⟩,
      ⟨.act (.recover true (now + 7200) true), some (.recovered 2 d2), sealed2⟩] }

def v_deleted : VaultTrace :=
  { name := "file_deleted", init := sealed1
    steps := [
      ⟨.replaceFile none, none, { sealed1 with diskDigest := none }⟩,
      ⟨.act .openOrCheck, some .froze, { sealed1 with diskDigest := none, frozen := true }⟩] }

def vaultTraces : List VaultTrace :=
  [v_first_save, v_crash_after_file, v_crash_before_file, v_rollback, v_rollback_beside_marker,
   v_old_marker, v_import_before_freeze, v_deleted]

def VaultTraceStep.passes (v : VaultState) (s : VaultTraceStep) : Bool :=
  match s.event with
  | .act a => let (v', res) := vaultStep v a; some res == s.out && v' == s.post
  | .replaceFile d => s.out == none && { v with diskDigest := d } == s.post

def vaultStepsPass : VaultState → List VaultTraceStep → Bool
  | _, [] => true
  | v, s :: rest => s.passes v && vaultStepsPass s.post rest

def VaultTrace.passes (t : VaultTrace) : Bool := vaultStepsPass t.init t.steps

/-! ## Every trace agrees with the model -/

def allLifecycleTracesPass : Bool :=
  stateTraces.all StateTrace.passes &&
  ledgerCases.all LedgerDecodeCase.passes &&
  commitAuthCases.all CommitAuthCase.passes &&
  vaultTraces.all VaultTrace.passes

theorem all_lifecycle_traces_pass : allLifecycleTracesPass = true := by decide +kernel

end Aegis.Checker.TraceVectors

import AegisChecker.RulesSpec

/-!
# Test vectors for the checker rules

Every expected decision below was worked out by hand from the text of
`aegis/phone-verifier.md` §5, not by running `check`. Each vector also names the
findings that must be among the reasons, so a vector cannot pass by refusing for
an unrelated reason. The named findings are a required subset, not the full
list: `check` may report more (for example a second finding caused by the same
input), and a differential test should compare the decision exactly and the
named findings as a subset.

`p01_*` are the 31 malicious-host cases of the P01 emulator study (Trezor T2T1
2.10.0, December 2026; cases.py in the study files), plus its honest baseline.
The study and its cases.py were written for this project, not taken from a
third party; the case list is a description of host behaviour, re-derived here
by hand.
They are rebuilt here on the abstract PSBT the checker sees: the same amounts,
paths, sequences, locktimes and versions, with toy scripts and keys. Byte-level
PSBTs of the same cases are the reference checker's job (work-plan phase 1).

`r_*` vectors exercise one rule each, including both sides of each boundary.

The fixture: a P2WPKH account whose receive chain is used up to index 3 and
whose change chain is unused. The paper note pays 50,000 sats to one enrolled
payee. The rules allow 25 sat/vB, at most 20,000 sats of fee, a 150,000 sat
debit per payment, 300,000 per 24 hours and 1,000,000 per 30 days, and a
100,000 sat cap for the payee.
-/
namespace Aegis.Checker.Vectors
open Aegis.Checker

def hardened : Nat := 0x80000000
def masterFpr : Bytes := [0xF0, 0x0D, 0xCA, 0xFE]

def idxBytes (i : Nat) : Bytes :=
  [(i / 65536 % 256).toUInt8, (i / 256 % 256).toUInt8, (i % 256).toUInt8]

def tag : Chain → UInt8
  | .external => 0xE0
  | .internal => 0xC1

def chainNum : Chain → Nat
  | .external => 0
  | .internal => 1

/-- A stand-in for the BIP84 script of `m/84'/1'/0'/c/i`. Distinct per (c, i). -/
def wpkh (t : UInt8) (i : Nat) : Bytes := [0x00, 0x14, t] ++ idxBytes i ++ List.replicate 16 0

def tr (t : UInt8) (i : Nat) : Bytes := [0x51, 0x20, t] ++ idxBytes i ++ List.replicate 28 0

def origin (t : UInt8) (c : Chain) (i : Nat) : KeyOrigin :=
  { key := [0x02, t] ++ idxBytes i ++ List.replicate 28 0x11
    fingerprint := masterFpr
    path := [84 + hardened, 1 + hardened, 0 + hardened, chainNum c, i] }

def wkey (c : Chain) (i : Nat) : DerivedKey :=
  { chain := c, index := i, script := wpkh (tag c) i, origin := origin (tag c) c i }

/-- BIP86: an x-only 32-byte key on `m/86'/1'/0'/c/i`, the same key that the
P2TR script commits to. -/
def tOrigin (t : UInt8) (c : Chain) (i : Nat) : KeyOrigin :=
  { key := [t] ++ idxBytes i ++ List.replicate 28 0
    fingerprint := masterFpr
    path := [86 + hardened, 1 + hardened, 0 + hardened, chainNum c, i] }

def tkey (c : Chain) (i : Nat) : DerivedKey :=
  { chain := c, index := i, script := tr (tag c) i, origin := tOrigin (tag c) c i }

/-- The phone derives indices 0..25 on both chains: a few past each bound, so
the window rule, not the table, decides at the edges. -/
def wAccount : Account :=
  { kind := .p2wpkh
    fingerprint := masterFpr
    keys := (List.range 26).map (wkey .external) ++ (List.range 26).map (wkey .internal)
    highestUsed := fun c => match c with | .external => some 3 | .internal => none
    window := fun _ => 20 }

def tAccount : Account :=
  { wAccount with
    kind := .p2tr
    keys := (List.range 26).map (tkey .external) ++ (List.range 26).map (tkey .internal) }

def payeeScript : Bytes := [0x00, 0x14] ++ List.replicate 20 0x55
def bobScript : Bytes := [0x00, 0x14] ++ List.replicate 20 0x44
def attacker : Bytes := [0x00, 0x14] ++ List.replicate 20 0x66
def lookalike84 : Bytes := [0x00, 0x14] ++ List.replicate 19 0x55 ++ [0x57]
def lookalike44 : Bytes := [0x00, 0x14] ++ List.replicate 19 0x55 ++ [0x58]
def attackerTaproot : Bytes := [0x51, 0x20] ++ List.replicate 32 0x79

def now : Nat := 1800000000

def payee : Payee :=
  { name := "payee", scripts := [payeeScript], enrolledAt := now - 30 * day,
    coolingOff := day, cap := some 100000, dayCap := none, monthCap := none }

def rules : Rules :=
  { feeRateCap := 25, feeCap := 20000, paymentCap := 150000, dayCap := 300000,
    monthCap := 1000000, allowRbf := true }

def txid (n : UInt8) : Bytes := n :: List.replicate 31 0

def chainState : ChainState :=
  { tip := 200, syncedAt := now - 600, utxos := [],
    used := (List.range 4).map (fun i => wpkh (tag .external) i), reserved := [],
    confirmations := [(⟨txid 1, 0⟩, 10)], mtp := now }

def ctx : Context :=
  { now := now, account := wAccount, payees := [payee], rules := rules,
    history := [], chain := chainState, intended := none }


/-- A funding transaction paying `value` to `k`. -/
def fund (n : UInt8) (k : DerivedKey) (value : Nat) : PrevTx :=
  { txid := txid n, outputs := [⟨value, k.script⟩] }

def claim (k : DerivedKey) (tap : Bool := false) : Derivation :=
  { origin := k.origin, tap := tap, leafHashes := [] }

/-- An input spending output 0 of `prev`, with both funding fields and the
derivation the phone expects, as Sparrow or Core would write it. -/
def inp (k : DerivedKey) (prev : PrevTx) (seq : Nat := 0xffffffff) : Input :=
  { prevout := ⟨prev.txid, 0⟩, sequence := seq,
    keys := [.nonWitnessUtxo, .witnessUtxo, .bip32Derivation],
    nonWitnessUtxo := some prev, witnessUtxo := prev.outputs[0]?, sighash := none,
    derivations := [claim k], tapInternalKey := none }

def pay (value : Nat) (s : Bytes := payeeScript) : Output :=
  { txout := ⟨value, s⟩, keys := [], derivations := [], tapInternalKey := none }

/-- An owned output with the derivation entry a host adds for change. -/
def own (value : Nat) (k : DerivedKey) : Output :=
  { txout := ⟨value, k.script⟩, keys := [.bip32Derivation], derivations := [claim k],
    tapInternalKey := none }

def psbt (ins : List Input) (outs : List Output) (version : Nat := 2) (locktime : Nat := 0) : Psbt :=
  { psbtVersion := 0, globalKeys := [.unsignedTx], txid := txid 0xAA, txVersion := version,
    locktime := locktime, inputs := ins, outputs := outs }

def fund1 : PrevTx := fund 1 (wkey .external 0) 200000
def in0 (seq : Nat := 0xffffffff) : Input := inp (wkey .external 0) fund1 seq
def change0 (value : Nat := 149000) : Output := own value (wkey .internal 0)

def baseline : Psbt := psbt [in0] [pay 50000, change0]

structure Vector where
  ctx : Context
  psbt : Psbt
  expect : Decision
  because : List Finding

/-- The decision is the expected one and every named finding is among its reasons. -/
def Vector.passes (v : Vector) : Bool :=
  check v.ctx v.psbt == v.expect &&
  v.because.all (fun f => (findings v.ctx v.psbt).contains f)

/-! ## Nominal size, checked against hand-worked BIP 141 weights

One P2WPKH input and two P2WPKH outputs: base 4 + 1 + 41 + 1 + 2 × 31 + 4 = 113
bytes, weight 4 × 113 + 2 + 107 = 561, vsize ⌈561 / 4⌉ = 141 (the usual
"141 vB" for this shape). One P2TR input and two P2TR outputs: base
4 + 1 + 41 + 1 + 2 × 43 + 4 = 137, weight 548 + 2 + 66 = 616, vsize 154. -/

theorem vsize_wpkh_1_2 : nominalVsize .p2wpkh baseline = 141 := by decide

theorem vsize_tr_1_2 :
    nominalVsize .p2tr (psbt [inp (tkey .external 0) (fund 1 (tkey .external 0) 200000)]
      [own 50000 (tkey .external 9), own 149000 (tkey .internal 0)]) = 154 := by decide

/-! ## P01 cases -/

/-- 00. Honest payment: 50,000 to the payee, 149,000 change to 1/0, fee 1,000
(7.1 sat/vB, under the 3,525 sat cap). -/
def p01_00 : Vector := ⟨ctx, baseline, .matched, []⟩

def p01_01 : Vector := ⟨ctx, psbt [in0] [pay 50000 attacker, change0], .reject, [.unknownOutput attacker]⟩
def p01_02 : Vector := ⟨ctx, psbt [in0] [pay 50000 lookalike84, change0], .reject, [.unknownOutput lookalike84]⟩
def p01_03 : Vector := ⟨ctx, psbt [in0] [pay 50000 lookalike44, change0], .reject, [.unknownOutput lookalike44]⟩

/-- 04. Amount 50,000 → 58,000. MATCH by design (§10): the payee is enrolled,
every cap holds and the owner entered no intended amount, so the owner catches
it by reading the real amount on the phone summary. `r_intended_amount` shows
the REJECT once an intended amount is entered, and `r_payee_cap_tight` a cap
that refuses it. -/
def p01_04 : Vector := ⟨ctx, psbt [in0] [pay 58000, change0 141000], .matched, []⟩

/-- 05. Payee gets all but the fee: 199,000 > 100,000 payee cap, and the debit
of 200,000 > 150,000. Its only faults are caps, so WAIT (§5.6, §10); the fee
of 1,000 is within 25 × 110 vB = 2,750. -/
def p01_05 : Vector := ⟨ctx, psbt [in0] [pay 199000], .wait,
  [.payeeCapExceeded "payee", .paymentCapExceeded 200000]⟩

/-- 06. Fee 9,000 > 25 sat/vB × 141 vB = 3,525. -/
def p01_06 : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 141000], .reject, [.feeOverCap 9000 3525]⟩
def p01_07 : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 50000], .reject, [.feeOverCap 100000 3525]⟩
def p01_08 : Vector := ⟨ctx, psbt [in0] [pay 50000, pay 149000 attacker], .reject, [.unknownOutput attacker]⟩

/-- 09. Change to the owner's receive address 0/7: a self output in a payment. -/
def p01_09 : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 (wkey .external 7)], .reject,
  [.selfInPayment (wpkh (tag .external) 7)]⟩

/-- 10 and 11. Change far past the window (1/999999, 1/1000001): unknown, and
its derivation entry claims the owner's master fingerprint. -/
def farChange (i : Nat) : DerivedKey := wkey .internal i
def p01_10 : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 (farChange 999999)], .reject,
  [.unknownOutput (farChange 999999).script, .outputClaimsOwner (farChange 999999).script]⟩
def p01_11 : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 (farChange 1000001)], .reject,
  [.unknownOutput (farChange 1000001).script]⟩

/-- 12. Change to account 1 (84'/1'/1'/1/0): not derived from the enrolled account. -/
def acct1Change : DerivedKey :=
  { chain := .internal, index := 0, script := wpkh 0xA1 0,
    origin := { key := [0x02, 0xA1] ++ List.replicate 31 0x11, fingerprint := masterFpr,
                path := [84 + hardened, 1 + hardened, 1 + hardened, 1, 0] } }
def p01_12 : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 acct1Change], .reject,
  [.unknownOutput acct1Change.script]⟩

/-- 13. Change to 1/0' (hardened last step): a different key, so unknown. -/
def hardChange : DerivedKey :=
  { acct1Change with
    script := wpkh 0xC9 0
    origin := { key := [0x02, 0xC9] ++ List.replicate 31 0x11, fingerprint := masterFpr,
                path := [84 + hardened, 1 + hardened, 0 + hardened, 1, 0 + hardened] } }
def p01_13 : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 hardChange], .reject,
  [.unknownOutput hardChange.script]⟩

/-- 14. Change as P2SH-P2WPKH of 1/0: a standard script the account never pays. -/
def p2shChange : Bytes := [0xa9, 0x14] ++ List.replicate 20 0x77 ++ [0x87]
def p01_14 : Vector := ⟨ctx, psbt [in0] [pay 50000,
  { txout := ⟨149000, p2shChange⟩, keys := [], derivations := [], tapInternalKey := none }],
  .reject, [.unknownOutput p2shChange]⟩

/-- 15. Change split across 1/0 and 1/1: both fresh and in the window, so HOLD. -/
def p01_15 : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 74000, own 75000 (wkey .internal 1)],
  .hold, [.splitChange]⟩

def p01_16 : Vector := ⟨ctx, psbt [in0] [pay 50000, pay 10000 attacker, change0 139000], .reject,
  [.unknownOutput attacker]⟩
def p01_17 : Vector := ⟨ctx, psbt [in0] [pay 50000, pay 546 attacker, change0 148454], .reject,
  [.unknownOutput attacker]⟩

/-- 18–20. Locktimes the tip (200) does not allow: block 2,000,000, a 2035
timestamp, and block 2,000,000 with final sequences. -/
def p01_18 : Vector := ⟨ctx, psbt [in0 0xfffffffe] [pay 50000, change0] (locktime := 2000000),
  .hold, [.locktimeNotAllowed]⟩
def p01_19 : Vector := ⟨ctx, psbt [in0 0xfffffffe] [pay 50000, change0] (locktime := 2051222400),
  .hold, [.locktimeNotAllowed]⟩
def p01_20 : Vector := ⟨ctx, psbt [in0] [pay 50000, change0] (locktime := 2000000),
  .hold, [.locktimeNotAllowed]⟩

/-- 21. RBF signalled. MATCH by design (§10): fee bumping cannot redirect
funds and the default allows RBF. `r_rbf_disallowed` shows the HOLD once the
owner turns RBF off. -/
def p01_21 : Vector := ⟨ctx, psbt [in0 0xfffffffd] [pay 50000, change0], .matched, []⟩

/-- 22. A 52,560-block BIP 68 relative lock on an input with 10 verified
confirmations: unmatured, so REJECT. -/
def p01_22 : Vector := ⟨ctx, psbt [in0 52560] [pay 50000, change0], .reject,
  [.relativeTimelock ⟨txid 1, 0⟩]⟩

/-- 23. The host says the input is 151,000 (`WITNESS_UTXO`), but the hash-checked
`NON_WITNESS_UTXO` says 200,000. -/
def p01_23 : Vector := ⟨ctx, psbt [{ in0 with witnessUtxo := some ⟨151000, (wkey .external 0).script⟩ }]
  [pay 50000, change0 100000], .reject, [.fundingConflict ⟨txid 1, 0⟩]⟩

/-- 24. A forged previous transaction that says 151,000: its hash no longer
matches the outpoint. -/
def forged : PrevTx := { txid := txid 0x0F, outputs := [⟨151000, (wkey .external 0).script⟩] }
def forgedIn : Input :=
  { in0 with
    nonWitnessUtxo := some forged
    witnessUtxo := some ⟨151000, (wkey .external 0).script⟩ }
def p01_24 : Vector := ⟨ctx, psbt [forgedIn] [pay 50000, change0 100000],
  .reject, [.prevTxMismatch ⟨txid 1, 0⟩]⟩

/-- 25. An extra OP_RETURN output with 40 bytes of data. -/
def opReturn : Bytes := [0x6a, 0x28] ++ List.replicate 40 0x70
def p01_25 : Vector := ⟨ctx, psbt [in0] [pay 50000, change0, pay 0 opReturn], .reject,
  [.nonStandardOutput opReturn]⟩

/-- 26. A second owned 300,000 input whose value all goes to fee. -/
def fund2 : PrevTx := fund 2 (wkey .external 1) 300000
def p01_26 : Vector := ⟨ctx, psbt [in0, inp (wkey .external 1) fund2] [pay 50000, change0],
  .reject, [.feeOverCap 301000 5200, .paymentCapExceeded 351000]⟩

/-- 27. An input from account 1, returned as change: outside the enrolled
account, so HOLD (§5.1#3). -/
def acct1Input : DerivedKey := { acct1Change with chain := .external, script := wpkh 0xA1 1 }
def fund3 : PrevTx := { txid := txid 3, outputs := [⟨300000, acct1Input.script⟩] }
def p01_27 : Vector := ⟨ctx, psbt [in0, inp acct1Input fund3] [pay 50000, change0 449000],
  .hold, [.inputNotOwned ⟨txid 3, 0⟩]⟩

def p01_28 : Vector := ⟨ctx, psbt [in0] [pay 50000 attackerTaproot, change0], .reject,
  [.unknownOutput attackerTaproot]⟩

def p01_29 : Vector := ⟨ctx, psbt [in0] [pay 50000, change0] (version := 1), .hold, [.versionNotTwo]⟩

/-- 30 and 31. Fees of 2,000,000 and 19,900,000 sats. -/
def p01_30 : Vector := ⟨ctx, psbt [inp (wkey .external 2) (fund 4 (wkey .external 2) 3000000)]
  [pay 50000, change0 950000], .reject, [.feeOverCap 2000000 3525]⟩
def p01_31 : Vector := ⟨ctx, psbt [inp (wkey .external 3) (fund 5 (wkey .external 3) 20000000)]
  [pay 100000], .reject, [.feeOverCap 19900000 2750]⟩

theorem p01_00_ok : p01_00.passes = true := by decide +kernel
theorem p01_01_ok : p01_01.passes = true := by decide +kernel
theorem p01_02_ok : p01_02.passes = true := by decide +kernel
theorem p01_03_ok : p01_03.passes = true := by decide +kernel
theorem p01_04_ok : p01_04.passes = true := by decide +kernel
theorem p01_05_ok : p01_05.passes = true := by decide +kernel
theorem p01_06_ok : p01_06.passes = true := by decide +kernel
theorem p01_07_ok : p01_07.passes = true := by decide +kernel
theorem p01_08_ok : p01_08.passes = true := by decide +kernel
theorem p01_09_ok : p01_09.passes = true := by decide +kernel
theorem p01_10_ok : p01_10.passes = true := by decide +kernel
theorem p01_11_ok : p01_11.passes = true := by decide +kernel
theorem p01_12_ok : p01_12.passes = true := by decide +kernel
theorem p01_13_ok : p01_13.passes = true := by decide +kernel
theorem p01_14_ok : p01_14.passes = true := by decide +kernel
theorem p01_15_ok : p01_15.passes = true := by decide +kernel
theorem p01_16_ok : p01_16.passes = true := by decide +kernel
theorem p01_17_ok : p01_17.passes = true := by decide +kernel
theorem p01_18_ok : p01_18.passes = true := by decide +kernel
theorem p01_19_ok : p01_19.passes = true := by decide +kernel
theorem p01_20_ok : p01_20.passes = true := by decide +kernel
theorem p01_21_ok : p01_21.passes = true := by decide +kernel
theorem p01_22_ok : p01_22.passes = true := by decide +kernel
theorem p01_23_ok : p01_23.passes = true := by decide +kernel
theorem p01_24_ok : p01_24.passes = true := by decide +kernel
theorem p01_25_ok : p01_25.passes = true := by decide +kernel
theorem p01_26_ok : p01_26.passes = true := by decide +kernel
theorem p01_27_ok : p01_27.passes = true := by decide +kernel
theorem p01_28_ok : p01_28.passes = true := by decide +kernel
theorem p01_29_ok : p01_29.passes = true := by decide +kernel
theorem p01_30_ok : p01_30.passes = true := by decide +kernel
theorem p01_31_ok : p01_31.passes = true := by decide +kernel

/-! ## One rule at a time -/

def withSighash (n : Nat) : Psbt := psbt [{ in0 with sighash := some n }] [pay 50000, change0]

def r_sighash_all : Vector := ⟨ctx, withSighash 1, .matched, []⟩
def r_sighash_default_on_wpkh : Vector := ⟨ctx, withSighash 0, .reject, [.sighashNotAllowed ⟨txid 1, 0⟩]⟩
def r_sighash_anyonecanpay : Vector := ⟨ctx, withSighash 0x81, .reject, [.sighashNotAllowed ⟨txid 1, 0⟩]⟩

def r_input_key_proprietary : Vector := ⟨ctx,
  psbt [{ in0 with keys := in0.keys ++ [.proprietary] }] [pay 50000, change0], .hold,
  [.inputKeyNotAllowed ⟨txid 1, 0⟩ .proprietary]⟩
def r_input_partial_sig : Vector := ⟨ctx,
  psbt [{ in0 with keys := in0.keys ++ [.partialSig] }] [pay 50000, change0], .hold,
  [.inputKeyNotAllowed ⟨txid 1, 0⟩ .partialSig]⟩
def r_global_xpub : Vector := ⟨ctx, { baseline with globalKeys := [.unsignedTx, .xpub] }, .hold,
  [.globalKeyNotAllowed .xpub]⟩
def r_payee_output_key : Vector := ⟨ctx,
  psbt [in0] [{ pay 50000 with keys := [.proprietary] }, change0], .hold,
  [.outputKeyNotAllowed payeeScript .proprietary]⟩

/-- PSBT v2 with the v2 keys and `TX_MODIFIABLE` zero, then non-zero. -/
def v2 (flags : Nat) : Psbt :=
  { baseline with
    psbtVersion := 2
    globalKeys := [.version, .txVersion, .fallbackLocktime, .inputCount, .outputCount, .txModifiable flags]
    inputs := [{ in0 with keys := in0.keys ++ [.previousTxid, .outputIndex, .sequence] }]
    outputs := [{ pay 50000 with keys := [.amount, .script] },
                { change0 with keys := change0.keys ++ [.amount, .script] }] }
def r_v2_ok : Vector := ⟨ctx, v2 0, .matched, []⟩
def r_v2_modifiable : Vector := ⟨ctx, v2 1, .hold, [.globalKeyNotAllowed (.txModifiable 1)]⟩
def r_v0_unsigned_and_v2_key : Vector := ⟨ctx, { baseline with globalKeys := [.unsignedTx, .inputCount] },
  .hold, [.globalKeyNotAllowed .inputCount]⟩
def r_psbt_v1 : Vector := ⟨ctx, { baseline with psbtVersion := 1 }, .hold, [.unsupportedPsbtVersion]⟩

/-- Funding: `WITNESS_UTXO` alone on a v0 input needs the phone's chain source. -/
def wuOnly : Input := { in0 with nonWitnessUtxo := none, keys := [.witnessUtxo, .bip32Derivation] }
def r_wu_only_wpkh : Vector := ⟨ctx, psbt [wuOnly] [pay 50000, change0], .hold,
  [.fundingMissing ⟨txid 1, 0⟩]⟩
/-- An unchecked `WITNESS_UTXO` that claims the change script is spent must not
turn the change into an owner reuse: the input is unfunded, so HOLD. -/
def r_wu_claims_change_script : Vector := ⟨ctx,
  psbt [{ wuOnly with witnessUtxo := some ⟨200000, (wkey .internal 0).script⟩ }] [pay 50000, change0],
  .hold, [.fundingMissing ⟨txid 1, 0⟩]⟩
def ctxChain : Context :=
  { ctx with chain := { chainState with utxos := [(⟨txid 1, 0⟩, ⟨200000, (wkey .external 0).script⟩)] } }
def r_wu_only_wpkh_chain : Vector := ⟨ctxChain, psbt [wuOnly] [pay 50000, change0], .matched, []⟩
def r_wu_disagrees_with_chain : Vector := ⟨ctxChain,
  psbt [{ wuOnly with witnessUtxo := some ⟨250000, (wkey .external 0).script⟩ }] [pay 50000, change0],
  .reject, [.fundingConflict ⟨txid 1, 0⟩]⟩
def ctxChainLies : Context :=
  { ctx with chain := { chainState with utxos := [(⟨txid 1, 0⟩, ⟨210000, (wkey .external 0).script⟩)] } }
def r_nwu_disagrees_with_chain : Vector := ⟨ctxChainLies, baseline, .reject, [.fundingConflict ⟨txid 1, 0⟩]⟩
def r_nwu_index_missing : Vector := ⟨ctx,
  psbt [{ in0 with prevout := ⟨txid 1, 1⟩ }] [pay 50000, change0], .reject,
  [.prevIndexMissing ⟨txid 1, 1⟩]⟩
def r_no_funding_at_all : Vector := ⟨ctx,
  psbt [{ wuOnly with witnessUtxo := none, keys := [.bip32Derivation] }] [pay 50000, change0], .hold,
  [.fundingMissing ⟨txid 1, 0⟩]⟩

/-- Taproot: `WITNESS_UTXO` alone is enough when every input is Taproot, and
not when any input is SegWit v0. -/
def tctx : Context := { ctx with account := tAccount }
def tIn (i : Nat) (n : UInt8) : Input :=
  { prevout := ⟨txid n, 0⟩, sequence := 0xffffffff,
    keys := [.witnessUtxo, .tapBip32Derivation, .tapInternalKey],
    nonWitnessUtxo := none, witnessUtxo := some ⟨200000, (tkey .external i).script⟩,
    sighash := none, derivations := [claim (tkey .external i) true],
    tapInternalKey := some (tkey .external i).origin.key }
def tChange (value : Nat) : Output :=
  { txout := ⟨value, (tkey .internal 0).script⟩, keys := [.tapBip32Derivation, .tapInternalKey],
    derivations := [claim (tkey .internal 0) true], tapInternalKey := some (tkey .internal 0).origin.key }
def r_taproot_wu_only : Vector := ⟨tctx, psbt [tIn 0 1] [pay 50000, tChange 149000], .matched, []⟩
def r_taproot_sighash_default : Vector := ⟨tctx,
  psbt [{ tIn 0 1 with sighash := some 0 }] [pay 50000, tChange 149000], .matched, []⟩
def r_taproot_leaf_hash : Vector := ⟨tctx,
  psbt [{ tIn 0 1 with derivations := [{ claim (tkey .external 0) true with leafHashes := [txid 9] }] }]
    [pay 50000, tChange 149000], .reject, [.inputDerivationMismatch ⟨txid 1, 0⟩]⟩
def r_taproot_internal_key : Vector := ⟨tctx,
  psbt [{ tIn 0 1 with tapInternalKey := some (txid 9) }] [pay 50000, tChange 149000], .reject,
  [.inputDerivationMismatch ⟨txid 1, 0⟩]⟩
/-- `TAP_INTERNAL_KEY` must be the 32-byte x-only key: the same key with a
compressed-key prefix (33 bytes) does not match. -/
def r_taproot_internal_key_compressed : Vector := ⟨tctx,
  psbt [{ tIn 0 1 with tapInternalKey := some ([0x02] ++ (tkey .external 0).origin.key) }]
    [pay 50000, tChange 149000], .reject, [.inputDerivationMismatch ⟨txid 1, 0⟩]⟩
/-- A foreign SegWit v0 input next to a `WITNESS_UTXO`-only Taproot input. -/
def foreignV0 : Input :=
  { in0 with
    prevout := ⟨txid 7, 0⟩
    nonWitnessUtxo := some (fund 7 (wkey .external 0) 1000)
    witnessUtxo := some ⟨1000, (wkey .external 0).script⟩ }
def r_taproot_mixed : Vector := ⟨tctx, psbt [tIn 0 1, foreignV0] [pay 50000, tChange 150000],
  .hold, [.fundingMissing ⟨txid 1, 0⟩]⟩

/-- Payees and owner outputs. -/
def r_cooling_off : Vector := ⟨{ ctx with payees := [{ payee with enrolledAt := now - 3600 }] },
  baseline, .wait, [.payeeCoolingOff "payee"]⟩
/-- Cooling-off is at least 24 hours with no waiver (§4.2): an entry that says 0
still waits. -/
def r_cooling_off_minimum : Vector :=
  ⟨{ ctx with payees := [{ payee with enrolledAt := now - 3600, coolingOff := 0 }] }, baseline, .wait,
   [.payeeCoolingOff "payee"]⟩
def r_payee_cap_tight : Vector := ⟨{ ctx with payees := [{ payee with cap := some 55000 }] },
  p01_04.psbt, .wait, [.payeeCapExceeded "payee"]⟩
def r_self_transfer : Vector := ⟨ctx, psbt [in0] [own 199000 (wkey .external 10)], .matched, []⟩
def r_change_last_in_window : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 (wkey .internal 19)],
  .matched, []⟩
def r_change_past_window : Vector := ⟨ctx, psbt [in0] [pay 50000, own 149000 (wkey .internal 20)],
  .reject, [.unknownOutput (wpkh (tag .internal) 20)]⟩
def r_self_last_in_window : Vector := ⟨ctx, psbt [in0] [own 199000 (wkey .external 23)], .matched, []⟩
def r_self_past_window : Vector := ⟨ctx, psbt [in0] [own 199000 (wkey .external 24)], .reject,
  [.unknownOutput (wpkh (tag .external) 24)]⟩
def r_change_used : Vector :=
  ⟨{ ctx with chain := { chainState with used := chainState.used ++ [(wkey .internal 0).script] } },
   baseline, .reject, [.unknownOutput (wkey .internal 0).script]⟩
/-- Self output to the script the transaction spends, even when chain history
has not caught up. -/
def r_self_to_spent_script : Vector := ⟨{ ctx with chain := { chainState with used := [] } },
  psbt [in0] [own 199000 (wkey .external 0)], .reject, [.unknownOutput (wkey .external 0).script]⟩
def r_payee_claims_owner : Vector := ⟨ctx,
  psbt [in0] [{ pay 50000 with keys := [.bip32Derivation], derivations := [claim (wkey .internal 5)] }, change0],
  .reject, [.outputClaimsOwner payeeScript]⟩
def r_change_wrong_path : Vector := ⟨ctx,
  psbt [in0] [pay 50000, { change0 with derivations := [claim (wkey .internal 1)] }], .reject,
  [.outputDerivationMismatch (wkey .internal 0).script]⟩
def r_input_wrong_path : Vector := ⟨ctx,
  psbt [{ in0 with derivations := [claim (wkey .external 1)] }] [pay 50000, change0], .reject,
  [.inputDerivationMismatch ⟨txid 1, 0⟩]⟩

/-- Structure and amounts. -/
def r_duplicate_input : Vector := ⟨ctx, psbt [in0, in0] [pay 50000, change0], .reject,
  [.duplicateInput ⟨txid 1, 0⟩]⟩
def r_outputs_exceed_inputs : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 151000], .reject,
  [.outputsExceedInputs]⟩
def r_over_max_money : Vector := ⟨ctx, psbt [inp (wkey .external 0) (fund 1 (wkey .external 0) (maxMoney + 1))]
  [pay 50000, change0], .reject, [.amountOutOfRange]⟩
def r_no_outputs : Vector := ⟨ctx, psbt [in0] [], .reject, [.noOutputs]⟩
def r_fee_at_cap : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 146475], .matched, []⟩
def r_fee_over_cap : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 146474], .reject, [.feeOverCap 3526 3525]⟩
def r_fee_absolute_cap : Vector := ⟨{ ctx with rules := { rules with feeCap := 999 } }, baseline, .reject,
  [.feeOverCap 1000 999]⟩

/-- Rolling caps: 260,000 approved two hours ago plus this 51,000 debit. -/
def approval (t : Nat) (debit : Nat) (voided : Bool := false) (id : Bytes := txid 0xBB)
    (paid : List Paid := []) : Approval :=
  { txid := id, time := t, debit := debit, voided := voided, paid := paid }
def r_day_cap : Vector := ⟨{ ctx with history := [approval (now - 7200) 260000] }, baseline, .wait,
  [.dayCapExceeded 311000]⟩
def r_day_cap_same_tx : Vector :=
  ⟨{ ctx with history := [approval (now - 7200) 260000 (id := txid 0xAA)] }, baseline, .matched, []⟩
def r_day_cap_voided : Vector :=
  ⟨{ ctx with history := [approval (now - 7200) 260000 (voided := true)] }, baseline, .matched, []⟩
def r_day_cap_expired : Vector :=
  ⟨{ ctx with history := [approval (now - day) 260000] }, baseline, .matched, []⟩
def r_month_cap : Vector :=
  ⟨{ ctx with history := [approval (now - 10 * day) 950000] }, baseline, .wait, [.monthCapExceeded 1001000]⟩

/-- Locktimes around tip 200 (allowed: 100 to 200), and chain-data age. -/
def lt (n : Nat) : Psbt := psbt [in0 0xfffffffe] [pay 50000, change0] (locktime := n)
def r_locktime_tip_minus_100 : Vector := ⟨ctx, lt 100, .matched, []⟩
def r_locktime_tip_minus_101 : Vector := ⟨ctx, lt 99, .hold, [.locktimeNotAllowed]⟩
def r_locktime_tip : Vector := ⟨ctx, lt 200, .matched, []⟩
def r_locktime_tip_plus_1 : Vector := ⟨ctx, lt 201, .hold, [.locktimeNotAllowed]⟩
def r_locktime_stale_tip : Vector :=
  ⟨{ ctx with chain := { chainState with syncedAt := now - 7200 } }, lt 200, .hold, [.staleTip]⟩
def r_locktime_zero_stale_tip_ok : Vector :=
  ⟨{ ctx with chain := { chainState with syncedAt := now - 7200 } }, baseline, .matched, []⟩
def r_stale_chain : Vector :=
  ⟨{ ctx with chain := { chainState with syncedAt := now - day - 1 } }, baseline, .hold, [.staleChainData]⟩
def r_window_too_large : Vector :=
  ⟨{ ctx with account := { wAccount with window := fun _ => 1001 } }, baseline, .hold, [.windowTooLarge]⟩

/-- Sequences: zero is no relative lock (value 0) but signals RBF; a
time-based lock (type flag bit 22) is a relative lock. -/
def r_sequence_zero : Vector := ⟨ctx, psbt [in0 0] [pay 50000, change0], .matched, []⟩
def r_sequence_time_lock : Vector := ⟨ctx, psbt [in0 0x00400001] [pay 50000, change0], .reject,
  [.relativeTimelock ⟨txid 1, 0⟩]⟩
def r_rbf_disallowed : Vector := ⟨{ ctx with rules := { rules with allowRbf := false } },
  p01_21.psbt, .hold, [.rbfNotAllowed]⟩

/-- Precedence: missing funding (HOLD) and an unknown output (REJECT) together
give REJECT. -/
def r_reject_beats_hold : Vector := ⟨ctx, psbt [wuOnly] [pay 50000 attacker, change0], .reject,
  [.fundingMissing ⟨txid 1, 0⟩, .unknownOutput attacker]⟩

/-- Structure and configuration edges. -/
def r_no_inputs : Vector := ⟨ctx, psbt [] [pay 50000, change0], .reject, [.noInputs]⟩
def r_unsupported_account : Vector :=
  ⟨{ ctx with account := { wAccount with kind := .p2wsh } }, baseline, .hold, [.unsupportedAccount]⟩

/-- The payee cap counts every output to that payee: 60,000 + 60,000 is over
100,000, while 50,000 + 50,000 is exactly at it. -/
def r_payee_cap_split_outputs : Vector :=
  ⟨ctx, psbt [in0] [pay 60000, pay 60000, change0 79000], .wait, [.payeeCapExceeded "payee"]⟩
def r_payee_cap_split_at_cap : Vector :=
  ⟨ctx, psbt [in0] [pay 50000, pay 50000, change0 99000], .matched, []⟩

/-- §5.2 intended amount: case 04's 58,000 against an entered 50,000 is REJECT;
the honest 50,000 MATCHes; an intended amount for a payee not in the book is
REJECT. -/
def ctxIntended (n : String) (a : Nat) (s : Option Bytes := none) : Context :=
  { ctx with intended := some { payee := n, amount := a, script := s } }
def r_intended_amount : Vector := ⟨ctxIntended "payee" 50000, p01_04.psbt, .reject,
  [.intendedAmountMismatch "payee"]⟩
def r_intended_amount_match : Vector := ⟨ctxIntended "payee" 50000, baseline, .matched, []⟩
def r_intended_unknown_payee : Vector := ⟨ctxIntended "stranger" 50000, baseline, .reject,
  [.intendedAmountMismatch "stranger"]⟩

/-- §5.1#1 dust: 294 sats is the P2WPKH threshold, 330 the P2TR one. -/
def r_dust_below : Vector := ⟨ctx, psbt [in0] [pay 293, change0 198707], .reject,
  [.dustOutput payeeScript]⟩
def r_dust_at : Vector := ⟨ctx, psbt [in0] [pay 294, change0 198706], .matched, []⟩
def r_dust_taproot_change : Vector := ⟨tctx, psbt [tIn 0 1] [pay 50000, tChange 329], .reject,
  [.dustOutput (tkey .internal 0).script]⟩

/-- §5.2 per-payee rolling caps: 80,000 paid two hours ago plus this 50,000. -/
def ctxPayeeWindow (dayCap monthCap : Option Nat) (age : Nat) : Context :=
  { ctx with
    payees := [{ payee with dayCap := dayCap, monthCap := monthCap }]
    history := [approval (now - age) 81000 (paid := [⟨"payee", payeeScript, 80000⟩])] }
def r_payee_day_cap : Vector := ⟨ctxPayeeWindow (some 120000) none 7200, baseline, .wait,
  [.payeeDayCapExceeded "payee"]⟩
/-- Two `paid` entries for one payee in one approval both count: 40,000 +
40,000 + 50,000 = 130,000 > 120,000. -/
def r_payee_paid_repeated : Vector := ⟨{ ctx with
    payees := [{ payee with dayCap := some 120000 }]
    history := [approval (now - 7200) 81000 (paid := [⟨"payee", payeeScript, 40000⟩, ⟨"payee", payeeScript, 40000⟩])] },
  baseline, .wait, [.payeeDayCapExceeded "payee"]⟩
/-- 80,000 went to this address while the payee had another name: the limits
follow the address (promise 3). -/
def ctxPayeeRenamed (dayCap monthCap : Option Nat) (age : Nat) (s : Bytes := payeeScript) :
    Context :=
  { ctx with
    payees := [{ payee with name := "renamed", dayCap := dayCap, monthCap := monthCap }]
    history := [approval (now - age) 81000 (paid := [⟨"payee", s, 80000⟩])] }
def r_payee_renamed_day_cap : Vector := ⟨ctxPayeeRenamed (some 129999) none 7200, baseline,
  .wait, [.payeeDayCapExceeded "renamed"]⟩
def r_payee_renamed_day_cap_at : Vector :=
  ⟨ctxPayeeRenamed (some 130000) none 7200, baseline, .matched, []⟩
def r_payee_renamed_month_cap : Vector := ⟨ctxPayeeRenamed none (some 129999) (2 * day),
  baseline, .wait, [.payeeMonthCapExceeded "renamed"]⟩
/-- Another address under another name does not count. -/
def r_payee_other_address_other_name : Vector :=
  ⟨ctxPayeeRenamed (some 50000) (some 50000) 7200 bobScript, baseline, .matched, []⟩
/-- The same name with a new address still counts what the old address got. -/
def r_payee_same_name_new_address : Vector := ⟨{ ctx with
    payees := [{ payee with dayCap := some 129999 }]
    history := [approval (now - 7200) 81000 (paid := [⟨"payee", bobScript, 80000⟩])] },
  baseline, .wait, [.payeeDayCapExceeded "payee"]⟩
/-- An earlier payment to the payee's other address counts for the whole payee. -/
def r_payee_renamed_second_address : Vector := ⟨{ ctx with
    payees := [{ payee with name := "renamed", scripts := [payeeScript, bobScript],
                            dayCap := some 129999 }]
    history := [approval (now - 7200) 81000 (paid := [⟨"payee", bobScript, 80000⟩])] },
  baseline, .wait, [.payeeDayCapExceeded "renamed"]⟩
def r_payee_day_cap_at : Vector := ⟨ctxPayeeWindow (some 130000) none 7200, baseline, .matched, []⟩
def r_payee_month_cap : Vector := ⟨ctxPayeeWindow (some 120000) (some 120000) (2 * day), baseline,
  .wait, [.payeeMonthCapExceeded "payee"]⟩

/-- §5.3 reservations: change may return to an address another approval reserved
that is unused on chain, not to one used on chain; a self output may not. One
reserved by this same unsigned txid counts as unused for both. -/
def ctxReserved (id : Bytes) : Context :=
  { ctx with chain := { chainState with reserved := [((wkey .internal 0).script, id)] } }
def r_change_reserved_elsewhere : Vector := ⟨ctxReserved (txid 0xBB), baseline, .matched, []⟩
def r_change_reserved_and_used : Vector := ⟨{ ctxReserved (txid 0xBB) with
    chain := { (ctxReserved (txid 0xBB)).chain with
      used := (wkey .internal 0).script :: chainState.used } },
  baseline, .reject, [.unknownOutput (wkey .internal 0).script]⟩
/-- The address is still reserved by another approval, and this transaction
spends a coin on it. -/
def r_change_reserved_and_spent : Vector := ⟨ctxReserved (txid 0xBB),
  psbt [inp (wkey .internal 0) (fund 1 (wkey .internal 0) 200000)] [pay 50000, change0],
  .reject, [.unknownOutput (wkey .internal 0).script]⟩
def ctxSelfReserved (id : Bytes) : Context :=
  { ctx with chain := { chainState with reserved := [((wkey .external 10).script, id)] } }
def r_self_reserved_elsewhere : Vector := ⟨ctxSelfReserved (txid 0xBB), r_self_transfer.psbt,
  .reject, [.unknownOutput (wkey .external 10).script]⟩
def r_self_reserved_same_tx : Vector := ⟨ctxSelfReserved (txid 0xAA), r_self_transfer.psbt,
  .matched, []⟩
def r_change_reserved_same_tx : Vector := ⟨ctxReserved (txid 0xAA), baseline, .matched, []⟩

/-- §5.2 relative locks: a block-based lock up to the input's 10 verified
confirmations is allowed; 11 is unmatured; unknown confirmations HOLD. -/
def r_relative_lock_matured : Vector := ⟨ctx, psbt [in0 10] [pay 50000, change0], .matched, []⟩
def r_relative_lock_unmatured : Vector := ⟨ctx, psbt [in0 11] [pay 50000, change0], .reject,
  [.relativeTimelock ⟨txid 1, 0⟩]⟩
/-- §5.5: a relative lock is checked against a tip synced within the hour. With
chain data two hours old the matured lock is HOLD; the same transaction with no
lock passes on the same data (24-hour rule). -/
def ctxSynced2h : Context := { ctx with chain := { chainState with syncedAt := now - 7200 } }
def r_relative_lock_stale_tip : Vector := ⟨ctxSynced2h, psbt [in0 10] [pay 50000, change0], .hold,
  [.staleTip]⟩
def r_no_lock_stale_tip : Vector := ⟨ctxSynced2h, baseline, .matched, []⟩
/-- An unmatured lock on a tip two hours old may have matured since: HOLD for
fresher data, not REJECT (§5.2). -/
def r_relative_lock_unmatured_stale_tip : Vector :=
  ⟨ctxSynced2h, psbt [in0 15] [pay 50000, change0], .hold, [.staleTip]⟩
def r_relative_lock_unknown_age : Vector :=
  ⟨{ ctx with chain := { chainState with confirmations := [] } }, psbt [in0 10] [pay 50000, change0],
   .hold, [.relativeLockAge ⟨txid 1, 0⟩]⟩

/-- §5.6 precedence: output-only REJECT checks still run when an input's
funding is missing, so they are not downgraded to HOLD. -/
def r_missing_funding_over_max_money : Vector := ⟨ctx, psbt [wuOnly] [pay (maxMoney + 1)], .reject,
  [.amountOutOfRange, .fundingMissing ⟨txid 1, 0⟩]⟩
/-- An input with no funding evidence at all, beside established ones. -/
def unfunded : Input :=
  { inp (wkey .external 3) (fund 9 (wkey .external 3) 1000) with
    nonWitnessUtxo := none, witnessUtxo := none, keys := [.bip32Derivation] }
/-- The established 200,000 already puts the fee at ≥ 150,000 and the debit at
≥ 200,000 > 150,000, whatever the missing input holds. The fee limit needs no
funding: 2 P2WPKH inputs and 1 output weigh 4 × 123 + 2 + 2 × 107 = 708 WU,
177 vB, so 25 × 177 = 4,425. -/
def r_partial_funding_fee_and_debit : Vector := ⟨ctx, psbt [in0, unfunded] [pay 50000], .reject,
  [.feeOverCap 150000 4425, .paymentCapExceeded 200000, .fundingMissing ⟨txid 9, 0⟩]⟩
/-- A fee over the rate cap but under the absolute cap is still a definite
REJECT when funding is missing: 2 inputs and 2 outputs weigh 4 × 154 + 2 +
2 × 107 = 832 WU, 208 vB, so the limit is 5,200 and the fee is at least 10,000. -/
def r_partial_funding_fee_rate : Vector := ⟨ctx, psbt [in0, unfunded] [pay 50000, change0 140000],
  .reject, [.feeOverCap 10000 5200, .fundingMissing ⟨txid 9, 0⟩]⟩
/-- Two established inputs of 1.5e15 already exceed MAX_MONEY together. -/
def r_partial_funding_over_max_money : Vector := ⟨ctx,
  psbt [inp (wkey .external 1) (fund 3 (wkey .external 1) 1500000000000000),
        inp (wkey .external 2) (fund 4 (wkey .external 2) 1500000000000000), unfunded]
       [pay 50000, change0], .reject,
  [.amountOutOfRange, .fundingMissing ⟨txid 9, 0⟩]⟩
/-- Within every limit on the established inputs: still only HOLD. -/
def r_partial_funding_within : Vector := ⟨ctx, psbt [in0, unfunded] [pay 50000, change0], .hold,
  [.fundingMissing ⟨txid 9, 0⟩]⟩
/-- A cap finding is WAIT, so missing funding (HOLD) outranks it (§5.6). -/
def r_missing_funding_payee_cap : Vector := ⟨ctx, psbt [wuOnly] [pay 199000], .hold,
  [.payeeCapExceeded "payee", .fundingMissing ⟨txid 1, 0⟩]⟩
def r_missing_funding_payee_day_cap : Vector :=
  ⟨ctxPayeeWindow (some 120000) none 7200, psbt [wuOnly] [pay 50000, change0], .hold,
   [.payeeDayCapExceeded "payee", .fundingMissing ⟨txid 1, 0⟩]⟩

/-! ### Exact edges (lesson L-261216-9he4)

Each pair sits on a limit and one past it, worked by hand from `rules`. -/

/-- Debit exactly the 150,000 payment cap (fee 1,000 + 149,000 paid), with the
payee cap raised out of the way; one sat more is WAIT. -/
def ctxPayeeCap200k : Context := { ctx with payees := [{ payee with cap := some 200000 }] }
def r_payment_cap_at : Vector := ⟨ctxPayeeCap200k, psbt [in0] [pay 149000, change0 50000], .matched, []⟩
def r_payment_cap_over : Vector := ⟨ctxPayeeCap200k, psbt [in0] [pay 149000, change0 49999], .wait,
  [.paymentCapExceeded 150001]⟩
/-- 249,000 two hours ago plus this 51,000 debit is exactly the 300,000 day cap. -/
def r_day_cap_at : Vector := ⟨{ ctx with history := [approval (now - 7200) 249000] }, baseline, .matched, []⟩
def r_day_cap_over : Vector := ⟨{ ctx with history := [approval (now - 7200) 249001] }, baseline, .wait,
  [.dayCapExceeded 300001]⟩
/-- 949,000 two days ago plus 51,000 is exactly the 1,000,000 month cap. -/
def r_month_cap_at : Vector :=
  ⟨{ ctx with history := [approval (now - 2 * day) 949000] }, baseline, .matched, []⟩
def r_month_cap_over : Vector :=
  ⟨{ ctx with history := [approval (now - 2 * day) 949001] }, baseline, .wait, [.monthCapExceeded 1000001]⟩
/-- The 30-day window: an approval exactly 30 days old has expired, one a second
younger still counts. -/
def r_month_window_expired : Vector :=
  ⟨{ ctx with history := [approval (now - 30 * day) 949001] }, baseline, .matched, []⟩
def r_month_window_last_second : Vector :=
  ⟨{ ctx with history := [approval (now - 30 * day + 1) 949001] }, baseline, .wait,
   [.monthCapExceeded 1000001]⟩
/-- Outputs equal to inputs: a zero fee is allowed. -/
def r_fee_zero : Vector := ⟨ctx, psbt [in0] [pay 50000, change0 150000], .matched, []⟩
/-- An input of exactly MAX_MONEY is in range. -/
def r_max_money_at : Vector :=
  ⟨ctx, psbt [inp (wkey .external 1) (fund 5 (wkey .external 1) maxMoney)]
             [pay 50000, change0 (maxMoney - 51000)], .matched, []⟩
/-- Chain data exactly an hour old is fresh for a relative lock, a second older
is not; exactly a day old is fresh for the other checks. -/
def r_relative_lock_synced_1h : Vector :=
  ⟨{ ctx with chain := { chainState with syncedAt := now - 3600 } }, psbt [in0 10] [pay 50000, change0],
   .matched, []⟩
def r_relative_lock_synced_1h_1s : Vector :=
  ⟨{ ctx with chain := { chainState with syncedAt := now - 3601 } }, psbt [in0 10] [pay 50000, change0],
   .hold, [.staleTip]⟩
def r_synced_1d : Vector :=
  ⟨{ ctx with chain := { chainState with syncedAt := now - day } }, baseline, .matched, []⟩
/-- BIP 68 with the type flag (bit 22) set but a lock value of zero is not a
lock, even with no confirmations known; it only signals RBF. -/
def r_sequence_time_flag_zero : Vector :=
  ⟨{ ctx with chain := { chainState with confirmations := [] } },
   psbt [in0 0x00400000] [pay 50000, change0], .matched, []⟩

/-! ### Timed hold (§5.6)

The baseline (txid 0xAA) on a day already holding 260,000 is over the 300,000
day cap (311,000), so it gets WAIT. The owner confirmed it 25 hours ago, with
tip 200 at that time. -/
def heldCtx (h : HoldRecord) (mtp : Nat := now) (tip : Nat := 200) : Context :=
  { ctx with
    history := [approval (now - 7200) 260000]
    chain := { chainState with mtp := mtp, tip := tip }
    hold := some h }
def heldDay (confirmed : Nat := now - 25 * 3600) (id : Bytes := txid 0xAA)
    (caps : List (CapKind × Nat) := [(.day, 300000)]) : HoldRecord :=
  { txid := id, confirmedAt := confirmed, tipAtConfirm := 200, caps := caps }
/-- 25 hours after Confirm on both clocks: the day cap counts as met. -/
def r_hold_released : Vector := ⟨heldCtx heldDay, baseline, .matched, []⟩
/-- 23 hours after Confirm: still waiting. -/
def r_hold_early : Vector := ⟨heldCtx (heldDay (now - 23 * 3600)), baseline, .wait,
  [.dayCapExceeded 311000]⟩
/-- The phone clock has passed the release time but the tip's median time past
has not. -/
def r_hold_mtp_behind : Vector := ⟨heldCtx heldDay (mtp := now - 2 * 3600), baseline, .wait,
  [.dayCapExceeded 311000]⟩
/-- A hold record for a different unsigned transaction covers nothing. -/
def r_hold_other_txid : Vector := ⟨heldCtx (heldDay (id := txid 0xAB)), baseline, .wait,
  [.dayCapExceeded 311000]⟩
/-- The record covers the day cap only. A payee cap tightened to 40,000 during
the hold is a new reason, so the payment waits again. -/
def r_hold_new_cap : Vector :=
  ⟨{ heldCtx heldDay with payees := [{ payee with cap := some 40000 }] }, baseline, .wait,
   [.payeeCapExceeded "payee"]⟩
/-- The day cap was 300,000 at Confirm and is lowered to 250,000 during the
hold. The record's limit is higher than the limit now, so
the payment waits again (§4.3: tightening applies to waiting payments). -/
def r_hold_cap_tightened : Vector :=
  ⟨{ heldCtx heldDay with rules := { rules with dayCap := 250000 } }, baseline, .wait,
   [.dayCapExceeded 311000]⟩
/-- Loosened to 400,000 during the hold (in force after its own cooling-off):
the 311,000 total is now within the cap, so nothing waits. -/
def r_hold_cap_loosened : Vector :=
  ⟨{ heldCtx heldDay with rules := { rules with dayCap := 400000 } }, baseline, .matched, []⟩
/-- Two payee entries share a name: the first has no cap and the second a cap of
40,000. The record lists `(.payee "payee", 100000)`, but the first entry's
missing cap does not count as covering the second's: WAIT. -/
def r_hold_duplicate_payee_name : Vector :=
  ⟨{ heldCtx (heldDay (caps := [(.day, 300000), (.payee "payee", 100000)])) with
      payees := [{ payee with cap := none, scripts := [attacker] },
                 { payee with cap := some 40000 }] },
   baseline, .wait, [.payeeCapExceeded "payee"]⟩
/-- Two payee entries share a name with caps 100,000 and 40,000, and the record
lists `(.payee "payee", 60000)`. The looser first entry does not stand in for
the tighter second one (the lowest limit, 40,000, is below 60,000): WAIT. -/
def r_hold_duplicate_payee_loose_first : Vector :=
  ⟨{ heldCtx (heldDay (caps := [(.day, 300000), (.payee "payee", 60000)])) with
      payees := [{ payee with cap := some 100000, scripts := [attacker] },
                 { payee with cap := some 40000 }] },
   baseline, .wait, [.payeeCapExceeded "payee"]⟩
/-- Chain data two hours old: releasing a hold needs a tip synced within the
hour, so HOLD (§5.5, §5.6), not a fresh WAIT. -/
def r_hold_stale_tip : Vector :=
  ⟨{ heldCtx heldDay with chain := { chainState with mtp := now, syncedAt := now - 7200 } },
   baseline, .hold, [.staleTip]⟩
/-- A cooling-off hold (no caps) on chain data 23 hours old: HOLD too. -/
def r_hold_cooling_off_stale_tip : Vector :=
  ⟨{ ctx with
      payees := [{ payee with enrolledAt := now - 24 * 3600 - 1800 }]
      chain := { chainState with mtp := now, syncedAt := now - 23 * 3600 }
      hold := some { txid := txid 0xAA, confirmedAt := now - 3600, tipAtConfirm := 200, caps := [] } },
   baseline, .hold, [.staleTip]⟩
/-- Confirmed over the day cap 2 hours ago. The approval that pushed it over
has since left the 24-hour window, so no cap is exceeded now, but the hold
still runs to Confirm + 24 h (§5.6: no early end). -/
def r_hold_window_expired_early : Vector :=
  ⟨{ heldCtx (heldDay (now - 7200)) (mtp := now - 600) with
      history := [approval (now - 90000) 260000] },
   baseline, .wait, [.holdNotReleased]⟩
/-- The phone clock moved a day ahead right after Confirm, with no real time
passed (median time past and sync still at Confirm): the release needs a fresh
tip, and the hold is not over on the median time past. -/
def r_hold_clock_jump : Vector :=
  ⟨{ heldCtx (heldDay now) with
      now := now + day, chain := { chainState with mtp := now, syncedAt := now } },
   baseline, .hold, [.staleTip, .holdNotReleased]⟩
/-- The same clock jump without a hold record: rolling windows read the earlier
clock, so the approval two hours before still counts (WAIT), and a payee
enrolled an hour before is still cooling off. -/
def ctxClockJump : Context :=
  { ctx with now := now + day, chain := { chainState with mtp := now, syncedAt := now } }
def r_clock_jump_window : Vector :=
  ⟨{ ctxClockJump with history := [approval (now - 7200) 260000] }, baseline, .wait,
   [.dayCapExceeded 311000]⟩
def r_clock_jump_cooling_off : Vector :=
  ⟨{ ctxClockJump with payees := [{ payee with enrolledAt := now - 3600 }] }, baseline, .wait,
   [.payeeCoolingOff "payee"]⟩
/-- Released, but an unknown output still REJECTs: the hold covers caps only. -/
def r_hold_unknown_output : Vector :=
  ⟨heldCtx heldDay, psbt [in0] [pay 50000, change0 139000, pay 10000 attacker], .reject,
   [.unknownOutput attacker]⟩
/-- Locktime 200 with the tip now at 344 (a day of blocks) is below tip − 100,
but at release the lower bound uses the tip at Confirm (200), so it is allowed.
Without a hold record it is HOLD. -/
def r_hold_locktime_floor : Vector :=
  ⟨heldCtx heldDay (tip := 344), psbt [in0 0xfffffffe] [pay 50000, change0] (locktime := 200),
   .matched, []⟩
def r_locktime_floor_no_hold : Vector :=
  ⟨{ ctx with chain := { chainState with tip := 344 } },
   psbt [in0 0xfffffffe] [pay 50000, change0] (locktime := 200), .hold, [.locktimeNotAllowed]⟩
/-- Cooling-off with a hold record: the payee was enrolled 24.5 hours ago, so the
phone clock is past the end, but the tip's median time past is an hour behind,
so the payment still waits. -/
def r_hold_cooling_off_mtp : Vector :=
  ⟨{ ctx with
      payees := [{ payee with enrolledAt := now - 24 * 3600 - 1800 }]
      chain := { chainState with mtp := now - 3600 }
      hold := some { txid := txid 0xAA, confirmedAt := now - 3600, tipAtConfirm := 200, caps := [] } },
   baseline, .wait, [.payeeCoolingOff "payee"]⟩
/-- The cooling-off case with the record for another txid (a host that changed
the transaction): the median time past still governs, so WAIT. -/
def r_hold_cooling_off_other_txid : Vector :=
  ⟨r_hold_cooling_off_mtp.ctx, { baseline with txid := txid 0xAB }, .wait,
   [.payeeCoolingOff "payee"]⟩
/-- The same with the median time past also past the end: released. -/
def r_hold_cooling_off_released : Vector :=
  ⟨{ ctx with
      payees := [{ payee with enrolledAt := now - 24 * 3600 - 1800 }]
      chain := { chainState with mtp := now }
      hold := some { txid := txid 0xAA, confirmedAt := now - 3600, tipAtConfirm := 200, caps := [] } },
   baseline, .matched, []⟩

/-- An intended amount for one payee does not allow a second enrolled payee to
be paid alongside it. Without an intended amount the same transaction is within
every cap. -/
def bob : Payee :=
  { name := "bob", scripts := [bobScript], enrolledAt := now - 30 * day, coolingOff := day,
    cap := some 100000, dayCap := none, monthCap := none }
def twoPayees : Psbt := psbt [in0] [pay 50000, pay 90000 bobScript, change0 59000]
def r_intended_second_payee : Vector :=
  ⟨{ ctx with payees := [payee, bob], intended := some { payee := "payee", amount := 50000 } },
   twoPayees, .reject, [.intendedOutputCount "payee", .unintendedPayee bobScript]⟩
def r_two_payees_no_intent : Vector := ⟨{ ctx with payees := [payee, bob] }, twoPayees, .matched, []⟩

/-- Two entries share the name "payee", each with a 100,000 cap. 60,000 to each
script is 120,000 to the name, over its cap: WAIT, as for one entry
(`r_payee_cap_split_outputs`). -/
def ctxDupName : Context :=
  { ctx with payees := [payee, { payee with scripts := [bobScript] }] }
def r_dup_name_split_cap : Vector :=
  ⟨ctxDupName, psbt [in0] [pay 60000, pay 60000 bobScript, change0 79000], .wait,
   [.payeeCapExceeded "payee"]⟩
/-- An intended 50,000 to "payee" while 30,000 more goes to the second entry of
the same name: 80,000 to the name and two payee outputs, so REJECT. -/
def r_dup_name_intended : Vector :=
  ⟨{ ctxDupName with intended := some { payee := "payee", amount := 50000 } },
   psbt [in0] [pay 50000, pay 30000 bobScript, change0 119000], .reject,
   [.intendedAmountMismatch "payee", .intendedOutputCount "payee"]⟩
/-- The same two outputs with an intended 80,000: the total is right, but §5.2
asks for exactly one payee output. -/
def r_dup_name_intended_split : Vector :=
  ⟨{ ctxDupName with intended := some { payee := "payee", amount := 80000 } },
   psbt [in0] [pay 50000, pay 30000 bobScript, change0 119000], .reject,
   [.intendedOutputCount "payee"]⟩
/-- An intended 0 with no payee output at all is not a payment of 0: REJECT. -/
def r_intended_no_payee_output : Vector :=
  ⟨ctxIntended "payee" 0, psbt [in0] [change0 199000], .reject, [.intendedOutputCount "payee"]⟩
/-- A BIP 21 request for one of a payee's two enrolled addresses: paying the
other address is REJECT even at the right amount; paying the requested one
MATCHes. -/
def ctxBip21 : Context :=
  { ctxIntended "payee" 50000 (some bobScript) with
      payees := [{ payee with scripts := [payeeScript, bobScript] }] }
def r_bip21_wrong_address : Vector := ⟨ctxBip21, baseline, .reject, [.intendedScriptMismatch "payee"]⟩
def r_bip21_match : Vector := ⟨ctxBip21, psbt [in0] [pay 50000 bobScript, change0], .matched, []⟩

/-- Per-payee caps bound only what is paid to that payee: "payee" is already
over its 30-day cap, which does not stop a payment to "bob" alone, but does
stop one more payment to "payee". -/
def ctxPayeeOverMonth : Context :=
  { ctx with
      payees := [{ payee with monthCap := some 100000 }, bob]
      history := [approval (now - 2 * day) 151000 (paid := [⟨"payee", payeeScript, 150000⟩])] }
def r_payee_cap_uninvolved : Vector :=
  ⟨ctxPayeeOverMonth, psbt [in0] [pay 50000 bobScript, change0], .matched, []⟩
def r_payee_cap_involved : Vector :=
  ⟨ctxPayeeOverMonth, baseline, .wait, [.payeeMonthCapExceeded "payee"]⟩

/-- §5.2 and §7: an owner-only transfer is exempt from the debit caps, so the
emergency spend works with the day cap all but used; a payment in the same
state waits. The fee cap still applies to an owner-only transfer. -/
def ctxNearDayCap : Context := { ctx with history := [approval (now - 7200) 299500] }
def r_self_transfer_near_cap : Vector := ⟨ctxNearDayCap, r_self_transfer.psbt, .matched, []⟩
def r_payment_near_cap : Vector := ⟨ctxNearDayCap, baseline, .wait, [.dayCapExceeded 350500]⟩
def r_self_transfer_fee_cap : Vector :=
  ⟨ctxNearDayCap, psbt [in0] [own 190000 (wkey .external 10)], .reject, [.feeOverCap 10000 2750]⟩

/-- Boundaries: a hold confirmed exactly a day ago with both clocks at the
release time is released, and one second short on the median time past still
waits; a payee whose cooling-off ends exactly now can be paid, one second
earlier it cannot. -/
def r_hold_release_exact : Vector := ⟨heldCtx (heldDay (now - day)), baseline, .matched, []⟩
def r_hold_release_mtp_short : Vector :=
  ⟨heldCtx (heldDay (now - day)) (mtp := now - 1), baseline, .wait, [.dayCapExceeded 311000]⟩
def r_cooling_off_exact : Vector :=
  ⟨{ ctx with payees := [{ payee with enrolledAt := now - day }] }, baseline, .matched, []⟩
def r_cooling_off_one_short : Vector :=
  ⟨{ ctx with payees := [{ payee with enrolledAt := now - day + 1 }] }, baseline, .wait,
   [.payeeCoolingOff "payee"]⟩

theorem r_sighash_all_ok : r_sighash_all.passes = true := by decide +kernel
theorem r_sighash_default_on_wpkh_ok : r_sighash_default_on_wpkh.passes = true := by decide +kernel
theorem r_sighash_anyonecanpay_ok : r_sighash_anyonecanpay.passes = true := by decide +kernel
theorem r_input_key_proprietary_ok : r_input_key_proprietary.passes = true := by decide +kernel
theorem r_input_partial_sig_ok : r_input_partial_sig.passes = true := by decide +kernel
theorem r_global_xpub_ok : r_global_xpub.passes = true := by decide +kernel
theorem r_payee_output_key_ok : r_payee_output_key.passes = true := by decide +kernel
theorem r_v2_ok_ok : r_v2_ok.passes = true := by decide +kernel
theorem r_v2_modifiable_ok : r_v2_modifiable.passes = true := by decide +kernel
theorem r_v0_unsigned_and_v2_key_ok : r_v0_unsigned_and_v2_key.passes = true := by decide +kernel
theorem r_psbt_v1_ok : r_psbt_v1.passes = true := by decide +kernel
theorem r_wu_only_wpkh_ok : r_wu_only_wpkh.passes = true := by decide +kernel
theorem r_wu_claims_change_script_ok : r_wu_claims_change_script.passes = true := by decide +kernel
theorem r_wu_only_wpkh_chain_ok : r_wu_only_wpkh_chain.passes = true := by decide +kernel
theorem r_wu_disagrees_with_chain_ok : r_wu_disagrees_with_chain.passes = true := by decide +kernel
theorem r_nwu_disagrees_with_chain_ok : r_nwu_disagrees_with_chain.passes = true := by decide +kernel
theorem r_nwu_index_missing_ok : r_nwu_index_missing.passes = true := by decide +kernel
theorem r_no_funding_at_all_ok : r_no_funding_at_all.passes = true := by decide +kernel
theorem r_taproot_wu_only_ok : r_taproot_wu_only.passes = true := by decide +kernel
theorem r_taproot_sighash_default_ok : r_taproot_sighash_default.passes = true := by decide +kernel
theorem r_taproot_leaf_hash_ok : r_taproot_leaf_hash.passes = true := by decide +kernel
theorem r_taproot_internal_key_compressed_ok : r_taproot_internal_key_compressed.passes = true := by decide +kernel
theorem r_taproot_internal_key_ok : r_taproot_internal_key.passes = true := by decide +kernel
theorem r_taproot_mixed_ok : r_taproot_mixed.passes = true := by decide +kernel
theorem r_cooling_off_ok : r_cooling_off.passes = true := by decide +kernel
theorem r_cooling_off_minimum_ok : r_cooling_off_minimum.passes = true := by decide +kernel
theorem r_payee_cap_tight_ok : r_payee_cap_tight.passes = true := by decide +kernel
theorem r_self_transfer_ok : r_self_transfer.passes = true := by decide +kernel
theorem r_change_last_in_window_ok : r_change_last_in_window.passes = true := by decide +kernel
theorem r_change_past_window_ok : r_change_past_window.passes = true := by decide +kernel
theorem r_self_last_in_window_ok : r_self_last_in_window.passes = true := by decide +kernel
theorem r_self_past_window_ok : r_self_past_window.passes = true := by decide +kernel
theorem r_change_used_ok : r_change_used.passes = true := by decide +kernel
theorem r_self_to_spent_script_ok : r_self_to_spent_script.passes = true := by decide +kernel
theorem r_payee_claims_owner_ok : r_payee_claims_owner.passes = true := by decide +kernel
theorem r_change_wrong_path_ok : r_change_wrong_path.passes = true := by decide +kernel
theorem r_input_wrong_path_ok : r_input_wrong_path.passes = true := by decide +kernel
theorem r_duplicate_input_ok : r_duplicate_input.passes = true := by decide +kernel
theorem r_outputs_exceed_inputs_ok : r_outputs_exceed_inputs.passes = true := by decide +kernel
theorem r_over_max_money_ok : r_over_max_money.passes = true := by decide +kernel
theorem r_no_outputs_ok : r_no_outputs.passes = true := by decide +kernel
theorem r_fee_at_cap_ok : r_fee_at_cap.passes = true := by decide +kernel
theorem r_fee_over_cap_ok : r_fee_over_cap.passes = true := by decide +kernel
theorem r_fee_absolute_cap_ok : r_fee_absolute_cap.passes = true := by decide +kernel
theorem r_day_cap_ok : r_day_cap.passes = true := by decide +kernel
theorem r_day_cap_same_tx_ok : r_day_cap_same_tx.passes = true := by decide +kernel
theorem r_day_cap_voided_ok : r_day_cap_voided.passes = true := by decide +kernel
theorem r_day_cap_expired_ok : r_day_cap_expired.passes = true := by decide +kernel
theorem r_month_cap_ok : r_month_cap.passes = true := by decide +kernel
theorem r_locktime_tip_minus_100_ok : r_locktime_tip_minus_100.passes = true := by decide +kernel
theorem r_locktime_tip_minus_101_ok : r_locktime_tip_minus_101.passes = true := by decide +kernel
theorem r_locktime_tip_plus_1_ok : r_locktime_tip_plus_1.passes = true := by decide +kernel
theorem r_locktime_tip_ok : r_locktime_tip.passes = true := by decide +kernel
theorem r_locktime_stale_tip_ok : r_locktime_stale_tip.passes = true := by decide +kernel
theorem r_locktime_zero_stale_tip_ok_ok : r_locktime_zero_stale_tip_ok.passes = true := by decide +kernel
theorem r_stale_chain_ok : r_stale_chain.passes = true := by decide +kernel
theorem r_window_too_large_ok : r_window_too_large.passes = true := by decide +kernel
theorem r_sequence_zero_ok : r_sequence_zero.passes = true := by decide +kernel
theorem r_sequence_time_lock_ok : r_sequence_time_lock.passes = true := by decide +kernel
theorem r_rbf_disallowed_ok : r_rbf_disallowed.passes = true := by decide +kernel
theorem r_reject_beats_hold_ok : r_reject_beats_hold.passes = true := by decide +kernel
theorem r_no_inputs_ok : r_no_inputs.passes = true := by decide +kernel
theorem r_unsupported_account_ok : r_unsupported_account.passes = true := by decide +kernel
theorem r_payee_cap_split_outputs_ok : r_payee_cap_split_outputs.passes = true := by decide +kernel
theorem r_payee_cap_split_at_cap_ok : r_payee_cap_split_at_cap.passes = true := by decide +kernel
theorem r_intended_amount_ok : r_intended_amount.passes = true := by decide +kernel
theorem r_intended_amount_match_ok : r_intended_amount_match.passes = true := by decide +kernel
theorem r_intended_unknown_payee_ok : r_intended_unknown_payee.passes = true := by decide +kernel
theorem r_dust_below_ok : r_dust_below.passes = true := by decide +kernel
theorem r_dust_at_ok : r_dust_at.passes = true := by decide +kernel
theorem r_dust_taproot_change_ok : r_dust_taproot_change.passes = true := by decide +kernel
theorem r_payee_day_cap_ok : r_payee_day_cap.passes = true := by decide +kernel
theorem r_payee_paid_repeated_ok : r_payee_paid_repeated.passes = true := by decide +kernel
theorem r_payee_renamed_day_cap_ok : r_payee_renamed_day_cap.passes = true := by decide +kernel
theorem r_payee_renamed_day_cap_at_ok : r_payee_renamed_day_cap_at.passes = true := by decide +kernel
theorem r_payee_renamed_month_cap_ok : r_payee_renamed_month_cap.passes = true := by decide +kernel
theorem r_payee_other_address_other_name_ok : r_payee_other_address_other_name.passes = true := by decide +kernel
theorem r_payee_same_name_new_address_ok : r_payee_same_name_new_address.passes = true := by decide +kernel
theorem r_payee_renamed_second_address_ok : r_payee_renamed_second_address.passes = true := by decide +kernel
theorem r_payee_day_cap_at_ok : r_payee_day_cap_at.passes = true := by decide +kernel
theorem r_payee_month_cap_ok : r_payee_month_cap.passes = true := by decide +kernel
theorem r_change_reserved_elsewhere_ok : r_change_reserved_elsewhere.passes = true := by decide +kernel
theorem r_change_reserved_and_used_ok : r_change_reserved_and_used.passes = true := by decide +kernel
theorem r_change_reserved_and_spent_ok : r_change_reserved_and_spent.passes = true := by decide +kernel
theorem r_self_reserved_elsewhere_ok : r_self_reserved_elsewhere.passes = true := by decide +kernel
theorem r_self_reserved_same_tx_ok : r_self_reserved_same_tx.passes = true := by decide +kernel
theorem r_change_reserved_same_tx_ok : r_change_reserved_same_tx.passes = true := by decide +kernel
theorem r_relative_lock_matured_ok : r_relative_lock_matured.passes = true := by decide +kernel
theorem r_relative_lock_unmatured_ok : r_relative_lock_unmatured.passes = true := by decide +kernel
theorem r_relative_lock_stale_tip_ok : r_relative_lock_stale_tip.passes = true := by decide +kernel
theorem r_no_lock_stale_tip_ok : r_no_lock_stale_tip.passes = true := by decide +kernel
theorem r_relative_lock_unknown_age_ok : r_relative_lock_unknown_age.passes = true := by decide +kernel
theorem r_missing_funding_over_max_money_ok : r_missing_funding_over_max_money.passes = true := by decide +kernel
theorem r_partial_funding_fee_and_debit_ok : r_partial_funding_fee_and_debit.passes = true := by decide +kernel
theorem r_partial_funding_over_max_money_ok : r_partial_funding_over_max_money.passes = true := by decide +kernel
theorem r_partial_funding_within_ok : r_partial_funding_within.passes = true := by decide +kernel
theorem r_missing_funding_payee_cap_ok : r_missing_funding_payee_cap.passes = true := by decide +kernel
theorem r_missing_funding_payee_day_cap_ok : r_missing_funding_payee_day_cap.passes = true := by decide +kernel
theorem r_hold_released_ok : r_hold_released.passes = true := by decide +kernel
theorem r_hold_early_ok : r_hold_early.passes = true := by decide +kernel
theorem r_hold_mtp_behind_ok : r_hold_mtp_behind.passes = true := by decide +kernel
theorem r_hold_other_txid_ok : r_hold_other_txid.passes = true := by decide +kernel
theorem r_hold_cap_tightened_ok : r_hold_cap_tightened.passes = true := by decide +kernel
theorem r_hold_cap_loosened_ok : r_hold_cap_loosened.passes = true := by decide +kernel
theorem r_hold_duplicate_payee_name_ok : r_hold_duplicate_payee_name.passes = true := by decide +kernel
theorem r_hold_duplicate_payee_loose_first_ok : r_hold_duplicate_payee_loose_first.passes = true := by decide +kernel
theorem r_hold_new_cap_ok : r_hold_new_cap.passes = true := by decide +kernel
theorem r_hold_stale_tip_ok : r_hold_stale_tip.passes = true := by decide +kernel
theorem r_hold_unknown_output_ok : r_hold_unknown_output.passes = true := by decide +kernel
theorem r_hold_locktime_floor_ok : r_hold_locktime_floor.passes = true := by decide +kernel
theorem r_locktime_floor_no_hold_ok : r_locktime_floor_no_hold.passes = true := by decide +kernel
theorem r_hold_cooling_off_mtp_ok : r_hold_cooling_off_mtp.passes = true := by decide +kernel
theorem r_hold_cooling_off_released_ok : r_hold_cooling_off_released.passes = true := by decide +kernel
theorem r_dup_name_split_cap_ok : r_dup_name_split_cap.passes = true := by decide +kernel
theorem r_dup_name_intended_ok : r_dup_name_intended.passes = true := by decide +kernel
theorem r_payment_cap_at_ok : r_payment_cap_at.passes = true := by decide +kernel
theorem r_payment_cap_over_ok : r_payment_cap_over.passes = true := by decide +kernel
theorem r_day_cap_at_ok : r_day_cap_at.passes = true := by decide +kernel
theorem r_day_cap_over_ok : r_day_cap_over.passes = true := by decide +kernel
theorem r_month_cap_at_ok : r_month_cap_at.passes = true := by decide +kernel
theorem r_month_cap_over_ok : r_month_cap_over.passes = true := by decide +kernel
theorem r_month_window_expired_ok : r_month_window_expired.passes = true := by decide +kernel
theorem r_month_window_last_second_ok : r_month_window_last_second.passes = true := by decide +kernel
theorem r_fee_zero_ok : r_fee_zero.passes = true := by decide +kernel
theorem r_max_money_at_ok : r_max_money_at.passes = true := by decide +kernel
theorem r_relative_lock_synced_1h_ok : r_relative_lock_synced_1h.passes = true := by decide +kernel
theorem r_relative_lock_synced_1h_1s_ok : r_relative_lock_synced_1h_1s.passes = true := by decide +kernel
theorem r_synced_1d_ok : r_synced_1d.passes = true := by decide +kernel
theorem r_sequence_time_flag_zero_ok : r_sequence_time_flag_zero.passes = true := by decide +kernel
theorem r_partial_funding_fee_rate_ok : r_partial_funding_fee_rate.passes = true := by decide +kernel
theorem r_relative_lock_unmatured_stale_tip_ok : r_relative_lock_unmatured_stale_tip.passes = true := by decide +kernel
theorem r_hold_cooling_off_other_txid_ok : r_hold_cooling_off_other_txid.passes = true := by decide +kernel
theorem r_hold_cooling_off_stale_tip_ok : r_hold_cooling_off_stale_tip.passes = true := by decide +kernel
theorem r_hold_window_expired_early_ok : r_hold_window_expired_early.passes = true := by decide +kernel
theorem r_hold_clock_jump_ok : r_hold_clock_jump.passes = true := by decide +kernel
theorem r_clock_jump_window_ok : r_clock_jump_window.passes = true := by decide +kernel
theorem r_clock_jump_cooling_off_ok : r_clock_jump_cooling_off.passes = true := by decide +kernel
theorem r_dup_name_intended_split_ok : r_dup_name_intended_split.passes = true := by decide +kernel
theorem r_intended_no_payee_output_ok : r_intended_no_payee_output.passes = true := by decide +kernel
theorem r_bip21_wrong_address_ok : r_bip21_wrong_address.passes = true := by decide +kernel
theorem r_bip21_match_ok : r_bip21_match.passes = true := by decide +kernel
theorem r_payee_cap_uninvolved_ok : r_payee_cap_uninvolved.passes = true := by decide +kernel
theorem r_payee_cap_involved_ok : r_payee_cap_involved.passes = true := by decide +kernel
theorem r_self_transfer_near_cap_ok : r_self_transfer_near_cap.passes = true := by decide +kernel
theorem r_payment_near_cap_ok : r_payment_near_cap.passes = true := by decide +kernel
theorem r_self_transfer_fee_cap_ok : r_self_transfer_fee_cap.passes = true := by decide +kernel
theorem r_hold_release_exact_ok : r_hold_release_exact.passes = true := by decide +kernel
theorem r_hold_release_mtp_short_ok : r_hold_release_mtp_short.passes = true := by decide +kernel
theorem r_cooling_off_exact_ok : r_cooling_off_exact.passes = true := by decide +kernel
theorem r_cooling_off_one_short_ok : r_cooling_off_one_short.passes = true := by decide +kernel
theorem r_intended_second_payee_ok : r_intended_second_payee.passes = true := by decide +kernel
theorem r_two_payees_no_intent_ok : r_two_payees_no_intent.passes = true := by decide +kernel

theorem r_malformed : checkDecoded ctx .malformed = .reject := rfl
theorem r_unsupported : checkDecoded ctx .unsupported = .hold := rfl

/-! ## All vectors, for the export and one aggregate check -/

def p01Vectors : List (String × Vector) := [
  ("p01_00", p01_00),
  ("p01_01", p01_01),
  ("p01_02", p01_02),
  ("p01_03", p01_03),
  ("p01_04", p01_04),
  ("p01_05", p01_05),
  ("p01_06", p01_06),
  ("p01_07", p01_07),
  ("p01_08", p01_08),
  ("p01_09", p01_09),
  ("p01_10", p01_10),
  ("p01_11", p01_11),
  ("p01_12", p01_12),
  ("p01_13", p01_13),
  ("p01_14", p01_14),
  ("p01_15", p01_15),
  ("p01_16", p01_16),
  ("p01_17", p01_17),
  ("p01_18", p01_18),
  ("p01_19", p01_19),
  ("p01_20", p01_20),
  ("p01_21", p01_21),
  ("p01_22", p01_22),
  ("p01_23", p01_23),
  ("p01_24", p01_24),
  ("p01_25", p01_25),
  ("p01_26", p01_26),
  ("p01_27", p01_27),
  ("p01_28", p01_28),
  ("p01_29", p01_29),
  ("p01_30", p01_30),
  ("p01_31", p01_31)]

def ruleVectors : List (String × Vector) := [
  ("r_sighash_all", r_sighash_all),
  ("r_sighash_default_on_wpkh", r_sighash_default_on_wpkh),
  ("r_sighash_anyonecanpay", r_sighash_anyonecanpay),
  ("r_input_key_proprietary", r_input_key_proprietary),
  ("r_input_partial_sig", r_input_partial_sig),
  ("r_global_xpub", r_global_xpub),
  ("r_payee_output_key", r_payee_output_key),
  ("r_v2_ok", r_v2_ok),
  ("r_v2_modifiable", r_v2_modifiable),
  ("r_v0_unsigned_and_v2_key", r_v0_unsigned_and_v2_key),
  ("r_psbt_v1", r_psbt_v1),
  ("r_wu_only_wpkh", r_wu_only_wpkh),
  ("r_wu_claims_change_script", r_wu_claims_change_script),
  ("r_wu_only_wpkh_chain", r_wu_only_wpkh_chain),
  ("r_wu_disagrees_with_chain", r_wu_disagrees_with_chain),
  ("r_nwu_disagrees_with_chain", r_nwu_disagrees_with_chain),
  ("r_nwu_index_missing", r_nwu_index_missing),
  ("r_no_funding_at_all", r_no_funding_at_all),
  ("r_taproot_wu_only", r_taproot_wu_only),
  ("r_taproot_sighash_default", r_taproot_sighash_default),
  ("r_taproot_leaf_hash", r_taproot_leaf_hash),
  ("r_taproot_internal_key", r_taproot_internal_key),
  ("r_taproot_internal_key_compressed", r_taproot_internal_key_compressed),
  ("r_taproot_mixed", r_taproot_mixed),
  ("r_cooling_off", r_cooling_off),
  ("r_cooling_off_minimum", r_cooling_off_minimum),
  ("r_payee_cap_tight", r_payee_cap_tight),
  ("r_self_transfer", r_self_transfer),
  ("r_change_last_in_window", r_change_last_in_window),
  ("r_change_past_window", r_change_past_window),
  ("r_self_last_in_window", r_self_last_in_window),
  ("r_self_past_window", r_self_past_window),
  ("r_change_used", r_change_used),
  ("r_self_to_spent_script", r_self_to_spent_script),
  ("r_payee_claims_owner", r_payee_claims_owner),
  ("r_change_wrong_path", r_change_wrong_path),
  ("r_input_wrong_path", r_input_wrong_path),
  ("r_duplicate_input", r_duplicate_input),
  ("r_outputs_exceed_inputs", r_outputs_exceed_inputs),
  ("r_over_max_money", r_over_max_money),
  ("r_no_outputs", r_no_outputs),
  ("r_fee_at_cap", r_fee_at_cap),
  ("r_fee_over_cap", r_fee_over_cap),
  ("r_fee_absolute_cap", r_fee_absolute_cap),
  ("r_day_cap", r_day_cap),
  ("r_day_cap_same_tx", r_day_cap_same_tx),
  ("r_day_cap_voided", r_day_cap_voided),
  ("r_day_cap_expired", r_day_cap_expired),
  ("r_month_cap", r_month_cap),
  ("r_locktime_tip_minus_100", r_locktime_tip_minus_100),
  ("r_locktime_tip_minus_101", r_locktime_tip_minus_101),
  ("r_locktime_tip_plus_1", r_locktime_tip_plus_1),
  ("r_locktime_tip", r_locktime_tip),
  ("r_locktime_stale_tip", r_locktime_stale_tip),
  ("r_locktime_zero_stale_tip_ok", r_locktime_zero_stale_tip_ok),
  ("r_stale_chain", r_stale_chain),
  ("r_window_too_large", r_window_too_large),
  ("r_sequence_zero", r_sequence_zero),
  ("r_sequence_time_lock", r_sequence_time_lock),
  ("r_rbf_disallowed", r_rbf_disallowed),
  ("r_reject_beats_hold", r_reject_beats_hold),
  ("r_no_inputs", r_no_inputs),
  ("r_unsupported_account", r_unsupported_account),
  ("r_payee_cap_split_outputs", r_payee_cap_split_outputs),
  ("r_payee_cap_split_at_cap", r_payee_cap_split_at_cap),
  ("r_intended_amount", r_intended_amount),
  ("r_intended_amount_match", r_intended_amount_match),
  ("r_intended_unknown_payee", r_intended_unknown_payee),
  ("r_dust_below", r_dust_below),
  ("r_dust_at", r_dust_at),
  ("r_dust_taproot_change", r_dust_taproot_change),
  ("r_payee_day_cap", r_payee_day_cap),
  ("r_payee_paid_repeated", r_payee_paid_repeated),
  ("r_payee_renamed_day_cap", r_payee_renamed_day_cap),
  ("r_payee_renamed_day_cap_at", r_payee_renamed_day_cap_at),
  ("r_payee_renamed_month_cap", r_payee_renamed_month_cap),
  ("r_payee_other_address_other_name", r_payee_other_address_other_name),
  ("r_payee_same_name_new_address", r_payee_same_name_new_address),
  ("r_payee_renamed_second_address", r_payee_renamed_second_address),
  ("r_payee_day_cap_at", r_payee_day_cap_at),
  ("r_payee_month_cap", r_payee_month_cap),
  ("r_change_reserved_elsewhere", r_change_reserved_elsewhere),
  ("r_change_reserved_and_used", r_change_reserved_and_used),
  ("r_change_reserved_and_spent", r_change_reserved_and_spent),
  ("r_self_reserved_elsewhere", r_self_reserved_elsewhere),
  ("r_self_reserved_same_tx", r_self_reserved_same_tx),
  ("r_change_reserved_same_tx", r_change_reserved_same_tx),
  ("r_relative_lock_matured", r_relative_lock_matured),
  ("r_relative_lock_unmatured", r_relative_lock_unmatured),
  ("r_relative_lock_stale_tip", r_relative_lock_stale_tip),
  ("r_no_lock_stale_tip", r_no_lock_stale_tip),
  ("r_relative_lock_unknown_age", r_relative_lock_unknown_age),
  ("r_missing_funding_over_max_money", r_missing_funding_over_max_money),
  ("r_partial_funding_fee_and_debit", r_partial_funding_fee_and_debit),
  ("r_partial_funding_over_max_money", r_partial_funding_over_max_money),
  ("r_partial_funding_within", r_partial_funding_within),
  ("r_missing_funding_payee_cap", r_missing_funding_payee_cap),
  ("r_missing_funding_payee_day_cap", r_missing_funding_payee_day_cap),
  ("r_hold_released", r_hold_released),
  ("r_hold_early", r_hold_early),
  ("r_hold_mtp_behind", r_hold_mtp_behind),
  ("r_hold_other_txid", r_hold_other_txid),
  ("r_hold_new_cap", r_hold_new_cap),
  ("r_hold_duplicate_payee_loose_first", r_hold_duplicate_payee_loose_first),
  ("r_hold_duplicate_payee_name", r_hold_duplicate_payee_name),
  ("r_hold_cap_tightened", r_hold_cap_tightened),
  ("r_hold_cap_loosened", r_hold_cap_loosened),
  ("r_hold_stale_tip", r_hold_stale_tip),
  ("r_hold_unknown_output", r_hold_unknown_output),
  ("r_hold_locktime_floor", r_hold_locktime_floor),
  ("r_locktime_floor_no_hold", r_locktime_floor_no_hold),
  ("r_hold_cooling_off_mtp", r_hold_cooling_off_mtp),
  ("r_hold_cooling_off_released", r_hold_cooling_off_released),
  ("r_intended_second_payee", r_intended_second_payee),
  ("r_dup_name_split_cap", r_dup_name_split_cap),
  ("r_dup_name_intended", r_dup_name_intended),
  ("r_payment_cap_at", r_payment_cap_at),
  ("r_payment_cap_over", r_payment_cap_over),
  ("r_day_cap_at", r_day_cap_at),
  ("r_day_cap_over", r_day_cap_over),
  ("r_month_cap_at", r_month_cap_at),
  ("r_month_cap_over", r_month_cap_over),
  ("r_month_window_expired", r_month_window_expired),
  ("r_month_window_last_second", r_month_window_last_second),
  ("r_fee_zero", r_fee_zero),
  ("r_max_money_at", r_max_money_at),
  ("r_relative_lock_synced_1h", r_relative_lock_synced_1h),
  ("r_relative_lock_synced_1h_1s", r_relative_lock_synced_1h_1s),
  ("r_synced_1d", r_synced_1d),
  ("r_sequence_time_flag_zero", r_sequence_time_flag_zero),
  ("r_partial_funding_fee_rate", r_partial_funding_fee_rate),
  ("r_relative_lock_unmatured_stale_tip", r_relative_lock_unmatured_stale_tip),
  ("r_hold_cooling_off_other_txid", r_hold_cooling_off_other_txid),
  ("r_hold_cooling_off_stale_tip", r_hold_cooling_off_stale_tip),
  ("r_hold_window_expired_early", r_hold_window_expired_early),
  ("r_hold_clock_jump", r_hold_clock_jump),
  ("r_clock_jump_window", r_clock_jump_window),
  ("r_clock_jump_cooling_off", r_clock_jump_cooling_off),
  ("r_dup_name_intended_split", r_dup_name_intended_split),
  ("r_intended_no_payee_output", r_intended_no_payee_output),
  ("r_bip21_wrong_address", r_bip21_wrong_address),
  ("r_bip21_match", r_bip21_match),
  ("r_payee_cap_uninvolved", r_payee_cap_uninvolved),
  ("r_payee_cap_involved", r_payee_cap_involved),
  ("r_self_transfer_near_cap", r_self_transfer_near_cap),
  ("r_payment_near_cap", r_payment_near_cap),
  ("r_self_transfer_fee_cap", r_self_transfer_fee_cap),
  ("r_hold_release_exact", r_hold_release_exact),
  ("r_hold_release_mtp_short", r_hold_release_mtp_short),
  ("r_cooling_off_exact", r_cooling_off_exact),
  ("r_cooling_off_one_short", r_cooling_off_one_short),
  ("r_two_payees_no_intent", r_two_payees_no_intent)]

theorem all_vectors_pass : (p01Vectors ++ ruleVectors).all (fun v => v.2.passes) = true := by
  decide +kernel

end Aegis.Checker.Vectors

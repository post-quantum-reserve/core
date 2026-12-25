/-!
# Aegis phone verifier: the checker rules

This file states, as one executable Lean definition, what the phone verifier in
`aegis/phone-verifier.md` (v0.2, §5.1–§5.3, §5.5, §5.6) means by a safe payment.
`check ctx psbt` returns `matched`, `wait`, `hold` or `reject` for one decoded PSBT under
the owner's enrolled account, payee book, rules, approval history and chain state.

What is in scope here: payee, change and self classification, address windows,
fee and fee-rate caps, per-payment, per-payee and rolling caps, the PSBT key
allowlist, funding-evidence rules, sighash types, derivation-metadata
cross-checks, version, absolute and relative timelocks, RBF and chain-data age.

What stays outside, as obligations of the code that builds the inputs:

* Byte parsing (§5.1#1): duplicate keys, trailing data, non-minimal lengths and
  count mismatches. A decoder that finds one returns `DecodeResult.malformed`.
* Hashing: `PrevTx.txid` and `Psbt.txid` are hashes the decoder computed from
  the bytes it read, never values copied from a wallet.
* BIP32 derivation: `Account.keys` is the phone's own derivation. The rules only
  trust an entry inside the index bounds, so a missing entry fails safe (HOLD for
  an input, REJECT for an output), but a wrong entry is not caught here.
* Signed-transaction checks (§5.4), the summary screen (§6), state updates after
  an approval (§5.3 marking change used, §5.2 counting the approval) and the
  mismatch response (§7).

Only P2WPKH (BIP84) and P2TR key-path (BIP86) accounts are supported, as in the
first release (§4.1). Amounts are satoshis as `Nat`, which cannot overflow. The
rules have `Nat` semantics throughout: every sum and product (amount totals,
rolling-window totals, `feeRateCap * nominalVsize`, and times such as
`time + len`, `enrolledAt + coolingOff` and `syncedAt + 3600`) is exact. A
fixed-width implementation must use checked addition and multiplication and
treat an overflow like a value above the limit it is compared with (REJECT
for amounts above `maxMoney`). `Nat` subtraction stops at zero, and the rules
rely on it (`est - outSum` and `est - ownerReturn` in `partialAmountFindings`,
`tip - 100` in `locktimeAllowed`), so those must be saturating subtractions.
-/
namespace Aegis.Checker

abbrev Bytes := List UInt8

/-! ## Scripts -/

inductive ScriptKind where
  | p2wpkh | p2wsh | p2tr | p2pkh | p2sh | opReturn | other
  deriving DecidableEq, Repr

/-- Output script templates. Only the five standard payment templates count as
standard outputs (§5.2: OP_RETURN and other non-standard outputs are REJECT). -/
def scriptKind (s : Bytes) : ScriptKind :=
  if s.length = 22 ∧ s.take 2 = [0x00, 0x14] then .p2wpkh
  else if s.length = 34 ∧ s.take 2 = [0x00, 0x20] then .p2wsh
  else if s.length = 34 ∧ s.take 2 = [0x51, 0x20] then .p2tr
  else if s.length = 25 ∧ s.take 3 = [0x76, 0xa9, 0x14] ∧ s.drop 23 = [0x88, 0xac] then .p2pkh
  else if s.length = 23 ∧ s.take 2 = [0xa9, 0x14] ∧ s.drop 22 = [0x87] then .p2sh
  else if s.take 1 = [0x6a] then .opReturn
  else .other

def ScriptKind.standard : ScriptKind → Bool
  | .p2wpkh | .p2wsh | .p2tr | .p2pkh | .p2sh => true
  | .opReturn | .other => false

/-- 21 million BTC in satoshis (Bitcoin Core `MAX_MONEY`). -/
def maxMoney : Nat := 2100000000000000

/-! ## Decoded PSBT -/

structure TxOut where
  value : Nat
  script : Bytes
  deriving DecidableEq, Repr

structure OutPoint where
  txid : Bytes
  vout : Nat
  deriving DecidableEq, Repr

/-- A `NON_WITNESS_UTXO`: the decoder's hash of the supplied transaction and its
outputs. -/
structure PrevTx where
  txid : Bytes
  outputs : List TxOut
  deriving DecidableEq, Repr

inductive Chain where
  | external | internal
  deriving DecidableEq, Repr

/-- Key, master fingerprint and full path, as in a PSBT derivation entry.
For P2TR the key is the x-only internal key. -/
structure KeyOrigin where
  key : Bytes
  fingerprint : Bytes
  path : List Nat
  deriving DecidableEq, Repr

/-- One `BIP32_DERIVATION` (`tap = false`) or `TAP_BIP32_DERIVATION`
(`tap = true`) entry. -/
structure Derivation where
  origin : KeyOrigin
  tap : Bool
  leafHashes : List Bytes
  deriving DecidableEq, Repr

/-- BIP 174 / BIP 370 key types. `other` carries the key type byte. -/
inductive GlobalKey where
  | unsignedTx | xpub | txVersion | fallbackLocktime | inputCount | outputCount
  | txModifiable (flags : Nat) | version | proprietary | other (type : Nat)
  deriving DecidableEq, Repr

inductive InputKey where
  | nonWitnessUtxo | witnessUtxo | partialSig | sighashType | redeemScript
  | witnessScript | bip32Derivation | finalScriptSig | finalScriptWitness
  | previousTxid | outputIndex | sequence | requiredTimeLocktime
  | requiredHeightLocktime | tapKeySig | tapScriptSig | tapLeafScript
  | tapBip32Derivation | tapInternalKey | tapMerkleRoot | proprietary
  | other (type : Nat)
  deriving DecidableEq, Repr

inductive OutputKey where
  | redeemScript | witnessScript | bip32Derivation | amount | script
  | tapInternalKey | tapTree | tapBip32Derivation | proprietary | other (type : Nat)
  deriving DecidableEq, Repr

/-- One PSBT input. `keys` lists every key the decoder found in the input map;
the other fields are the decoded values of the allowlisted keys. -/
structure Input where
  prevout : OutPoint
  sequence : Nat
  keys : List InputKey
  nonWitnessUtxo : Option PrevTx
  witnessUtxo : Option TxOut
  sighash : Option Nat
  derivations : List Derivation
  tapInternalKey : Option Bytes
  deriving DecidableEq, Repr

structure Output where
  txout : TxOut
  keys : List OutputKey
  derivations : List Derivation
  tapInternalKey : Option Bytes
  deriving DecidableEq, Repr

/-- A decoded PSBT (version 0 or 2), with the unsigned transaction it describes.
`txid` is the decoder's hash of the unsigned transaction. -/
structure Psbt where
  psbtVersion : Nat
  globalKeys : List GlobalKey
  txid : Bytes
  txVersion : Nat
  locktime : Nat
  inputs : List Input
  outputs : List Output
  deriving DecidableEq, Repr

/-! ## Owner context -/

/-- One address the phone derived itself from the enrolled account (§4.1). -/
structure DerivedKey where
  chain : Chain
  index : Nat
  script : Bytes
  origin : KeyOrigin
  deriving DecidableEq, Repr

structure Account where
  kind : ScriptKind
  fingerprint : Bytes
  keys : List DerivedKey
  /-- Highest index seen used on each chain (`none` stands for −1). -/
  highestUsed : Chain → Option Nat
  /-- Receive gap limit (external) and change window (internal), §5.3. -/
  window : Chain → Nat

structure Payee where
  name : String
  scripts : List Bytes
  /-- Unix time the cooling-off period started (§4.2). -/
  enrolledAt : Nat
  /-- Cooling-off length in seconds. Anything below 24 hours, zero included,
  is read as 24 hours (`coolingEnd`, §4.2). -/
  coolingOff : Nat
  /-- Per-payee caps on the total paid to this payee: in one transaction, and
  in the rolling 24 hours and 30 days including this transaction (§5.2). -/
  cap : Option Nat
  dayCap : Option Nat
  monthCap : Option Nat

/-- One output an approval paid to a payee: the payee's name when the owner
confirmed, the script and the amount. The script is empty in a record written
before scripts were kept. -/
structure Paid where
  payee : String
  script : Bytes
  amount : Nat
  deriving DecidableEq, Repr

/-- An earlier approval, counted in the rolling caps (§5.2). -/
structure Approval where
  txid : Bytes
  time : Nat
  debit : Nat
  /-- One of its inputs is confirmed spent by a different transaction. -/
  voided : Bool
  /-- What it paid to payees, one entry for each such output. -/
  paid : List Paid

structure Rules where
  feeRateCap : Nat
  feeCap : Nat
  paymentCap : Nat
  dayCap : Nat
  monthCap : Nat
  allowRbf : Bool

structure ChainState where
  tip : Nat
  syncedAt : Nat
  /-- Funding outputs from the phone's own chain source (§5.5). -/
  utxos : List (OutPoint × TxOut)
  /-- Scripts in chain history. -/
  used : List Bytes
  /-- Change and self scripts the phone reserved when the owner confirmed an
  approval, with that approval's unsigned txid (§5.3). -/
  reserved : List (Bytes × Bytes)
  /-- Verified confirmations of funding outputs, where the chain source knows
  them (§5.2, relative timelocks). -/
  confirmations : List (OutPoint × Nat)
  /-- Median time past of the synced tip. Every time rule reads the earlier of
  it and the phone clock (`clock`), so changing the phone clock cannot shorten
  a wait (§3.1). -/
  mtp : Nat

/-- The caps a timed hold can cover (§5.2). -/
inductive CapKind where
  | payee (name : String)
  | payeeDay (name : String)
  | payeeMonth (name : String)
  | payment
  | day
  | month
  deriving DecidableEq, Repr

/-- §5.6: what the phone wrote durably when the owner confirmed a WAIT. -/
structure HoldRecord where
  /-- The exact unsigned transaction the owner confirmed. -/
  txid : Bytes
  confirmedAt : Nat
  /-- The tip at Confirm, which sets the locktime lower bound at release. -/
  tipAtConfirm : Nat
  /-- The caps that were exceeded at Confirm, each with its limit at that time. -/
  caps : List (CapKind × Nat)

/-- An intended payment (§5.2): an amount the owner entered on the phone, or a
BIP 21 request scanned with the phone camera, which also fixes the address. -/
structure Intended where
  payee : String
  amount : Nat
  /-- The BIP 21 request's address, as a script; `none` for a manual entry. -/
  script : Option Bytes := none
  deriving DecidableEq, Repr

structure Context where
  now : Nat
  account : Account
  payees : List Payee
  rules : Rules
  history : List Approval
  chain : ChainState
  /-- The intended payment, when the owner entered or scanned one (§5.2). -/
  intended : Option Intended
  /-- The timed-hold record, when the owner confirmed a WAIT (§5.6). -/
  hold : Option HoldRecord := none

/-! ## Findings and decision -/

/-- §5.6, in rising precedence: MATCH, WAIT, HOLD, REJECT. -/
inductive Decision where
  | matched | wait | hold | reject
  deriving DecidableEq, Repr

inductive Finding where
  -- Unsupported input or configuration (HOLD)
  | unsupportedAccount
  | unsupportedPsbtVersion
  | windowTooLarge
  | staleChainData
  | staleTip
  -- Structure (REJECT)
  | noInputs
  | noOutputs
  | duplicateInput (o : OutPoint)
  -- PSBT key allowlist (HOLD)
  | globalKeyNotAllowed (k : GlobalKey)
  | inputKeyNotAllowed (o : OutPoint) (k : InputKey)
  | outputKeyNotAllowed (s : Bytes) (k : OutputKey)
  -- Funding evidence
  | prevTxMismatch (o : OutPoint)
  | prevIndexMissing (o : OutPoint)
  | fundingConflict (o : OutPoint)
  | fundingMissing (o : OutPoint)
  | inputNotOwned (o : OutPoint)
  -- Signer metadata (REJECT)
  | sighashNotAllowed (o : OutPoint)
  | inputDerivationMismatch (o : OutPoint)
  | outputDerivationMismatch (s : Bytes)
  | outputClaimsOwner (s : Bytes)
  -- Outputs
  | nonStandardOutput (s : Bytes)
  | unknownOutput (s : Bytes)
  | selfInPayment (s : Bytes)
  | splitChange
  | payeeCoolingOff (name : String)
  -- Amounts (REJECT)
  | amountOutOfRange
  | outputsExceedInputs
  | feeOverCap (fee cap : Nat)
  | payeeCapExceeded (name : String)
  | paymentCapExceeded (debit : Nat)
  | dayCapExceeded (total : Nat)
  | monthCapExceeded (total : Nat)
  -- Timelocks and replacement
  | versionNotTwo
  | locktimeNotAllowed
  | relativeTimelock (o : OutPoint)
  | relativeLockAge (o : OutPoint)
  | rbfNotAllowed
  -- Added with spec v0.2 revisions: dust and intended payment (REJECT),
  -- rolling per-payee caps (WAIT)
  | dustOutput (s : Bytes)
  | intendedAmountMismatch (name : String)
  | unintendedPayee (s : Bytes)
  | payeeDayCapExceeded (name : String)
  | payeeMonthCapExceeded (name : String)
  -- Intended payment output count and BIP 21 address (REJECT)
  | intendedOutputCount (name : String)
  | intendedScriptMismatch (name : String)
  -- A timed hold over a cap still running (WAIT)
  | holdNotReleased
  deriving DecidableEq, Repr

def Finding.severity : Finding → Decision
  | .unsupportedAccount | .unsupportedPsbtVersion | .windowTooLarge
  | .staleChainData | .staleTip
  | .globalKeyNotAllowed _ | .inputKeyNotAllowed _ _ | .outputKeyNotAllowed _ _
  | .fundingMissing _ | .inputNotOwned _
  | .splitChange
  | .versionNotTwo | .locktimeNotAllowed | .relativeLockAge _ | .rbfNotAllowed => .hold
  | .payeeCoolingOff _ | .payeeCapExceeded _ | .payeeDayCapExceeded _ | .payeeMonthCapExceeded _
  | .paymentCapExceeded _ | .dayCapExceeded _ | .monthCapExceeded _ | .holdNotReleased => .wait
  | _ => .reject

/-- §5.6: a definite violation takes precedence over missing evidence, either
takes precedence over a timed hold, and MATCH needs every check to pass. -/
def verdict (fs : List Finding) : Decision :=
  if fs.any (fun f => f.severity == .reject) then .reject
  else if fs.any (fun f => f.severity == .hold) then .hold
  else if fs.isEmpty then .matched
  else .wait

/-- `[]` when `ok`, otherwise the one finding. -/
def need (ok : Bool) (f : Finding) : List Finding := if ok then [] else [f]

def day : Nat := 86400

/-! ## Timed hold (§5.6) -/

/-- The hold record, only when it is for this exact unsigned transaction. -/
def holdFor (ctx : Context) (p : Psbt) : Option HoldRecord :=
  match ctx.hold with
  | some h => if h.txid = p.txid then some h else none
  | none => none

/-- The time the cooling-off, hold and rolling-window rules read: a time has
passed only once both the phone clock and the median time past of the synced
tip have passed it, so moving the phone clock forward shortens nothing (§3.1).
It is the same with or without a hold record, so dropping or mismatching the
record cannot make a check looser. -/
def clock (ctx : Context) (_p : Psbt) : Nat := min ctx.now ctx.chain.mtp

/-- Cooling-off lasts at least 24 hours whatever the entry says (§4.2). -/
def coolingEnd (e : Payee) : Nat := e.enrolledAt + max e.coolingOff day

/-- The lowest limit set on any payee entry with this name, so a repeated name
cannot let a looser entry stand in for a tighter one. -/
def nameLimit (ctx : Context) (n : String) (f : Payee → Option Nat) : Option Nat :=
  ((ctx.payees.filter (fun e => e.name == n)).filterMap f).min?

/-- The limit a cap has now, if it is set. -/
def capLimit (ctx : Context) : CapKind → Option Nat
  | .payee n => nameLimit ctx n Payee.cap
  | .payeeDay n => nameLimit ctx n Payee.dayCap
  | .payeeMonth n => nameLimit ctx n Payee.monthCap
  | .payment => some ctx.rules.paymentCap
  | .day => some ctx.rules.dayCap
  | .month => some ctx.rules.monthCap

/-- The record covers cap `c` when it lists `c` with a limit no higher than the
limit now: a cap tightened during the hold, or one the record does not list,
is not covered (§4.3). A cap with no limit now is never covered; with no limit
its rule raises no finding to cover. -/
def covers (ctx : Context) (h : HoldRecord) (c : CapKind) : Bool :=
  h.caps.any (fun r => r.1 == c && match capLimit ctx c with
    | some l => decide (l ≥ r.2)
    | none => false)

/-- A cap counts as met for this transaction when the hold record for its exact
txid covers it, 24 hours have passed since Confirm on both clocks, and the tip
was synced within the last hour. -/
def waived (ctx : Context) (p : Psbt) (c : CapKind) : Bool :=
  match holdFor ctx p with
  | some h =>
      covers ctx h c && decide (ctx.now ≤ ctx.chain.syncedAt + 3600) &&
      decide (h.confirmedAt + day ≤ ctx.now) && decide (h.confirmedAt + day ≤ ctx.chain.mtp)
  | none => false

/-- §5.6: a hold over a cap lasts until 24 hours after Confirm on both clocks,
whatever the rolling totals have done since, and there is no way to end it
early. A hold for cooling-off only (no caps) ends with the cooling-off rule. -/
def holdFindings (ctx : Context) (p : Psbt) : List Finding :=
  match holdFor ctx p with
  | some h => need (h.caps.isEmpty || decide (h.confirmedAt + day ≤ clock ctx p)) .holdNotReleased
  | none => []

/-! ## Address windows (§5.3) -/

def sumValues (l : List TxOut) : Nat := (l.map TxOut.value).sum

/-- Indices `0 .. H + window` on a chain: `H + 1 + window` of them, or `window`
when nothing on the chain is used yet. -/
def bound (a : Account) (c : Chain) : Nat :=
  (match a.highestUsed c with
   | none => 0
   | some h => h + 1) + a.window c

/-- The phone's own derivation of `s` within the derivation bounds, if any. -/
def locate (a : Account) (s : Bytes) : Option DerivedKey :=
  a.keys.find? (fun k => k.script == s && decide (k.index < bound a k.chain))

/-! ## Funding evidence (§5.1#2) -/

def nwuOut (i : Input) : Option TxOut :=
  match i.nonWitnessUtxo with
  | some p => if p.txid = i.prevout.txid then p.outputs[i.prevout.vout]? else none
  | none => none

def chainOut (ctx : Context) (i : Input) : Option TxOut :=
  ctx.chain.utxos.lookup i.prevout

/-- Funding the computer cannot forge: a hash-checked `NON_WITNESS_UTXO` output,
or the phone's own chain source. -/
def trusted (ctx : Context) (i : Input) : Option TxOut :=
  (nwuOut i).orElse (fun _ => chainOut ctx i)

/-- Funding as any evidence claims it, including an unchecked `WITNESS_UTXO`.
It decides whether every input is Taproot, and `funding` uses it only then
(§5.1#2): a BIP 341 signature commits to every input's amount and script, so a
false `WITNESS_UTXO` in an all-Taproot transaction yields only an invalid
signature. Otherwise every rule reads trusted funding. -/
def claimed (ctx : Context) (i : Input) : Option TxOut :=
  (trusted ctx i).orElse (fun _ => i.witnessUtxo)

def allTaproot (ctx : Context) (p : Psbt) : Bool :=
  p.inputs.all (fun i => match claimed ctx i with
    | some t => scriptKind t.script == .p2tr
    | none => false)

/-- §5.1#2: `WITNESS_UTXO` alone is enough only when every input is Taproot. -/
def funding (ctx : Context) (p : Psbt) (i : Input) : Option TxOut :=
  if allTaproot ctx p then claimed ctx i else trusted ctx i

def fundingFindings (ctx : Context) (i : Input) : List Finding :=
  (match i.nonWitnessUtxo with
   | some prev =>
       if prev.txid = i.prevout.txid then
         need (decide (i.prevout.vout < prev.outputs.length)) (.prevIndexMissing i.prevout)
       else [.prevTxMismatch i.prevout]
   | none => []) ++
  (match i.witnessUtxo, trusted ctx i with
   | some w, some t => need (w == t) (.fundingConflict i.prevout)
   | _, _ => []) ++
  (match nwuOut i, chainOut ctx i with
   | some a, some b => need (a == b) (.fundingConflict i.prevout)
   | _, _ => [])

/-- Every input's funding, once all of them are established. -/
def fundingAll (ctx : Context) (p : Psbt) : Option (List TxOut) :=
  if p.inputs.all (fun i => (funding ctx p i).isSome) then
    some (p.inputs.filterMap (funding ctx p))
  else none

/-- Scripts this transaction spends, from established funding only, so a
host-supplied `WITNESS_UTXO` outside the Taproot exception cannot change how an
output is classified. -/
def spentScripts (ctx : Context) (p : Psbt) : List Bytes :=
  p.inputs.filterMap (fun i => (funding ctx p i).map TxOut.script)

/-! ## Inputs -/

def derivationMatches (a : Account) (k : DerivedKey) (d : Derivation) : Bool :=
  d.origin == k.origin && d.tap == (a.kind == .p2tr) && d.leafHashes.isEmpty

def internalKeyMatches (k : DerivedKey) : Option Bytes → Bool
  | none => true
  | some x => x == k.origin.key

def inputKeyAllowed (a : Account) (v : Nat) : InputKey → Bool
  | .nonWitnessUtxo | .witnessUtxo | .sighashType => true
  | .bip32Derivation => a.kind == .p2wpkh
  | .tapBip32Derivation | .tapInternalKey => a.kind == .p2tr
  | .previousTxid | .outputIndex | .sequence => v == 2
  | _ => false

/-- §5.1#5: an absent type is `SIGHASH_ALL` (or `SIGHASH_DEFAULT` for P2TR). -/
def sighashAllowed (a : Account) : Option Nat → Bool
  | none => true
  | some 1 => true
  | some 0 => a.kind == .p2tr
  | some _ => false

/-- BIP 68: disable flag (bit 31) clear and a non-zero lock value. -/
def relativeLock (seq : Nat) : Bool :=
  decide (seq < 0x80000000) && decide (seq % 0x10000 ≠ 0)

/-- BIP 68 type flag (bit 22): the lock counts time, not blocks. -/
def timeBased (seq : Nat) : Bool := seq / 0x400000 % 2 == 1

/-- §5.2: no relative lock, or a block-based one no greater than the input's
verified confirmations (BIP 326 anti-fee-sniping). -/
def relativeLockSatisfied (ctx : Context) (i : Input) : Bool :=
  !relativeLock i.sequence ||
  (!timeBased i.sequence &&
    match ctx.chain.confirmations.lookup i.prevout with
    | some c => decide (i.sequence % 0x10000 ≤ c)
    | none => false)

/-- REJECT for a time-based lock, or a block-based lock unmatured against a tip
synced within the hour; HOLD when the input's confirmations are unknown. On an
older tip an unmatured lock is left to `staleTip` (HOLD), since it may have
matured meanwhile (§5.2, §5.5). -/
def relativeLockFindings (ctx : Context) (i : Input) : List Finding :=
  if relativeLock i.sequence then
    if timeBased i.sequence then [.relativeTimelock i.prevout]
    else
      match ctx.chain.confirmations.lookup i.prevout with
      | some c => need (decide (i.sequence % 0x10000 ≤ c) ||
                        decide (ctx.chain.syncedAt + 3600 < ctx.now)) (.relativeTimelock i.prevout)
      | none => [.relativeLockAge i.prevout]
  else []

def inputFindings (ctx : Context) (p : Psbt) (i : Input) : List Finding :=
  let a := ctx.account
  fundingFindings ctx i ++
  need ((funding ctx p i).isSome) (.fundingMissing i.prevout) ++
  (match funding ctx p i with
   | none => []
   | some t =>
     match locate a t.script with
     | none => [.inputNotOwned i.prevout]
     | some k =>
       need (i.derivations.all (derivationMatches a k) && internalKeyMatches k i.tapInternalKey)
         (.inputDerivationMismatch i.prevout)) ++
  (i.keys.filter (fun k => !inputKeyAllowed a p.psbtVersion k)).map (.inputKeyNotAllowed i.prevout) ++
  need (sighashAllowed a i.sighash) (.sighashNotAllowed i.prevout) ++
  relativeLockFindings ctx i

/-! ## Outputs (§5.1#4, §5.1#6) -/

/-- Bitcoin Core's dust threshold at the default 3 sat/vB dust relay fee (§5.1#1). -/
def dustLimit : ScriptKind → Nat
  | .p2pkh => 546
  | .p2sh => 540
  | .p2wpkh => 294
  | .p2wsh | .p2tr => 330
  | .opReturn | .other => 0


inductive OutputClass where
  | payee (p : Payee)
  | change (k : DerivedKey)
  | self (k : DerivedKey)
  | unknown

def payeeOf (ctx : Context) (s : Bytes) : Option Payee :=
  ctx.payees.find? (fun e => e.scripts.contains s)

/-- Reserved by the phone's approval of another unsigned txid. -/
def reservedElsewhere (ctx : Context) (p : Psbt) (s : Bytes) : Bool :=
  ctx.chain.reserved.any (fun r => r.1 == s && r.2 != p.txid)

/-- Unused: absent from chain history and from the scripts this transaction
spends and, for a self output (external chain), not reserved by another approval.
Change may return to an address another approval reserved: a wallet keeps
offering the same change address until a payment to it is broadcast (§5.3). -/
def fresh (ctx : Context) (p : Psbt) (c : Chain) (s : Bytes) : Bool :=
  !ctx.chain.used.contains s && (c == .internal || !reservedElsewhere ctx p s) &&
    !(spentScripts ctx p).contains s

def classify (ctx : Context) (p : Psbt) (o : Output) : OutputClass :=
  match payeeOf ctx o.txout.script with
  | some e => .payee e
  | none =>
    match locate ctx.account o.txout.script with
    | some k =>
      if fresh ctx p k.chain o.txout.script then
        match k.chain with
        | .internal => .change k
        | .external => .self k
      else .unknown
    | none => .unknown

def isPayee (ctx : Context) (p : Psbt) (o : Output) : Bool :=
  match classify ctx p o with | .payee _ => true | _ => false

def isChange (ctx : Context) (p : Psbt) (o : Output) : Bool :=
  match classify ctx p o with | .change _ => true | _ => false

def isSelf (ctx : Context) (p : Psbt) (o : Output) : Bool :=
  match classify ctx p o with | .self _ => true | _ => false

def hasPayee (ctx : Context) (p : Psbt) : Bool := p.outputs.any (isPayee ctx p)

/-- A transfer to the owner's own wallet: every output is change or self, so no
payee output (§5.2). It is exempt from the per-payment and rolling debit caps,
so the §7 emergency spend always works; the fee cap still applies. -/
def ownerOnly (ctx : Context) (p : Psbt) : Bool :=
  p.outputs.all (fun o => isChange ctx p o || isSelf ctx p o)

def outputKeyAllowed (a : Account) (v : Nat) (ownerOutput : Bool) : OutputKey → Bool
  | .bip32Derivation => ownerOutput && a.kind == .p2wpkh
  | .tapBip32Derivation | .tapInternalKey => ownerOutput && a.kind == .p2tr
  | .amount | .script => v == 2
  | _ => false

def ownerMetadata (ctx : Context) (o : Output) (k : DerivedKey) : List Finding :=
  need (o.derivations.all (derivationMatches ctx.account k) &&
        internalKeyMatches k o.tapInternalKey)
    (.outputDerivationMismatch o.txout.script)

def outputFindings (ctx : Context) (p : Psbt) (o : Output) : List Finding :=
  let s := o.txout.script
  let a := ctx.account
  let owner := isChange ctx p o || isSelf ctx p o
  need (scriptKind s).standard (.nonStandardOutput s) ++
  need (decide (dustLimit (scriptKind s) ≤ o.txout.value)) (.dustOutput s) ++
  (match classify ctx p o with
   | .payee e =>
       need (decide (clock ctx p ≥ coolingEnd e)) (.payeeCoolingOff e.name) ++
       need (!o.derivations.any (fun d => d.origin.fingerprint == a.fingerprint))
         (.outputClaimsOwner s)
   | .change k => ownerMetadata ctx o k
   | .self k =>
       need (!hasPayee ctx p) (.selfInPayment s) ++ ownerMetadata ctx o k
   | .unknown =>
       [.unknownOutput s] ++
       need (!o.derivations.any (fun d => d.origin.fingerprint == a.fingerprint))
         (.outputClaimsOwner s)) ++
  (o.keys.filter (fun k => !outputKeyAllowed a p.psbtVersion owner k)).map
    (.outputKeyNotAllowed s)

/-! ## Fee and caps (§5.2) -/

def compactSize (n : Nat) : Nat :=
  if n < 253 then 1 else if n ≤ 0xffff then 3 else if n ≤ 0xffffffff then 5 else 9

/-- Nominal key-path witness bytes per input: count, then a 71-byte ECDSA
signature with sighash byte and a 33-byte key (BIP84), or one 64-byte Schnorr
signature (BIP86). -/
def nominalWitness (k : ScriptKind) : Nat :=
  if k = .p2tr then 1 + 1 + 64 else 1 + 1 + 71 + 1 + 33

/-- Size of the unsigned transaction without witness: every scriptSig is empty. -/
def baseSize (p : Psbt) : Nat :=
  4 + compactSize p.inputs.length + 41 * p.inputs.length +
  compactSize p.outputs.length +
  (p.outputs.map (fun o => 8 + compactSize o.txout.script.length + o.txout.script.length)).sum +
  4

/-- `ceil(weight / 4)` under BIP 141, with the marker and flag bytes. -/
def nominalVsize (k : ScriptKind) (p : Psbt) : Nat :=
  (4 * baseSize p + 2 + p.inputs.length * nominalWitness k + 3) / 4

def feeLimit (ctx : Context) (p : Psbt) : Nat :=
  min (ctx.rules.feeRateCap * nominalVsize ctx.account.kind p) ctx.rules.feeCap

/-- Approvals still counted in a window of `len` seconds: not voided, not this
same unsigned txid, and not yet expired on the earlier of the two clocks. -/
def counted (ctx : Context) (p : Psbt) (len : Nat) : List Approval :=
  ctx.history.filter (fun h => !h.voided && h.txid != p.txid && decide (clock ctx p < h.time + len))

def windowTotal (ctx : Context) (p : Psbt) (len : Nat) : Nat :=
  ((counted ctx p len).map Approval.debit).sum

/-- `s` is on an entry with the payee's name, so a name repeated across entries
cannot split a payment under its caps or its intended amount. -/
def onName (ctx : Context) (e : Payee) (s : Bytes) : Bool :=
  ctx.payees.any (fun f => f.name == e.name && f.scripts.contains s)

/-- Approved in the window to this payee: every earlier payment to one of its
addresses, whatever the payee was called then, and every one made under its
name, whatever the address was. So removing a payee and adding it again, with
another name or another address, does not reset its limits. -/
def payeeWindowTotal (ctx : Context) (p : Psbt) (e : Payee) (len : Nat) : Nat :=
  ((counted ctx p len).map (fun h =>
    ((h.paid.filter (fun q => q.payee == e.name || onName ctx e q.script)).map
      Paid.amount).sum)).sum

/-- Paid in this transaction to the payee. -/
def paidTo (ctx : Context) (p : Psbt) (e : Payee) : Nat :=
  sumValues ((p.outputs.filter (fun o => onName ctx e o.txout.script)).map Output.txout)

def ownerReturn (ctx : Context) (p : Psbt) : Nat :=
  sumValues ((p.outputs.filter (fun o => isChange ctx p o || isSelf ctx p o)).map Output.txout)

/-- §5.2 wallet-wide caps on the debit, which an owner-only transfer skips. -/
def debitCapFindings (ctx : Context) (p : Psbt) (debit : Nat) : List Finding :=
  if ownerOnly ctx p then [] else
  let day24 := windowTotal ctx p day + debit
  let day30 := windowTotal ctx p (30 * day) + debit
  need (decide (debit ≤ ctx.rules.paymentCap) || waived ctx p .payment) (.paymentCapExceeded debit) ++
  need (decide (day24 ≤ ctx.rules.dayCap) || waived ctx p .day) (.dayCapExceeded day24) ++
  need (decide (day30 ≤ ctx.rules.monthCap) || waived ctx p .month) (.monthCapExceeded day30)

def amountFindings (ctx : Context) (p : Psbt) (fs : List TxOut) : List Finding :=
  let inSum := sumValues fs
  let outSum := sumValues (p.outputs.map Output.txout)
  if fs.all (fun t => decide (t.value ≤ maxMoney)) &&
     p.outputs.all (fun o => decide (o.txout.value ≤ maxMoney)) &&
     decide (inSum ≤ maxMoney) && decide (outSum ≤ maxMoney) then
    if outSum ≤ inSum then
      let fee := inSum - outSum
      let debit := inSum - ownerReturn ctx p
      need (decide (fee ≤ feeLimit ctx p)) (.feeOverCap fee (feeLimit ctx p)) ++
      debitCapFindings ctx p debit
    else [.outputsExceedInputs]
  else [.amountOutOfRange]

/-- Range checks that need no complete funding: every output, the output total
and every input whose funding is established. They run even when another
input's funding is missing, so a definite violation is never hidden behind a
HOLD (§5.6). -/
def rangeFindings (ctx : Context) (p : Psbt) : List Finding :=
  need (p.outputs.all (fun o => decide (o.txout.value ≤ maxMoney)) &&
        decide (sumValues (p.outputs.map Output.txout) ≤ maxMoney) &&
        (p.inputs.filterMap (funding ctx p)).all (fun t => decide (t.value ≤ maxMoney)))
    .amountOutOfRange

/-- Amount checks while some input's funding is missing. The established inputs
are a lower bound on the input total, so a total, fee or debit that already
breaks a limit on that bound is a definite violation (§5.6). The fee limit
depends only on the account kind and the input and output counts, not on any
funding, so it applies in full. -/
def partialAmountFindings (ctx : Context) (p : Psbt) : List Finding :=
  let est := sumValues (p.inputs.filterMap (funding ctx p))
  let outSum := sumValues (p.outputs.map Output.txout)
  if est ≤ maxMoney ∧ outSum ≤ maxMoney then
    let fee := est - outSum
    let debit := est - ownerReturn ctx p
    need (decide (fee ≤ feeLimit ctx p)) (.feeOverCap fee (feeLimit ctx p)) ++
    debitCapFindings ctx p debit
  else [.amountOutOfRange]

/-- §5.2 per-payee caps, checked only for a payee this transaction pays: they
bound only the amount paid to that payee. They depend only on outputs and
history, so they also run when funding is missing. -/
def payeeCapFindings (ctx : Context) (p : Psbt) : List Finding :=
  (ctx.payees.filter (fun e => match e.cap with
      | some c => decide (c < paidTo ctx p e) && !waived ctx p (.payee e.name)
      | none => false)).map (fun e => .payeeCapExceeded e.name) ++
  (ctx.payees.filter (fun e => match e.dayCap with
      | some c => decide (0 < paidTo ctx p e) &&
          decide (c < payeeWindowTotal ctx p e day + paidTo ctx p e) &&
          !waived ctx p (.payeeDay e.name)
      | none => false)).map (fun e => .payeeDayCapExceeded e.name) ++
  (ctx.payees.filter (fun e => match e.monthCap with
      | some c => decide (0 < paidTo ctx p e) &&
          decide (c < payeeWindowTotal ctx p e (30 * day) + paidTo ctx p e) &&
          !waived ctx p (.payeeMonth e.name)
      | none => false)).map (fun e => .payeeMonthCapExceeded e.name)

/-! ## Transaction-level rules -/

/-- The tip that sets the locktime lower bound: the tip at Confirm when
releasing a timed hold, since a day is about 144 blocks (§5.6). -/
def lockFloorTip (ctx : Context) (p : Psbt) : Nat :=
  match holdFor ctx p with
  | some h => h.tipAtConfirm
  | none => ctx.chain.tip

def locktimeAllowed (ctx : Context) (p : Psbt) : Bool :=
  let lt := p.locktime
  lt == 0 ||
  (decide (lt < 500000000) && decide (lockFloorTip ctx p - 100 ≤ lt) && decide (lt ≤ ctx.chain.tip))

def signalsRbf (p : Psbt) : Bool := p.inputs.any (fun i => decide (i.sequence < 0xfffffffe))

def globalKeyAllowed (v : Nat) : GlobalKey → Bool
  | .unsignedTx => v == 0
  | .version => true
  | .txVersion | .fallbackLocktime | .inputCount | .outputCount => v == 2
  | .txModifiable f => v == 2 && f == 0
  | _ => false

def txFindings (ctx : Context) (p : Psbt) : List Finding :=
  let a := ctx.account
  need (a.kind == .p2wpkh || a.kind == .p2tr) .unsupportedAccount ++
  need (p.psbtVersion == 0 || p.psbtVersion == 2) .unsupportedPsbtVersion ++
  need (decide (a.window .external ≤ 1000) && decide (a.window .internal ≤ 1000)) .windowTooLarge ++
  need (decide (ctx.now ≤ ctx.chain.syncedAt + day)) .staleChainData ++
  -- §5.5, §5.6: a nonzero locktime, a BIP 68 relative lock or a timed-hold release
  -- needs a tip synced within the hour.
  need ((p.locktime == 0 && !p.inputs.any (fun i => relativeLock i.sequence) &&
         (holdFor ctx p).isNone) ||
        decide (ctx.now ≤ ctx.chain.syncedAt + 3600)) .staleTip ++
  need (!p.inputs.isEmpty) .noInputs ++
  need (!p.outputs.isEmpty) .noOutputs ++
  (p.globalKeys.filter (fun k => !globalKeyAllowed p.psbtVersion k)).map .globalKeyNotAllowed ++
  need (p.txVersion == 2) .versionNotTwo ++
  need (locktimeAllowed ctx p) .locktimeNotAllowed ++
  need (ctx.rules.allowRbf || !signalsRbf p) .rbfNotAllowed ++
  need (decide ((p.outputs.filter (isChange ctx p)).length ≤ 1)) .splitChange

/-- One finding for each input whose outpoint appears more than once. -/
def duplicateFindings (p : Psbt) : List Finding :=
  let ops := p.inputs.map Input.prevout
  (ops.filter (fun o => decide (1 < ops.count o))).map .duplicateInput

/-- §5.2 intended payment: when the owner entered or scanned one, the named
payee must be enrolled, the transaction must have exactly one payee output and
it must pay that payee exactly the intended amount. For a BIP 21 request that
output's script must also be the request's address. No other enrolled payee
may be paid. -/
def intendedFindings (ctx : Context) (p : Psbt) : List Finding :=
  match ctx.intended with
  | none => []
  | some i =>
    let n := i.payee
    let pays := p.outputs.filter (fun o => (payeeOf ctx o.txout.script).isSome)
    (match ctx.payees.find? (fun e => e.name == n) with
     | some e => need (paidTo ctx p e == i.amount) (.intendedAmountMismatch n)
     | none => [.intendedAmountMismatch n]) ++
    need (pays.length == 1) (.intendedOutputCount n) ++
    (match i.script with
     | some s => need (pays.all (fun o => o.txout.script == s)) (.intendedScriptMismatch n)
     | none => []) ++
    (p.outputs.filter (fun o => match payeeOf ctx o.txout.script with
        | some e => e.name != n
        | none => false)).map (fun o => .unintendedPayee o.txout.script)

/-- Every finding, in a fixed order. -/
def findings (ctx : Context) (p : Psbt) : List Finding :=
  txFindings ctx p ++
  holdFindings ctx p ++
  intendedFindings ctx p ++
  duplicateFindings p ++
  rangeFindings ctx p ++
  payeeCapFindings ctx p ++
  p.inputs.flatMap (inputFindings ctx p) ++
  p.outputs.flatMap (outputFindings ctx p) ++
  (match fundingAll ctx p with
   | some fs => amountFindings ctx p fs
   | none => partialAmountFindings ctx p)

/-- **The checker rules.** -/
def check (ctx : Context) (p : Psbt) : Decision := verdict (findings ctx p)

/-- What the decoder hands over. A parse failure or a structural defect in the
bytes (§5.1#1) is `malformed`; anything the decoder cannot read is
`unsupported`. -/
inductive DecodeResult where
  | ok (p : Psbt)
  | malformed
  | unsupported

def checkDecoded (ctx : Context) : DecodeResult → Decision
  | .ok p => check ctx p
  | .malformed => .reject
  | .unsupported => .hold

/-! ## Statements proved in `RulesProofs.lean`

Each statement is stated for any checker `chk` (or waiver `w`) and then applied
to `check` (or `waived`), so `RulesProofs.lean` can show both that it holds for
the rules and that a permissive candidate, such as accept-all, fails it. -/

/-- MATCH means no finding at all. -/
def MatchIffNoFindingsFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .matched ↔ findings ctx p = []

def MatchIffNoFindingsStmt : Prop := MatchIffNoFindingsFor check

/-- Any REJECT finding makes the decision REJECT, whatever else is missing. -/
def RejectDominatesFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p f, f ∈ findings ctx p → f.severity = .reject → chk ctx p = .reject

def RejectDominatesStmt : Prop := RejectDominatesFor check

/-- WAIT means there are findings and every one of them is a cooling-off, cap or
running-hold finding: nothing else is wrong and no evidence is missing. -/
def WaitOnlyFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .wait ↔
    findings ctx p ≠ [] ∧ ∀ f ∈ findings ctx p, f.severity = .wait

def WaitOnlyStmt : Prop := WaitOnlyFor check

/-- A cap counts as met only through a hold record for this exact unsigned
transaction that lists it with a limit no higher than its limit now, once 24
hours have passed since Confirm on the phone clock and on the median time past
of a tip synced within the hour. -/
def WaiverFor (w : Context → Psbt → CapKind → Bool) : Prop :=
  ∀ ctx p c, w ctx p c = true →
    ∃ h, ctx.hold = some h ∧ h.txid = p.txid ∧
      (∃ v, (c, v) ∈ h.caps ∧ ∃ l, capLimit ctx c = some l ∧ v ≤ l) ∧
      ctx.now ≤ ctx.chain.syncedAt + 3600 ∧
      h.confirmedAt + day ≤ ctx.now ∧ h.confirmedAt + day ≤ ctx.chain.mtp

def WaiverStmt : Prop := WaiverFor waived

/-- On MATCH every output is an enrolled payee past its cooling-off (on both
clocks when releasing a hold), the one fresh change output on
the internal chain inside the window, or a fresh self output in a transaction
with no payee. Fresh: not in chain history, not spent by this transaction and,
for a self output, not reserved by another approval. -/
def MatchOutputsFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .matched → ∀ o ∈ p.outputs,
    (∃ e ∈ ctx.payees, o.txout.script ∈ e.scripts ∧ coolingEnd e ≤ clock ctx p) ∨
    (∃ k ∈ ctx.account.keys, k.script = o.txout.script ∧ k.index < bound ctx.account k.chain ∧
      o.txout.script ∉ ctx.chain.used ∧
      (k.chain = .internal ∨ reservedElsewhere ctx p o.txout.script = false) ∧
      o.txout.script ∉ spentScripts ctx p ∧
      (k.chain = .internal ∨ ∀ o' ∈ p.outputs, payeeOf ctx o'.txout.script = none))

def MatchOutputsStmt : Prop := MatchOutputsFor check

/-- On MATCH every input is funded by established evidence that pays one of the
owner's derived scripts, the fee is within both fee caps, and the debit is
within the per-payment and rolling caps unless the transfer is owner-only, and
every payee this transaction pays within its own caps, except a cap a released
timed hold covers (`WaiverStmt`). Inputs spend distinct outpoints, so no funding output is counted twice, and
there is at least one input and one output. -/
def MatchAmountsFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .matched →
    ∃ fs, fundingAll ctx p = some fs ∧
      (∀ t ∈ fs, (locate ctx.account t.script).isSome) ∧
      sumValues (p.outputs.map Output.txout) ≤ sumValues fs ∧
      sumValues fs ≤ maxMoney ∧
      sumValues fs - sumValues (p.outputs.map Output.txout) ≤ ctx.rules.feeCap ∧
      sumValues fs - sumValues (p.outputs.map Output.txout) ≤
        ctx.rules.feeRateCap * nominalVsize ctx.account.kind p ∧
      (ownerOnly ctx p = true ∨
        ((sumValues fs - ownerReturn ctx p ≤ ctx.rules.paymentCap ∨ waived ctx p .payment) ∧
         (windowTotal ctx p day + (sumValues fs - ownerReturn ctx p) ≤ ctx.rules.dayCap ∨
           waived ctx p .day) ∧
         (windowTotal ctx p (30 * day) + (sumValues fs - ownerReturn ctx p) ≤ ctx.rules.monthCap ∨
           waived ctx p .month))) ∧
      (p.inputs.map Input.prevout).Nodup ∧ p.inputs ≠ [] ∧ p.outputs ≠ [] ∧
      (∀ e ∈ ctx.payees, ∀ c, e.cap = some c → paidTo ctx p e ≤ c ∨ waived ctx p (.payee e.name)) ∧
      (∀ e ∈ ctx.payees, ∀ c, e.dayCap = some c → paidTo ctx p e = 0 ∨
        payeeWindowTotal ctx p e day + paidTo ctx p e ≤ c ∨ waived ctx p (.payeeDay e.name)) ∧
      (∀ e ∈ ctx.payees, ∀ c, e.monthCap = some c → paidTo ctx p e = 0 ∨
        payeeWindowTotal ctx p e (30 * day) + paidTo ctx p e ≤ c ∨ waived ctx p (.payeeMonth e.name))

def MatchAmountsStmt : Prop := MatchAmountsFor check

/-- What the approvals of the last `len` seconds paid to `scripts`, by address
alone: the payee names they were made under play no part. -/
def approvedTo (ctx : Context) (p : Psbt) (scripts : List Bytes) (len : Nat) : Nat :=
  ((ctx.history.filter (fun h =>
      !h.voided && h.txid != p.txid && decide (clock ctx p < h.time + len))).map
    (fun h => ((h.paid.filter (fun q => scripts.contains q.script)).map Paid.amount).sum)).sum

/-- What `p` pays to `scripts`. -/
def paysTo (p : Psbt) (scripts : List Bytes) : Nat :=
  ((p.outputs.filter (fun o => scripts.contains o.txout.script)).map (fun o => o.txout.value)).sum

/-- A payee's rolling caps follow its addresses. On MATCH, what this transaction
pays to a payee's addresses and what was approved to them in the window stay
within the cap together, whatever the payee was called then, except a cap a
released timed hold covers. -/
def MatchAddressCapsFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .matched → ∀ e ∈ ctx.payees, 0 < paysTo p e.scripts →
    (∀ c, e.dayCap = some c →
      approvedTo ctx p e.scripts day + paysTo p e.scripts ≤ c ∨ waived ctx p (.payeeDay e.name)) ∧
    (∀ c, e.monthCap = some c →
      approvedTo ctx p e.scripts (30 * day) + paysTo p e.scripts ≤ c ∨
        waived ctx p (.payeeMonth e.name))

def MatchAddressCapsStmt : Prop := MatchAddressCapsFor check

/-- On MATCH the device-silent fields follow the rules: version 2, an allowed
absolute locktime, any BIP 68 lock block-based and matured, at most one change output, and
only `SIGHASH_ALL` (or `SIGHASH_DEFAULT` on P2TR). -/
def MatchSilentFieldsFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .matched →
    p.txVersion = 2 ∧ locktimeAllowed ctx p = true ∧
    (∀ i ∈ p.inputs, relativeLockSatisfied ctx i = true ∧ sighashAllowed ctx.account i.sighash = true) ∧
    (p.outputs.filter (isChange ctx p)).length ≤ 1 ∧
    (ctx.rules.allowRbf = false → signalsRbf p = false)

def MatchSilentFieldsStmt : Prop := MatchSilentFieldsFor check

/-- On MATCH every output is at or above its dust threshold, and with an
intended payment there is exactly one payee output, it pays the named enrolled
payee exactly the intended amount, and for a BIP 21 request its script is the
request's address. -/
def MatchPayeeAmountsFor (chk : Context → Psbt → Decision) : Prop :=
  ∀ ctx p, chk ctx p = .matched →
    (∀ o ∈ p.outputs, dustLimit (scriptKind o.txout.script) ≤ o.txout.value) ∧
    (∀ i, ctx.intended = some i →
      (∃ e ∈ ctx.payees, e.name = i.payee ∧ paidTo ctx p e = i.amount) ∧
      (p.outputs.filter (fun o => (payeeOf ctx o.txout.script).isSome)).length = 1 ∧
      (∀ o ∈ p.outputs, ∀ e, payeeOf ctx o.txout.script = some e →
        e.name = i.payee ∧ ∀ s, i.script = some s → o.txout.script = s))

def MatchPayeeAmountsStmt : Prop := MatchPayeeAmountsFor check

end Aegis.Checker

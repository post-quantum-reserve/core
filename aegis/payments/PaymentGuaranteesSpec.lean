-- Candidate statements only. Do not edit these definitions in a proof change.
-- The independently reviewed Bitcoin interpretation supplies Facts, never the wallet.
namespace Aegis.Payment

abbrev Bytes := List UInt8
-- The 32-byte previous txid in wire (internal) byte order, as serialized in an
-- outpoint: the reverse of RPC display hex. Facts, Instruction and Evidence share it.
abbrev Point := Bytes × Nat

structure Output where
  script : Bytes
  sats : Nat
  deriving DecidableEq

abbrev isP2wpkh (s : Bytes) : Prop :=
  s.length = 22 ∧ s.take 2 = [0x00, 0x14]

structure Instruction where
  network : Bytes
  -- The holder's watch-only account (descriptor) and the change index it names.
  account : Bytes
  changeIndex : Nat
  recipient : Output
  allowed : List Point
  feeCap : Nat
  debitCap : Nat

-- An independent, canonical decode of the entire unsigned byte string.
-- Raw transaction bytes do not encode a network; witness-bearing serializations
-- decode with `noWitness = false` (or `none` under a strict non-SegWit decoder).
structure Facts where
  raw : Bytes
  refs : List Point
  outputs : List Output
  version : Nat
  locktime : Nat
  sequences : List Nat
  emptyScripts : Bool
  noWitness : Bool

-- Verified network context, previous transaction hash, selected output
-- (script and amount) and spendability are required before supplying `some`.
-- Unverified facts map to `none`. Ownership is not taken on trust from here:
-- `Ownership` below checks every funding script and the change script against
-- scripts derived from `Instruction.account`.
structure Evidence where
  network : Option Bytes
  coin : Point → Option Output
  changeScript : Option Bytes
  authenticated : Bool
  fresh : Bool

inductive Status where
  | hold | reject | matched
  deriving DecidableEq

structure Report where
  status : Status
  payment : Option Output
  change : Option Output
  fee : Option Nat
  debit : Option Nat
  approved : Option Bytes
  deriving DecidableEq

def Limit := 21000000 * 100000000

-- P1. One P2WPKH payee, one distinct independently established P2WPKH change
-- output, no extras, and no reuse of a spent funding script as change.
def PaymentIntegrity (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  isP2wpkh i.recipient.script ∧ 0 < i.recipient.sats ∧ i.recipient.sats ≤ Limit ∧
  ∃ c : Output, e.changeScript = some c.script ∧ isP2wpkh c.script ∧
    c.script ≠ i.recipient.script ∧
    (∀ pt ∈ t.refs, ∀ prev, e.coin pt = some prev → prev.script ≠ c.script) ∧
    0 < c.sats ∧ c.sats ≤ Limit ∧
    r.payment = some i.recipient ∧ r.change = some c ∧
    (t.outputs = [i.recipient, c] ∨ t.outputs = [c, i.recipient])

-- P2. Additive equalities over distinct verified funding outputs prevent
-- truncated natural subtraction or duplicate references hiding a deficit.
def Conservation (t : Facts) (e : Evidence) (r : Report) : Prop :=
  1 ≤ t.refs.length ∧ t.refs.Nodup ∧
  ∃ (coins : List Output) (c : Output) (fee debit : Nat),
    coins.length = t.refs.length ∧
    (∀ pair ∈ t.refs.zip coins,
      e.coin pair.1 = some pair.2 ∧ isP2wpkh pair.2.script ∧
        0 < pair.2.sats ∧ pair.2.sats ≤ Limit) ∧
    (coins.map Output.sats).sum ≤ Limit ∧
    c ∈ t.outputs ∧ e.changeScript = some c.script ∧
    r.change = some c ∧ r.fee = some fee ∧ r.debit = some debit ∧
    (coins.map Output.sats).sum = (t.outputs.map Output.sats).sum + fee ∧
    (coins.map Output.sats).sum = c.sats + debit

-- P3. Authenticated fresh context, network, distinct ordered outpoints, a
-- non-hardened BIP 32 change index, unsigned profile and inclusive fee and
-- debit caps within the money range.
def Authority (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  e.authenticated = true ∧ e.fresh = true ∧ e.network = some i.network ∧
  i.feeCap ≤ Limit ∧ i.debitCap ≤ Limit ∧ i.changeIndex < 2147483648 ∧
  t.refs = i.allowed ∧ t.refs.Nodup ∧ 1 ≤ t.refs.length ∧ t.refs.length ≤ 3 ∧
  (∀ pt ∈ t.refs, pt.1.length = 32 ∧ pt.2 < 4294967296) ∧
  t.version = 2 ∧ t.locktime = 0 ∧ t.emptyScripts = true ∧ t.noWitness = true ∧
  t.sequences = List.replicate t.refs.length 4294967295 ∧
  ∃ fee debit, r.fee = some fee ∧ r.debit = some debit ∧
    fee ≤ i.feeCap ∧ debit ≤ i.debitCap

-- P4. Independent reading of the emitted summary must recover every displayed
-- fact, including ordered outpoints and outputs and the distinction between
-- absent and zero. `View` has no approval field. On a match the approved bytes
-- are determined by `refs` and `outputs` under the P3 profile, so P4 does not
-- hide them; it rules out a separate approval token. The reference `readView`
-- must be canonical: it accepts only the exact encoding of one View and rejects
-- extra fields and trailing bytes.
structure View where
  network : Option Bytes
  status : Status
  refs : List Point
  outputs : List Output
  payment : Option Output
  change : Option Output
  fee : Option Nat
  debit : Option Nat
  deriving DecidableEq

def Presentation (network : Option Bytes) (refs : List Point) (outputs : List Output)
    (r : Report) (rendered : Bytes) (readView : Bytes → Option View) : Prop :=
  readView rendered =
    some ⟨network, r.status, refs, outputs, r.payment, r.change, r.fee, r.debit⟩

-- P5. Events refer to one attempt. Check the exact signed bytes that would
-- be submitted. The Bitcoin oracle checks every witness against the bound coin
-- (both funding script and amount). `returned` is what the signer handed back,
-- not what the host chose to record. The last two clauses require host progress:
-- a host that never requests signing on a match, or that receives a valid signed
-- return and does not submit it, does not satisfy P5. P5 cannot require the
-- signer to answer: a match whose signer never returns (the holder cancels on the
-- device, or it disconnects) is the allowed incomplete trace
-- `⟨some t.raw, none, none⟩`, and nothing is broadcast.
structure Execution where
  requested : Option Bytes
  returned : Option Bytes
  submitted : Option Bytes

def ExecutionIntegrity (t : Facts) (r : Report) (x : Execution)
    (strip : Bytes → Option Bytes) (allSignatures : Bytes → Prop) : Prop :=
  (∀ u, x.requested = some u → r.status = .matched ∧ r.approved = some u ∧ u = t.raw) ∧
  (∀ s, x.returned = some s → x.requested = some t.raw) ∧
  (∀ s, x.submitted = some s → x.requested = some t.raw ∧ x.returned = some s ∧
    strip s = some t.raw ∧ allSignatures s) ∧
  (r.status = .matched → x.requested = some t.raw) ∧
  (∀ s, x.returned = some s → strip s = some t.raw → allSignatures s →
    x.submitted = some s)

-- A candidate that always refuses cannot implement this specification.
def Valid (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  PaymentIntegrity i e t r ∧ Conservation t e r ∧ Authority i e t r

-- Funding and change belong to the instruction's account. `owned` holds for the
-- scripts derived from `Instruction.account` (receive and change branches) and
-- `change` is the script derived at `Instruction.changeIndex`. `PaymentContract`
-- fixes both from the reference derivation. At the V5 kernel boundary, which
-- makes no hashing or curve calls, they are inputs that step 2 code derives, an
-- assumption stated with the theorem (verification.md step 4).
def Ownership (owned : Bytes → Prop) (change : Option Bytes)
    (e : Evidence) (t : Facts) : Prop :=
  e.changeScript = change ∧ ∀ pt ∈ t.refs, ∀ o, e.coin pt = some o → owned o.script

-- Value paid to script `s`, summed over every output that pays it.
def keptBy (s : Bytes) (t : Facts) : Nat :=
  ((t.outputs.filter (fun o => decide (o.script = s))).map Output.sats).sum

-- Authenticated, fresh evidence on the instruction's network that verifies
-- every distinct funding coin. `total` is then fixed by the evidence.
def VerifiedFunding (i : Instruction) (e : Evidence) (t : Facts) (total : Nat) : Prop :=
  e.authenticated = true ∧ e.fresh = true ∧ e.network = some i.network ∧
  1 ≤ t.refs.length ∧ t.refs.Nodup ∧
  ∃ coins : List Output, coins.length = t.refs.length ∧
    (∀ pair ∈ t.refs.zip coins,
      e.coin pair.1 = some pair.2 ∧ isP2wpkh pair.2.script ∧
        0 < pair.2.sats ∧ pair.2.sats ≤ Limit) ∧
    (coins.map Output.sats).sum = total ∧ total ≤ Limit

-- On refusal, no approval bytes may be emitted and missing evidence must never
-- be reported as zero or fabricated amounts. Each reported amount is the unique
-- value the transaction and authenticated evidence determine: a payee or change
-- output is shown only when it is the sole output to its script, and debit
-- subtracts everything paid to the established change script. When no output
-- pays that script (for example a substituted change output), debit is the
-- whole verified input total.
def RefusalFieldsValid (change : Option Bytes)
    (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  r.approved = none ∧
  (∀ pay, r.payment = some pay → pay = i.recipient ∧
    t.outputs.filter (fun o => decide (o.script = i.recipient.script)) = [pay]) ∧
  (∀ c, r.change = some c → e.authenticated = true ∧ e.fresh = true ∧
    ∃ s, change = some s ∧ e.changeScript = some s ∧ t.outputs.filter (fun o => decide (o.script = s)) = [c]) ∧
  (∀ fee, r.fee = some fee → ∃ total, VerifiedFunding i e t total ∧
    total = (t.outputs.map Output.sats).sum + fee) ∧
  (∀ debit, r.debit = some debit → ∃ total s, VerifiedFunding i e t total ∧
    change = some s ∧ e.changeScript = some s ∧ total = keptBy s t + debit)

-- Foreign funding or change evidence is never matched, and completeness
-- applies only to owned funding and the instruction's change script.
def DecisionContract (owned : Bytes → Prop) (change : Option Bytes)
    (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  (r.status = .matched → Valid i e t r ∧ Ownership owned change e t ∧
    r.approved = some t.raw) ∧
  (r.status ≠ .matched → RefusalFieldsValid change i e t r) ∧
  ((Ownership owned change e t ∧ ∃ witness, Valid i e t witness) → r.status = .matched)

-- Outpoints and outputs of the supported unsigned profile (P1 and P3 shape).
def InProfile (refs : List Point) (outs : List Output) : Prop :=
  refs.Nodup ∧ 1 ≤ refs.length ∧ refs.length ≤ 3 ∧
  (∀ pt ∈ refs, pt.1.length = 32 ∧ pt.2 < 4294967296) ∧
  outs.length = 2 ∧ (∀ o ∈ outs, isP2wpkh o.script ∧ 0 < o.sats ∧ o.sats ≤ Limit)

-- Reference functions, fixed independently of the candidate, with the
-- assumptions that bind them to Bitcoin bytes. Without these a decoder that
-- returns `none` everywhere, or a signature oracle that accepts nothing, would
-- make the contract hold for a candidate that never pays. `serialize` is the
-- canonical non-witness encoding of the profile (version 2, final sequences,
-- empty scriptSigs, locktime 0), and `witnessed u w` is the BIP 144 encoding of
-- `u` with witness stack `w[j]` on input `j` (BIP 144 uses it only when some
-- stack is non-empty). `owns a s` holds when `s` is a P2WPKH script derived
-- from account `a`, and `changeAt a n` is its change script at index `n`, or
-- `none` when `a` is not a valid account or `n` is hardened. `checkSig o u j w` is the BIP 143 check of stack `w` on
-- input `j` of unsigned `u`: `w = [sig, key]`, `o.script` is the P2WPKH of
-- `key`, and `sig` is a strict-DER, low-S, SIGHASH_ALL signature over the
-- digest that commits to `o.sats`. The laws below rule out degenerate choices
-- (an identity `strip`, a check that passes an empty or malformed stack or a key
-- that does not match the coin, a non-P2WPKH owned script). That `hash160`,
-- `sighash`, `ecdsaVerify`, `owns` and `changeAt` are the real HASH160, BIP 143,
-- secp256k1 and BIP 32 semantics is still an assumption: laws over free
-- functions admit permissive models. Concrete Lean definitions are tracked in
-- #252 and must land before any refinement proof (verification.md step 1).
structure Reference where
  decode : Bytes → Option Facts
  serialize : List Point → List Output → Bytes
  readView : Bytes → Option View
  render : View → Bytes
  witnessed : Bytes → List (List Bytes) → Bytes
  strip : Bytes → Option Bytes
  checkSig : Output → Bytes → Nat → List Bytes → Prop
  owns : Bytes → Bytes → Prop
  changeAt : Bytes → Nat → Option Bytes
  -- HASH160, the BIP 143 SIGHASH_ALL digest of input `j` spending coin `o`, and
  -- strict-DER low-S ECDSA verification over secp256k1.
  hash160 : Bytes → Bytes
  sighash : Bytes → Nat → Output → Bytes
  ecdsaVerify : Bytes → Bytes → Bytes → Prop
  -- Decoding never invents bytes, and every profile transaction decodes to its fields.
  decode_raw : ∀ raw t, decode raw = some t → t.raw = raw
  decode_profile : ∀ refs outs, InProfile refs outs →
    decode (serialize refs outs) = some ⟨serialize refs outs, refs, outs, 2, 0,
      List.replicate refs.length 4294967295, true, true⟩
  -- A profile result names the only bytes that encode it.
  decode_faithful : ∀ raw t, decode raw = some t → InProfile t.refs t.outputs →
    t.version = 2 → t.locktime = 0 → t.emptyScripts = true → t.noWitness = true →
    t.sequences = List.replicate t.refs.length 4294967295 →
    raw = serialize t.refs t.outputs
  -- The summary reader is canonical: one encoding per View, nothing extra.
  readView_render : ∀ v, readView (render v) = some v
  readView_canonical : ∀ b v, readView b = some v → b = render v
  -- Stripping removes witnesses and nothing else. A witness encoding with a
  -- non-empty stack differs from the unsigned bytes (so `strip` is not the
  -- identity) and keeps every stack (so witnesses cannot be dropped).
  strip_witnessed : ∀ u t w, decode u = some t → w.length = t.refs.length →
    (∃ stack ∈ w, stack ≠ []) → strip (witnessed u w) = some u
  strip_sound : ∀ s u, strip s = some u →
    ∃ w, (∃ stack ∈ w, stack ≠ []) ∧ s = witnessed u w
  witnessed_ne : ∀ u w, (∃ stack ∈ w, stack ≠ []) → witnessed u w ≠ u
  witnessed_inj : ∀ u w₁ w₂, (∃ stack ∈ w₁, stack ≠ []) → (∃ stack ∈ w₂, stack ≠ []) →
    witnessed u w₁ = witnessed u w₂ → w₁ = w₂
  -- A verifying stack is exactly `[sig ++ [0x01], key]`: a 33-byte compressed
  -- key whose HASH160 is the coin's P2WPKH program, and a SIGHASH_ALL signature
  -- that verifies over the digest committing to the coin's script and amount.
  checkSig_shape : ∀ o u j w, checkSig o u j w → ∃ sig key,
    w = [sig ++ [0x01], key] ∧ key.length = 33 ∧ (hash160 key).length = 20 ∧
    o.script = [0x00, 0x14] ++ hash160 key ∧ ecdsaVerify key (sighash u j o) sig
  checkSig_empty : ∀ o u j, ¬ checkSig o u j []
  -- Owned scripts are P2WPKH.
  owns_p2wpkh : ∀ a s, owns a s → isP2wpkh s
  owns_change : ∀ a n s, changeAt a n = some s → owns a s
  changeAt_hardened : ∀ a n, 2147483648 ≤ n → changeAt a n = none
  -- Some account owns a script other than one of its change scripts, so
  -- `Valid ∧ Ownership` is satisfiable and `signable` has force.
  account_supply : ∃ a n s₀ s₁, owns a s₀ ∧ changeAt a n = some s₁ ∧ s₀ ≠ s₁
  -- An honest signer can sign every input of any owned payment that satisfies P1-P3.
  signable : ∀ i e t r, decode t.raw = some t → Valid i e t r →
    Ownership (owns i.account) (changeAt i.account i.changeIndex) e t →
    ∃ w : List (List Bytes), w.length = t.refs.length ∧
      ∀ j, ∀ pt ∈ t.refs[j]?, ∀ stack ∈ w[j]?, ∃ o, e.coin pt = some o ∧
        checkSig o t.raw j stack

-- Every input of the signed bytes carries a witness that verifies against its
-- bound coin, and the bytes are exactly `t.raw` plus those witnesses.
def AllSignatures (ref : Reference) (e : Evidence) (t : Facts) (s : Bytes) : Prop :=
  ∃ w : List (List Bytes), s = ref.witnessed t.raw w ∧ w.length = t.refs.length ∧
    ∀ j, ∀ pt ∈ t.refs[j]?, ∀ stack ∈ w[j]?, ∃ o, e.coin pt = some o ∧
      ref.checkSig o t.raw j stack

-- V5 kernel boundary: raw unsigned transaction bytes + P1-P3 decision (P4 and
-- P5 excluded). Decoding uses the reference decoder and its laws. The kernel
-- receives `owned` and `change` as inputs derived by step 2 code, so V5 must
-- prove this for every `owned` and `change`, never for a chosen instance.
def KernelContract (ref : Reference)
    (owned : Bytes → Prop) (change : Option Bytes)
    (i : Instruction) (e : Evidence) (raw : Bytes) (r : Report) : Prop :=
  match ref.decode raw with
  | none => r.status ≠ .matched ∧ r.payment = none ∧ r.change = none ∧
            r.fee = none ∧ r.debit = none ∧ r.approved = none
  | some t => t.raw = raw ∧ DecisionContract owned change i e t r

-- A malformed or unsupported input must never reach the signer.
def PaymentContract (ref : Reference)
    (i : Instruction) (e : Evidence) (raw rendered : Bytes)
    (r : Report) (x : Execution) : Prop :=
  KernelContract ref (ref.owns i.account) (ref.changeAt i.account i.changeIndex) i e raw r ∧
  match ref.decode raw with
  | none => Presentation e.network [] [] r rendered ref.readView ∧
            x.requested = none ∧ x.returned = none ∧ x.submitted = none
  | some t => Presentation e.network t.refs t.outputs r rendered ref.readView ∧
              ExecutionIntegrity t r x ref.strip (AllSignatures ref e t)

end Aegis.Payment

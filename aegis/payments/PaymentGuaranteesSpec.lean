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
-- (script and amount), owner and spendability are required before supplying
-- `some`. Unverified facts map to `none`.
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

-- P3. Authenticated fresh context, network, distinct ordered outpoints,
-- unsigned profile and inclusive fee and debit caps within the money range.
def Authority (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  e.authenticated = true ∧ e.fresh = true ∧ e.network = some i.network ∧
  i.feeCap ≤ Limit ∧ i.debitCap ≤ Limit ∧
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
-- (both funding script and amount). The last two clauses require progress, so a
-- host that never requests signing on a match, or drops a valid signed return,
-- does not satisfy P5. An attempt the holder cancels is outside this contract.
structure Execution where
  requested : Option Bytes
  returned : Option Bytes
  submitted : Option Bytes

def ExecutionIntegrity (t : Facts) (e : Evidence) (r : Report) (x : Execution)
    (strip : Bytes → Option Bytes) (allSignatures : Evidence → Bytes → Prop) : Prop :=
  (∀ u, x.requested = some u → r.status = .matched ∧ r.approved = some u ∧ u = t.raw) ∧
  (∀ s, x.returned = some s → x.requested = some t.raw) ∧
  (∀ s, x.submitted = some s → x.requested = some t.raw ∧ x.returned = some s ∧
    strip s = some t.raw ∧ allSignatures e s) ∧
  (r.status = .matched → x.requested = some t.raw) ∧
  (∀ s, x.returned = some s → strip s = some t.raw → allSignatures e s →
    x.submitted = some s)

-- A candidate that always refuses cannot implement this specification.
def Valid (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  PaymentIntegrity i e t r ∧ Conservation t e r ∧ Authority i e t r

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
def RefusalFieldsValid (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  r.approved = none ∧
  (∀ pay, r.payment = some pay → pay = i.recipient ∧
    t.outputs.filter (fun o => decide (o.script = i.recipient.script)) = [pay]) ∧
  (∀ c, r.change = some c → e.authenticated = true ∧ e.fresh = true ∧
    ∃ s, e.changeScript = some s ∧ t.outputs.filter (fun o => decide (o.script = s)) = [c]) ∧
  (∀ fee, r.fee = some fee → ∃ total, VerifiedFunding i e t total ∧
    total = (t.outputs.map Output.sats).sum + fee) ∧
  (∀ debit, r.debit = some debit → ∃ total s, VerifiedFunding i e t total ∧
    e.changeScript = some s ∧ total = keptBy s t + debit)

def DecisionContract (i : Instruction) (e : Evidence) (t : Facts) (r : Report) : Prop :=
  (r.status = .matched → Valid i e t r ∧ r.approved = some t.raw) ∧
  (r.status ≠ .matched → RefusalFieldsValid i e t r) ∧
  ((∃ witness, Valid i e t witness) → r.status = .matched)

-- V5 kernel boundary: raw unsigned transaction bytes + P1-P3 decision (P4 and P5 excluded).
def KernelContract (decode : Bytes → Option Facts)
    (i : Instruction) (e : Evidence) (raw : Bytes) (r : Report) : Prop :=
  match decode raw with
  | none => r.status ≠ .matched ∧ r.payment = none ∧ r.change = none ∧
            r.fee = none ∧ r.debit = none ∧ r.approved = none
  | some t => t.raw = raw ∧ DecisionContract i e t r

-- Reference decoding and validation functions must be fixed independently of
-- the candidate. A malformed or unsupported input must never reach the signer.
def PaymentContract (decode : Bytes → Option Facts)
    (readView : Bytes → Option View) (strip : Bytes → Option Bytes)
    (allSignatures : Evidence → Bytes → Prop)
    (i : Instruction) (e : Evidence) (raw rendered : Bytes)
    (r : Report) (x : Execution) : Prop :=
  KernelContract decode i e raw r ∧
  match decode raw with
  | none => Presentation e.network [] [] r rendered readView ∧
            x.requested = none ∧ x.returned = none ∧ x.submitted = none
  | some t => Presentation e.network t.refs t.outputs r rendered readView ∧
              ExecutionIntegrity t e r x strip allSignatures

end Aegis.Payment

/-
CodecSpec.lean

Spec-locked wire encodings and hash inputs of
`rfcs/specs/wave2-tier1-consensus.md` (`v5.7`), tracked in #87:

* §2.1 the 144 B header, §2.2 the two `SHA3-256` stages of `pow_hash`, §2.3
  the `SHA3-256` domain-tag registry;
* §3.3 `canonicalNBits`, checked at wire decode for every header;
* §4.1 outputs, §4.2 `BaseTx`, witnesses, transactions and block framing;
* §4.4 the 228 B sighash preimage and §4.4.1 its five sub-digests.

How to read it. A `Codec` is an encoder plus a decoder that returns the
unread rest. `Lawful` says that decoding inverts encoding and that nothing
else decodes. `LayoutStmt` writes out the bytes of every encoding. Together
they fix each codec completely: the layout fixes the encoder, and a lawful
decoder is determined by its encoder.

Scope:

* Integers are bounded `Nat`s. Agreement with the Rust codec in
  `crates/core-types/src/codec.rs` is sampled by `vectors/codec_vectors.json`;
  it is not proved here.
* `SHA3-256` is an arbitrary function `H : Bytes → Hash32`. No statement
  assumes collision resistance. The binding statements return the two distinct
  hash inputs that collide. `BLAKE3`, which appears only inside `pow_hash`, is
  an arbitrary function `B : Bytes → Hash32` too, and no statement assumes
  anything about it.
* Wire rules only. A value that decodes may still break a contextual rule:
  the coinbase position and height in a block, weight, amounts, the limit of one
  `BurnData` output per transaction, height locks,
  signatures, the proof-of-work target and difficulty belong to `ChainSpec`,
  `WeightSpec`, `SpendSpec` and `AsertSpec` (#114). In particular a block whose
  first transaction is not a coinbase decodes here, because §3.4 treats bad
  transaction structure as a consensus failure, not a decode failure.

Nothing in this file is a proof of a statement. Proofs live in
`CodecProofs.lean`.
-/
import DomainMerkle.DomainMerkleSpec

namespace WireCodec

abbrev Bytes := List UInt8

/-! ## Codecs -/

/-- `decode` returns the value and the unread rest of the input. -/
structure Codec (α : Type) where
  encode : α → Bytes
  decode : Bytes → Option (α × Bytes)

/-- The two codec laws of #87. -/
class Lawful {α : Type} (c : Codec α) : Prop where
  /-- Decoding an encoding returns the value and leaves what follows it. -/
  decode_encode : ∀ a rest, c.decode (c.encode a ++ rest) = some (a, rest)
  /-- Only the encoding of a value decodes to that value. -/
  encode_decode : ∀ bs a rest, c.decode bs = some (a, rest) → c.encode a ++ rest = bs

/-- Decode a whole object: nothing may follow it. -/
def Codec.decodeAll {α : Type} (c : Codec α) (bs : Bytes) : Option α :=
  match c.decode bs with
  | some (a, []) => some a
  | _ => none

/-! ### Primitives -/

/-- Unsigned integers of `k` bytes. -/
abbrev UInt (k : Nat) := { n : Nat // n < 256 ^ k }
abbrev U32 := UInt 4
abbrev U64 := UInt 8

/-- The `k` low bytes of `n`, least significant first. -/
def leBytes : Nat → Nat → Bytes
  | 0, _ => []
  | k + 1, n => UInt8.ofNat n :: leBytes k (n / 256)

/-- The value of little-endian bytes. -/
def leValue : Bytes → Nat
  | [] => 0
  | b :: bs => b.toNat + 256 * leValue bs

/-- `u32le` is `uintCodec 4` and `u64le` is `uintCodec 8`. -/
def uintCodec (k : Nat) : Codec (UInt k) where
  encode n := leBytes k n.1
  decode bs :=
    if h : k ≤ bs.length ∧ leValue (bs.take k) < 256 ^ k then
      some (⟨leValue (bs.take k), h.2⟩, bs.drop k)
    else none

def u32Codec : Codec U32 := uintCodec 4
def u64Codec : Codec U64 := uintCodec 8

def byteCodec : Codec UInt8 where
  encode b := [b]
  decode
    | [] => none
    | b :: rest => some (b, rest)

/-- Exactly `n` bytes. -/
abbrev FixedBytes (n : Nat) := { bs : Bytes // bs.length = n }
abbrev Hash32 := FixedBytes 32

def fixedCodec (n : Nat) : Codec (FixedBytes n) where
  encode b := b.1
  decode bs := if h : (bs.take n).length = n then some (⟨bs.take n, h⟩, bs.drop n) else none

def hashCodec : Codec Hash32 := fixedCodec 32

/-- `compactSize`, always in its shortest form. -/
def compactSizeBytes (n : Nat) : Bytes :=
  if n < 0xfd then [UInt8.ofNat n]
  else if n < 2 ^ 16 then 0xfd :: leBytes 2 n
  else if n < 2 ^ 32 then 0xfe :: leBytes 4 n
  else 0xff :: leBytes 8 n

/-- The integer after a `0xfd`, `0xfe` or `0xff` prefix. A value below `least`
has a shorter form, so it is rejected. -/
def compactSizeTail (k least : Nat) (bs : Bytes) : Option (U64 × Bytes) :=
  match (uintCodec k).decode bs with
  | some (v, rest) =>
    if h : least ≤ v.1 ∧ v.1 < 256 ^ 8 then some (⟨v.1, h.2⟩, rest) else none
  | none => none

def compactSizeCodec : Codec U64 where
  encode n := compactSizeBytes n.1
  decode
    | [] => none
    | b :: rest =>
      if b = 0xfd then compactSizeTail 2 0xfd rest
      else if b = 0xfe then compactSizeTail 4 (2 ^ 16) rest
      else if b = 0xff then compactSizeTail 8 (2 ^ 32) rest
      else some (⟨b.toNat, Nat.lt_of_lt_of_le b.toNat_lt (by decide)⟩, rest)

/-! ### Combinators -/

/-- One encoding after the other. -/
def seqCodec {α β : Type} (c : Codec α) (d : Codec β) : Codec (α × β) where
  encode p := c.encode p.1 ++ d.encode p.2
  decode bs :=
    match c.decode bs with
    | some (a, rest) =>
      match d.decode rest with
      | some (b, rest') => some ((a, b), rest')
      | none => none
    | none => none

@[inherit_doc] infixr:67 " ⋄ " => seqCodec

/-- Fixed bytes `l`, then `c`. Any other prefix is rejected. -/
def prefixed {α : Type} (l : Bytes) (c : Codec α) : Codec α where
  encode a := l ++ c.encode a
  decode bs := if bs.take l.length = l then c.decode (bs.drop l.length) else none

/-- `c`, then fixed bytes `l`. Any other suffix is rejected. -/
def suffixed {α : Type} (c : Codec α) (l : Bytes) : Codec α where
  encode a := c.encode a ++ l
  decode bs :=
    match c.decode bs with
    | some (a, rest) => if rest.take l.length = l then some (a, rest.drop l.length) else none
    | none => none

/-- Rename the values of a codec. Lawful when `f` and `g` are inverse. -/
def isoCodec {α β : Type} (f : α → β) (g : β → α) (c : Codec α) : Codec β where
  encode b := c.encode (g b)
  decode bs :=
    match c.decode bs with
    | some (a, rest) => some (f a, rest)
    | none => none

/-- Reject decoded values that fail the check `p`. -/
def refineCodec {α : Type} (p : α → Bool) (c : Codec α) : Codec { a : α // p a = true } where
  encode a := c.encode a.1
  decode bs :=
    match c.decode bs with
    | some (a, rest) => if h : p a = true then some (⟨a, h⟩, rest) else none
    | none => none

/-- A one-byte tag chooses between two codecs. Any other tag is rejected. -/
def sumCodec {α β : Type} (s t : UInt8) (c : Codec α) (d : Codec β) : Codec (α ⊕ β) where
  encode
    | .inl a => s :: c.encode a
    | .inr b => t :: d.encode b
  decode
    | [] => none
    | x :: rest =>
      if x = s then
        match c.decode rest with
        | some (a, rest') => some (.inl a, rest')
        | none => none
      else if x = t then
        match d.decode rest with
        | some (b, rest') => some (.inr b, rest')
        | none => none
      else none

/-- The encodings of a list, one after the other, with no length prefix. -/
def listBytes {α : Type} (c : Codec α) (xs : List α) : Bytes := xs.flatMap c.encode

/-- Decode exactly `n` values. -/
def decodeN {α : Type} (c : Codec α) : Nat → Bytes → Option (List α × Bytes)
  | 0, bs => some ([], bs)
  | n + 1, bs =>
    match c.decode bs with
    | some (a, rest) =>
      match decodeN c n rest with
      | some (as, rest') => some (a :: as, rest')
      | none => none
    | none => none

/-- A list of `lo` to `hi` values: `VecBounded` for `lo = 0`,
`VecBoundedNonEmpty` for `lo = 1`. -/
abbrev Vec (α : Type) (lo hi : Nat) := { xs : List α // lo ≤ xs.length ∧ xs.length ≤ hi }

def Vec.map {α β : Type} {lo hi : Nat} (f : α → β) (xs : Vec α lo hi) : Vec β lo hi :=
  ⟨xs.1.map f, by rw [List.length_map]; exact xs.2⟩

/-- A `compactSize` count in `lo..=hi`, then that many values. -/
def vecCodec {α : Type} (lo hi : Nat) (c : Codec α) : Codec (Vec α lo hi) where
  encode xs := compactSizeBytes xs.1.length ++ listBytes c xs.1
  decode bs :=
    match compactSizeCodec.decode bs with
    | some (n, rest) =>
      if lo ≤ n.1 ∧ n.1 ≤ hi then
        match decodeN c n.1 rest with
        | some (xs, rest') =>
          if h : lo ≤ xs.length ∧ xs.length ≤ hi then some (⟨xs, h⟩, rest') else none
        | none => none
      else none
    | none => none

/-! ## Limits (§3.2, §4.1, §4.2) -/

def MAX_CONSENSUS_TIMESTAMP : Nat := 2 ^ 40
def MAX_SUPPLY_ATOMS : Nat := 2100000000000000
def MAX_BURN_PAYLOAD : Nat := 80
def MAX_MINER_TAG : Nat := 100
def MAX_TX_INPUTS : Nat := 1024
def MAX_TX_OUTPUTS : Nat := 1024
def MAX_BLOCK_TXS : Nat := 4096
def SIGNATURE_BYTES : Nat := 7856

/-! ## Canonical `n_bits` (§3.3)

These definitions repeat `lean/consensus-rules/ConsensusRules/AsertSpec.lean`,
because the contextual rules there import this package and not the reverse. -/

def MAX_TARGET : Nat := 2 ^ 252

def nbitsExp (n : Nat) : Nat := n / 2 ^ 24
def nbitsMant (n : Nat) : Nat := n % 2 ^ 24

/-- `expand(n_bits) = mant × 256^(exp − 3)` with a 23-bit mantissa. -/
def expand (n : Nat) : Nat :=
  if nbitsExp n ≤ 3 then nbitsMant n % 2 ^ 23 / 256 ^ (3 - nbitsExp n)
  else nbitsMant n % 2 ^ 23 * 256 ^ (nbitsExp n - 3)

def byteLenFuel : Nat → Nat → Nat
  | 0, _ => 0
  | f + 1, t => if t = 0 then 0 else byteLenFuel f (t / 256) + 1

/-- Minimal big-endian byte length of `t`. -/
def byteLen (t : Nat) : Nat := byteLenFuel t t

/-- The compact encoding of a target. -/
def compress (t : Nat) : Nat :=
  let s := byteLen t
  let c := if s ≤ 3 then t * 256 ^ (3 - s) else t / 256 ^ (s - 3)
  if c < 2 ^ 23 then c + s * 2 ^ 24 else c / 256 + (s + 1) * 2 ^ 24

def canonicalNBits (n : Nat) : Bool :=
  decide (n < 2 ^ 32) && decide (1 ≤ nbitsExp n) && decide (nbitsExp n ≤ 32) &&
    decide (nbitsMant n ≠ 0) && decide (nbitsMant n < 2 ^ 23) &&
    decide (compress (expand n) = n) && decide (expand n ≤ MAX_TARGET)

/-! ## Header (§2.1) -/

abbrev Timestamp := { t : U64 // decide (t.1 ≤ MAX_CONSENSUS_TIMESTAMP) = true }
abbrev NBits := { n : U32 // canonicalNBits n.1 = true }

/-- `version` has no field: its only valid value, 1, is part of the encoding. -/
structure BlockHeader where
  nonce : Hash32
  prevHash : Hash32
  txMerkleRoot : Hash32
  witnessCommitmentRoot : Hash32
  timestamp : Timestamp
  nBits : NBits
deriving DecidableEq

/-- `version == 1` and `tx_version == 1` as `u32le`. -/
def versionOne : Bytes := [1, 0, 0, 0]

def timestampCodec : Codec Timestamp := refineCodec _ u64Codec
def nBitsCodec : Codec NBits := refineCodec _ u32Codec

def headerCodec : Codec BlockHeader :=
  isoCodec (fun (a, b, c, d, t, n) => ⟨a, b, c, d, t, n⟩)
    (fun h => (h.nonce, h.prevHash, h.txMerkleRoot, h.witnessCommitmentRoot, h.timestamp, h.nBits))
    (suffixed (hashCodec ⋄ hashCodec ⋄ hashCodec ⋄ hashCodec ⋄ timestampCodec ⋄ nBitsCodec)
      versionOne)

/-! ## Outputs (§4.1) -/

/-- `1..=MAX_SUPPLY_ATOMS`: an output that can be spent is never worth zero. -/
abbrev Amount := { a : U64 // decide (1 ≤ a.1 ∧ a.1 ≤ MAX_SUPPLY_ATOMS) = true }
/-- `0..=MAX_SUPPLY_ATOMS`. -/
abbrev BurnAmount := { a : U64 // decide (a.1 ≤ MAX_SUPPLY_ATOMS) = true }

/-- The content of a `Spendable` output, which is also what the UTXO set
stores and what a later spend reads back. -/
structure Spendable where
  amount : Amount
  lockingDigest : Hash32
deriving DecidableEq

structure Burn where
  amount : BurnAmount
  payload : Vec UInt8 0 MAX_BURN_PAYLOAD
deriving DecidableEq

inductive TxOut where
  | spendable (o : Spendable)
  | burnData (b : Burn)
deriving DecidableEq

def TxOut.isSpendable : TxOut → Bool
  | .spendable _ => true
  | .burnData _ => false

def amountCodec : Codec Amount := refineCodec _ u64Codec
def burnAmountCodec : Codec BurnAmount := refineCodec _ u64Codec

def spendableCodec : Codec Spendable :=
  isoCodec (fun (a, d) => ⟨a, d⟩) (fun o => (o.amount, o.lockingDigest)) (amountCodec ⋄ hashCodec)

def burnCodec : Codec Burn :=
  isoCodec (fun (a, p) => ⟨a, p⟩) (fun b => (b.amount, b.payload))
    (burnAmountCodec ⋄ vecCodec 0 MAX_BURN_PAYLOAD byteCodec)

def txOutCodec : Codec TxOut :=
  isoCodec (fun | .inl o => .spendable o | .inr b => .burnData b)
    (fun | .spendable o => .inl o | .burnData b => .inr b)
    (sumCodec 0x00 0x01 spendableCodec burnCodec)

/-! ## `BaseTx` (§4.2) -/

/-- `prev_txid` and `prev_vout`. -/
structure OutPoint where
  txid : Hash32
  vout : U32
deriving DecidableEq

/-- `minAge` is `min_input_age_blocks`. -/
structure TxIn where
  prevout : OutPoint
  minAge : U32
deriving DecidableEq

/-- Every coinbase output is `Spendable`, and there are none at height 0. -/
def coinbaseOutputsOk (height : U64) (outputs : List TxOut) : Bool :=
  outputs.all TxOut.isSpendable && (height.1 != 0 || outputs.isEmpty)

structure Coinbase where
  blockHeight : U64
  minerTag : Vec UInt8 0 MAX_MINER_TAG
  outputs : Vec TxOut 0 MAX_TX_OUTPUTS
  outputsOk : coinbaseOutputsOk blockHeight outputs.1 = true
deriving DecidableEq

/-- `tx_version` has no field: its only valid value, 1, is part of the encoding. -/
structure Spend where
  minSpendHeight : U64
  inputs : Vec TxIn 1 MAX_TX_INPUTS
  outputs : Vec TxOut 1 MAX_TX_OUTPUTS
deriving DecidableEq

inductive BaseTx where
  | coinbase (c : Coinbase)
  | spend (s : Spend)
deriving DecidableEq

def outPointCodec : Codec OutPoint :=
  isoCodec (fun (t, v) => ⟨t, v⟩) (fun o => (o.txid, o.vout)) (hashCodec ⋄ u32Codec)

def txInCodec : Codec TxIn :=
  isoCodec (fun (o, a) => ⟨o, a⟩) (fun i => (i.prevout, i.minAge)) (outPointCodec ⋄ u32Codec)

def coinbaseCodec : Codec Coinbase :=
  isoCodec (fun c => ⟨c.1.1, c.1.2.1, c.1.2.2, c.2⟩)
    (fun c => ⟨(c.blockHeight, c.minerTag, c.outputs), c.outputsOk⟩)
    (refineCodec (fun c => coinbaseOutputsOk c.1 c.2.2.1)
      (u64Codec ⋄ vecCodec 0 MAX_MINER_TAG byteCodec ⋄ vecCodec 0 MAX_TX_OUTPUTS txOutCodec))

def spendCodec : Codec Spend :=
  isoCodec (fun (h, i, o) => ⟨h, i, o⟩) (fun s => (s.minSpendHeight, s.inputs, s.outputs))
    (prefixed versionOne
      (u64Codec ⋄ vecCodec 1 MAX_TX_INPUTS txInCodec ⋄ vecCodec 1 MAX_TX_OUTPUTS txOutCodec))

def baseTxCodec : Codec BaseTx :=
  isoCodec (fun | .inl c => .coinbase c | .inr s => .spend s)
    (fun | .coinbase c => .inl c | .spend s => .inr s)
    (sumCodec 0x00 0x01 coinbaseCodec spendCodec)

/-! ## Witnesses, transactions and blocks (§4.2) -/

/-- `0x01` and `0x02`. Every other `scheme_id` is rejected forever. -/
inductive SchemeId where
  | sha2_128s
  | shake_128s
deriving DecidableEq

def SchemeId.byte : SchemeId → UInt8
  | .sha2_128s => 0x01
  | .shake_128s => 0x02

def schemeCodec : Codec SchemeId where
  encode s := [s.byte]
  decode
    | [] => none
    | b :: rest =>
      if b = 0x01 then some (.sha2_128s, rest)
      else if b = 0x02 then some (.shake_128s, rest)
      else none

/-- The only witness Testnet v0 admits: `template_tag = 0x00`, `SingleSig`.
The tag has no field, because its only valid value is part of the encoding. -/
structure InputWitness where
  scheme : SchemeId
  pubkey : FixedBytes 32
  signature : FixedBytes SIGNATURE_BYTES
deriving DecidableEq

abbrev TxWitness := Vec InputWitness 0 MAX_TX_INPUTS

/-- A coinbase has no witness. A spend has one per input. -/
def witnessCountOk : BaseTx → TxWitness → Bool
  | .coinbase _, w => w.1.length == 0
  | .spend s, w => w.1.length == s.inputs.1.length

structure Transaction where
  base : BaseTx
  witness : TxWitness
  countOk : witnessCountOk base witness = true
deriving DecidableEq

structure Block where
  header : BlockHeader
  txs : Vec Transaction 1 MAX_BLOCK_TXS
deriving DecidableEq

def inputWitnessCodec : Codec InputWitness :=
  isoCodec (fun (s, p, g) => ⟨s, p, g⟩) (fun w => (w.scheme, w.pubkey, w.signature))
    (prefixed [0x00] (schemeCodec ⋄ fixedCodec 32 ⋄ fixedCodec SIGNATURE_BYTES))

def txWitnessCodec : Codec TxWitness := vecCodec 0 MAX_TX_INPUTS inputWitnessCodec

def transactionCodec : Codec Transaction :=
  isoCodec (fun t => ⟨t.1.1, t.1.2, t.2⟩) (fun t => ⟨(t.base, t.witness), t.countOk⟩)
    (refineCodec (fun t => witnessCountOk t.1 t.2) (baseTxCodec ⋄ txWitnessCodec))

def blockCodec : Codec Block :=
  isoCodec (fun (h, t) => ⟨h, t⟩) (fun b => (b.header, b.txs))
    (headerCodec ⋄ vecCodec 1 MAX_BLOCK_TXS transactionCodec)

/-! ## Sighash preimage (§4.4) -/

/-- The five §4.4.1 sub-digests, computed once per `Spend`. -/
structure SpendDigests where
  prevouts : Hash32
  amounts : Hash32
  lockingDigests : Hash32
  inputAges : Hash32
  outputs : Hash32
deriving DecidableEq

/-- `tx_version`, `spend_branch_tag` and `witness_form` have no field: Testnet
v0 allows only 1, `0x00` and `0x00`, which are part of the encoding.
`witness_form` is the last byte. It says how the signature reaches the input;
`0x00` means that the input's own witness carries it. -/
structure SighashPreimage where
  genesisId : Hash32
  minSpendHeight : U64
  digests : SpendDigests
  totalInputAtoms : U64
  feeAtoms : U64
  inputIndex : U32
  scheme : SchemeId
deriving DecidableEq

def spendDigestsCodec : Codec SpendDigests :=
  isoCodec (fun (a, b, c, d, e) => ⟨a, b, c, d, e⟩)
    (fun s => (s.prevouts, s.amounts, s.lockingDigests, s.inputAges, s.outputs))
    (hashCodec ⋄ hashCodec ⋄ hashCodec ⋄ hashCodec ⋄ hashCodec)

/-- The preimage with its `0x20` tag. -/
def sighashCodec : Codec SighashPreimage :=
  isoCodec (fun (g, h, d, t, f, i, s) => ⟨g, h, d, t, f, i, s⟩)
    (fun s => (s.genesisId, s.minSpendHeight, s.digests, s.totalInputAtoms, s.feeAtoms,
      s.inputIndex, s.scheme))
    (prefixed [0x20] (hashCodec ⋄ prefixed versionOne
      (u64Codec ⋄ spendDigestsCodec ⋄ u64Codec ⋄ u64Codec ⋄ u32Codec ⋄
        suffixed schemeCodec [0x00, 0x00])))

/-! ## Every protocol `SHA3-256` input (§2.3) -/

/-- What a `locking_digest` commits to: a template and its parameters.
Testnet v0 has only `SingleSig`, template tag `0x00`. -/
inductive LockTemplate where
  | singleSig (scheme : SchemeId) (pubkey : FixedBytes 32)
deriving DecidableEq

/-- `template_tag ‖ params`. -/
def LockTemplate.bytes : LockTemplate → Bytes
  | .singleSig s k => 0x00 :: s.byte :: k.1

/-- What Layer 1 hashes with `SHA3-256`, one constructor per registry tag. -/
inductive HashInput where
  | merkleLeaf (leaf : Hash32)
  | merkleNode (left right : Hash32)
  | merklePadding
  | txRoot (txCount : U64) (root : Hash32)
  | witnessRoot (txCount : U64) (root : Hash32)
  | blockId (header : BlockHeader)
  /-- The outer stage of `pow_hash`: `BLAKE3(header)`, the nonce and the
  context digest. -/
  | powOuter (inner nonce context : Hash32)
  /-- The `pow_hash` context: every header field but the nonce, which a miner
  hashes once per template and timestamp. -/
  | powContext (prevHash txMerkleRoot witnessCommitmentRoot : Hash32) (timestamp : Timestamp)
      (nBits : NBits)
  | txid (base : BaseTx)
  | witnessHash (witness : TxWitness)
  | wtxid (txid witnessHash : Hash32)
  | sighash (preimage : SighashPreimage)
  | prevouts (xs : Vec OutPoint 1 MAX_TX_INPUTS)
  | amounts (xs : Vec Amount 1 MAX_TX_INPUTS)
  | lockingDigests (xs : Vec Hash32 1 MAX_TX_INPUTS)
  | inputAges (xs : Vec U32 1 MAX_TX_INPUTS)
  | outputs (xs : Vec TxOut 1 MAX_TX_OUTPUTS)
  | lock (template : LockTemplate)
deriving DecidableEq

/-- The domain tag of each input. -/
def HashInput.tag : HashInput → UInt8
  | .merkleLeaf _ => 0x00
  | .merkleNode _ _ => 0x01
  | .merklePadding => 0x02
  | .txRoot _ _ => 0x03
  | .witnessRoot _ _ => 0x04
  | .blockId _ => 0x06
  | .powOuter _ _ _ => 0x07
  | .powContext _ _ _ _ _ => 0x08
  | .txid _ => 0x10
  | .witnessHash _ => 0x11
  | .wtxid _ _ => 0x12
  | .sighash _ => 0x20
  | .prevouts _ => 0x21
  | .amounts _ => 0x22
  | .lockingDigests _ => 0x23
  | .inputAges _ => 0x24
  | .outputs _ => 0x25
  | .lock _ => 0x30

/-- `u32le(count)`, then the elements (§4.4.1). -/
def countedBytes {α : Type} (c : Codec α) (xs : List α) : Bytes :=
  leBytes 4 xs.length ++ listBytes c xs

/-- The exact bytes hashed. -/
def HashInput.bytes : HashInput → Bytes
  | .merkleLeaf x => 0x00 :: x.1
  | .merkleNode l r => 0x01 :: (l.1 ++ r.1)
  | .merklePadding => [0x02]
  | .txRoot n r => 0x03 :: (leBytes 8 n.1 ++ r.1)
  | .witnessRoot n r => 0x04 :: (leBytes 8 n.1 ++ r.1)
  | .blockId h => 0x06 :: headerCodec.encode h
  | .powOuter i n c => 0x07 :: (i.1 ++ n.1 ++ c.1)
  | .powContext p t w ts nb =>
    0x08 :: (p.1 ++ t.1 ++ w.1 ++ timestampCodec.encode ts ++ nBitsCodec.encode nb ++ versionOne)
  | .txid b => 0x10 :: baseTxCodec.encode b
  | .witnessHash w => 0x11 :: txWitnessCodec.encode w
  | .wtxid t w => 0x12 :: (t.1 ++ w.1)
  | .sighash p => sighashCodec.encode p
  | .prevouts xs => 0x21 :: countedBytes outPointCodec xs.1
  | .amounts xs => 0x22 :: countedBytes amountCodec xs.1
  | .lockingDigests xs => 0x23 :: countedBytes hashCodec xs.1
  | .inputAges xs => 0x24 :: countedBytes u32Codec xs.1
  | .outputs xs => 0x25 :: countedBytes txOutCodec xs.1
  | .lock t => 0x30 :: t.bytes

/-! ## Identifiers and commitments

`H` stands for `SHA3-256`. -/

section Hashes
variable (H : Bytes → Hash32)

def hashInput (x : HashInput) : Hash32 := H x.bytes

def blockId (h : BlockHeader) : Hash32 := hashInput H (.blockId h)

/-- The `pow_hash` context input of a header: every field but the nonce (§2.2). -/
def powContextOf (h : BlockHeader) : HashInput :=
  .powContext h.prevHash h.txMerkleRoot h.witnessCommitmentRoot h.timestamp h.nBits

/-- The outer input of `pow_hash`, with `B` for `BLAKE3`: `BLAKE3(header)`, the
nonce and the context digest (§2.2). -/
def powOuterOf (B : Bytes → Hash32) (h : BlockHeader) : HashInput :=
  .powOuter (B (headerCodec.encode h)) h.nonce (hashInput H (powContextOf h))

/-- `pow_hash(header)` (§2.2), with `B` for `BLAKE3`. -/
def powHash (B : Bytes → Hash32) (h : BlockHeader) : Hash32 := hashInput H (powOuterOf H B h)

def txid (b : BaseTx) : Hash32 := hashInput H (.txid b)
def witnessHash (w : TxWitness) : Hash32 := hashInput H (.witnessHash w)
def wtxid (t : Transaction) : Hash32 := hashInput H (.wtxid (txid H t.base) (witnessHash H t.witness))
def singleSigLockingDigest (s : SchemeId) (k : FixedBytes 32) : Hash32 :=
  hashInput H (.lock (.singleSig s k))

/-- `H` as the tagged hash of `DomainMerkleSpec`. -/
def merkleHash : UInt8 → Bytes → DomainMerkle.Digest := fun tag data => (H (tag :: data)).1

/-- `domain_merkle_root` of 32-byte identifiers. `domainRoot_length` proves
that the root has 32 bytes, so the `else` branch is never taken. -/
def domainRoot (ids : List Hash32) : Hash32 :=
  let r := DomainMerkle.root (merkleHash H) (ids.map (·.1))
  if h : r.length = 32 then ⟨r, h⟩ else H []

/-- `tx_merkle_root` over all `txid`s of a block (§2.1). -/
def txMerkleRoot (ids : Vec Hash32 1 MAX_BLOCK_TXS) : Hash32 :=
  hashInput H (.txRoot ⟨ids.1.length, Nat.lt_of_le_of_lt ids.2.2 (by decide)⟩ (domainRoot H ids.1))

/-- `witness_commitment_root` over all `wtxid`s of a block (§2.1). -/
def witnessCommitmentRoot (ids : Vec Hash32 1 MAX_BLOCK_TXS) : Hash32 :=
  hashInput H
    (.witnessRoot ⟨ids.1.length, Nat.lt_of_le_of_lt ids.2.2 (by decide)⟩ (domainRoot H ids.1))

def Block.txids (b : Block) : Vec Hash32 1 MAX_BLOCK_TXS := b.txs.map fun t => txid H t.base
def Block.wtxids (b : Block) : Vec Hash32 1 MAX_BLOCK_TXS := b.txs.map (wtxid H)

/-- Both header roots match the body, including its transaction count. -/
def Block.rootsMatch (b : Block) : Bool :=
  decide (b.header.txMerkleRoot = txMerkleRoot H (b.txids H)) &&
    decide (b.header.witnessCommitmentRoot = witnessCommitmentRoot H (b.wtxids H))

/-- The outputs a `Spend` spends, in input order. They come from the UTXO set,
not from the transaction. -/
abbrev SpentOutputs (s : Spend) := { ps : List Spendable // ps.length = s.inputs.1.length }

/-- The spent outputs as a non-empty bounded list. -/
def SpentOutputs.vec {s : Spend} (ps : SpentOutputs s) : Vec Spendable 1 MAX_TX_INPUTS :=
  ⟨ps.1, by rw [ps.2]; exact s.inputs.2⟩

/-- The §4.4.1 inputs of the five sub-digests. -/
def digestInputs (s : Spend) (ps : SpentOutputs s) : List HashInput :=
  [.prevouts (s.inputs.map TxIn.prevout), .amounts (ps.vec.map Spendable.amount),
    .lockingDigests (ps.vec.map Spendable.lockingDigest), .inputAges (s.inputs.map TxIn.minAge),
    .outputs s.outputs]

def spendDigests (s : Spend) (ps : SpentOutputs s) : SpendDigests where
  prevouts := hashInput H (.prevouts (s.inputs.map TxIn.prevout))
  amounts := hashInput H (.amounts (ps.vec.map Spendable.amount))
  lockingDigests := hashInput H (.lockingDigests (ps.vec.map Spendable.lockingDigest))
  inputAges := hashInput H (.inputAges (s.inputs.map TxIn.minAge))
  outputs := hashInput H (.outputs s.outputs)

/-- Everything one input's signature covers. `totalInputAtoms` and `feeAtoms`
are the §4.3 sums; `SpendSpec` requires that they are the true ones. -/
structure SignedSpend where
  genesisId : Hash32
  spend : Spend
  spent : SpentOutputs spend
  totalInputAtoms : U64
  feeAtoms : U64
  inputIndex : U32
  scheme : SchemeId

def SignedSpend.preimage (x : SignedSpend) : SighashPreimage where
  genesisId := x.genesisId
  minSpendHeight := x.spend.minSpendHeight
  digests := spendDigests H x.spend x.spent
  totalInputAtoms := x.totalInputAtoms
  feeAtoms := x.feeAtoms
  inputIndex := x.inputIndex
  scheme := x.scheme

/-- The 32-byte message that `SLH-DSA` signs. -/
def SignedSpend.message (x : SignedSpend) : Hash32 := hashInput H (.sighash (x.preimage H))

/-- Every hash input behind `message`. -/
def SignedSpend.hashInputs (x : SignedSpend) : List HashInput :=
  .sighash (x.preimage H) :: digestInputs x.spend x.spent

/-- Every hash input behind `wtxid`. -/
def wtxidInputs (t : Transaction) : List HashInput :=
  [.wtxid (txid H t.base) (witnessHash H t.witness), .txid t.base, .witnessHash t.witness]

/-- Both `SHA3-256` inputs behind `pow_hash`, outer first. -/
def powInputs (B : Bytes → Hash32) (h : BlockHeader) : List HashInput :=
  [powOuterOf H B h, powContextOf h]

/-- Two inputs at the same position of two lists collide. The position matters:
some collision of `H` always exists, so a bare existence claim says nothing. -/
def CollisionIn (xs ys : List HashInput) : Prop :=
  ∃ p ∈ xs.zip ys, p.1 ≠ p.2 ∧ hashInput H p.1 = hashInput H p.2

end Hashes

/-! ## Locked statements

Each statement is a predicate applied to the definitions above. The predicate
is separate so that `CodecProofs.lean` can prove that it fails for a plausible
wrong definition (`L-261216-qzii`). -/

/-- The codecs whose laws, layout and lengths are locked. -/
structure WireCodecs where
  compactSize : Codec U64
  header : Codec BlockHeader
  txOut : Codec TxOut
  txIn : Codec TxIn
  baseTx : Codec BaseTx
  inputWitness : Codec InputWitness
  txWitness : Codec TxWitness
  transaction : Codec Transaction
  block : Codec Block
  sighash : Codec SighashPreimage

abbrev wireCodecs : WireCodecs where
  compactSize := compactSizeCodec
  header := headerCodec
  txOut := txOutCodec
  txIn := txInCodec
  baseTx := baseTxCodec
  inputWitness := inputWitnessCodec
  txWitness := txWitnessCodec
  transaction := transactionCodec
  block := blockCodec
  sighash := sighashCodec

/-- Every consensus codec is lawful. -/
def LawfulFor (cs : WireCodecs) : Prop :=
  Lawful cs.compactSize ∧ Lawful cs.header ∧ Lawful cs.txOut ∧ Lawful cs.txIn ∧
    Lawful cs.baseTx ∧ Lawful cs.inputWitness ∧ Lawful cs.txWitness ∧
    Lawful cs.transaction ∧ Lawful cs.block ∧ Lawful cs.sighash

def LawfulStmt : Prop := LawfulFor wireCodecs

/-- A whole object decodes to `a` from exactly one byte string, its encoding.
So no object has a second encoding, and trailing bytes are rejected. -/
def BijectionFor (decodeAll : ∀ {α : Type}, Codec α → Bytes → Option α) : Prop :=
  ∀ {α : Type} (c : Codec α), Lawful c → ∀ bs a, decodeAll c bs = some a ↔ bs = c.encode a

def BijectionStmt : Prop := BijectionFor @Codec.decodeAll

/-- The bytes of every encoding, field by field. -/
def LayoutFor (cs : WireCodecs) : Prop :=
  (∀ n : U64, cs.compactSize.encode n = compactSizeBytes n.1) ∧
  (∀ h : BlockHeader, cs.header.encode h =
    h.nonce.1 ++ h.prevHash.1 ++ h.txMerkleRoot.1 ++ h.witnessCommitmentRoot.1 ++
      leBytes 8 h.timestamp.1.1 ++ leBytes 4 h.nBits.1.1 ++ leBytes 4 1) ∧
  (∀ o : Spendable, cs.txOut.encode (.spendable o) =
    0x00 :: (leBytes 8 o.amount.1.1 ++ o.lockingDigest.1)) ∧
  (∀ b : Burn, cs.txOut.encode (.burnData b) =
    0x01 :: (leBytes 8 b.amount.1.1 ++ UInt8.ofNat b.payload.1.length :: b.payload.1)) ∧
  (∀ i : TxIn, cs.txIn.encode i =
    i.prevout.txid.1 ++ leBytes 4 i.prevout.vout.1 ++ leBytes 4 i.minAge.1) ∧
  (∀ c : Coinbase, cs.baseTx.encode (.coinbase c) =
    0x00 :: (leBytes 8 c.blockHeight.1 ++ UInt8.ofNat c.minerTag.1.length :: c.minerTag.1 ++
      compactSizeBytes c.outputs.1.length ++ c.outputs.1.flatMap cs.txOut.encode)) ∧
  (∀ s : Spend, cs.baseTx.encode (.spend s) =
    0x01 :: (leBytes 4 1 ++ leBytes 8 s.minSpendHeight.1 ++
      compactSizeBytes s.inputs.1.length ++ s.inputs.1.flatMap cs.txIn.encode ++
      compactSizeBytes s.outputs.1.length ++ s.outputs.1.flatMap cs.txOut.encode)) ∧
  (∀ w : InputWitness, cs.inputWitness.encode w =
    0x00 :: w.scheme.byte :: (w.pubkey.1 ++ w.signature.1)) ∧
  (∀ w : TxWitness, cs.txWitness.encode w =
    compactSizeBytes w.1.length ++ w.1.flatMap cs.inputWitness.encode) ∧
  (∀ t : Transaction, cs.transaction.encode t =
    cs.baseTx.encode t.base ++ cs.txWitness.encode t.witness) ∧
  (∀ b : Block, cs.block.encode b =
    cs.header.encode b.header ++ compactSizeBytes b.txs.1.length ++
      b.txs.1.flatMap cs.transaction.encode) ∧
  (∀ p : SighashPreimage, cs.sighash.encode p =
    0x20 :: (p.genesisId.1 ++ leBytes 4 1 ++ leBytes 8 p.minSpendHeight.1 ++
      p.digests.prevouts.1 ++ p.digests.amounts.1 ++ p.digests.lockingDigests.1 ++
      p.digests.inputAges.1 ++ p.digests.outputs.1 ++
      leBytes 8 p.totalInputAtoms.1 ++ leBytes 8 p.feeAtoms.1 ++ leBytes 4 p.inputIndex.1 ++
      [p.scheme.byte, 0x00, 0x00]))

def LayoutStmt : Prop := LayoutFor wireCodecs

/-- Wire length of a `compactSize`. -/
def compactSizeLength (n : Nat) : Nat :=
  if n < 0xfd then 1 else if n < 2 ^ 16 then 3 else if n < 2 ^ 32 then 5 else 9

/-- Wire length of an output. -/
def TxOut.wireLength : TxOut → Nat
  | .spendable _ => 41
  | .burnData b => 10 + b.payload.1.length

/-- The byte lengths of §2 and §4. -/
def LengthsFor (cs : WireCodecs) : Prop :=
  (∀ n, (cs.compactSize.encode n).length = compactSizeLength n.1) ∧
  (∀ h, (cs.header.encode h).length = 144) ∧
  (∀ o, (cs.txOut.encode o).length = o.wireLength) ∧
  (∀ i, (cs.txIn.encode i).length = 40) ∧
  (∀ c, (cs.baseTx.encode (.coinbase c)).length =
    10 + c.minerTag.1.length + compactSizeLength c.outputs.1.length +
      (c.outputs.1.map TxOut.wireLength).sum) ∧
  (∀ s, (cs.baseTx.encode (.spend s)).length =
    13 + compactSizeLength s.inputs.1.length + 40 * s.inputs.1.length +
      compactSizeLength s.outputs.1.length + (s.outputs.1.map TxOut.wireLength).sum) ∧
  (∀ w, (cs.inputWitness.encode w).length = 7890) ∧
  (∀ w : TxWitness, (cs.txWitness.encode w).length =
    compactSizeLength w.1.length + 7890 * w.1.length) ∧
  (∀ p, (cs.sighash.encode p).length = 228)

def LengthsStmt : Prop := LengthsFor wireCodecs

/-- Which field values some object has, naming every field of the object. A
decoder returns only objects, so by `LawfulStmt` these are exactly the field
values that can be decoded. -/
structure FieldValues where
  header : Bytes → Bytes → Bytes → Bytes → Nat → Nat → Prop
  spendable : Nat → Bytes → Prop
  burn : Nat → Bytes → Prop
  coinbase : Nat → Bytes → List TxOut → Prop
  txIn : Bytes → Nat → Nat → Prop
  spend : Nat → List TxIn → List TxOut → Prop
  inputWitness : UInt8 → Bytes → Bytes → Prop
  txWitness : List InputWitness → Prop
  transaction : BaseTx → List InputWitness → Prop
  block : BlockHeader → List Transaction → Prop
  sighash : Bytes → Nat → List Bytes → Nat → Nat → Nat → UInt8 → Prop

def fieldValues : FieldValues where
  header a b c d t n := ∃ h : BlockHeader, h.nonce.1 = a ∧ h.prevHash.1 = b ∧
    h.txMerkleRoot.1 = c ∧ h.witnessCommitmentRoot.1 = d ∧ h.timestamp.1.1 = t ∧ h.nBits.1.1 = n
  spendable a d := ∃ o : Spendable, o.amount.1.1 = a ∧ o.lockingDigest.1 = d
  burn a p := ∃ b : Burn, b.amount.1.1 = a ∧ b.payload.1 = p
  coinbase h tag outs := ∃ c : Coinbase, c.blockHeight.1 = h ∧ c.minerTag.1 = tag ∧ c.outputs.1 = outs
  txIn t v a := ∃ i : TxIn, i.prevout.txid.1 = t ∧ i.prevout.vout.1 = v ∧ i.minAge.1 = a
  spend h ins outs := ∃ s : Spend, s.minSpendHeight.1 = h ∧ s.inputs.1 = ins ∧ s.outputs.1 = outs
  inputWitness s k g := ∃ w : InputWitness, w.scheme.byte = s ∧ w.pubkey.1 = k ∧ w.signature.1 = g
  txWitness w := ∃ x : TxWitness, x.1 = w
  transaction b w := ∃ t : Transaction, t.base = b ∧ t.witness.1 = w
  block h txs := ∃ b : Block, b.header = h ∧ b.txs.1 = txs
  sighash g h ds t f i s := ∃ p : SighashPreimage, p.genesisId.1 = g ∧ p.minSpendHeight.1 = h ∧
    [p.digests.prevouts.1, p.digests.amounts.1, p.digests.lockingDigests.1, p.digests.inputAges.1,
      p.digests.outputs.1] = ds ∧
    p.totalInputAtoms.1 = t ∧ p.feeAtoms.1 = f ∧ p.inputIndex.1 = i ∧ p.scheme.byte = s

/-- The limits of §2.1, §4.1, §4.2 and §4.4 as literal numbers, in both directions:
nothing outside a limit is an object, and everything within the limits is. The
last three parts say that there are no other kinds of output, transaction or
lock template. -/
def LimitsFor (v : FieldValues) : Prop :=
  (∀ a b c d t n, v.header a b c d t n ↔
    (a.length = 32 ∧ b.length = 32 ∧ c.length = 32 ∧ d.length = 32) ∧
      t ≤ 1099511627776 ∧ canonicalNBits n = true) ∧
  (∀ a d, v.spendable a d ↔ (1 ≤ a ∧ a ≤ 2100000000000000) ∧ d.length = 32) ∧
  (∀ a p, v.burn a p ↔ a ≤ 2100000000000000 ∧ p.length ≤ 80) ∧
  (∀ h tag outs, v.coinbase h tag outs ↔
    h < 18446744073709551616 ∧ tag.length ≤ 100 ∧ outs.length ≤ 1024 ∧
      (∀ o ∈ outs, ∃ x, o = .spendable x) ∧ (h = 0 → outs = [])) ∧
  (∀ t w a, v.txIn t w a ↔ t.length = 32 ∧ w < 4294967296 ∧ a < 4294967296) ∧
  (∀ h ins outs, v.spend h ins outs ↔
    h < 18446744073709551616 ∧ (1 ≤ ins.length ∧ ins.length ≤ 1024) ∧
      (1 ≤ outs.length ∧ outs.length ≤ 1024)) ∧
  (∀ s k g, v.inputWitness s k g ↔ (s = 0x01 ∨ s = 0x02) ∧ k.length = 32 ∧ g.length = 7856) ∧
  (∀ w, v.txWitness w ↔ w.length ≤ 1024) ∧
  (∀ c w, v.transaction (.coinbase c) w ↔ w = []) ∧
  (∀ s w, v.transaction (.spend s) w ↔ w.length = s.inputs.1.length) ∧
  (∀ h txs, v.block h txs ↔ 1 ≤ txs.length ∧ txs.length ≤ 4096) ∧
  (∀ g h ds t f i s, v.sighash g h ds t f i s ↔
    g.length = 32 ∧ h < 18446744073709551616 ∧ (ds.length = 5 ∧ ∀ d ∈ ds, d.length = 32) ∧
      t < 18446744073709551616 ∧ f < 18446744073709551616 ∧ i < 4294967296 ∧
      (s = 0x01 ∨ s = 0x02)) ∧
  (∀ o : TxOut, (∃ x, o = .spendable x) ∨ ∃ b, o = .burnData b) ∧
  (∀ b : BaseTx, (∃ c, b = .coinbase c) ∨ ∃ s, b = .spend s) ∧
  (∀ t : LockTemplate, ∃ s k, t = .singleSig s k)

def LimitsStmt : Prop := LimitsFor fieldValues

/-- The target of an encoding, and which encodings a header may carry. -/
structure NBitsRules where
  expand : Nat → Nat
  canonical : Nat → Bool

def nBitsRules : NBitsRules := ⟨expand, canonicalNBits⟩

/-- §3.3 in literal numbers, for exponent byte `e` and three mantissa bytes `m`.
The first part says exactly which encodings are canonical: the exponent is 1 to
32, the mantissa has no sign bit and no spare leading byte, bytes that a short
target drops are zero, and the target is at most `2 ^ 252`. The second part fixes
the target of each. The rest are the specification's examples. -/
def NBitsFor (r : NBitsRules) : Prop :=
  (∀ e m, m < 2 ^ 24 → (r.canonical (m + 2 ^ 24 * e) = true ↔
    (1 ≤ e ∧ e ≤ 32) ∧ (32768 ≤ m ∧ m < 8388608) ∧ (e = 1 → m % 65536 = 0) ∧
      (e = 2 → m % 256 = 0) ∧ (e = 32 → m ≤ 1048576))) ∧
  (∀ e m, m < 2 ^ 24 → r.canonical (m + 2 ^ 24 * e) = true →
    r.expand (m + 2 ^ 24 * e) * 256 ^ 3 = m * 256 ^ e) ∧
  (r.canonical 0x01010000 = true ∧ r.expand 0x01010000 = 1) ∧
  (r.canonical 0x20100000 = true ∧ r.expand 0x20100000 = 2 ^ 252) ∧
  (∀ n ∈ [0x20100001, 0x207fffff, 0x01012345, 0x01000001, 0x20000000, 0x20800000, 0x00100000,
    0x21010000], r.canonical n = false)

def NBitsStmt : Prop := NBitsFor nBitsRules

/-- The hash inputs that `DomainMerkleSpec` builds are the three Merkle
constructors of `HashInput`. -/
def MerkleTagsFor (bytes : HashInput → Bytes) : Prop :=
  ∀ (H : Bytes → Hash32),
    (∀ x : Hash32, DomainMerkle.leafDigest (merkleHash H) x.1 = (H (bytes (.merkleLeaf x))).1) ∧
    (∀ l r : Hash32, DomainMerkle.nodeDigest (merkleHash H) l.1 r.1 =
      (H (bytes (.merkleNode l r))).1) ∧
    DomainMerkle.paddingDigest (merkleHash H) = (H (bytes .merklePadding)).1

def MerkleTagsStmt : Prop := MerkleTagsFor HashInput.bytes

/-- The tag and the bytes of every hash input. -/
structure HashEncoding where
  tag : HashInput → UInt8
  bytes : HashInput → Bytes

def hashEncoding : HashEncoding := ⟨HashInput.tag, HashInput.bytes⟩

/-- §2.3: every input starts with its tag, the tag is one of the 18 in the
registry, different kinds of input have different tags, and no two different
inputs have the same bytes. So no input of one kind is a prefix of an input of
another, and there is no other kind. The reserved tags are not in the list:
`0x05` for the #72 header commitment and `0x40..=0x4f` for off-consensus proof
transcripts. -/
def HashInputFor (e : HashEncoding) : Prop :=
  (∀ x : HashInput, (e.bytes x).head? = some (e.tag x) ∧
    e.tag x ∈ [0x00, 0x01, 0x02, 0x03, 0x04, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12, 0x20, 0x21, 0x22,
      0x23, 0x24, 0x25, 0x30]) ∧
  (∀ x y : HashInput, e.tag x = e.tag y → x.ctorIdx = y.ctorIdx) ∧
  (∀ x y : HashInput, e.bytes x = e.bytes y → x = y)

def HashInputStmt : Prop := HashInputFor hashEncoding

/-- The byte order, the `compactSize` forms and the `scheme_id` bytes that the
layouts are written with. -/
structure Primitives where
  le : Nat → Nat → Bytes
  compactSize : Nat → Bytes
  scheme : SchemeId → UInt8

def primitives : Primitives := ⟨leBytes, compactSizeBytes, SchemeId.byte⟩

def PrimitivesFor (p : Primitives) : Prop :=
  (∀ a b : UInt8, p.le 2 (a.toNat + 2 ^ 8 * b.toNat) = [a, b]) ∧
  (∀ a b c d : UInt8, p.le 4 (a.toNat + 2 ^ 8 * b.toNat + 2 ^ 16 * c.toNat + 2 ^ 24 * d.toNat) =
    [a, b, c, d]) ∧
  (∀ a b c d e f g h : UInt8,
    p.le 8 (a.toNat + 2 ^ 8 * b.toNat + 2 ^ 16 * c.toNat + 2 ^ 24 * d.toNat +
      2 ^ 32 * e.toNat + 2 ^ 40 * f.toNat + 2 ^ 48 * g.toNat + 2 ^ 56 * h.toNat) =
    [a, b, c, d, e, f, g, h]) ∧
  (∀ n, n ≤ 252 → p.compactSize n = [UInt8.ofNat n]) ∧
  (∀ n, 253 ≤ n → n ≤ 65535 → p.compactSize n = 0xfd :: p.le 2 n) ∧
  (∀ n, 65536 ≤ n → n ≤ 4294967295 → p.compactSize n = 0xfe :: p.le 4 n) ∧
  (∀ n, 4294967296 ≤ n → p.compactSize n = 0xff :: p.le 8 n) ∧
  p.scheme .sha2_128s = 0x01 ∧ p.scheme .shake_128s = 0x02

def PrimitivesStmt : Prop := PrimitivesFor primitives

/-- The §2.3 registry: the tag and the bytes of every hash input, field by field. -/
def HashLayoutFor (bytes : HashInput → Bytes) : Prop :=
  (∀ x : Hash32, bytes (.merkleLeaf x) = 0x00 :: x.1) ∧
  (∀ l r : Hash32, bytes (.merkleNode l r) = 0x01 :: (l.1 ++ r.1)) ∧
  bytes .merklePadding = [0x02] ∧
  (∀ (n : U64) (r : Hash32), bytes (.txRoot n r) = 0x03 :: (leBytes 8 n.1 ++ r.1)) ∧
  (∀ (n : U64) (r : Hash32), bytes (.witnessRoot n r) = 0x04 :: (leBytes 8 n.1 ++ r.1)) ∧
  (∀ h : BlockHeader, bytes (.blockId h) = 0x06 :: headerCodec.encode h) ∧
  (∀ i n c : Hash32, bytes (.powOuter i n c) = 0x07 :: (i.1 ++ n.1 ++ c.1)) ∧
  (∀ (p t w : Hash32) (ts : Timestamp) (nb : NBits), bytes (.powContext p t w ts nb) =
    0x08 :: (p.1 ++ t.1 ++ w.1 ++ leBytes 8 ts.1.1 ++ leBytes 4 nb.1.1 ++ leBytes 4 1)) ∧
  (∀ b : BaseTx, bytes (.txid b) = 0x10 :: baseTxCodec.encode b) ∧
  (∀ w : TxWitness, bytes (.witnessHash w) = 0x11 :: txWitnessCodec.encode w) ∧
  (∀ t w : Hash32, bytes (.wtxid t w) = 0x12 :: (t.1 ++ w.1)) ∧
  (∀ p : SighashPreimage, bytes (.sighash p) = sighashCodec.encode p) ∧
  (∀ xs : Vec OutPoint 1 1024, bytes (.prevouts xs) =
    0x21 :: (leBytes 4 xs.1.length ++ xs.1.flatMap fun o => o.txid.1 ++ leBytes 4 o.vout.1)) ∧
  (∀ xs : Vec Amount 1 1024, bytes (.amounts xs) =
    0x22 :: (leBytes 4 xs.1.length ++ xs.1.flatMap fun a => leBytes 8 a.1.1)) ∧
  (∀ xs : Vec Hash32 1 1024, bytes (.lockingDigests xs) =
    0x23 :: (leBytes 4 xs.1.length ++ xs.1.flatMap fun d => d.1)) ∧
  (∀ xs : Vec U32 1 1024, bytes (.inputAges xs) =
    0x24 :: (leBytes 4 xs.1.length ++ xs.1.flatMap fun a => leBytes 4 a.1)) ∧
  (∀ xs : Vec TxOut 1 1024, bytes (.outputs xs) =
    0x25 :: (leBytes 4 xs.1.length ++ xs.1.flatMap txOutCodec.encode)) ∧
  (∀ (s : SchemeId) (k : FixedBytes 32),
    bytes (.lock (.singleSig s k)) = 0x30 :: 0x00 :: s.byte :: k.1)

def HashLayoutStmt : Prop := HashLayoutFor HashInput.bytes

/-- Every identifier and commitment, as a function of the hash. -/
structure Identifiers where
  hashInput : (Bytes → Hash32) → HashInput → Hash32
  blockId : (Bytes → Hash32) → BlockHeader → Hash32
  powHash : (Bytes → Hash32) → (Bytes → Hash32) → BlockHeader → Hash32
  txid : (Bytes → Hash32) → BaseTx → Hash32
  witnessHash : (Bytes → Hash32) → TxWitness → Hash32
  wtxid : (Bytes → Hash32) → Transaction → Hash32
  lockingDigest : (Bytes → Hash32) → SchemeId → FixedBytes 32 → Hash32
  txRoot : (Bytes → Hash32) → Vec Hash32 1 MAX_BLOCK_TXS → Hash32
  witnessRoot : (Bytes → Hash32) → Vec Hash32 1 MAX_BLOCK_TXS → Hash32
  message : (Bytes → Hash32) → SignedSpend → Hash32
  txids : (Bytes → Hash32) → Block → Vec Hash32 1 MAX_BLOCK_TXS
  wtxids : (Bytes → Hash32) → Block → Vec Hash32 1 MAX_BLOCK_TXS
  rootsMatch : (Bytes → Hash32) → Block → Bool

def identifiers : Identifiers :=
  ⟨hashInput, blockId, powHash, txid, witnessHash, wtxid, singleSigLockingDigest, txMerkleRoot,
    witnessCommitmentRoot, SignedSpend.message, Block.txids, Block.wtxids, Block.rootsMatch⟩

/-- That a hash input is hashed as its exact bytes, which hash input each
identifier uses, and which field goes where. With
`HashLayoutStmt` this fixes the bytes that are hashed. -/
def IdentifiersFor (i : Identifiers) : Prop :=
  ∀ H : Bytes → Hash32,
    (∀ x, i.hashInput H x = H x.bytes) ∧
    (∀ h, i.blockId H h = i.hashInput H (.blockId h)) ∧
    (∀ (B : Bytes → Hash32) (h : BlockHeader), i.powHash H B h =
      i.hashInput H (.powOuter (B (headerCodec.encode h)) h.nonce
        (i.hashInput H (.powContext h.prevHash h.txMerkleRoot h.witnessCommitmentRoot h.timestamp
          h.nBits)))) ∧
    (∀ b, i.txid H b = i.hashInput H (.txid b)) ∧
    (∀ w, i.witnessHash H w = i.hashInput H (.witnessHash w)) ∧
    (∀ t, i.wtxid H t =
      i.hashInput H (.wtxid (i.hashInput H (.txid t.base))
        (i.hashInput H (.witnessHash t.witness)))) ∧
    (∀ s k, i.lockingDigest H s k = i.hashInput H (.lock (.singleSig s k))) ∧
    (∀ (ids : Vec Hash32 1 MAX_BLOCK_TXS) (n : U64), n.1 = ids.1.length →
      i.txRoot H ids = i.hashInput H (.txRoot n (domainRoot H ids.1)) ∧
      i.witnessRoot H ids = i.hashInput H (.witnessRoot n (domainRoot H ids.1))) ∧
    (∀ (x : SignedSpend) (spent : Vec Spendable 1 MAX_TX_INPUTS), spent.1 = x.spent.1 →
      i.message H x = i.hashInput H (.sighash {
        genesisId := x.genesisId
        minSpendHeight := x.spend.minSpendHeight
        digests := {
          prevouts := i.hashInput H (.prevouts (x.spend.inputs.map TxIn.prevout))
          amounts := i.hashInput H (.amounts (spent.map Spendable.amount))
          lockingDigests := i.hashInput H (.lockingDigests (spent.map Spendable.lockingDigest))
          inputAges := i.hashInput H (.inputAges (x.spend.inputs.map TxIn.minAge))
          outputs := i.hashInput H (.outputs x.spend.outputs) }
        totalInputAtoms := x.totalInputAtoms
        feeAtoms := x.feeAtoms
        inputIndex := x.inputIndex
        scheme := x.scheme })) ∧
    (∀ b, (i.txids H b).1 = b.txs.1.map fun t => i.hashInput H (.txid t.base)) ∧
    (∀ b, (i.wtxids H b).1 = b.txs.1.map fun t =>
      i.hashInput H (.wtxid (i.hashInput H (.txid t.base))
        (i.hashInput H (.witnessHash t.witness)))) ∧
    (∀ (b : Block) (n : U64), n.1 = b.txs.1.length →
      (i.rootsMatch H b = true ↔
        b.header.txMerkleRoot = i.hashInput H (.txRoot n (domainRoot H (i.txids H b).1)) ∧
        b.header.witnessCommitmentRoot =
          i.hashInput H (.witnessRoot n (domainRoot H (i.wtxids H b).1))))

def IdentifiersStmt : Prop := IdentifiersFor identifiers

/-- `domainRoot` is the root of `DomainMerkleSpec`. -/
def DomainRootFor (domainRoot : (Bytes → Hash32) → List Hash32 → Hash32) : Prop :=
  ∀ (H : Bytes → Hash32) ids,
    (domainRoot H ids).1 = DomainMerkle.root (merkleHash H) (ids.map (·.1))

def DomainRootStmt : Prop := DomainRootFor domainRoot

/-- Two transactions with the same `wtxid` are equal, or two of the hash inputs
behind it collide. -/
def WtxidBindsFor (wtxid : (Bytes → Hash32) → Transaction → Hash32) : Prop :=
  ∀ (H : Bytes → Hash32) t₁ t₂, wtxid H t₁ = wtxid H t₂ →
    t₁ = t₂ ∨ CollisionIn H (wtxidInputs H t₁) (wtxidInputs H t₂)

def WtxidBindsStmt : Prop := WtxidBindsFor wtxid

/-- One proof of work fixes one header: two headers with the same `pow_hash`
are equal, or one of the two `SHA3-256` inputs behind it collides. `B` stands
for `BLAKE3` and is arbitrary, so this rests on `SHA3-256` alone. Since
`block_id` is a function of the header, one proof of work also fixes one
`block_id`. -/
def PowBindsFor (pow : (Bytes → Hash32) → (Bytes → Hash32) → BlockHeader → Hash32) : Prop :=
  ∀ (H B : Bytes → Hash32) (h₁ h₂ : BlockHeader), pow H B h₁ = pow H B h₂ →
    h₁ = h₂ ∨ CollisionIn H (powInputs H B h₁) (powInputs H B h₂)

def PowBindsStmt : Prop := PowBindsFor powHash

/-- A signed message fixes the network, the whole `Spend`, every spent output,
both totals, the input index and the scheme, or two of the hash inputs behind
it collide. -/
def MessageBindsFor (message : (Bytes → Hash32) → SignedSpend → Hash32) : Prop :=
  ∀ (H : Bytes → Hash32) (x y : SignedSpend), message H x = message H y →
    x = y ∨ CollisionIn H (x.hashInputs H) (y.hashInputs H)

def MessageBindsStmt : Prop := MessageBindsFor SignedSpend.message

/-- Equal roots mean equal identifier lists. Otherwise the two wrapper inputs
collide, or `DomainMerkleSpec` extracts a collision on the path of some leaf. -/
def RootBinds (wrap : (Bytes → Hash32) → Vec Hash32 1 MAX_BLOCK_TXS → Hash32)
    (input : U64 → Hash32 → HashInput) : Prop :=
  ∀ (H : Bytes → Hash32) (xs ys : Vec Hash32 1 MAX_BLOCK_TXS) (n m : U64),
    n.1 = xs.1.length → m.1 = ys.1.length → wrap H xs = wrap H ys →
    xs = ys ∨
    CollisionIn H [input n (domainRoot H xs.1)] [input m (domainRoot H ys.1)] ∨
    ∃ (i : Nat) (h : i < xs.1.length),
      Nonempty (DomainMerkle.OpeningCollision (merkleHash H) (ys.1.map (·.1)) (xs.1[i]).1 i
        (DomainMerkle.proof (merkleHash H) (xs.1.map (·.1)) i))

/-- The two header roots, as functions of the hash and the identifiers. -/
structure HeaderRoots where
  tx : (Bytes → Hash32) → Vec Hash32 1 MAX_BLOCK_TXS → Hash32
  witness : (Bytes → Hash32) → Vec Hash32 1 MAX_BLOCK_TXS → Hash32

def headerRoots : HeaderRoots := ⟨txMerkleRoot, witnessCommitmentRoot⟩

/-- Both header roots bind the identifiers and the transaction count. -/
def RootsBindFor (r : HeaderRoots) : Prop :=
  RootBinds r.tx .txRoot ∧ RootBinds r.witness .witnessRoot

def RootsBindStmt : Prop := RootsBindFor headerRoots

end WireCodec

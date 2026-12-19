/-
CodecSpec.lean — RFC-006 compositional bijective wire codecs (#87).

Specification of the canonical wire encoding for the Testnet v0
`BlockHeader`, `Transaction` and `Block`, mirrored by
`crates/core-types/src/codec.rs`. The byte-level target is
`rfcs/specs/wave2-tier1-consensus.md` v5.3 on (wire rules unchanged from v5.2; v5.3 is the §5 emission update) on `main` (merged #115):
§3.3 `canonicalNBits` includes the `expand(n_bits) ≤ 2^252` cap,
and §4.4.1 fixes the sighash sub-digest element encodings and
their once-per-`Spend` sharing. Re-checked against the merged
text. Where this file and the spec
differ, the spec wins; the earlier 210-byte sighash and v1–v4
mirrors are superseded. This issue is the wire codec only: the
contextual and stateful rules that consume decoded values
(timestamps, ASERT, fork choice, PoW, spend authorization, value
conservation, weight) are owned by #114.

Layouts (spec §2, §4):

* `BlockHeader` — 144 B nonce-first: `nonce[0..32] ·
  prev_hash[32..64] · tx_merkle_root[64..96] ·
  witness_commitment_root[96..128] · timestamp_u64le[128..136] ·
  n_bits_u32le[136..140] · version_u32le[140..144]`, with
  `version == 1` and `timestamp ≤ 2^40` enforced at decode. The
  176-byte UTXO-root candidate is rejected by gate W2-A and does
  not appear here.
* `TxOut` — tagged sum: `0x00` Spendable `{amount u64le
  (1..=MAX_SUPPLY_ATOMS), locking_digest 32 B}` (41 B); `0x01`
  BurnData `{burn_amount u64le (0..=MAX), payload VecBounded<80,u8>}`
  (10..90 B).
* `BaseTx` — tagged sum: `0x00` Coinbase `{block_height u64le,
  miner_tag VecBounded<100,u8>, outputs VecBounded<1024,TxOut>}` with
  the wire refine that every output is Spendable and height 0 has
  no outputs; `0x01` Spend `{tx_version u32le == 1,
  min_spend_height u64le, inputs VecBoundedNonEmpty<1024,TxIn>,
  outputs VecBoundedNonEmpty<1024,TxOut>}`, `TxIn = {prev_txid 32 B,
  prev_vout u32le, min_input_age_blocks u32le}` (40 B).
* `InputWitness` — `template_tag` prefix; Testnet v0 admits only
  `0x00` SingleSig `{scheme_id, pubkey 32 B, signature 7856 B}`
  (7,890 B). `TxWitness = VecBounded<1024, InputWitness>` (empty
  encodes `[0x00]`). `Transaction = (BaseTx, TxWitness)` with the
  dependent refine `Coinbase ⇒ witness.len() == 0`,
  `Spend ⇒ witness.len() == inputs.len()`.
* `Block` — `header_144B ‖ compactSize(tx_count) ‖ txs` with
  `1 ≤ tx_count ≤ 4096`; coinbase-first is contextual (#114).
* Identifiers (§2.3 registry): `txid = SHA3-256(0x10 ‖
  encode(BaseTx))`, `witness_hash = SHA3-256(0x11 ‖
  encode(TxWitness))`, `wtxid = SHA3-256(0x12 ‖ txid ‖
  witness_hash)`, `block_id = SHA3-256(0x06 ‖ header)`, root
  wrappers `SHA3-256(0x03/0x04 ‖ tx_count_u64le ‖
  domain_merkle_root(·))` over the imported `domain_merkle_root`
  (#91/#101), `locking_digest = SHA3-256(0x30 ‖ 0x00 ‖ scheme_id ‖
  pubkey)` (35 B preimage), sub-digests `0x21..0x25` (§4.4.1), and
  the 227-byte `SighashPreimage` (§4.4). The hash is abstract at
  this layer; the package defines the preimage constructions and
  proves their injectivity, lengths and domain separation.

A codec is bijective when it satisfies, for byte buffers with a
trailing remainder:

* Law1 (`decode_encode`): `decode (encode a ++ rest) = some (a, rest)`.
* Law2 (`encode_decode`): `decode bs = some (a, rest) →
  encode a ++ rest = bs`.

Together they give an exact bijection between values and canonical
byte streams, and non-malleability: distinct byte streams never
whole-object-decode to the same value, and trailing garbage is
rejected by `decodeExact`. All lawfulness proofs live in
`CodecProofs.lean`; this file contains definitions and statement
definitions only (G1 spec-lock surface).
-/

namespace WireCodec

/-- A byte buffer. -/
abbrev Bytes := List UInt8

/-- A wire codec: an encoder and a remainder-returning decoder. -/
structure Codec (α : Type) where
  encode : α → Bytes
  decode : Bytes → Option (α × Bytes)

/-- Law1: decoding an encoding (with arbitrary trailing bytes)
recovers the value and the exact remainder. -/
def Law1 {α : Type} (c : Codec α) : Prop :=
  ∀ (a : α) (rest : Bytes), c.decode (c.encode a ++ rest) = some (a, rest)

/-- Law2: every successful decode is the encoding of the decoded
value followed by the remainder (canonicity / non-malleability). -/
def Law2 {α : Type} (c : Codec α) : Prop :=
  ∀ (bs : Bytes) (a : α) (rest : Bytes),
    c.decode bs = some (a, rest) → c.encode a ++ rest = bs

/-- A bijective codec: a codec satisfying Law1 and Law2. -/
structure BijectiveCodec (α : Type) where
  toCodec : Codec α
  law1 : Law1 toCodec
  law2 : Law2 toCodec

/-- Whole-object decode: succeeds only when nothing trails. -/
def decodeExact {α : Type} (c : Codec α) (bs : Bytes) : Option α :=
  match c.decode bs with
  | some (a, []) => some a
  | _ => none

/-! ## Numeric primitives (little-endian, fixed width) -/

/-- Bounded naturals used for fixed-width fields. -/
abbrev U32 := { n : Nat // n < 4294967296 }
abbrev U64 := { n : Nat // n < 18446744073709551616 }

/-- `k` little-endian bytes of `n` (low byte first). -/
def natLEBytes : Nat → Nat → Bytes
  | 0, _ => []
  | k + 1, n => UInt8.ofNat n :: natLEBytes k (n / 256)

/-- Value of a little-endian byte list. -/
def natLEValue : Bytes → Nat
  | [] => 0
  | b :: bs => b.toNat + 256 * natLEValue bs

/-- Decode exactly `k` little-endian bytes, returning the remainder. -/
def natLEDecode (k : Nat) (bs : Bytes) : Option (Nat × Bytes) :=
  if k ≤ bs.length then some (natLEValue (bs.take k), bs.drop k) else none

/-- The `u8` codec data. -/
def u8Codec : Codec UInt8 where
  encode b := [b]
  decode bs := match bs with
    | b :: rest => some (b, rest)
    | [] => none

/-- Fixed-width little-endian codec data for `k` bytes. -/
def natLECodec (k : Nat) : Codec { n : Nat // n < 256 ^ k } where
  encode a := natLEBytes k a.1
  decode bs := match natLEDecode k bs with
    | some (v, rest) =>
        if h : v < 256 ^ k then some (⟨v, h⟩, rest) else none
    | none => none

/-- `u32le` codec data. -/
def u32leCodec : Codec U32 := natLECodec 4

/-- `u64le` codec data. -/
def u64leCodec : Codec U64 := natLECodec 8

/-- Fixed-length byte strings of length `N`. -/
def bytesFixedCodec (N : Nat) : Codec { bs : Bytes // bs.length = N } where
  encode a := a.1
  decode bs :=
    if h : N ≤ bs.length then
      some (⟨bs.take N, by
        rw [List.length_take]; exact Nat.min_eq_left h⟩, bs.drop N)
    else none

/-- A 32-byte hash / commitment / public key. -/
abbrev Hash32 := { bs : Bytes // bs.length = 32 }

/-- The `bytesFixed 32` codec data. -/
def hash32Codec : Codec Hash32 := bytesFixedCodec 32

/-! ## Canonical compactSize (strictly minimal)

Bitcoin-style tiers: `< 0xFD` in one byte; `0xFD` + u16le for
`253 ..= 65535`; `0xFE` + u32le for `65536 ..= 2^32-1`; `0xFF` + u64le
above. Decoding rejects every non-minimal encoding: a tier prefix is
accepted only when the value exceeds the previous tier's maximum. -/

def compactSizeEncode (n : U64) : Bytes :=
  if n.1 < 253 then [UInt8.ofNat n.1]
  else if n.1 < 65536 then 0xFD :: natLEBytes 2 n.1
  else if n.1 < 4294967296 then 0xFE :: natLEBytes 4 n.1
  else 0xFF :: natLEBytes 8 n.1

def compactSizeDecode (bs : Bytes) : Option (U64 × Bytes) :=
  match bs with
  | [] => none
  | b :: rest =>
    if b.toNat < 253 then
      some (⟨b.toNat, by have h : b.toNat < 256 := b.toBitVec.isLt; omega⟩, rest)
    else if b = 0xFD then
      match natLEDecode 2 rest with
      | some (v, r) =>
          if h : 253 ≤ v ∧ v < 18446744073709551616 then
            some (⟨v, h.2⟩, r)
          else none
      | none => none
    else if b = 0xFE then
      match natLEDecode 4 rest with
      | some (v, r) =>
          if h : 65536 ≤ v ∧ v < 18446744073709551616 then
            some (⟨v, h.2⟩, r)
          else none
      | none => none
    else if b = 0xFF then
      match natLEDecode 8 rest with
      | some (v, r) =>
          if h : 4294967296 ≤ v ∧ v < 18446744073709551616 then
            some (⟨v, h.2⟩, r)
          else none
      | none => none
    else none

/-- The canonical compactSize codec data. -/
def compactSizeCodec : Codec U64 where
  encode := compactSizeEncode
  decode := compactSizeDecode

/-! ## Canonical Mersenne31 field elements (#57)

A Mersenne31 element is a `u32le` strictly below `P = 2^31 - 1`.
Non-canonical representatives `≥ P` are rejected at decode. -/

/-- The Mersenne31 prime `2^31 - 1`. -/
def mersenneP : Nat := 2147483647

/-- Canonical Mersenne31 elements: `u32` values `< P`. -/
abbrev Mersenne31 := { n : U32 // n.1 < mersenneP }

/-- The canonical Mersenne31 codec data. -/
def mersenne31Codec : Codec Mersenne31 where
  encode a := u32leCodec.encode a.1
  decode bs := match u32leCodec.decode bs with
    | some (v, rest) =>
        if h : v.1 < mersenneP then some (⟨v, h⟩, rest) else none
    | none => none

/-! ## Canonical nBits (spec §3.3, v5.2 cap per PR #115)

`expand` reads the top byte as a base-256 exponent and the low
three bytes as a 23-bit mantissa; `compress` is the inverse
normalisation (including the sign-bit shift). `canonicalNBits`
holds iff `1 ≤ exp ≤ 32`, `mant ≠ 0`, the sign bit is clear
(`mant < 0x800000`), `compress (expand x) = x`, and
`expand x ≤ MAX_TARGET = 2^252`. The cap is checked at wire decode
for every header, including height 0: without it a genesis header
could carry a target up to ≈2^255 that ASERT can never produce.
`MIN_NBITS = 0x0101_0000 ↔ 1`, `MAX_NBITS = 0x2010_0000 ↔ 2^252`. -/

/-- Fuel-bounded digit counter (structural recursion, so kernel
reduction and `decide` checks evaluate). -/
def byteLenAux : Nat → Nat → Nat
  | 0, _ => 0
  | fuel + 1, t => if t = 0 then 0 else byteLenAux fuel (t / 256) + 1

/-- Number of base-256 digits of `t` (`byteLen 0 = 0`). -/
def byteLen (t : Nat) : Nat := byteLenAux t t

/-- Expand a compact `nBits` to its (unbounded) target. -/
def nBitsExpand (x : Nat) : Nat :=
  let e := x / 16777216
  let m := x % 16777216
  if e ≤ 3 then m / 256 ^ (3 - e) else m * 256 ^ (e - 3)

/-- Compress a target to compact `nBits` form. -/
def nBitsCompress (t : Nat) : Nat :=
  let e := byteLen t
  let m := if e ≤ 3 then t * 256 ^ (3 - e) else t / 256 ^ (e - 3)
  if 8388608 ≤ m then (e + 1) * 16777216 + m / 256
  else e * 16777216 + m

/-- `MAX_TARGET = 2^252` (§3.3). -/
def maxTarget : Nat := 2 ^ 252

/-- The §3.3 `canonicalNBits` check as a boolean: exponent range,
non-zero mantissa, sign bit clear, round-trip, and the `2^252`
cap. -/
def canonicalNBitsB (x : Nat) : Bool :=
  let e := x / 16777216
  let m := x % 16777216
  decide (1 ≤ e) && decide (e ≤ 32) && decide (m ≠ 0) &&
    decide (m < 8388608) && decide (nBitsCompress (nBitsExpand x) = x) &&
    decide (nBitsExpand x ≤ maxTarget)

/-- §3.3 canonicity predicate for `nBits` (v5.2). -/
def IsCanonicalNBits (x : U32) : Prop := canonicalNBitsB x.1 = true

instance : DecidablePred IsCanonicalNBits :=
  fun x => inferInstanceAs (Decidable (canonicalNBitsB x.1 = true))

/-- Canonical `nBits` values. -/
abbrev CanonicalNBits := { x : U32 // IsCanonicalNBits x }

/-- The canonical `nBits` codec data: `u32le` refined by §3.3. -/
def nBitsCodec : Codec CanonicalNBits where
  encode a := u32leCodec.encode a.1
  decode bs := match u32leCodec.decode bs with
    | some (v, rest) =>
        if h : IsCanonicalNBits v then some (⟨v, h⟩, rest) else none
    | none => none

/-! ## Genesis scheme identifiers (ARCHITECTURE §4.1)

Closed set: `0x01` = SLH-DSA-SHA2-128s, `0x02` = SLH-DSA-SHAKE-128s.
Every other byte is invalid forever. -/

inductive SchemeId where
  | sha2
  | shake
deriving DecidableEq, Repr

def schemeIdByte : SchemeId → UInt8
  | .sha2 => 0x01
  | .shake => 0x02

/-- The `scheme_id` codec data. -/
def schemeIdCodec : Codec SchemeId where
  encode s := [schemeIdByte s]
  decode bs := match bs with
    | b :: rest =>
        if b = 0x01 then some (.sha2, rest)
        else if b = 0x02 then some (.shake, rest)
        else none
    | [] => none

/-! ## Combinators (codec data; lawfulness in `CodecProofs`) -/

/-- Sequential composition: encode a pair as the concatenation. -/
def seqCodec {α β : Type} (c₁ : Codec α) (c₂ : Codec β) : Codec (α × β) where
  encode p := c₁.encode p.1 ++ c₂.encode p.2
  decode bs := match c₁.decode bs with
    | some (a, rest) => match c₂.decode rest with
      | some (b, rest₂) => some ((a, b), rest₂)
      | none => none
    | none => none

/-- Transport a codec along an isomorphism `f : α → β`, `g : β → α`. -/
def mapIsoCodec {α β : Type} (f : α → β) (g : β → α) (c : Codec α) : Codec β where
  encode b := c.encode (g b)
  decode bs := match c.decode bs with
    | some (a, rest) => some (f a, rest)
    | none => none

/-- Refine a codec by a decidable predicate on values. -/
def refineCodec {α : Type} (p : α → Prop) [DecidablePred p] (c : Codec α) :
    Codec { a : α // p a } where
  encode a := c.encode a.1
  decode bs := match c.decode bs with
    | some (a, rest) => if h : p a then some (⟨a, h⟩, rest) else none
    | none => none

/-- Concatenated encodings of a list of elements. -/
def encList {α : Type} (c : Codec α) : List α → Bytes
  | [] => []
  | a :: xs => c.encode a ++ encList c xs

/-- Decode exactly `n` elements in sequence. -/
def decodeN {α : Type} (c : Codec α) : Nat → Bytes → Option (List α × Bytes)
  | 0, bs => some ([], bs)
  | n + 1, bs => match c.decode bs with
    | some (a, rest) => match decodeN c n rest with
      | some (xs, rest₂) => some (a :: xs, rest₂)
      | none => none
    | none => none

/-- Bounded vector: canonical compactSize length prefix (at most
`maxLen` elements) followed by the elements in sequence. -/
def vecBoundedCodec {α : Type} (c : Codec α) (maxLen : Nat)
    (hmax : maxLen < 18446744073709551616) :
    Codec { xs : List α // xs.length ≤ maxLen } where
  encode xs :=
    compactSizeEncode ⟨xs.1.length, Nat.lt_of_le_of_lt xs.2 hmax⟩ ++
      encList c xs.1
  decode bs := match compactSizeDecode bs with
    | some (n, rest) => match decodeN c n.1 rest with
      | some (xs, rest₂) =>
          if h : xs.length ≤ maxLen then some (⟨xs, h⟩, rest₂) else none
      | none => none
    | none => none

/-- Non-empty bounded vector: canonical compactSize length prefix
with `1 ≤ length ≤ maxLen`, followed by the elements in sequence
(§4.2 `VecBoundedNonEmpty`). -/
def vecBoundedNonEmptyCodec {α : Type} (c : Codec α) (maxLen : Nat)
    (hmax : maxLen < 18446744073709551616) :
    Codec { xs : List α // 1 ≤ xs.length ∧ xs.length ≤ maxLen } where
  encode xs :=
    compactSizeEncode ⟨xs.1.length, Nat.lt_of_le_of_lt xs.2.2 hmax⟩ ++
      encList c xs.1
  decode bs := match compactSizeDecode bs with
    | some (n, rest) => match decodeN c n.1 rest with
      | some (xs, rest₂) =>
          if h : 1 ≤ xs.length ∧ xs.length ≤ maxLen then
            some (⟨xs, h⟩, rest₂)
          else none
      | none => none
    | none => none

/-- Dependent sequential composition: the second codec may depend
on the first decoded value. Encodes a sigma pair as the
concatenation. -/
def depSeqCodec {α : Type} {β : α → Type} (c₁ : Codec α)
    (c₂ : (a : α) → Codec (β a)) : Codec (Σ a, β a) where
  encode p := c₁.encode p.1 ++ (c₂ p.1).encode p.2
  decode bs := match c₁.decode bs with
    | some (a, rest) => match (c₂ a).decode rest with
      | some (b, rest₂) => some (⟨a, b⟩, rest₂)
      | none => none
    | none => none

/-- A single fixed domain/tag byte codec. -/
def domainByteCodec (d : UInt8) : Codec Unit where
  encode _ := [d]
  decode bs := match bs with
    | b :: rest => if b = d then some ((), rest) else none
    | [] => none

/-- Tagged sum: tag `t₁` followed by a `c₁` encoding for the left
summand, tag `t₂` followed by a `c₂` encoding for the right.
Decode rejects every other tag byte. Lawfulness needs `t₁ ≠ t₂`. -/
def taggedSumCodec {α β : Type} (t₁ t₂ : UInt8) (c₁ : Codec α)
    (c₂ : Codec β) : Codec (α ⊕ β) where
  encode
    | .inl a => t₁ :: c₁.encode a
    | .inr b => t₂ :: c₂.encode b
  decode bs := match bs with
    | [] => none
    | b :: rest =>
        if b = t₁ then
          match c₁.decode rest with
          | some (a, r) => some (.inl a, r)
          | none => none
        else if b = t₂ then
          match c₂.decode rest with
          | some (b, r) => some (.inr b, r)
          | none => none
        else none

/-! ## Payloads (Wave 2 Tier-1 consensus spec §2, §4)

Byte-level target: `rfcs/specs/wave2-tier1-consensus.md` v5.3 on (wire rules unchanged from v5.2; v5.3 is the §5 emission update) on
`main` (merged #115; §3.3 `expand(n_bits) ≤ 2^252` cap inside
`canonicalNBits`; §4.4.1 sighash sub-digest element encodings,
computed once per `Spend`). Where this file and the spec
differ, the spec wins. Contextual/stateful rules that consume
decoded values (ASERT, fork choice, PoW, spend authorization, value
conservation, weight, coinbase-first block context) belong to #114
and are out of scope here; this file is the wire codec only. -/

/-- Maximum total supply in atoms (`MAX_SUPPLY_ATOMS`, §4.1/§5):
2.1 × 10^15. -/
def maxSupplyAtoms : Nat := 2100000000000000

/-- Maximum consensus timestamp, `2^40` (§3.1/§3.2). -/
def maxConsensusTimestamp : Nat := 1099511627776

/-- Version fields that must equal 1 at wire decode: header
`version` (§2.1) and `Spend.tx_version` (§4.2). -/
abbrev VersionOne := { v : U32 // v.1 = 1 }

instance : DecidablePred (fun v : U32 => v.1 = 1) :=
  fun v => inferInstanceAs (Decidable (v.1 = 1))

/-- The `version == 1` codec data. -/
def versionOneCodec : Codec VersionOne :=
  refineCodec (fun v : U32 => v.1 = 1) u32leCodec

/-- Header timestamps bounded by `2^40` (§2.1 refine). -/
abbrev ConsensusTimestamp := { t : U64 // t.1 ≤ maxConsensusTimestamp }

instance : DecidablePred (fun t : U64 => t.1 ≤ maxConsensusTimestamp) :=
  fun t => inferInstanceAs (Decidable (t.1 ≤ maxConsensusTimestamp))

/-- The bounded-timestamp codec data. -/
def consensusTimestampCodec : Codec ConsensusTimestamp :=
  refineCodec (fun t : U64 => t.1 ≤ maxConsensusTimestamp) u64leCodec

/-- The 144-byte nonce-first block header (§2.1), with the
`version == 1` and `timestamp ≤ 2^40` refines enforced by the field
types, so decode rejects any other version or a larger timestamp. -/
structure BlockHeader where
  nonce : Hash32
  prevHash : Hash32
  txMerkleRoot : Hash32
  witnessCommitmentRoot : Hash32
  timestamp : ConsensusTimestamp
  nBits : CanonicalNBits
  version : VersionOne
deriving DecidableEq

/-- Spendable output amounts: `1 ..= MAX_SUPPLY_ATOMS` (§4.1).
Zero-value UTXOs are forbidden, so amount 0 rejects at decode. -/
abbrev SpendableAmount := { a : U64 // 1 ≤ a.1 ∧ a.1 ≤ maxSupplyAtoms }

instance : DecidablePred (fun a : U64 => 1 ≤ a.1 ∧ a.1 ≤ maxSupplyAtoms) :=
  fun a => inferInstanceAs (Decidable (1 ≤ a.1 ∧ a.1 ≤ maxSupplyAtoms))

/-- The spendable-amount codec data. -/
def spendableAmountCodec : Codec SpendableAmount :=
  refineCodec (fun a : U64 => 1 ≤ a.1 ∧ a.1 ≤ maxSupplyAtoms) u64leCodec

/-- Burn amounts: `0 ..= MAX_SUPPLY_ATOMS` (§4.1). -/
abbrev BurnAmount := { a : U64 // a.1 ≤ maxSupplyAtoms }

instance : DecidablePred (fun a : U64 => a.1 ≤ maxSupplyAtoms) :=
  fun a => inferInstanceAs (Decidable (a.1 ≤ maxSupplyAtoms))

/-- The burn-amount codec data. -/
def burnAmountCodec : Codec BurnAmount :=
  refineCodec (fun a : U64 => a.1 ≤ maxSupplyAtoms) u64leCodec

/-- A transaction output (§4.1), one tagged codec for coinbase and
spends: `0x00` Spendable (41 B) or `0x01` BurnData (10..90 B). -/
inductive TxOut where
  | spendable (amount : SpendableAmount) (lockingDigest : Hash32)
  | burnData (burnAmount : BurnAmount)
      (payload : { xs : List UInt8 // xs.length ≤ 80 })
deriving DecidableEq

/-- Whether a `TxOut` is a `Spendable` (coinbase outputs must all
be Spendable, §4.2). -/
def TxOut.isSpendableB : TxOut → Bool
  | .spendable _ _ => true
  | .burnData _ _ => false

/-- A spend input (§4.2): previous outpoint plus the minimum input
age in blocks. Exactly 40 bytes on the wire. -/
structure TxIn where
  prevTxid : Hash32
  prevVout : U32
  minInputAgeBlocks : U32
deriving DecidableEq

/-- Coinbase output validity (§4.2 wire refine): every output is
`Spendable`, and at height 0 the output list is empty. -/
def coinbaseOutputsOkB (blockHeight : U64)
    (outs : { xs : List TxOut // xs.length ≤ 1024 }) : Bool :=
  outs.1.all TxOut.isSpendableB &&
    (blockHeight.1 != 0 || outs.1.isEmpty)

/-- The base transaction (§4.2), a tagged sum. `Coinbase` carries
the `u64le` block height in its encoding, so coinbases at distinct
heights have distinct encodings and distinct `txid` preimages.
`Spend` requires non-empty inputs and outputs and `tx_version ==
1`. No `scheme_id`, public-key or signature bytes appear here —
those live exclusively in `TxWitness`. -/
inductive BaseTx where
  | coinbase (blockHeight : U64)
      (minerTag : { xs : List UInt8 // xs.length ≤ 100 })
      (outputs : { outs : { xs : List TxOut // xs.length ≤ 1024 } //
        coinbaseOutputsOkB blockHeight outs = true })
  | spend (txVersion : VersionOne) (minSpendHeight : U64)
      (inputs : { xs : List TxIn // 1 ≤ xs.length ∧ xs.length ≤ 1024 })
      (outputs : { xs : List TxOut // 1 ≤ xs.length ∧ xs.length ≤ 1024 })
deriving DecidableEq

/-- The block height of a coinbase base transaction, if it is one. -/
def BaseTx.coinbaseHeight : BaseTx → Option U64
  | .coinbase h _ _ => some h
  | .spend _ _ _ _ => none

/-- A per-input witness (§4.2): `template_tag` prefix, Testnet v0
admits only `0x00` SingleSig (7,890 B). Unknown template tags
reject at decode. -/
inductive InputWitness where
  | singleSig (scheme : SchemeId) (publicKey : Hash32)
      (signature : { bs : Bytes // bs.length = 7856 })
deriving DecidableEq

/-- The `template_tag` byte of an `InputWitness`. -/
def InputWitness.templateTag : InputWitness → UInt8
  | .singleSig _ _ _ => 0x00

/-- The transaction witness (§4.2): `VecBounded<1024, InputWitness>`.
The empty witness encodes as `[0x00]`; there is no special-case
coinbase tag byte or coinbase `wtxid`. -/
abbrev TxWitness := { xs : List InputWitness // xs.length ≤ 1024 }

/-- Witness/base consistency (§4.2 dependent refine), as a boolean
check: `Coinbase ⇒ witness.len() == 0`, `Spend ⇒ witness.len() ==
inputs.len()`. -/
def witnessConsistentB (b : BaseTx) (w : TxWitness) : Bool :=
  match b with
  | .coinbase _ _ _ => w.1.isEmpty
  | .spend _ _ inputs _ => w.1.length == inputs.1.length

/-- Witness consistency as a proposition. -/
def WitnessConsistent (b : BaseTx) (w : TxWitness) : Prop :=
  witnessConsistentB b w = true

instance : DecidablePred
    (fun p : BaseTx × TxWitness => WitnessConsistent p.1 p.2) :=
  fun p => inferInstanceAs (Decidable (witnessConsistentB p.1 p.2 = true))

/-- The full wire transaction: a `BaseTx` together with a consistent
`TxWitness`. Decode rejects a coinbase with a witness and every
witness-count mismatch. -/
abbrev Transaction :=
  { p : BaseTx × TxWitness // WitnessConsistent p.1 p.2 }

/-- The base half of a wire transaction. -/
def Transaction.base (t : Transaction) : BaseTx := t.1.1

/-- The witness half of a wire transaction. -/
def Transaction.witness (t : Transaction) : TxWitness := t.1.2

/-- The height-0 coinbase transaction with an empty miner tag and no
outputs: the `G-0` coinbase of spec §8 (11 zero bytes on the wire). -/
def genesisCoinbaseTx : Transaction :=
  ⟨(.coinbase ⟨0, by decide⟩ ⟨[], by decide⟩
      ⟨⟨[], by decide⟩, rfl⟩, ⟨[], by decide⟩), rfl⟩

/-- A block (§4.2 framing): the 144-byte header, a canonical
`compactSize` transaction count with `1 ≤ tx_count ≤ 4096`, then
the transactions. That `txs[0]` is the coinbase at the candidate
height is a contextual check (#114), stated separately as
`BlockContextualValid` and deliberately not enforced by this
codec. -/
structure Block where
  header : BlockHeader
  txs : { xs : List Transaction // 1 ≤ xs.length ∧ xs.length ≤ 4096 }
deriving DecidableEq

/-- Contextual block validity (§4.2), out of codec scope: the first
transaction is a coinbase whose `block_height` equals the candidate
height. Owned by #114; recorded here so the boundary is explicit. -/
def BlockContextualValid (candidateHeight : Nat) (b : Block) : Prop :=
  match b.txs.1 with
  | t :: _ => ∃ (h : U64), ∃ tag outs,
      t.base = BaseTx.coinbase h tag outs ∧ h.1 = candidateHeight
  | [] => False

/-- The spend branch tag: Testnet v0 admits only `0x00` (§4.4). -/
abbrev SpendBranchTag := { b : UInt8 // b = 0x00 }

instance : DecidablePred (fun b : UInt8 => b = 0x00) :=
  fun b => inferInstanceAs (Decidable (b = 0x00))

/-- The spend-branch-tag codec data. -/
def spendBranchTagCodec : Codec SpendBranchTag :=
  refineCodec (fun b : UInt8 => b = 0x00) u8Codec

/-- The fixed-length sighash preimage (§4.4): exactly 227 bytes —
`0x20 ‖ genesis_id ‖ tx_version ‖ min_spend_height ‖
prevouts_digest ‖ amounts_digest ‖ locking_digests_digest ‖
input_ages_digest ‖ outputs_digest ‖ total_input_atoms ‖ fee_atoms
‖ input_index ‖ scheme_id ‖ spend_branch_tag`
(`1+32+4+8+5×32+8+8+4+1+1 = 227`). The five digests are the
§4.4.1 sub-digests; `total_input_atoms`/`fee_atoms` are value-
conservation outputs (#114) carried as fields. -/
structure SighashPreimage where
  genesisId : Hash32
  txVersion : VersionOne
  minSpendHeight : U64
  prevoutsDigest : Hash32
  amountsDigest : Hash32
  lockingDigestsDigest : Hash32
  inputAgesDigest : Hash32
  outputsDigest : Hash32
  totalInputAtoms : U64
  feeAtoms : U64
  inputIndex : U32
  scheme : SchemeId
  spendBranchTag : SpendBranchTag
deriving DecidableEq

/-! ## Payload codecs (data; lawfulness in `CodecProofs`) -/

/-- Header fields as a nested pair, in wire order. -/
abbrev HeaderFields :=
  Hash32 × Hash32 × Hash32 × Hash32 × ConsensusTimestamp ×
    CanonicalNBits × VersionOne

def headerToFields (h : BlockHeader) : HeaderFields :=
  (h.nonce, h.prevHash, h.txMerkleRoot, h.witnessCommitmentRoot,
    h.timestamp, h.nBits, h.version)

def headerOfFields (f : HeaderFields) : BlockHeader where
  nonce := f.1
  prevHash := f.2.1
  txMerkleRoot := f.2.2.1
  witnessCommitmentRoot := f.2.2.2.1
  timestamp := f.2.2.2.2.1
  nBits := f.2.2.2.2.2.1
  version := f.2.2.2.2.2.2

def headerFieldsCodec : Codec HeaderFields :=
  seqCodec hash32Codec
    (seqCodec hash32Codec
      (seqCodec hash32Codec
        (seqCodec hash32Codec
          (seqCodec consensusTimestampCodec
            (seqCodec nBitsCodec versionOneCodec)))))

/-- The `BlockHeader` codec data (144 B). -/
def blockHeaderCodec : Codec BlockHeader :=
  mapIsoCodec headerOfFields headerToFields headerFieldsCodec

/-- Spendable fields: `amount_u64le ‖ locking_digest[32]`. -/
abbrev SpendableFields := SpendableAmount × Hash32

/-- BurnData fields: `burn_amount_u64le ‖ payload VecBounded<80,u8>`. -/
abbrev BurnFields :=
  BurnAmount × { xs : List UInt8 // xs.length ≤ 80 }

def spendableFieldsCodec : Codec SpendableFields :=
  seqCodec spendableAmountCodec hash32Codec

def burnFieldsCodec : Codec BurnFields :=
  seqCodec burnAmountCodec (vecBoundedCodec u8Codec 80 (by decide))

def txOutOfSum : SpendableFields ⊕ BurnFields → TxOut
  | .inl (a, d) => .spendable a d
  | .inr (a, p) => .burnData a p

def txOutToSum : TxOut → SpendableFields ⊕ BurnFields
  | .spendable a d => .inl (a, d)
  | .burnData a p => .inr (a, p)

/-- The `TxOut` codec data: tag `0x00` Spendable, tag `0x01`
BurnData (§4.1). -/
def txOutCodec : Codec TxOut :=
  mapIsoCodec txOutOfSum txOutToSum
    (taggedSumCodec 0x00 0x01 spendableFieldsCodec burnFieldsCodec)

/-- The `TxIn` codec data: `prev_txid[32] ‖ prev_vout_u32le ‖
min_input_age_blocks_u32le` (40 B). -/
def txInCodec : Codec TxIn :=
  mapIsoCodec
    (fun p => ⟨p.1, p.2.1, p.2.2⟩)
    (fun i => (i.prevTxid, i.prevVout, i.minInputAgeBlocks))
    (seqCodec hash32Codec (seqCodec u32leCodec u32leCodec))

/-- Coinbase fields: the height, then (dependently) the miner tag
and the refined output vector. -/
abbrev CoinbaseFields :=
  Σ h : U64, { xs : List UInt8 // xs.length ≤ 100 } ×
    { outs : { xs : List TxOut // xs.length ≤ 1024 } //
      coinbaseOutputsOkB h outs = true }

instance (h : U64) :
    DecidablePred (fun outs : { xs : List TxOut // xs.length ≤ 1024 } =>
      coinbaseOutputsOkB h outs = true) :=
  fun outs => inferInstanceAs (Decidable (coinbaseOutputsOkB h outs = true))

def coinbaseFieldsCodec : Codec CoinbaseFields :=
  depSeqCodec u64leCodec (fun h =>
    seqCodec (vecBoundedCodec u8Codec 100 (by decide))
      (refineCodec (fun outs => coinbaseOutputsOkB h outs = true)
        (vecBoundedCodec txOutCodec 1024 (by decide))))

/-- Spend fields: version, minimum spend height, non-empty inputs
and outputs. -/
abbrev SpendFields :=
  VersionOne × U64 ×
    { xs : List TxIn // 1 ≤ xs.length ∧ xs.length ≤ 1024 } ×
    { xs : List TxOut // 1 ≤ xs.length ∧ xs.length ≤ 1024 }

def spendFieldsCodec : Codec SpendFields :=
  seqCodec versionOneCodec
    (seqCodec u64leCodec
      (seqCodec (vecBoundedNonEmptyCodec txInCodec 1024 (by decide))
        (vecBoundedNonEmptyCodec txOutCodec 1024 (by decide))))

def baseTxOfSum : CoinbaseFields ⊕ SpendFields → BaseTx
  | .inl ⟨h, tag, outs⟩ => .coinbase h tag outs
  | .inr (v, msh, ins, outs) => .spend v msh ins outs

def baseTxToSum : BaseTx → CoinbaseFields ⊕ SpendFields
  | .coinbase h tag outs => .inl ⟨h, tag, outs⟩
  | .spend v msh ins outs => .inr (v, msh, ins, outs)

/-- The `BaseTx` codec data: tag `0x00` Coinbase, tag `0x01` Spend
(§4.2). -/
def baseTxCodec : Codec BaseTx :=
  mapIsoCodec baseTxOfSum baseTxToSum
    (taggedSumCodec 0x00 0x01 coinbaseFieldsCodec spendFieldsCodec)

/-- SingleSig fields after the `template_tag`: scheme, public key,
signature. -/
abbrev SingleSigFields :=
  SchemeId × Hash32 × { bs : Bytes // bs.length = 7856 }

def inputWitnessCodec : Codec InputWitness :=
  mapIsoCodec
    (fun p => InputWitness.singleSig p.2.1 p.2.2.1 p.2.2.2)
    (fun w => match w with
      | .singleSig s pk sig => ((), s, pk, sig))
    (seqCodec (domainByteCodec 0x00)
      (seqCodec schemeIdCodec
        (seqCodec hash32Codec (bytesFixedCodec 7856))))

/-- The `TxWitness` codec data: `VecBounded<1024, InputWitness>`
(§4.2); the empty witness encodes as `[0x00]`. -/
def txWitnessCodec : Codec TxWitness :=
  vecBoundedCodec inputWitnessCodec 1024 (by decide)

/-- The `Transaction` codec data: `encode(BaseTx) ‖
encode(TxWitness)`, refined by witness consistency, so decode
rejects a coinbase with a witness and every count mismatch. -/
def transactionCodec : Codec Transaction :=
  refineCodec (fun p : BaseTx × TxWitness =>
      WitnessConsistent p.1 p.2)
    (seqCodec baseTxCodec txWitnessCodec)

/-- The `Block` codec data: header, then the bounded non-empty
transaction vector whose `compactSize` prefix is the §4.2
`tx_count` (`1 ≤ tx_count ≤ 4096`). -/
def blockCodec : Codec Block :=
  mapIsoCodec
    (fun p => ⟨p.1, p.2⟩)
    (fun b => (b.header, b.txs))
    (seqCodec blockHeaderCodec
      (vecBoundedNonEmptyCodec transactionCodec 4096 (by decide)))

/-- Sighash-preimage fields as a nested pair, in wire order (the
leading `Unit` is the fixed `0x20` domain byte). -/
abbrev SighashFields :=
  Unit × Hash32 × VersionOne × U64 × Hash32 × Hash32 × Hash32 ×
    Hash32 × Hash32 × U64 × U64 × U32 × SchemeId × SpendBranchTag

def sighashToFields (s : SighashPreimage) : SighashFields :=
  ((), s.genesisId, s.txVersion, s.minSpendHeight, s.prevoutsDigest,
    s.amountsDigest, s.lockingDigestsDigest, s.inputAgesDigest,
    s.outputsDigest, s.totalInputAtoms, s.feeAtoms, s.inputIndex,
    s.scheme, s.spendBranchTag)

def sighashOfFields (f : SighashFields) : SighashPreimage where
  genesisId := f.2.1
  txVersion := f.2.2.1
  minSpendHeight := f.2.2.2.1
  prevoutsDigest := f.2.2.2.2.1
  amountsDigest := f.2.2.2.2.2.1
  lockingDigestsDigest := f.2.2.2.2.2.2.1
  inputAgesDigest := f.2.2.2.2.2.2.2.1
  outputsDigest := f.2.2.2.2.2.2.2.2.1
  totalInputAtoms := f.2.2.2.2.2.2.2.2.2.1
  feeAtoms := f.2.2.2.2.2.2.2.2.2.2.1
  inputIndex := f.2.2.2.2.2.2.2.2.2.2.2.1
  scheme := f.2.2.2.2.2.2.2.2.2.2.2.2.1
  spendBranchTag := f.2.2.2.2.2.2.2.2.2.2.2.2.2

def sighashFieldsCodec : Codec SighashFields :=
  seqCodec (domainByteCodec 0x20)
    (seqCodec hash32Codec
      (seqCodec versionOneCodec
        (seqCodec u64leCodec
          (seqCodec hash32Codec
            (seqCodec hash32Codec
              (seqCodec hash32Codec
                (seqCodec hash32Codec
                  (seqCodec hash32Codec
                    (seqCodec u64leCodec
                      (seqCodec u64leCodec
                        (seqCodec u32leCodec
                          (seqCodec schemeIdCodec
                            spendBranchTagCodec))))))))))))

/-- The sighash-preimage codec data: a pure `seq` over fixed-width
primitives, encoding to exactly 227 bytes. -/
def sighashPreimageCodec : Codec SighashPreimage :=
  mapIsoCodec sighashOfFields sighashToFields sighashFieldsCodec

/-! ## Domain-tag registry and identifier helpers (spec §2.3, §4.4)

Every protocol SHA3-256 input is non-empty and starts with a unique
tag byte. The hash is abstract at this layer (SHA3-256 in
production; no SHA3 dependency is introduced): what the codec layer
defines and proves is the preimage constructions, their injectivity
in the committed data, their lengths, and pairwise prefix
disjointness across the registry. Reserved tags `0x05` (#72 MMR
root, pre-Mainnet only) and `0x40..0x4F` (off-consensus proof
transcripts) are excluded from the registry. -/

/-- The §2.3 registry tags in use: Merkle `0x00..0x04`, identity
`0x06`/`0x07`, transaction ids `0x10..0x12`, sighash `0x20` and
sub-digests `0x21..0x25`, locking digest `0x30`. -/
def registryTags : List UInt8 :=
  [0x00, 0x01, 0x02, 0x03, 0x04, 0x06, 0x07, 0x10, 0x11, 0x12,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x30]

/-- A domain-tagged preimage: tag byte followed by the payload. -/
def tagPreimage (tag : UInt8) (payload : Bytes) : Bytes :=
  tag :: payload

/-- `txid` preimage: `0x10 ‖ encode(BaseTx)`. -/
def txidPreimage (b : BaseTx) : Bytes := 0x10 :: baseTxCodec.encode b

/-- `witness_hash` preimage: `0x11 ‖ encode(TxWitness)`. -/
def witnessHashPreimage (w : TxWitness) : Bytes :=
  0x11 :: txWitnessCodec.encode w

/-- `wtxid` preimage: `0x12 ‖ txid ‖ witness_hash` (65 bytes). -/
def wtxidPreimage (txid witnessHash : Hash32) : Bytes :=
  0x12 :: (txid.1 ++ witnessHash.1)

/-- `block_id` preimage: `0x06 ‖ header_144B` (145 bytes). -/
def blockIdPreimage (h : BlockHeader) : Bytes :=
  0x06 :: blockHeaderCodec.encode h

/-- The `domain_merkle_root` interface (#91/#101
`DomainMerkleSpec.lean`): the padded domain-separated tree of
`crates/core-types/src/merkle.rs` (leaf tag `0x00`, node tag `0x01`,
padding sentinel `[0x02]`), abstracted here as a parameter so the
root wrappers below are stated for the imported function rather
than restating the tree. `none` on the empty leaf list. -/
abbrev DomainMerkleRootFn :=
  (Bytes → Hash32) → List Hash32 → Option Hash32

/-- `tx_merkle_root` preimage: `0x03 ‖ tx_count_u64le ‖ root`
(41 bytes). -/
def txMerkleRootPreimage (txCount : Nat) (root : Hash32) : Bytes :=
  0x03 :: (natLEBytes 8 txCount ++ root.1)

/-- `witness_commitment_root` preimage: `0x04 ‖ tx_count_u64le ‖
root` (41 bytes). -/
def witnessCommitmentRootPreimage (txCount : Nat) (root : Hash32) :
    Bytes :=
  0x04 :: (natLEBytes 8 txCount ++ root.1)

/-- `locking_digest` preimage: `0x30 ‖ template_tag ‖
template_commitment_bytes`. -/
def lockingDigestPreimage (templateTag : UInt8) (params : Bytes) :
    Bytes :=
  0x30 :: templateTag :: params

/-- The SingleSig `locking_digest` preimage (§4.4):
`0x30 ‖ 0x00 ‖ scheme_id ‖ pubkey` (35 bytes). -/
def singleSigLockingPreimage (scheme : SchemeId) (publicKey : Hash32) :
    Bytes :=
  lockingDigestPreimage 0x00 (schemeIdByte scheme :: publicKey.1)

/-- Prevout element encoding for sub-digest `0x21` (§4.4.1):
`prev_txid ‖ u32le(prev_vout)` (36 B). -/
def prevoutElemCodec : Codec (Hash32 × U32) :=
  seqCodec hash32Codec u32leCodec

/-- `prevouts_digest` preimage (§4.4.1): `0x21 ‖ u32le(count) ‖
(prev_txid ‖ u32le(prev_vout))*` in input order. -/
def prevoutsDigestPreimage (inputs : List TxIn) : Bytes :=
  0x21 :: (natLEBytes 4 inputs.length ++
    encList prevoutElemCodec
      (inputs.map (fun i => (i.prevTxid, i.prevVout))))

/-- `amounts_digest` preimage (§4.4.1): `0x22 ‖ u32le(count) ‖
u64le(prevout.amount)*` — the spent prevouts' amounts from the
UTXO index, in input order. -/
def amountsDigestPreimage (amounts : List U64) : Bytes :=
  0x22 :: (natLEBytes 4 amounts.length ++ encList u64leCodec amounts)

/-- `locking_digests_digest` preimage (§4.4.1): `0x23 ‖
u32le(count) ‖ prevout.locking_digest*` in input order. -/
def lockingDigestsPreimage (digests : List Hash32) : Bytes :=
  0x23 :: (natLEBytes 4 digests.length ++ encList hash32Codec digests)

/-- `input_ages_digest` preimage (§4.4.1): `0x24 ‖ u32le(count) ‖
u32le(min_input_age_blocks)*` in input order. -/
def inputAgesDigestPreimage (inputs : List TxIn) : Bytes :=
  0x24 :: (natLEBytes 4 inputs.length ++
    encList u32leCodec (inputs.map (fun i => i.minInputAgeBlocks)))

/-- `outputs_digest` preimage (§4.4.1): `0x25 ‖ u32le(count) ‖
encode(TxOut)*`, covering every output including `BurnData`. -/
def outputsDigestPreimage (outputs : List TxOut) : Bytes :=
  0x25 :: (natLEBytes 4 outputs.length ++ encList txOutCodec outputs)

/-! ### Identifier helpers under an abstract hash -/

/-- `txid` under an abstract 32-byte hash `H` (SHA3-256 in
production): `H (0x10 ‖ encode(BaseTx))`. -/
def txidOf (H : Bytes → Hash32) (b : BaseTx) : Hash32 :=
  H (txidPreimage b)

/-- `witness_hash` under an abstract hash `H`:
`H (0x11 ‖ encode(TxWitness))`. -/
def witnessHashOf (H : Bytes → Hash32) (w : TxWitness) : Hash32 :=
  H (witnessHashPreimage w)

/-- `wtxid` under an abstract hash `H`:
`H (0x12 ‖ txid ‖ witness_hash)`. -/
def wtxidOf (H : Bytes → Hash32) (t : Transaction) : Hash32 :=
  H (wtxidPreimage (txidOf H t.base) (witnessHashOf H t.witness))

/-- `block_id` under an abstract hash `H`: `H (0x06 ‖ header)`. -/
def blockIdOf (H : Bytes → Hash32) (h : BlockHeader) : Hash32 :=
  H (blockIdPreimage h)

/-- `tx_merkle_root` under `H` and the imported
`domain_merkle_root`: `H (0x03 ‖ tx_count_u64le ‖
domain_merkle_root(txids))`. -/
def txMerkleRootOf (H : Bytes → Hash32) (dmr : DomainMerkleRootFn)
    (txids : List Hash32) : Option Hash32 :=
  (dmr H txids).map (fun root =>
    H (txMerkleRootPreimage txids.length root))

/-- `witness_commitment_root` under `H` and `domain_merkle_root`:
`H (0x04 ‖ tx_count_u64le ‖ domain_merkle_root(wtxids))`. -/
def witnessCommitmentRootOf (H : Bytes → Hash32)
    (dmr : DomainMerkleRootFn) (wtxids : List Hash32) :
    Option Hash32 :=
  (dmr H wtxids).map (fun root =>
    H (witnessCommitmentRootPreimage wtxids.length root))

/-- The SingleSig `locking_digest` under `H`:
`H (0x30 ‖ 0x00 ‖ scheme_id ‖ pubkey)`. -/
def lockingDigestOf (H : Bytes → Hash32) (scheme : SchemeId)
    (publicKey : Hash32) : Hash32 :=
  H (singleSigLockingPreimage scheme publicKey)

/-- The five §4.4.1 sub-digests shared by every input of a `Spend`,
computed once per `Spend` (spec v5.2 §4.4.1: "Each sub-digest is
computed once per `Spend` and shared by all of its inputs").
Per-input sighash preimages are derived from this record with
`SpendDigests.sighashPreimage`, which applies no hash. Mirrors
`SpendDigests` in the Rust mirror. -/
structure SpendDigests where
  prevoutsDigest : Hash32
  amountsDigest : Hash32
  lockingDigestsDigest : Hash32
  inputAgesDigest : Hash32
  outputsDigest : Hash32
deriving DecidableEq

/-- Compute the five shared sub-digests for a `Spend` exactly once.
`prevoutAmounts` and `prevoutLockingDigests` are the spent
prevouts' UTXO data in input order (§4.4.1); both lengths must
equal the input count, otherwise the count prefixes of `0x22`/`0x23`
would silently disagree with `0x21`/`0x24` and this is `none`.
UTXO lookup and value conservation stay with the caller (#114). -/
def prepareSpendDigests (H : Bytes → Hash32) (inputs : List TxIn)
    (prevoutAmounts : List U64)
    (prevoutLockingDigests : List Hash32) (outputs : List TxOut) :
    Option SpendDigests :=
  if prevoutAmounts.length = inputs.length ∧
      prevoutLockingDigests.length = inputs.length then
    some {
      prevoutsDigest := H (prevoutsDigestPreimage inputs)
      amountsDigest := H (amountsDigestPreimage prevoutAmounts)
      lockingDigestsDigest :=
        H (lockingDigestsPreimage prevoutLockingDigests)
      inputAgesDigest := H (inputAgesDigestPreimage inputs)
      outputsDigest := H (outputsDigestPreimage outputs)
    }
  else
    none

/-- Derive the §4.4 sighash preimage for one input from the shared
digests: no hashing, only `inputIndex` and `scheme` differ per
input. `totalInputAtoms`/`feeAtoms` are the §4.3
value-conservation results supplied by the caller (#114 owns those
checks). -/
def SpendDigests.sighashPreimage (d : SpendDigests)
    (genesisId : Hash32) (txVersion : VersionOne)
    (minSpendHeight : U64) (totalInputAtoms feeAtoms : U64)
    (inputIndex : U32) (scheme : SchemeId) : SighashPreimage where
  genesisId := genesisId
  txVersion := txVersion
  minSpendHeight := minSpendHeight
  prevoutsDigest := d.prevoutsDigest
  amountsDigest := d.amountsDigest
  lockingDigestsDigest := d.lockingDigestsDigest
  inputAgesDigest := d.inputAgesDigest
  outputsDigest := d.outputsDigest
  totalInputAtoms := totalInputAtoms
  feeAtoms := feeAtoms
  inputIndex := inputIndex
  scheme := scheme
  spendBranchTag := ⟨0x00, rfl⟩

/-! ## Statement definitions (formalization.yaml surface)

Each statement below is pinned in `AxiomCheck.lean` by
`example : <Stmt> := <theorem>` (PR #81 pattern). -/

/-- Exact bijection: whole-object decode inverts encode, and every
whole-object-decodable byte stream is the encoding of its value. -/
def ExactBijectionStmt : Prop :=
  ∀ {α : Type} (c : BijectiveCodec α) (a : α),
    decodeExact c.toCodec (c.toCodec.encode a) = some a ∧
    ∀ bs, decodeExact c.toCodec bs = some a → c.toCodec.encode a = bs

/-- Non-malleability: distinct byte streams never decode to the same
value, and trailing garbage on a whole-object decode is rejected. -/
def NonMalleabilityStmt : Prop :=
  (∀ {α : Type} (c : BijectiveCodec α) (bs₁ bs₂ : Bytes) (a : α),
    decodeExact c.toCodec bs₁ = some a →
    decodeExact c.toCodec bs₂ = some a → bs₁ = bs₂) ∧
  (∀ {α : Type} (c : BijectiveCodec α) (a : α) (rest : Bytes),
    rest ≠ [] → decodeExact c.toCodec (c.toCodec.encode a ++ rest) = none)

/-- Encoding injectivity for every bijective codec. -/
def EncodeInjectiveStmt : Prop :=
  ∀ {α : Type} (c : BijectiveCodec α) (a b : α),
    c.toCodec.encode a = c.toCodec.encode b → a = b

/-- Every payload codec of this package is bijective, including the
separated `BaseTx` and `TxWitness` codecs, their consistent pairing
in `Transaction`, and `Block` framing. -/
def PayloadCodecsBijectiveStmt : Prop :=
  Law1 blockHeaderCodec ∧ Law2 blockHeaderCodec ∧
  Law1 txOutCodec ∧ Law2 txOutCodec ∧
  Law1 txInCodec ∧ Law2 txInCodec ∧
  Law1 baseTxCodec ∧ Law2 baseTxCodec ∧
  Law1 inputWitnessCodec ∧ Law2 inputWitnessCodec ∧
  Law1 txWitnessCodec ∧ Law2 txWitnessCodec ∧
  Law1 transactionCodec ∧ Law2 transactionCodec ∧
  Law1 blockCodec ∧ Law2 blockCodec ∧
  Law1 sighashPreimageCodec ∧ Law2 sighashPreimageCodec

/-- Header encodings are exactly 144 bytes (§2.1; the 176-byte
UTXO-root candidate is rejected by gate W2-A). -/
def HeaderLengthStmt : Prop :=
  ∀ h : BlockHeader, (blockHeaderCodec.encode h).length = 144

/-- compactSize rejects non-minimal tier prefixes. -/
def CompactSizeMinimalStmt : Prop :=
  (∀ (v : Nat) (rest : Bytes), v < 253 →
    compactSizeDecode (0xFD :: natLEBytes 2 v ++ rest) = none) ∧
  (∀ (v : Nat) (rest : Bytes), v < 65536 →
    compactSizeDecode (0xFE :: natLEBytes 4 v ++ rest) = none) ∧
  (∀ (v : Nat) (rest : Bytes), v < 4294967296 →
    compactSizeDecode (0xFF :: natLEBytes 8 v ++ rest) = none)

/-- §3.3 `canonicalNBits` (v5.2, PR #115): normalised values under
the `2^252` cap are canonical; `MIN_NBITS = 0x0101_0000 ↔ 1` and
`MAX_NBITS = 0x2010_0000 ↔ 2^252` are canonical; the spec's rejected
examples (`0x2010_0001`, `0x207f_ffff` above the cap, `0x0101_2345`
round-trip failure, zero mantissa, sign bit set, `exp = 0`,
`exp > 32`) are not canonical; and every canonical target lies in
`[1, 2^252]`. -/
def NBitsCanonicalStmt : Prop :=
  (∀ (x : Nat) (hx : x < 4294967296), 4 ≤ x / 16777216 →
    x / 16777216 ≤ 32 → 32768 ≤ x % 16777216 →
    x % 16777216 < 8388608 → nBitsExpand x ≤ 2 ^ 252 →
    IsCanonicalNBits ⟨x, hx⟩) ∧
  (IsCanonicalNBits ⟨0x01010000, by decide⟩ ∧
    nBitsExpand 0x01010000 = 1) ∧
  (IsCanonicalNBits ⟨0x20100000, by decide⟩ ∧
    nBitsExpand 0x20100000 = 2 ^ 252) ∧
  (¬ IsCanonicalNBits ⟨0x20100001, by decide⟩ ∧
    ¬ IsCanonicalNBits ⟨0x207fffff, by decide⟩ ∧
    ¬ IsCanonicalNBits ⟨0x01012345, by decide⟩ ∧
    ¬ IsCanonicalNBits ⟨0x20000000, by decide⟩ ∧
    ¬ IsCanonicalNBits ⟨0x20800000, by decide⟩ ∧
    ¬ IsCanonicalNBits ⟨0x00100000, by decide⟩ ∧
    ¬ IsCanonicalNBits ⟨0x21010000, by decide⟩) ∧
  (∀ x : CanonicalNBits,
    1 ≤ nBitsExpand x.1.1 ∧ nBitsExpand x.1.1 ≤ 2 ^ 252)

/-- Sighash injectivity: distinct sighash-preimage field tuples
yield distinct 227-byte preimages (§4.4 replay protection). -/
def SighashInjectiveStmt : Prop :=
  ∀ s₁ s₂ : SighashPreimage,
    sighashPreimageCodec.encode s₁ = sighashPreimageCodec.encode s₂ →
    s₁ = s₂

/-- The sighash preimage encoding is exactly 227 bytes
(`1+32+4+8+5×32+8+8+4+1+1`), for every field tuple. -/
def SighashLengthStmt : Prop :=
  ∀ s : SighashPreimage, (sighashPreimageCodec.encode s).length = 227

/-- Coinbase height separation: coinbase bases at distinct block
heights (same miner tag and outputs) have distinct `BaseTx`
encodings and distinct `txid` preimages, so their `txid`s can
collide only through a hash collision. -/
def CoinbaseHeightSeparationStmt : Prop :=
  ∀ (h₁ h₂ : U64) (tag : { xs : List UInt8 // xs.length ≤ 100 })
    (outs₁ : { outs : { xs : List TxOut // xs.length ≤ 1024 } //
      coinbaseOutputsOkB h₁ outs = true })
    (outs₂ : { outs : { xs : List TxOut // xs.length ≤ 1024 } //
      coinbaseOutputsOkB h₂ outs = true }),
    h₁ ≠ h₂ → outs₁.1 = outs₂.1 →
    baseTxCodec.encode (BaseTx.coinbase h₁ tag outs₁) ≠
      baseTxCodec.encode (BaseTx.coinbase h₂ tag outs₂) ∧
    txidPreimage (BaseTx.coinbase h₁ tag outs₁) ≠
      txidPreimage (BaseTx.coinbase h₂ tag outs₂)

/-- The §2.3 domain-tag registry: tags are pairwise distinct, their
preimage ranges are pairwise prefix-disjoint (distinct first bytes),
and the reserved tags `0x05` and `0x40..0x4F` are excluded. -/
def DomainTagRegistryStmt : Prop :=
  registryTags.Nodup ∧
  (∀ t₁ ∈ registryTags, ∀ t₂ ∈ registryTags, t₁ ≠ t₂ →
    ∀ (p q : Bytes), tagPreimage t₁ p ≠ tagPreimage t₂ q) ∧
  (0x05 : UInt8) ∉ registryTags ∧
  (∀ t ∈ registryTags, ¬ (64 ≤ t.toNat ∧ t.toNat ≤ 79))

/-- Identifier preimage injectivity, lengths and separation: each
preimage construction is injective in its committed data, the
`txid` and `witness_hash` preimage ranges are disjoint, and the
fixed-length preimages have their spec lengths (`wtxid` 65,
`block_id` 145, root wrappers 41, SingleSig locking digest 35). -/
def IdentifierPreimagesStmt : Prop :=
  (∀ b₁ b₂ : BaseTx, txidPreimage b₁ = txidPreimage b₂ → b₁ = b₂) ∧
  (∀ w₁ w₂ : TxWitness,
    witnessHashPreimage w₁ = witnessHashPreimage w₂ → w₁ = w₂) ∧
  (∀ a b c d : Hash32,
    wtxidPreimage a b = wtxidPreimage c d → a = c ∧ b = d) ∧
  (∀ h₁ h₂ : BlockHeader,
    blockIdPreimage h₁ = blockIdPreimage h₂ → h₁ = h₂) ∧
  (∀ (c₁ c₂ : Nat) (r₁ r₂ : Hash32), c₁ < 18446744073709551616 →
    c₂ < 18446744073709551616 →
    txMerkleRootPreimage c₁ r₁ = txMerkleRootPreimage c₂ r₂ →
    c₁ = c₂ ∧ r₁ = r₂) ∧
  (∀ (c₁ c₂ : Nat) (r₁ r₂ : Hash32), c₁ < 18446744073709551616 →
    c₂ < 18446744073709551616 →
    witnessCommitmentRootPreimage c₁ r₁ =
      witnessCommitmentRootPreimage c₂ r₂ → c₁ = c₂ ∧ r₁ = r₂) ∧
  (∀ (s₁ s₂ : SchemeId) (p₁ p₂ : Hash32),
    singleSigLockingPreimage s₁ p₁ = singleSigLockingPreimage s₂ p₂ →
    s₁ = s₂ ∧ p₁ = p₂) ∧
  (∀ (b : BaseTx) (w : TxWitness),
    txidPreimage b ≠ witnessHashPreimage w) ∧
  (∀ a b : Hash32, (wtxidPreimage a b).length = 65) ∧
  (∀ h : BlockHeader, (blockIdPreimage h).length = 145) ∧
  (∀ (c : Nat) (r : Hash32),
    (txMerkleRootPreimage c r).length = 41 ∧
    (witnessCommitmentRootPreimage c r).length = 41) ∧
  (∀ (s : SchemeId) (p : Hash32),
    (singleSigLockingPreimage s p).length = 35)

/-- §4.4.1 sub-digest preimage injectivity (for the spec's count
range `count ≤ 1024`) and lengths: each sub-digest commits
injectively to its element sequence (prevouts commit to
`(prev_txid, prev_vout)` pairs; ages to the age sequence), and the
preimage lengths are `5 + 36n` / `5 + 8n` / `5 + 32n` / `5 + 4n`
for the fixed-width digests. -/
def SubDigestPreimagesStmt : Prop :=
  (∀ xs ys : List TxIn, xs.length ≤ 1024 → ys.length ≤ 1024 →
    prevoutsDigestPreimage xs = prevoutsDigestPreimage ys →
    xs.map (fun i => (i.prevTxid, i.prevVout)) =
      ys.map (fun i => (i.prevTxid, i.prevVout))) ∧
  (∀ xs ys : List U64, xs.length ≤ 1024 → ys.length ≤ 1024 →
    amountsDigestPreimage xs = amountsDigestPreimage ys → xs = ys) ∧
  (∀ xs ys : List Hash32, xs.length ≤ 1024 → ys.length ≤ 1024 →
    lockingDigestsPreimage xs = lockingDigestsPreimage ys → xs = ys) ∧
  (∀ xs ys : List TxIn, xs.length ≤ 1024 → ys.length ≤ 1024 →
    inputAgesDigestPreimage xs = inputAgesDigestPreimage ys →
    xs.map (fun i => i.minInputAgeBlocks) =
      ys.map (fun i => i.minInputAgeBlocks)) ∧
  (∀ xs ys : List TxOut, xs.length ≤ 1024 → ys.length ≤ 1024 →
    outputsDigestPreimage xs = outputsDigestPreimage ys → xs = ys) ∧
  (∀ xs : List TxIn,
    (prevoutsDigestPreimage xs).length = 5 + 36 * xs.length ∧
    (inputAgesDigestPreimage xs).length = 5 + 4 * xs.length) ∧
  (∀ xs : List U64,
    (amountsDigestPreimage xs).length = 5 + 8 * xs.length) ∧
  (∀ xs : List Hash32,
    (lockingDigestsPreimage xs).length = 5 + 32 * xs.length)

/-- `Transaction` decode rejects every witness/base mismatch: any
byte stream whose `BaseTx`/`TxWitness` pair decodes at the `seq`
level but is not witness-consistent (coinbase with a witness, or a
spend witness count differing from the input count) fails
`Transaction` decode. -/
def TransactionRejectsMismatchStmt : Prop :=
  ∀ (bs : Bytes) (b : BaseTx) (w : TxWitness) (rest : Bytes),
    (seqCodec baseTxCodec txWitnessCodec).decode bs =
      some ((b, w), rest) →
    ¬ WitnessConsistent b w → transactionCodec.decode bs = none

/-- Fixed payload lengths (§4.1/§4.2): `TxIn` 40 B, `Spendable`
41 B, `BurnData` `10 + payload.len()` B, `InputWitness` 7,890 B,
and the empty `TxWitness` encodes as `[0x00]`. -/
def PayloadLengthsStmt : Prop :=
  (∀ i : TxIn, (txInCodec.encode i).length = 40) ∧
  (∀ (a : SpendableAmount) (d : Hash32),
    (txOutCodec.encode (TxOut.spendable a d)).length = 41) ∧
  (∀ (a : BurnAmount) (p : { xs : List UInt8 // xs.length ≤ 80 }),
    (txOutCodec.encode (TxOut.burnData a p)).length = 10 + p.1.length) ∧
  (∀ w : InputWitness, (inputWitnessCodec.encode w).length = 7890) ∧
  txWitnessCodec.encode ⟨[], by decide⟩ = [0x00]

end WireCodec

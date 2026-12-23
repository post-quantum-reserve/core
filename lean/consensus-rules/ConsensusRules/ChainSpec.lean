/-
ChainSpec.lean

Spec-locked statements for proof of work, chain work and fork choice in
`rfcs/specs/wave2-tier1-consensus.md` (`v5.4`):

* §2.2 / §3.3: `pow_hash(header) ≤ expand(header.n_bits)`, compared as an
  unsigned big-endian 256-bit integer, for every `h ≥ 1`. Height 0 has no
  proof of work (§3.1);
* §1 W2-B(1): `W(T) = ⌊2²⁵⁶ / (T + 1)⌋` over `T = expand(header.n_bits)`,
  `chain_work(0) = 0`, `chain_work(h) = chain_work(h − 1) + W(T_h)`;
* §1 W2-B(1): fork choice by the most cumulative target work. Equal-work ties
  are node policy, so the rule here accepts every tip with the most work.

Scope:

* `pow_hash` is an opaque function from headers to 32-byte digests. Nothing is
  assumed or claimed about `SHA3-256`, `BLAKE3`, the `0x07` tag or the header
  bytes.
* Every rule here is meant for headers whose `n_bits` already passed
  `canonicalNBits` (wire decode) and `nBitsValid` (ASERT), both in
  `AsertSpec.lean`. This file does not check that. It matters: a non-canonical
  `n_bits` can expand past `2²⁵⁶`, and then every digest passes.
* Chain work is over the list of header `n_bits`, `ns = [chain[0].n_bits, …,
  chain[h].n_bits]`. Proof of work and fork choice are over lists of headers of
  any type, read through an `n_bits` function: two blocks with the same parent
  always have the same `n_bits`, so `n_bits` alone cannot tell chains apart.
* Fork choice is over chains that already passed every other rule and share
  `chain[0]`. This file does not check that either: genesis identity (§3.1) and
  `prev_hash` linkage need the wire codec (#87) and are not stated here.
* Chain work reads `n_bits` only. A digest far below its target adds nothing
  extra, which is what rejecting PoEM means.
* All arithmetic is unbounded `Nat`. The Rust mirror
  (`crates/core-types/src/chainwork.rs`) uses 256-bit targets and a 384-bit
  accumulator. `BlockWorkComplementStmt` and `WorkFitsStmt` are the facts it
  relies on; the exported vectors compare the two on samples only.

Nothing in this file is a proof. Proofs live in `ChainProofs.lean`.
-/

import ConsensusRules.AsertSpec

namespace ConsensusRules

/-! ## Proof of work (§2.2, §3.3) -/

/-- Byte length of a `pow_hash` digest. -/
def POW_DIGEST_BYTES : Nat := 32

/-- Unsigned big-endian value of a byte string (`bs[0]` is most significant). -/
def beNat (bs : List UInt8) : Nat := bs.foldl (fun acc b => acc * 256 + b.toNat) 0

/-- `pow_hash(header) ≤ expand(header.n_bits)` for a 32-byte digest. -/
def powValid (digest : List UInt8) (nBits : Nat) : Bool :=
  decide (digest.length = POW_DIGEST_BYTES) && decide (beNat digest ≤ expand nBits)

/-- Proof of work of a whole chain `[chain[0], …, chain[h]]`: every header
except `chain[0]` meets its own target. `nBits` and `powHash` read a header. -/
def chainPowValid (Header : Type) (nBits : Header → Nat) (powHash : Header → List UInt8) :
    List Header → Bool
  | [] => false
  | _ :: rest => rest.all fun hdr => powValid (powHash hdr) (nBits hdr)

/-! ## Chain work (§1 W2-B(1)) -/

/-- `W(T) = ⌊2²⁵⁶ / (T + 1)⌋`. -/
def blockWork (target : Nat) : Nat := 2 ^ 256 / (target + 1)

/-- `chain_work(h)` along `ns`: `chain_work(0) = 0` and
`chain_work(h) = chain_work(h − 1) + W(expand(header_h.n_bits))`.
Meaningful for `h < ns.length`. -/
def chainWork (ns : List Nat) : Nat → Nat
  | 0 => 0
  | h + 1 => chainWork ns h + blockWork (expand (ns.getD (h + 1) 0))

/-- Chain work at the tip. -/
def tipWork (ns : List Nat) : Nat := chainWork ns (ns.length - 1)

/-- Sum of `W(expand(n_bits))` over a run of non-genesis headers. -/
def segmentWork (ns : List Nat) : Nat := (ns.map fun n => blockWork (expand n)).sum

/-! ## Fork choice (§1 W2-B(1)) -/

/-- The chain with `n_bits` list `a` has strictly more work than the one with `b`. -/
def outworks (a b : List Nat) : Bool := decide (tipWork b < tipWork a)

/-- `c` is an allowed fork choice among the candidate chains of headers: it is
one of them and none has strictly more work. When several tie, all are allowed. -/
def forkChoiceAllows (Header : Type) [DecidableEq Header] (nBits : Header → Nat)
    (candidates : List (List Header)) (c : List Header) : Bool :=
  candidates.contains c && candidates.all fun d => !outworks (d.map nBits) (c.map nBits)

/-! ## Locked statements

Each statement is a predicate applied to the real definition, so that
`ChainProofs.lean` can show the predicate false for a plausible wrong rule. -/

/-! ### Proof of work -/

/-- `beNat` is big-endian: the first byte carries the highest power of 256. -/
def DigestBigEndianFor (be : List UInt8 → Nat) : Prop :=
  ∀ (b : UInt8) (bs : List UInt8), be (b :: bs) = b.toNat * 256 ^ bs.length + be bs

/-- `DigestBigEndianFor` holds of `beNat`. -/
def DigestBigEndianStmt : Prop := DigestBigEndianFor beNat

/-- 32-byte digests and the integers below `2²⁵⁶` are in bijection. With
`ChainPowIffStmt`, exactly `T + 1` of the `2²⁵⁶` digests meet a target
`T < 2²⁵⁶`, which is where the `T + 1` in `W(T)` comes from. -/
def DigestBijectionFor (be : List UInt8 → Nat) : Prop :=
  (∀ d : List UInt8, d.length = POW_DIGEST_BYTES → be d < 2 ^ 256) ∧
    ∀ v, v < 2 ^ 256 → ∃ d : List UInt8, d.length = POW_DIGEST_BYTES ∧ be d = v ∧
      ∀ d' : List UInt8, d'.length = POW_DIGEST_BYTES → be d' = v → d' = d

/-- `DigestBijectionFor` holds of `beNat`. -/
def DigestBijectionStmt : Prop := DigestBijectionFor beNat

/-- A chain passes proof of work exactly when it has a genesis header and every
header at height `i ≥ 1` has a 32-byte digest at or below its own target. This
bounds the digest only for headers whose `n_bits` passed `canonicalNBits`. -/
def ChainPowIffFor
    (check : (Header : Type) → (Header → Nat) → (Header → List UInt8) → List Header → Bool) :
    Prop :=
  ∀ (Header : Type) (nBits : Header → Nat) (powHash : Header → List UInt8) (hs : List Header),
    check Header nBits powHash hs = true ↔
      hs ≠ [] ∧ ∀ i (hi : i < hs.length), 1 ≤ i →
        (powHash hs[i]).length = POW_DIGEST_BYTES ∧
          beNat (powHash hs[i]) ≤ expand (nBits hs[i])

/-- `ChainPowIffFor` holds of `chainPowValid`. -/
def ChainPowIffStmt : Prop := ChainPowIffFor chainPowValid

/-- A digest that meets a target meets every easier one. -/
def PowTargetMonotoneFor (valid : List UInt8 → Nat → Bool) : Prop :=
  ∀ digest n₁ n₂, expand n₁ ≤ expand n₂ → valid digest n₁ = true → valid digest n₂ = true

/-- `PowTargetMonotoneFor` holds of `powValid`. -/
def PowTargetMonotoneStmt : Prop := PowTargetMonotoneFor powValid

/-! ### Chain work -/

/-- `W(T)` is the floor quotient: `W(T) × (T + 1) ≤ 2²⁵⁶ < (W(T) + 1) × (T + 1)`. -/
def BlockWorkFloorFor (work : Nat → Nat) : Prop :=
  ∀ t, work t * (t + 1) ≤ 2 ^ 256 ∧ 2 ^ 256 < (work t + 1) * (t + 1)

/-- `BlockWorkFloorFor` holds of `blockWork`. -/
def BlockWorkFloorStmt : Prop := BlockWorkFloorFor blockWork

/-- The form computable in 256 bits, used by the Rust mirror:
`W(T) = ⌊(2²⁵⁶ − 1 − T) / (T + 1)⌋ + 1`. -/
def BlockWorkComplementFor (work : Nat → Nat) : Prop :=
  ∀ t, t < 2 ^ 256 → work t = (2 ^ 256 - 1 - t) / (t + 1) + 1

/-- `BlockWorkComplementFor` holds of `blockWork`. -/
def BlockWorkComplementStmt : Prop := BlockWorkComplementFor blockWork

/-- Over the consensus target range every block is worth between `15` and
`2²⁵⁵`, so every accepted block adds work and `W` fits 256 bits. -/
def BlockWorkRangeFor (work : Nat → Nat) : Prop :=
  ∀ t, MIN_TARGET ≤ t → t ≤ MAX_TARGET → 15 ≤ work t ∧ work t ≤ 2 ^ 255

/-- `BlockWorkRangeFor` holds of `blockWork`. -/
def BlockWorkRangeStmt : Prop := BlockWorkRangeFor blockWork

/-- A harder target is never worth less. -/
def BlockWorkAntitoneFor (work : Nat → Nat) : Prop :=
  ∀ t₁ t₂, t₁ ≤ t₂ → work t₂ ≤ work t₁

/-- `BlockWorkAntitoneFor` holds of `blockWork`. -/
def BlockWorkAntitoneStmt : Prop := BlockWorkAntitoneFor blockWork

/-- The recurrence sums `W` over every header but genesis, whose `n_bits` adds
nothing. -/
def TipWorkSumFor (work : List Nat → Nat) : Prop :=
  ∀ genesis ns, work (genesis :: ns) = segmentWork ns

/-- `TipWorkSumFor` holds of `tipWork`. -/
def TipWorkSumStmt : Prop := TipWorkSumFor tipWork

/-- `chain_work(h)` depends only on the headers up to height `h`, so replacing
the blocks above a common ancestor leaves the ancestor's work unchanged. -/
def ChainWorkPrefixFor (work : List Nat → Nat → Nat) : Prop :=
  ∀ base ext h, h < base.length → work (base ++ ext) h = work base h

/-- `ChainWorkPrefixFor` holds of `chainWork`. -/
def ChainWorkPrefixStmt : Prop := ChainWorkPrefixFor chainWork

/-- Extending a chain adds the work of the new blocks and nothing else. -/
def TipWorkExtendFor (work : List Nat → Nat) : Prop :=
  ∀ base ext, base ≠ [] → work (base ++ ext) = work base + segmentWork ext

/-- `TipWorkExtendFor` holds of `tipWork`. -/
def TipWorkExtendStmt : Prop := TipWorkExtendFor tipWork

/-- Every accepted block strictly increases chain work. -/
def TipWorkIncreasesFor (work : List Nat → Nat) : Prop :=
  ∀ ns n, ns ≠ [] → canonicalNBits n = true → work ns < work (ns ++ [n])

/-- `TipWorkIncreasesFor` holds of `tipWork`. -/
def TipWorkIncreasesStmt : Prop := TipWorkIncreasesFor tipWork

/-- With `u64` heights (at most `2⁶⁴` headers, genesis included) chain work stays
below `2³¹⁹`, so the `≥ 320-bit` accumulator never overflows. -/
def WorkFitsFor (work : List Nat → Nat) : Prop :=
  ∀ ns, (∀ n ∈ ns, canonicalNBits n = true) → ns.length ≤ 2 ^ 64 → work ns < 2 ^ 319

/-- `WorkFitsFor` holds of `tipWork`. -/
def WorkFitsStmt : Prop := WorkFitsFor tipWork

/-! ### Fork choice -/

/-- There is always an allowed choice. -/
def ForkChoiceExistsFor
    (allows : (Header : Type) → [DecidableEq Header] → (Header → Nat) →
      List (List Header) → List Header → Bool) :
    Prop :=
  ∀ (Header : Type) [DecidableEq Header] (nBits : Header → Nat) (candidates : List (List Header)),
    candidates ≠ [] → ∃ c, allows Header nBits candidates c = true

/-- `ForkChoiceExistsFor` holds of `forkChoiceAllows`. -/
def ForkChoiceExistsStmt : Prop := ForkChoiceExistsFor forkChoiceAllows

/-- The allowed choices are exactly the candidates with the most work. -/
def ForkChoiceIffFor
    (allows : (Header : Type) → [DecidableEq Header] → (Header → Nat) →
      List (List Header) → List Header → Bool) :
    Prop :=
  ∀ (Header : Type) [DecidableEq Header] (nBits : Header → Nat) (candidates : List (List Header))
    (c : List Header),
    allows Header nBits candidates c = true ↔
      c ∈ candidates ∧ ∀ d ∈ candidates, tipWork (d.map nBits) ≤ tipWork (c.map nBits)

/-- `ForkChoiceIffFor` holds of `forkChoiceAllows`. -/
def ForkChoiceIffStmt : Prop := ForkChoiceIffFor forkChoiceAllows

/-- Two nodes that know the same chains, in any order, can only disagree
between chains of equal work. -/
def ForkChoiceAgreementFor
    (allows : (Header : Type) → [DecidableEq Header] → (Header → Nat) →
      List (List Header) → List Header → Bool) :
    Prop :=
  ∀ (Header : Type) [DecidableEq Header] (nBits : Header → Nat) (known₁ known₂ : List (List Header))
    (c₁ c₂ : List Header), (∀ d, d ∈ known₁ ↔ d ∈ known₂) →
    allows Header nBits known₁ c₁ = true → allows Header nBits known₂ c₂ = true →
      tipWork (c₁.map nBits) = tipWork (c₂.map nBits)

/-- `ForkChoiceAgreementFor` holds of `forkChoiceAllows`. -/
def ForkChoiceAgreementStmt : Prop := ForkChoiceAgreementFor forkChoiceAllows

/-- Processing chains one at a time is enough. When a new chain `d` arrives and
`c` was allowed: if `d` has strictly more work the node must leave `c`, and `d`
is allowed; otherwise `c` is still allowed. -/
def ForkChoiceStepFor
    (allows : (Header : Type) → [DecidableEq Header] → (Header → Nat) →
      List (List Header) → List Header → Bool) :
    Prop :=
  ∀ (Header : Type) [DecidableEq Header] (nBits : Header → Nat) (known : List (List Header))
    (c d : List Header), allows Header nBits known c = true →
    (outworks (d.map nBits) (c.map nBits) = true →
      allows Header nBits (d :: known) d = true ∧ allows Header nBits (d :: known) c = false) ∧
    (outworks (d.map nBits) (c.map nBits) = false → allows Header nBits (d :: known) c = true)

/-- `ForkChoiceStepFor` holds of `forkChoiceAllows`. -/
def ForkChoiceStepStmt : Prop := ForkChoiceStepFor forkChoiceAllows

/-- A fork is decided by the blocks after the common ancestor alone. -/
def ForkFromAncestorFor (beats : List Nat → List Nat → Bool) : Prop :=
  ∀ base a b, base ≠ [] →
    (beats (base ++ a) (base ++ b) = true ↔ segmentWork b < segmentWork a)

/-- `ForkFromAncestorFor` holds of `outworks`. -/
def ForkFromAncestorStmt : Prop := ForkFromAncestorFor outworks

end ConsensusRules

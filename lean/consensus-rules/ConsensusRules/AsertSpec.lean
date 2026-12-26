/-
AsertSpec.lean

Spec-locked statements for the Wave 2 header difficulty and timestamp rules in
`rfcs/specs/wave2-tier1-consensus.md` (`v5.4`):

* §3.2 stateless timestamp validity for `h ≥ 1` (non-decreasing, strict
  `mtp11` progress, `MAX_CONSENSUS_TIMESTAMP = 2⁴⁰`);
* §3.3 the canonical compact `n_bits` bijection (`expand`, `compress`,
  `canonicalNBits` with the `2²⁵²` cap);
* §3.3 / §3.3.1 the parent-anchored ASERT-2d target
  `asert_next_target_u256` and the header rule
  `header.n_bits == compress(expected_target_256)`.

Scope:

* All arithmetic is unbounded `Nat` / `Int`. The Rust prototype stores
  targets in 256-bit limbs, computes `anchor × poly` in a 320-bit intermediate
  (the product is below 2²⁶⁹ when `anchor ≤ 2²⁵²`) before the `>> 16`, and
  saturates left shifts. Any saturated shift is already above `MAX_TARGET`, so
  the final clamp gives the same value as the unbounded model. The exported vectors check that agreement on
  samples; it is not proved here.
* `pow_hash(header) ≤ expand(header.n_bits)`, chain work and genesis identity
  belong to `ChainSpec.lean` (#114) and are not stated here.
* Timestamps are a list `ts = [chain[0].timestamp, …, chain[h-1].timestamp]`
  of the ancestors of a candidate at height `h = ts.length`.

Nothing in this file is a proof. Proofs live in `AsertProofs.lean`.
-/

namespace ConsensusRules

/-! ## Constants (spec §3.2, §3.3, §3.3.1) -/

/-- `MIN_TARGET = 1`. -/
def MIN_TARGET : Nat := 1

/-- `MAX_TARGET = 2²⁵²`. -/
def MAX_TARGET : Nat := 2 ^ 252

/-- `MAX_CONSENSUS_TIMESTAMP = 2⁴⁰` (§3.2 rule 3). -/
def MAX_CONSENSUS_TIMESTAMP : Nat := 2 ^ 40

/-- Target block spacing `T = 120 s`. -/
def TARGET_SPACING_SECS : Nat := 120

/-- ASERT half-life `H = 172,800 s` (2 days). -/
def ASERT_HALF_LIFE_SECS : Nat := 172800

/-- Fixed-point radix `2¹⁶` of the ASERT polynomial. -/
def ASERT_RADIX : Nat := 65536

/-- `MIN_NBITS = 0x0101_0000 ↔ 1`. -/
def MIN_NBITS : Nat := 0x01010000

/-- `MAX_NBITS = 0x2010_0000 ↔ 2²⁵²`. -/
def MAX_NBITS : Nat := 0x20100000

/-! ## Compact `n_bits` (§3.3) -/

/-- Exponent byte `n_bits >> 24`. -/
def nbitsExp (n : Nat) : Nat := n / 2 ^ 24

/-- Low 24 bits `n_bits & 0x00ff_ffff`, sign bit included. -/
def nbitsMant (n : Nat) : Nat := n % 2 ^ 24

/-- `expand(n_bits) = mant × 256^(exp − 3)`, with the 23-bit mantissa
`mant = n_bits & 0x007f_ffff`. For `exp < 3` the mantissa is shifted right. -/
def expand (n : Nat) : Nat :=
  if nbitsExp n ≤ 3 then nbitsMant n % 2 ^ 23 / 256 ^ (3 - nbitsExp n)
  else nbitsMant n % 2 ^ 23 * 256 ^ (nbitsExp n - 3)

/-- Byte count with fuel. `byteLen t` below supplies fuel `t`, which is enough. -/
def byteLenFuel : Nat → Nat → Nat
  | 0, _ => 0
  | f + 1, t => if t = 0 then 0 else byteLenFuel f (t / 256) + 1

/-- Minimal big-endian byte length of `t` (`0` for `t = 0`). -/
def byteLen (t : Nat) : Nat := byteLenFuel t t

/-- `compress(t)`: the canonical compact encoding of `t`. Take the top three
bytes of `t` as the mantissa. If its sign bit `0x0080_0000` would be set, drop
one more byte and add one to the exponent. -/
def compress (t : Nat) : Nat :=
  let s := byteLen t
  let c := if s ≤ 3 then t * 256 ^ (3 - s) else t / 256 ^ (s - 3)
  if c < 2 ^ 23 then c + s * 2 ^ 24 else c / 256 + (s + 1) * 2 ^ 24

/-- `canonicalNBits(n_bits)` (§3.3): a `u32` with `1 ≤ exp ≤ 32`, non-zero
mantissa, clear sign bit, `compress(expand(n_bits)) == n_bits` and
`expand(n_bits) ≤ MAX_TARGET = 2²⁵²`. Checked at wire decode for every
header, including height 0. -/
def canonicalNBits (n : Nat) : Bool :=
  decide (n < 2 ^ 32) && decide (1 ≤ nbitsExp n) && decide (nbitsExp n ≤ 32) &&
    decide (nbitsMant n ≠ 0) && decide (nbitsMant n < 2 ^ 23) &&
    decide (compress (expand n) = n) && decide (expand n ≤ MAX_TARGET)

/-! ## Timestamps (§3.2) -/

/-- Parent timestamp: the last entry of the ancestor list. -/
def parentTimestamp (ts : List Nat) : Nat := ts.getD (ts.length - 1) 0

/-- `mtp11(chain[0..=h−1]) = ts[h − k + ⌊k/2⌋]` with `k = min(h, 11)`. Under
rule 1 the ancestors are sorted, so this index is the median of the last `k`. -/
def mtp11 (ts : List Nat) : Nat :=
  ts.getD (ts.length - min ts.length 11 + min ts.length 11 / 2) 0

/-- §3.2 validity of a candidate timestamp `t` at height `h = ts.length ≥ 1`. -/
def timestampValid (ts : List Nat) (t : Nat) : Bool :=
  !ts.isEmpty && decide (parentTimestamp ts ≤ t) && decide (mtp11 ts < t) &&
    decide (t ≤ MAX_CONSENSUS_TIMESTAMP)

/-- A full timestamp history is valid: a genesis timestamp `≤ 2⁴⁰` (§3.1), then
every later timestamp valid against the ones before it. -/
def timestampsValid (ts : List Nat) : Bool :=
  !ts.isEmpty && decide (ts.getD 0 0 ≤ MAX_CONSENSUS_TIMESTAMP) &&
    (List.range ts.length).all fun i => i == 0 || timestampValid (ts.take i) (ts.getD i 0)

/-- Miner template timestamp `max(local_clock, parent.timestamp, mtp11 + 1)`. -/
def templateTimestamp (ts : List Nat) (localClock : Nat) : Nat :=
  max (max localClock (parentTimestamp ts)) (mtp11 ts + 1)

/-! ## ASERT-2d (§3.3, §3.3.1) -/

/-- Cubic approximation of `2^(frac / 2¹⁶) × 2¹⁶` for `0 ≤ frac < 2¹⁶`
(the `aserti3-2d` coefficients, §3.3.1). -/
def asertPoly (frac : Nat) : Nat :=
  ASERT_RADIX +
    (195766423245049 * frac + 971821376 * frac ^ 2 + 5127 * frac ^ 3 + 2 ^ 47) / 2 ^ 48

/-- Multiply by `2^q` for `q ≥ 0`, floor-divide by `2^(−q)` for `q < 0`
(`x <<< n = x × 2ⁿ`, `x >>> n = ⌊x / 2ⁿ⌋`). Written with shifts so that the
exporter can evaluate it for the `2⁶²`-block boundary vectors. -/
def shiftBy (x : Nat) (q : Int) : Nat :=
  if 0 ≤ q then x <<< q.toNat else x >>> (-q).toNat

/-- Clamp into `[MIN_TARGET, MAX_TARGET]`. -/
def clampTarget (x : Nat) : Nat := max MIN_TARGET (min MAX_TARGET x)

/-- `asert_next_target_u256(anchor, height_delta, time_delta, 1, 2²⁵²)` (§3.3.1):

* `drift = time_delta − 120 × height_delta`;
* `q = ⌊drift / H⌋`, `r = drift mod H` (Euclidean, `0 ≤ r < H`);
* `frac = ⌊r × 2¹⁶ / H⌋`;
* `scaled = ⌊anchor × asertPoly(frac) / 2¹⁶⌋`;
* result `= clamp(scaled × 2^q)` (floor division for `q < 0`). -/
def asertNextTarget (anchor heightDelta : Nat) (timeDelta : Int) : Nat :=
  let drift : Int := timeDelta - (heightDelta : Int) * (TARGET_SPACING_SECS : Int)
  let q : Int := Int.ediv drift (ASERT_HALF_LIFE_SECS : Int)
  let r : Nat := (Int.emod drift (ASERT_HALF_LIFE_SECS : Int)).toNat
  let frac := r * ASERT_RADIX / ASERT_HALF_LIFE_SECS
  clampTarget (shiftBy (anchor * asertPoly frac / ASERT_RADIX) q)

/-- `expected_target_256` for a candidate at height `h ≥ 1` with parent
timestamp `parentTs`, from genesis `n_bits` and timestamp. It does not read the
candidate's own timestamp. -/
def expectedTarget (genesisNBits genesisTs parentTs h : Nat) : Nat :=
  asertNextTarget (expand genesisNBits) (h - 1) ((parentTs : Int) - (genesisTs : Int))

/-- §3.3 header rule for `h ≥ 1`: `header.n_bits == compress(expected_target_256)`. -/
def nBitsValid (genesisNBits genesisTs parentTs h nBits : Nat) : Bool :=
  decide (1 ≤ h) && decide (nBits = compress (expectedTarget genesisNBits genesisTs parentTs h))

/-! ## Locked statements

Each locked statement `XStmt` is a one-argument predicate `XFor` applied to the
definition it constrains. G2 (`Axioms.lean`) requires an audited theorem
`¬ XFor broken` for some other candidate, so no statement here can hold for
every definition (`L-261216-qzii`). -/

/-- Every accepted `n_bits` expands to a target in `[1, 2²⁵²]`. -/
def ExpandCanonicalRangeFor (canonical : Nat → Bool) : Prop :=
  ∀ n, canonical n = true → MIN_TARGET ≤ expand n ∧ expand n ≤ MAX_TARGET

/-- Every canonical `n_bits` expands to a target in `[1, 2²⁵²]`. -/
def ExpandCanonicalRangeStmt : Prop := ExpandCanonicalRangeFor canonicalNBits

/-- `expand` is injective on accepted encodings. -/
def CanonicalInjectiveFor (canonical : Nat → Bool) : Prop :=
  ∀ n₁ n₂, canonical n₁ = true → canonical n₂ = true →
    expand n₁ = expand n₂ → n₁ = n₂

/-- `expand` is injective on canonical encodings, so canonical `n_bits` and
their targets are in bijection. -/
def CanonicalInjectiveStmt : Prop := CanonicalInjectiveFor canonicalNBits

/-- `enc` maps every target in `[1, 2²⁵²]` to a canonical `n_bits` whose
expansion is the greatest canonical target not above it. -/
def CompressCanonicalFor (enc : Nat → Nat) : Prop :=
  ∀ t, MIN_TARGET ≤ t → t ≤ MAX_TARGET →
    canonicalNBits (enc t) = true ∧ expand (enc t) ≤ t ∧
      ∀ n, canonicalNBits n = true → expand n ≤ t → expand n ≤ expand (enc t)

/-- Every target in `[1, 2²⁵²]` compresses to a canonical `n_bits` whose
expansion is the greatest canonical target not above it: truncation only
rounds down, and to the nearest canonical value. With `CanonicalInjectiveStmt`
this pins `compress` uniquely on `[1, 2²⁵²]`. -/
def CompressCanonicalStmt : Prop := CompressCanonicalFor compress

/-- `expand ∘ enc` is monotone on `[1, 2²⁵²]`. -/
def CompressMonotoneFor (enc : Nat → Nat) : Prop :=
  ∀ t₁ t₂, MIN_TARGET ≤ t₁ → t₁ ≤ t₂ → t₂ ≤ MAX_TARGET →
    expand (enc t₁) ≤ expand (enc t₂)

/-- `expand ∘ compress` is monotone on `[1, 2²⁵²]`, so the ASERT monotonicity
statements carry over to `expand(header.n_bits)`. -/
def CompressMonotoneStmt : Prop := CompressMonotoneFor compress

/-- The compressed target `target genesisNBits genesisTs parentTs h` is always
a canonical `n_bits`. -/
def ExpectedNBitsCanonicalFor (target : Nat → Nat → Nat → Nat → Nat) : Prop :=
  ∀ genesisNBits genesisTs parentTs h,
    canonicalNBits (compress (target genesisNBits genesisTs parentTs h)) = true

/-- The required `n_bits` of every candidate at `h ≥ 1` is canonical, so an
honest header can always pass wire decode. -/
def ExpectedNBitsCanonicalStmt : Prop := ExpectedNBitsCanonicalFor expectedTarget

/-- `rule genesisNBits genesisTs parentTs h n` accepts exactly one `n_bits` per
height `h ≥ 1`, the compressed ASERT target, and nothing at height 0. The
schedule is written out here instead of as `expectedTarget`, so that a change to
`expectedTarget`, such as a dropped genesis timestamp, breaks the proof. -/
def NBitsValidFor (rule : Nat → Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ genesisNBits genesisTs parentTs h n,
    rule genesisNBits genesisTs parentTs h n = true ↔
      1 ≤ h ∧ n = compress (asertNextTarget (expand genesisNBits) (h - 1)
        ((parentTs : Int) - (genesisTs : Int)))

/-- The §3.3 header rule accepts the required `n_bits` and no other. -/
def NBitsValidStmt : Prop := NBitsValidFor nBitsValid

/-- `next anchor heightDelta timeDelta` always lies in `[1, 2²⁵²]`. -/
def AsertRangeFor (next : Nat → Nat → Int → Nat) : Prop :=
  ∀ anchor heightDelta timeDelta,
    MIN_TARGET ≤ next anchor heightDelta timeDelta ∧
      next anchor heightDelta timeDelta ≤ MAX_TARGET

/-- The ASERT result always lies in `[1, 2²⁵²]`. -/
def AsertRangeStmt : Prop := AsertRangeFor asertNextTarget

/-- `next` returns the anchor when `time_delta = 120 × height_delta`. -/
def AsertScheduleFixedPointFor (next : Nat → Nat → Int → Nat) : Prop :=
  ∀ anchor heightDelta, MIN_TARGET ≤ anchor → anchor ≤ MAX_TARGET →
    next anchor heightDelta ((heightDelta : Int) * (TARGET_SPACING_SECS : Int)) =
      anchor

/-- On schedule (`time_delta = 120 × height_delta`) the target equals the anchor. -/
def AsertScheduleFixedPointStmt : Prop := AsertScheduleFixedPointFor asertNextTarget

/-- `next` doubles or halves the target exactly per half-life, up to the clamp. -/
def AsertHalfLifeFor (next : Nat → Nat → Int → Nat) : Prop :=
  ∀ anchor heightDelta (j : Nat),
    next anchor heightDelta
        ((heightDelta : Int) * (TARGET_SPACING_SECS : Int) + (j : Int) * (ASERT_HALF_LIFE_SECS : Int)) =
      clampTarget (anchor * 2 ^ j) ∧
    next anchor heightDelta
        ((heightDelta : Int) * (TARGET_SPACING_SECS : Int) - (j : Int) * (ASERT_HALF_LIFE_SECS : Int)) =
      clampTarget (anchor / 2 ^ j)

/-- Each half-life of drift doubles or halves the target exactly, up to the clamp. -/
def AsertHalfLifeStmt : Prop := AsertHalfLifeFor asertNextTarget

/-- `next` is monotone in the elapsed time. -/
def AsertTimeMonotoneFor (next : Nat → Nat → Int → Nat) : Prop :=
  ∀ anchor heightDelta (t₁ t₂ : Int), t₁ ≤ t₂ →
    next anchor heightDelta t₁ ≤ next anchor heightDelta t₂

/-- More elapsed time never makes the target harder (no #41-style inversion). -/
def AsertTimeMonotoneStmt : Prop := AsertTimeMonotoneFor asertNextTarget

/-- `next` is antitone in the number of blocks. -/
def AsertHeightAntitoneFor (next : Nat → Nat → Int → Nat) : Prop :=
  ∀ anchor (h₁ h₂ : Nat) timeDelta, h₁ ≤ h₂ →
    next anchor h₂ timeDelta ≤ next anchor h₁ timeDelta

/-- More blocks over the same elapsed time never make the target easier. -/
def AsertHeightAntitoneStmt : Prop := AsertHeightAntitoneFor asertNextTarget

/-- Accepted timestamp histories are non-decreasing. -/
def TimestampsMonotoneFor (valid : List Nat → Bool) : Prop :=
  ∀ ts, valid ts = true → ∀ i j, i ≤ j → j < ts.length → ts.getD i 0 ≤ ts.getD j 0

/-- Valid timestamp histories are non-decreasing. -/
def TimestampsMonotoneStmt : Prop := TimestampsMonotoneFor timestampsValid

/-- The timestamp `template ts localClock` is valid whenever it is within the
ceiling. -/
def TemplateTimestampValidFor (template : List Nat → Nat → Nat) : Prop :=
  ∀ ts localClock, ts ≠ [] → template ts localClock ≤ MAX_CONSENSUS_TIMESTAMP →
    timestampValid ts (template ts localClock) = true

/-- The miner template timestamp is valid whenever it is within the ceiling. -/
def TemplateTimestampValidStmt : Prop := TemplateTimestampValidFor templateTimestamp

/-- No accepted history has seven consecutive equal timestamps. -/
def NoSevenEqualTimestampsFor (valid : List Nat → Bool) : Prop :=
  ∀ ts, valid ts = true → ∀ i, i + 7 ≤ ts.length →
    ¬ ∀ j, j < 7 → ts.getD (i + j) 0 = ts.getD i 0

/-- No valid history has seven consecutive equal timestamps (spec: "up to 6
consecutive blocks may share one second"). -/
def NoSevenEqualTimestampsStmt : Prop := NoSevenEqualTimestampsFor timestampsValid

/-- `valid` accepts exactly the non-empty histories with a genesis timestamp at
or below `2⁴⁰` (§3.1), where each later timestamp is at least its parent's, above
the median of the last `min(i, 11)` and at or below `2⁴⁰` (§3.2 rules 1 to 3). The
numbers and the median index are written out, so a wrong constant or a wrong
`mtp11` in the definitions makes this false. -/
def TimestampsIffFor (valid : List Nat → Bool) : Prop :=
  ∀ ts, valid ts = true ↔
    ts ≠ [] ∧ ts.getD 0 0 ≤ 1099511627776 ∧
      ∀ i, 1 ≤ i → i < ts.length →
        ts.getD (i - 1) 0 ≤ ts.getD i 0 ∧
          ts.getD (i - min i 11 + min i 11 / 2) 0 < ts.getD i 0 ∧
            ts.getD i 0 ≤ 1099511627776

/-- The history check is exactly the §3.1 and §3.2 rules. -/
def TimestampsIffStmt : Prop := TimestampsIffFor timestampsValid

/-- `template ts localClock` is at least the local clock, and no valid timestamp
at or after the local clock is smaller. -/
def TemplateTimestampLeastFor (template : List Nat → Nat → Nat) : Prop :=
  ∀ ts localClock, localClock ≤ template ts localClock ∧
    ∀ t, localClock ≤ t → timestampValid ts t = true → template ts localClock ≤ t

/-- The miner template timestamp is the least valid one at or after the local
clock (with `TemplateTimestampValidStmt`, whenever one exists). -/
def TemplateTimestampLeastStmt : Prop := TemplateTimestampLeastFor templateTimestamp

end ConsensusRules

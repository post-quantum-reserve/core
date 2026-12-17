/-
DomainMerkleSpec.lean

Specification of the domain-separated binary Merkle tree implemented in
`crates/core-types/src/merkle.rs` (`verify_domain_merkle_proof`,
`domain_merkle_root`, `domain_merkle_proof`), encoding the normative
"Tree shape" comment of that file exactly:

* The hash is modelled as `H : UInt8 → List UInt8 → Digest`, where the
  `UInt8` is the domain-separation tag absorbed as a one-byte prefix.
* Leaf digests use tag `0x00`, internal nodes tag `0x01`, and the padding
  sentinel is `H 0x02 []`.
* For `n ≥ 1` leaves the leaf level is padded with the sentinel up to
  width `2^d`, where `d = ceil(log2 n)`; the last leaf is never duplicated.
* Internal nodes are `H 0x01 (left ++ right)`, including all-padding
  subtrees.
* A proof for index `i` is exactly `d` sibling digests, bottom-up; bit
  `k` of `i` selects whether the running digest is the left (`0`) or the
  right (`1`) input at level `k`.

Hash contract (matching the Rust signature `Fn(u8, &[u8]) -> [u8; 32]`):
`H` returns 32-byte digests. The soundness extraction in
`DomainMerkleProofs.lean` takes `(∀ t data, (H t data).length = 32)` as an
explicit hypothesis; with fixed-length digests the node encoding
`left ++ right` is injective, which is exactly what the extraction needs.
Collision resistance itself is *not* assumed anywhere: soundness is stated
as a computable extraction of either membership or an explicit collision
of `H`. Proof siblings are likewise fixed-length: Rust takes them as
`&[[u8; 32]]`, so a non-32-byte sibling is unrepresentable there; `verify`
below carries the matching explicit check `∀ s ∈ π, s.length = 32` and
rejects any proof containing a sibling of another length.

`leaf_count` is caller-supplied and not authenticated by the verifier
(same caveat as the Rust doc comment). All theorems are stated for a fixed,
committed `n = leaves.length`.
-/

namespace DomainMerkle

/-- A digest is a byte string. Under the hash contract it has length 32. -/
abbrev Digest := List UInt8

/-- Domain-separation tag for leaf digests (`0x00 || leaf_bytes`). -/
def leafTag : UInt8 := 0x00

/-- Domain-separation tag for internal nodes (`0x01 || left || right`). -/
def nodeTag : UInt8 := 0x01

/-- Domain-separation tag for the padding sentinel (`0x02`, empty payload). -/
def paddingTag : UInt8 := 0x02

/-- Leaf digest `H 0x00 bytes`. -/
def leafDigest (H : UInt8 → List UInt8 → Digest) (bytes : List UInt8) : Digest :=
  H leafTag bytes

/-- Internal node digest `H 0x01 (left ++ right)`. -/
def nodeDigest (H : UInt8 → List UInt8 → Digest) (left right : Digest) : Digest :=
  H nodeTag (left ++ right)

/-- Padding sentinel `H 0x02 []`. -/
def paddingDigest (H : UInt8 → List UInt8 → Digest) : Digest :=
  H paddingTag []

/-- Tree depth `ceil(log2 n)`; `depth 0 = depth 1 = 0`. Mirrors
`expected_merkle_depth` (which returns `None` for `n = 0`; here `depth 0 = 0`
is only a totalisation, and `verify` rejects `n = 0` through the
`leaf_index < leaf_count` check). -/
def depth : Nat → Nat
  | n => if n ≤ 1 then 0 else depth ((n + 1) / 2) + 1
termination_by n => n
decreasing_by omega

/-- Total list indexing with a default value (avoids partial `List.get`). -/
def nthOr {α : Type} (dflt : α) : Nat → List α → α
  | _, [] => dflt
  | 0, a :: _ => a
  | n + 1, _ :: t => nthOr dflt n t

/-- Sibling index at the bottom level: `i + 1` for even `i`, `i - 1` for odd
`i`. (Rust: `idx ^ 1`.) -/
def sibIdx (i : Nat) : Nat := if i % 2 = 0 then i + 1 else i - 1

/-- One fold step: combine the running digest `cur` with sibling `s`,
ordered by bit 0 of the current index. -/
def combine (H : UInt8 → List UInt8 → Digest) (cur s : Digest) (i : Nat) : Digest :=
  if i % 2 = 0 then nodeDigest H cur s else nodeDigest H s cur

/-- The padded leaf level: leaf digests for positions `< n`, then the
padding sentinel up to width `2 ^ depth n`. The last leaf is never
duplicated. -/
def paddedLeaves (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8)) :
    List Digest :=
  (leaves.map (leafDigest H)) ++
    List.replicate (2 ^ depth leaves.length - leaves.length) (paddingDigest H)

/-- One level of pairwise node hashing. -/
def nextLevel (H : UInt8 → List UInt8 → Digest) : List Digest → List Digest
  | a :: b :: rest => nodeDigest H a b :: nextLevel H rest
  | _ => []

/-- Root of a level list of length `2 ^ d`, folding `d` levels up. -/
def rootFrom (H : UInt8 → List UInt8 → Digest) : Nat → List Digest → Digest
  | 0, L => nthOr (paddingDigest H) 0 L
  | d + 1, L => rootFrom H d (nextLevel H L)

/-- Inclusion proof (exactly `d` siblings, bottom-up) for `idx` in a level
list of length `2 ^ d`. -/
def proofFrom (H : UInt8 → List UInt8 → Digest) : Nat → Nat → List Digest → List Digest
  | 0, _, _ => []
  | d + 1, idx, L =>
      nthOr (paddingDigest H) (sibIdx idx) L :: proofFrom H d (idx / 2) (nextLevel H L)

/-- Fold a proof bottom-up starting from a leaf digest. -/
def foldProof (H : UInt8 → List UInt8 → Digest) : Digest → Nat → List Digest → Digest
  | cur, _, [] => cur
  | cur, idx, s :: rest => foldProof H (combine H cur s idx) (idx / 2) rest

/-- The domain-separated Merkle root of `leaves` (Rust `domain_merkle_root`;
for `leaves = []` this totalises to the padding sentinel, where Rust
returns `None` — `verify` never accepts against an empty tree). -/
def root (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8)) : Digest :=
  rootFrom H (depth leaves.length) (paddedLeaves H leaves)

/-- The inclusion proof for `leaves[idx]` (Rust `domain_merkle_proof`). -/
def proof (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8)) (idx : Nat) :
    List Digest :=
  proofFrom H (depth leaves.length) idx (paddedLeaves H leaves)

/-- The verifier (Rust `verify_domain_merkle_proof`): accepts iff
`leaf_index < leaf_count`, the proof has exactly `depth leaf_count`
siblings, every sibling is a 32-byte digest (Rust's proof parameter is
`&[[u8; 32]]`, so non-32-byte siblings cannot even be presented there),
and folding `H 0x00 leaf_bytes` through the proof (ordered by the
bits of `leaf_index`) recomputes `expected_root`. -/
def verify (H : UInt8 → List UInt8 → Digest) (leafBytes : List UInt8)
    (leafIndex leafCount : Nat) (π : List Digest) (expectedRoot : Digest) : Bool :=
  decide (leafIndex < leafCount ∧ π.length = depth leafCount ∧
    (∀ s ∈ π, s.length = 32) ∧
    foldProof H (leafDigest H leafBytes) leafIndex π = expectedRoot)

/-- An explicit collision of `H`: two distinct `(tag, data)` inputs with
equal outputs. -/
structure CollisionWitness (H : UInt8 → List UInt8 → Digest) where
  tag1 : UInt8
  data1 : List UInt8
  tag2 : UInt8
  data2 : List UInt8
  eq : H tag1 data1 = H tag2 data2
  ne : (tag1, data1) ≠ (tag2, data2)

/-- Node preimage in the order used by the proof fold. -/
def nodeInput (cur sibling : Digest) (i : Nat) : List UInt8 :=
  if i % 2 = 0 then cur ++ sibling else sibling ++ cur

/-- Both sides of the collision must be the specified hash calls. -/
def WitnessAt {H : UInt8 → List UInt8 → Digest} (w : CollisionWitness H)
    (t : UInt8) (a : List UInt8) (u : UInt8) (b : List UInt8) : Prop :=
  w.tag1 = t ∧ w.data1 = a ∧ w.tag2 = u ∧ w.data2 = b

/-- Compare the presented fold with the committed path at the same level
and index. An empty proof has no node calls. Acceptance supplies the
length and index bounds for every recursive step. -/
def OnPath (H : UInt8 → List UInt8 → Digest) (L : List Digest) (i : Nat)
    (cur : Digest) (π : List Digest) (w : CollisionWitness H) : Prop :=
  match π with
  | [] => False
  | s :: rest =>
    WitnessAt w nodeTag (nodeInput cur s i) nodeTag
      (nodeInput (nthOr (paddingDigest H) i L)
        (nthOr (paddingDigest H) (sibIdx i) L) i) ∨
    OnPath H (nextLevel H L) (i / 2) (combine H cur s i) rest w

/-- At the base compare the claimed leaf to the real leaf or sentinel.
Above the base require an aligned pair of node calls. -/
def OpeningHit (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest) (w : CollisionWitness H) : Prop :=
  (if i < leaves.length then WitnessAt w leafTag bytes leafTag (nthOr [] i leaves)
   else WitnessAt w leafTag bytes paddingTag []) ∨
  OnPath H (paddedLeaves H leaves) i (leafDigest H bytes) π w

abbrev OpeningCollision (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest) :=
  {w : CollisionWitness H // OpeningHit H leaves bytes i π w}

abbrev BindingCollision (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (i : Nat) (b₁ : List UInt8) (π₁ : List Digest) (b₂ : List UInt8) (π₂ : List Digest) :=
  {w : CollisionWitness H //
    OpeningHit H leaves b₁ i π₁ w ∨ OpeningHit H leaves b₂ i π₂ w}

/-! ## Normative statements

The four propositions below are the normative claims of this
specification. They live in this file — the file the G1 spec-lock
covers — so that weakening any of them trips the lock; only their
proofs live in `DomainMerkleProofs.lean` (`completeness_stmt`,
`soundness_stmt`, `binding_stmt`, `padding_stmt`). Each statement
takes the hash contract `(∀ t data, (H t data).length = 32)` as an
explicit hypothesis; collision resistance is never assumed —
soundness, binding and padding are stated as extraction of an
explicit `CollisionWitness` tied to this opening and committed path. -/

/-- **Completeness.** Every committed leaf verifies against the root
with its honest proof. -/
def CompletenessStmt (H : UInt8 → List UInt8 → Digest) : Prop :=
  ∀ (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (i : Nat), i < leaves.length →
    verify H (nthOr [] i leaves) i leaves.length (proof H leaves i)
      (root H leaves) = true

/-- **Soundness.** Acceptance against the committed root implies
membership (the presented bytes are the committed leaf at that index)
or an explicit collision of `H`. -/
def SoundnessStmt (H : UInt8 → List UInt8 → Digest) : Prop :=
  ∀ (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest),
    verify H bytes i leaves.length π (root H leaves) = true →
    (bytes = nthOr [] i leaves ∧ i < leaves.length) ∨
      Nonempty (OpeningCollision H leaves bytes i π)

/-- **Binding.** Two accepted openings of different leaves at the same
index against the same root yield a collision of `H`. The two proofs
are quantified independently — no assumption that the two folds take
the same steps. -/
def BindingStmt (H : UInt8 → List UInt8 → Digest) : Prop :=
  ∀ (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (i : Nat) (b₁ : List UInt8) (π₁ : List Digest) (b₂ : List UInt8)
    (π₂ : List Digest),
    verify H b₁ i leaves.length π₁ (root H leaves) = true →
    verify H b₂ i leaves.length π₂ (root H leaves) = true →
    b₁ ≠ b₂ → Nonempty (BindingCollision H leaves i b₁ π₁ b₂ π₂)

/-- **Padding (same-depth form).** Acceptance at a padding index
`i ≥ leaves.length` against the true root, under any claimed
`leaf_count` of the same depth as the true count, yields a collision
of `H` — in the extraction's base case, a collision of the claimed
leaf digest with the padding sentinel `H 0x02 []`. -/
def PaddingStmt (H : UInt8 → List UInt8 → Digest) : Prop :=
  ∀ (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (bytes : List UInt8) (i n' : Nat) (π : List Digest),
    verify H bytes i n' π (root H leaves) = true →
    depth n' = depth leaves.length →
    leaves.length ≤ i → Nonempty (OpeningCollision H leaves bytes i π)

end DomainMerkle

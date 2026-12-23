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
(same caveat as the Rust doc comment). The theorems are stated against a
fixed committed tree with `n = leaves.length`. `PaddingStmt` covers a claimed
count of the same depth and `CrossDepthSoundnessStmt` one of another depth.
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

/-- The type of `verify`: a hash, then the leaf bytes, index, count, proof and root. -/
abbrev Verifier :=
  (UInt8 → List UInt8 → Digest) → List UInt8 → Nat → Nat → List Digest → Digest → Bool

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

The four propositions below, and `CrossDepthSoundnessStmt` after them,
are the normative claims of this specification. They live in this file — the file the G1 spec-lock
covers — so that weakening any of them trips the lock; only their
proofs live in `DomainMerkleProofs.lean` (`completeness_stmt`,
`soundness_stmt`, `binding_stmt`, `padding_stmt`,
`cross_depth_soundness_stmt`). Each `XStmt` is
a one-argument predicate `XFor` applied to `verify`, and G2 (`Axioms.lean`)
requires an audited theorem `¬ XFor broken` for another verifier, so no
statement here can hold for every verifier (`L-261216-qzii`). Each one holds
for every hash `H` and takes the hash contract `(∀ t data, (H t data).length = 32)` as an
explicit hypothesis; collision resistance is never assumed —
soundness, binding and padding are stated as extraction of an
explicit `CollisionWitness` tied to this opening and committed path. -/

/-- **Completeness.** Every committed leaf verifies against the root
with its honest proof. -/
def CompletenessFor (verifier : Verifier) : Prop :=
  ∀ (H : UInt8 → List UInt8 → Digest)
    (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (i : Nat), i < leaves.length →
    verifier H (nthOr [] i leaves) i leaves.length (proof H leaves i)
      (root H leaves) = true

/-- `CompletenessFor` holds for `verify`. -/
def CompletenessStmt : Prop := CompletenessFor verify

/-- **Soundness.** Acceptance against the committed root implies
membership (the presented bytes are the committed leaf at that index)
or an explicit collision of `H`. -/
def SoundnessFor (verifier : Verifier) : Prop :=
  ∀ (H : UInt8 → List UInt8 → Digest)
    (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest),
    verifier H bytes i leaves.length π (root H leaves) = true →
    (bytes = nthOr [] i leaves ∧ i < leaves.length) ∨
      Nonempty (OpeningCollision H leaves bytes i π)

/-- `SoundnessFor` holds for `verify`. -/
def SoundnessStmt : Prop := SoundnessFor verify

/-- **Binding.** Two accepted openings of different leaves at the same
index against the same root yield a collision of `H`. The two proofs
are quantified independently — no assumption that the two folds take
the same steps. -/
def BindingFor (verifier : Verifier) : Prop :=
  ∀ (H : UInt8 → List UInt8 → Digest)
    (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (i : Nat) (b₁ : List UInt8) (π₁ : List Digest) (b₂ : List UInt8)
    (π₂ : List Digest),
    verifier H b₁ i leaves.length π₁ (root H leaves) = true →
    verifier H b₂ i leaves.length π₂ (root H leaves) = true →
    b₁ ≠ b₂ → Nonempty (BindingCollision H leaves i b₁ π₁ b₂ π₂)

/-- `BindingFor` holds for `verify`. -/
def BindingStmt : Prop := BindingFor verify

/-- **Padding (same-depth form).** Acceptance at a padding index
`i ≥ leaves.length` against the true root, under any claimed
`leaf_count` of the same depth as the true count, yields a collision
of `H` — in the extraction's base case, a collision of the claimed
leaf digest with the padding sentinel `H 0x02 []`. -/
def PaddingFor (verifier : Verifier) : Prop :=
  ∀ (H : UInt8 → List UInt8 → Digest)
    (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (bytes : List UInt8) (i n' : Nat) (π : List Digest),
    verifier H bytes i n' π (root H leaves) = true →
    depth n' = depth leaves.length →
    leaves.length ≤ i → Nonempty (OpeningCollision H leaves bytes i π)

/-- `PaddingFor` holds for `verify`. -/
def PaddingStmt : Prop := PaddingFor verify

/-! ## Cross-depth openings

`leaf_count` is caller-supplied, so a claimed count can have another depth
than the committed tree. Aligned at the root, the presented fold and the
committed tree then end on different levels, and one side is a leaf-level
digest (tag `0x00`, or the sentinel's `0x02`) where the other is an internal
node (tag `0x01`). The definitions below name exactly that pair of hash calls. -/

/-- The level `k` steps above `L`. -/
def levelUp (H : UInt8 → List UInt8 → Digest) : Nat → List Digest → List Digest
  | 0, L => L
  | k + 1, L => levelUp H k (nextLevel H L)

/-- The running digest after the first `k` siblings of `π`. -/
def runningDigest (H : UInt8 → List UInt8 → Digest) (bytes : List UInt8) (i : Nat)
    (π : List Digest) (k : Nat) : Digest :=
  foldProof H (leafDigest H bytes) i (π.take k)

/-- Proof shorter than the committed depth, by `k + 1` levels. The claimed leaf
sits where the committed tree has the internal node `i` of level `k + 1`:
either the leaf call collides with that node's call, or two node calls
collide on the path above it. -/
def ShallowHit (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest) (k : Nat)
    (w : CollisionWitness H) : Prop :=
  WitnessAt w leafTag bytes nodeTag
    (nthOr (paddingDigest H) (2 * i) (levelUp H k (paddedLeaves H leaves)) ++
      nthOr (paddingDigest H) (2 * i + 1) (levelUp H k (paddedLeaves H leaves))) ∨
  OnPath H (levelUp H (k + 1) (paddedLeaves H leaves)) i (leafDigest H bytes) π w

/-- Proof longer than the committed depth, by `k + 1` levels. The presented
node computed from sibling `k` sits at leaf position `i / 2 ^ (k + 1)` of the
committed tree: either its call collides with the call for the real leaf (or
the sentinel) there, or two node calls collide on the path above it. -/
def DeepHit (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest) (k : Nat)
    (w : CollisionWitness H) : Prop :=
  (if i / 2 ^ (k + 1) < leaves.length then
    WitnessAt w nodeTag
      (nodeInput (runningDigest H bytes i π k) (nthOr [] k π) (i / 2 ^ k))
      leafTag (nthOr [] (i / 2 ^ (k + 1)) leaves)
   else
    WitnessAt w nodeTag
      (nodeInput (runningDigest H bytes i π k) (nthOr [] k π) (i / 2 ^ k))
      paddingTag []) ∨
  OnPath H (paddedLeaves H leaves) (i / 2 ^ (k + 1))
    (runningDigest H bytes i π (k + 1)) (π.drop (k + 1)) w

/-- The collision sits on this opening's path, at or above the level where
the shorter of the two trees ends. An accepted `π` has the claimed depth, so
its length says which tree that is. Equal depths are `OpeningHit`'s case. -/
def CrossDepthHit (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest) (w : CollisionWitness H) : Prop :=
  if π.length < depth leaves.length then
    ShallowHit H leaves bytes i π (depth leaves.length - π.length - 1) w
  else if depth leaves.length < π.length then
    DeepHit H leaves bytes i π (π.length - depth leaves.length - 1) w
  else False

abbrev CrossDepthCollision (H : UInt8 → List UInt8 → Digest) (leaves : List (List UInt8))
    (bytes : List UInt8) (i : Nat) (π : List Digest) :=
  {w : CollisionWitness H // CrossDepthHit H leaves bytes i π w}

/-- **Cross-depth soundness.** Acceptance against the true root under a claimed
`leaf_count` of another depth always yields a collision of `H` on this
opening's path. Membership is no alternative here: even a committed leaf
cannot be opened at the wrong depth without one. This is the statement that
needs `leafTag ≠ nodeTag`; it fails if the two are equal
(`cross_depth_fails_if_node_tag_is_leaf_tag`). -/
def CrossDepthSoundnessFor (verifier : Verifier) : Prop :=
  ∀ (H : UInt8 → List UInt8 → Digest)
    (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (bytes : List UInt8) (i n' : Nat) (π : List Digest),
    verifier H bytes i n' π (root H leaves) = true →
    depth n' ≠ depth leaves.length →
    Nonempty (CrossDepthCollision H leaves bytes i π)

/-- `CrossDepthSoundnessFor` holds for `verify`. -/
def CrossDepthSoundnessStmt : Prop := CrossDepthSoundnessFor verify

end DomainMerkle

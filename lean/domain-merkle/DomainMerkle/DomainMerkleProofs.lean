/-
DomainMerkleProofs.lean

Completeness, extraction soundness and padding theorems for the
domain-separated Merkle verifier specified in `DomainMerkleSpec.lean`.

Soundness is computational: `soundnessExtract` is a function which, given
an accepting verification against `root H leaves`, returns either a proof
that `bytes = leaves[i]` or an explicit `CollisionWitness H`.
`extractCollisionOfNe` packages the same extraction in the
`(H, leaves, bytes, i, n, π, accept, bytes ≠ leaves[i]) → CollisionWitness`
shape, and `bindingExtract` derives binding (two accepted openings of
different leaves at one index give a collision, with the two proofs
quantified independently). `paddingExtract` covers every overstated
`leaf_count` of the same depth as the true count, and `crossDepthExtract`
every `leaf_count` of another depth. No
collision-resistance assumption and no custom axioms are used; the only
hypothesis on `H` is the 32-byte output-length contract of the Rust
signature `Fn(u8, &[u8]) -> [u8; 32]`, needed so that the node encoding
`left ++ right` is injective on digests.
-/

import DomainMerkle.DomainMerkleSpec

namespace DomainMerkle

variable {H : UInt8 → List UInt8 → Digest}

/-! ## Depth arithmetic -/

theorem depth_le_one {n : Nat} (h : n ≤ 1) : depth n = 0 := by
  unfold depth
  rw [if_pos h]

theorem depth_gt_one {n : Nat} (h : 1 < n) : depth n = depth ((n + 1) / 2) + 1 := by
  rw [depth]
  rw [if_neg (by omega)]

theorem one_le_pow2 (d : Nat) : 1 ≤ 2 ^ d := by
  induction d with
  | zero => exact Nat.le_refl 1
  | succ d ih =>
      have h : 2 ^ (d + 1) = 2 ^ d * 2 := Nat.pow_succ 2 d
      omega

theorem pow2_succ (d : Nat) : 2 ^ (d + 1) = 2 * 2 ^ d := by
  rw [Nat.pow_succ, Nat.mul_comm]

/-- `n ≤ 2 ^ depth n` for `n ≥ 1`: the padded width covers every leaf. -/
theorem le_pow2_depth : ∀ n, 1 ≤ n → n ≤ 2 ^ depth n := by
  intro n
  -- fuel induction on an upper bound for `n`
  have aux : ∀ k n, n ≤ k → 1 ≤ n → n ≤ 2 ^ depth n := by
    intro k
    induction k with
    | zero => intro n hk hn; omega
    | succ k ih =>
        intro n hk hn
        match n with
        | 0 => omega
        | 1 => rw [depth_le_one (by omega)]; exact Nat.le_refl 1
        | n + 2 =>
            have h1 : 1 ≤ (n + 3) / 2 := by omega
            have h2 : (n + 3) / 2 ≤ k := by omega
            have ih' := ih ((n + 3) / 2) h2 h1
            have hd : depth (n + 2) = depth ((n + 3) / 2) + 1 := depth_gt_one (by omega)
            rw [hd, pow2_succ]
            omega
  exact aux n n (Nat.le_refl n)

/-- `n ≤ 2 ^ depth n` for all `n`, including `n = 0`. -/
theorem le_pow2_depth_all (n : Nat) : n ≤ 2 ^ depth n := by
  cases n with
  | zero =>
      have hd : depth 0 = 0 := depth_le_one (by omega)
      rw [hd]
      exact Nat.zero_le _
  | succ n => exact le_pow2_depth (n + 1) (by omega)

/-- Minimality: for `n > 1`, `2 ^ (depth n - 1) < n`. Together with
`le_pow2_depth` (`n ≤ 2 ^ depth n`) this characterises
`depth n = ceil(log2 n)`: `2 ^ depth n` is the smallest power of two
covering `n`. -/
theorem pow2_depth_pred_lt : ∀ n, 1 < n → 2 ^ (depth n - 1) < n := by
  intro n
  have aux : ∀ k n, n ≤ k → 1 < n → 2 ^ (depth n - 1) < n := by
    intro k
    induction k with
    | zero => intro n hk hn; omega
    | succ k ih =>
        intro n hk hn
        have hd : depth n = depth ((n + 1) / 2) + 1 := depth_gt_one hn
        have hsub : depth n - 1 = depth ((n + 1) / 2) := by omega
        rw [hsub]
        by_cases hm : (n + 1) / 2 ≤ 1
        · rw [depth_le_one hm]
          exact hn
        · have h2 : (n + 1) / 2 ≤ k := by omega
          have ih' := ih ((n + 1) / 2) h2 (by omega)
          have hdm : depth ((n + 1) / 2) =
              depth (((n + 1) / 2 + 1) / 2) + 1 := depth_gt_one (by omega)
          have hpos : 1 ≤ depth ((n + 1) / 2) := by omega
          have hsplit : 2 ^ depth ((n + 1) / 2) =
              2 * 2 ^ (depth ((n + 1) / 2) - 1) := by
            have h1 : depth ((n + 1) / 2) =
                (depth ((n + 1) / 2) - 1) + 1 := by omega
            calc 2 ^ depth ((n + 1) / 2)
                = 2 ^ ((depth ((n + 1) / 2) - 1) + 1) := congrArg _ h1
              _ = 2 * 2 ^ (depth ((n + 1) / 2) - 1) := pow2_succ _
          omega
  exact aux n n (Nat.le_refl n)

/-- `depth (2 ^ d) = d`: a full tree of width `2 ^ d` has depth exactly `d`. -/
theorem depth_pow2 (d : Nat) : depth (2 ^ d) = d := by
  induction d with
  | zero => exact depth_le_one (by omega)
  | succ d ih =>
      have h1 := one_le_pow2 d
      have hgt : 1 < 2 ^ (d + 1) := by rw [pow2_succ]; omega
      rw [depth_gt_one hgt]
      have hdiv : (2 ^ (d + 1) + 1) / 2 = 2 ^ d := by
        rw [pow2_succ]; omega
      rw [hdiv, ih]

/-! ## `nthOr` lemmas -/

theorem nthOr_mem {α : Type} {dflt : α} {i : Nat} {l : List α}
    (h : i < l.length) : nthOr dflt i l ∈ l := by
  induction l generalizing i with
  | nil => simp at h
  | cons a t ih =>
      match i with
      | 0 => exact List.Mem.head t
      | i + 1 =>
          have h' : i < t.length := by simpa using h
          exact List.Mem.tail a (ih h')

theorem nthOr_append_left {α : Type} {dflt : α} {i : Nat} {l r : List α}
    (h : i < l.length) : nthOr dflt i (l ++ r) = nthOr dflt i l := by
  induction l generalizing i with
  | nil => simp at h
  | cons a t ih =>
      match i with
      | 0 => rfl
      | i + 1 =>
          have h' : i < t.length := by simpa using h
          exact ih h'

theorem nthOr_replicate {α : Type} {dflt x : α} : ∀ (k i : Nat),
    i < k → nthOr dflt i (List.replicate k x) = x
  | _ + 1, 0, _ => rfl
  | k + 1, i + 1, h => nthOr_replicate k i (by omega)
  | 0, _, h => by omega

theorem nthOr_append_replicate {α : Type} {dflt x : α} {i k : Nat} {l : List α}
    (h1 : l.length ≤ i) (h2 : i < l.length + k) :
    nthOr dflt i (l ++ List.replicate k x) = x := by
  induction l generalizing i k with
  | nil =>
      simp only [List.length_nil, List.nil_append, Nat.zero_add] at h2
      exact nthOr_replicate k i h2
  | cons a t ih =>
      match i with
      | 0 => simp at h1
      | i + 1 =>
          have h1' : t.length ≤ i := by
            simp only [List.length_cons] at h1; omega
          have h2' : i < t.length + k := by
            simp only [List.length_cons] at h2; omega
          exact ih h1' h2'

theorem nthOr_map {α β : Type} {f : α → β} {d₁ : β} {d₂ : α} {i : Nat} {l : List α}
    (h : i < l.length) : nthOr d₁ i (l.map f) = f (nthOr d₂ i l) := by
  induction l generalizing i with
  | nil => simp at h
  | cons a t ih =>
      match i with
      | 0 => rfl
      | i + 1 =>
          have h' : i < t.length := by simpa using h
          exact ih h'

/-- Out-of-range indexing returns the default. -/
theorem nthOr_of_ge {α : Type} {dflt : α} : ∀ (l : List α) (i : Nat),
    l.length ≤ i → nthOr dflt i l = dflt
  | [], i, _ => by cases i <;> rfl
  | _ :: t, i + 1, h => nthOr_of_ge t i (by simpa using h)
  | _ :: _, 0, h => by simp at h

/-! ## Append injectivity on equal-length prefixes -/

theorem append_eq_of_length_eq {a b c d : List UInt8}
    (h : a ++ b = c ++ d) (hl : a.length = c.length) : a = c ∧ b = d := by
  induction a generalizing c with
  | nil =>
      have : c = [] := by
        match c with
        | [] => rfl
        | _ :: _ => simp at hl
      subst this
      exact ⟨rfl, by simpa using h⟩
  | cons x xs ih =>
      match c with
      | [] => simp at hl
      | y :: ys =>
          have hxy : x = y := by
            have := congrArg List.head? h
            simpa using this
          have hrest : xs ++ b = ys ++ d := by
            have := congrArg List.tail h
            simpa using this
          have hl' : xs.length = ys.length := by simpa using hl
          obtain ⟨h1, h2⟩ := ih hrest hl'
          exact ⟨by rw [hxy, h1], h2⟩

/-! ## Level folding -/

theorem nextLevel_length : ∀ L : List Digest, (nextLevel H L).length = L.length / 2
  | a :: b :: rest => by
      show (nodeDigest H a b :: nextLevel H rest).length = (a :: b :: rest).length / 2
      simp only [List.length_cons]
      rw [nextLevel_length rest]
      omega
  | [] => rfl
  | [_] => by simp [nextLevel]

theorem nextLevel_length32 (hlen : ∀ t data, (H t data).length = 32) :
    ∀ L : List Digest, ∀ x ∈ nextLevel H L, x.length = 32
  | a :: b :: rest => by
      intro x hx
      simp only [nextLevel, List.mem_cons] at hx
      rcases hx with rfl | hx
      · exact hlen _ _
      · exact nextLevel_length32 hlen rest x hx
  | [] => by intro x hx; simp [nextLevel] at hx
  | [_] => by intro x hx; simp [nextLevel] at hx

theorem sibIdx_add_two (k : Nat) : sibIdx (k + 2) = sibIdx k + 2 := by
  unfold sibIdx
  by_cases h : k % 2 = 0 <;> simp [h] <;> omega

theorem combine_add_two (cur s : Digest) (k : Nat) :
    combine H cur s (k + 2) = combine H cur s k := by
  unfold combine
  by_cases h : k % 2 = 0 <;> simp [h] <;> omega

/-- The node above position `i` is the combine of the digests at `i` and at
its sibling. -/
theorem nthOr_nextLevel : ∀ (L : List Digest) (i : Nat),
    L.length % 2 = 0 → i < L.length →
    nthOr (paddingDigest H) (i / 2) (nextLevel H L) =
      combine H (nthOr (paddingDigest H) i L) (nthOr (paddingDigest H) (sibIdx i) L) i
  | a :: b :: rest, 0 => by
      intro _ _
      show nodeDigest H a b = combine H a b 0
      unfold combine
      simp [nodeDigest]
  | a :: b :: rest, 1 => by
      intro _ _
      show nodeDigest H a b = combine H b a 1
      unfold combine
      simp [nodeDigest]
  | a :: b :: rest, k + 2 => by
      intro heven _
      have heven' : rest.length % 2 = 0 := by
        simp only [List.length_cons] at heven
        omega
      have hk : k < rest.length := by
        have := heven
        simp only [List.length_cons] at *
        omega
      have ih := nthOr_nextLevel rest k heven' hk
      have hdiv : (k + 2) / 2 = k / 2 + 1 := by omega
      show nthOr (paddingDigest H) ((k + 2) / 2) (nodeDigest H a b :: nextLevel H rest) = _
      rw [hdiv]
      show nthOr (paddingDigest H) (k / 2) (nextLevel H rest) = _
      rw [ih]
      have e1 : nthOr (paddingDigest H) (k + 2) (a :: b :: rest) =
          nthOr (paddingDigest H) k rest := rfl
      have e2 : nthOr (paddingDigest H) (sibIdx (k + 2)) (a :: b :: rest) =
          nthOr (paddingDigest H) (sibIdx k) rest := by
        rw [sibIdx_add_two]; rfl
      rw [e1, e2, combine_add_two]
  | [], i => by intro _ h; simp at h
  | [_], i => by intro heven _; simp at heven

theorem proofFrom_length : ∀ (d idx : Nat) (L : List Digest),
    (proofFrom H d idx L).length = d
  | 0, _, _ => rfl
  | d + 1, idx, L => by
      show (nthOr (paddingDigest H) (sibIdx idx) L ::
        proofFrom H d (idx / 2) (nextLevel H L)).length = d + 1
      simp only [List.length_cons]
      rw [proofFrom_length d (idx / 2) (nextLevel H L)]

/-- Indexing into a list of 32-byte digests (with the padding sentinel as
default) always yields a 32-byte digest. -/
theorem nthOr_length32 (hlen : ∀ t data, (H t data).length = 32)
    {L : List Digest} (hL32 : ∀ x ∈ L, x.length = 32) (i : Nat) :
    (nthOr (paddingDigest H) i L).length = 32 := by
  by_cases hi : i < L.length
  · exact hL32 _ (nthOr_mem hi)
  · rw [nthOr_of_ge L i (by omega)]
    exact hlen _ _

/-- Every sibling in a generated proof is a 32-byte digest: the level
entries are hash outputs, and the out-of-range default is the padding
sentinel. This is what lets completeness discharge `verify`'s
fixed-length sibling check. -/
theorem proofFrom_length32 (hlen : ∀ t data, (H t data).length = 32) :
    ∀ (d idx : Nat) (L : List Digest), (∀ x ∈ L, x.length = 32) →
      ∀ s ∈ proofFrom H d idx L, s.length = 32
  | 0, _, _, _ => by intro s hs; simp [proofFrom] at hs
  | d + 1, idx, L, hL32 => by
      intro s hs
      simp only [proofFrom, List.mem_cons] at hs
      rcases hs with rfl | hs
      · exact nthOr_length32 hlen hL32 _
      · exact proofFrom_length32 hlen d (idx / 2) (nextLevel H L)
          (nextLevel_length32 hlen L) s hs

/-! ## Padded leaf level -/

theorem paddedLeaves_length (leaves : List (List UInt8)) :
    (paddedLeaves H leaves).length = 2 ^ depth leaves.length := by
  unfold paddedLeaves
  rw [List.length_append, List.length_map, List.length_replicate]
  have h := le_pow2_depth_all leaves.length
  omega

theorem nthOr_paddedLeaves_of_lt {leaves : List (List UInt8)} {i : Nat}
    (h : i < leaves.length) :
    nthOr (paddingDigest H) i (paddedLeaves H leaves) =
      leafDigest H (nthOr [] i leaves) := by
  unfold paddedLeaves
  rw [nthOr_append_left (by rw [List.length_map]; exact h)]
  exact nthOr_map h

theorem nthOr_paddedLeaves_of_ge {leaves : List (List UInt8)} {i : Nat}
    (h1 : leaves.length ≤ i) (h2 : i < 2 ^ depth leaves.length) :
    nthOr (paddingDigest H) i (paddedLeaves H leaves) = paddingDigest H := by
  unfold paddedLeaves
  have hle := le_pow2_depth_all leaves.length
  apply nthOr_append_replicate
  · rw [List.length_map]; exact h1
  · rw [List.length_map]; omega

theorem paddedLeaves_length32 (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) :
    ∀ x ∈ paddedLeaves H leaves, x.length = 32 := by
  intro x hx
  unfold paddedLeaves at hx
  rcases List.mem_append.mp hx with hx | hx
  · rcases List.mem_map.mp hx with ⟨b, _, rfl⟩
    exact hlen _ _
  · rw [(List.mem_replicate.mp hx).2]
    exact hlen _ _

/-! ## Completeness -/

theorem foldProof_proofFrom : ∀ (d : Nat) (L : List Digest) (idx : Nat),
    L.length = 2 ^ d → idx < 2 ^ d →
    foldProof H (nthOr (paddingDigest H) idx L) idx (proofFrom H d idx L) =
      rootFrom H d L
  | 0, L, idx => by
      intro _ hidx
      have : idx = 0 := by omega
      subst this
      rfl
  | d + 1, L, idx => by
      intro hL hidx
      have hpow := pow2_succ d
      have hidxL : idx < L.length := by rw [hL]; exact hidx
      have heven : L.length % 2 = 0 := by rw [hL, hpow]; omega
      show foldProof H (nthOr (paddingDigest H) idx L) idx
          (nthOr (paddingDigest H) (sibIdx idx) L ::
            proofFrom H d (idx / 2) (nextLevel H L)) = rootFrom H d (nextLevel H L)
      show foldProof H (combine H (nthOr (paddingDigest H) idx L)
          (nthOr (paddingDigest H) (sibIdx idx) L) idx) (idx / 2)
          (proofFrom H d (idx / 2) (nextLevel H L)) = rootFrom H d (nextLevel H L)
      rw [← nthOr_nextLevel L idx heven hidxL]
      apply foldProof_proofFrom d (nextLevel H L) (idx / 2)
      · rw [nextLevel_length, hL, hpow]; omega
      · omega

/-- **Completeness.** For every `n ≥ 1` and `i < n`, the generated proof
verifies against the generated root. Takes the 32-byte hash contract as a
hypothesis because `verify` now checks that every proof sibling is a
32-byte digest (mirroring Rust's `&[[u8; 32]]`); generated siblings are
hash outputs, hence 32 bytes under the contract. -/
theorem completeness (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (i : Nat) (hi : i < leaves.length) :
    verify H (nthOr [] i leaves) i leaves.length (proof H leaves i) (root H leaves) =
      true := by
  unfold verify proof root
  rw [decide_eq_true_eq]
  refine ⟨hi, proofFrom_length _ _ _, ?_, ?_⟩
  · exact proofFrom_length32 hlen _ _ _ (paddedLeaves_length32 hlen leaves)
  · rw [← nthOr_paddedLeaves_of_lt hi]
    apply foldProof_proofFrom
    · exact paddedLeaves_length leaves
    · have hle := le_pow2_depth leaves.length (by omega)
      omega

/-- The completeness statement (`CompletenessStmt`, stated in
`DomainMerkleSpec.lean` so the G1 spec-lock covers it) holds. -/
theorem completeness_stmt : CompletenessStmt :=
  fun _ hlen leaves i hi => completeness hlen leaves i hi

/-! ## Soundness by collision extraction -/

theorem sibIdx_lt {L : List Digest} {i : Nat}
    (heven : L.length % 2 = 0) (hi : i < L.length) : sibIdx i < L.length := by
  unfold sibIdx
  by_cases h : i % 2 = 0 <;> simp only [h, if_true, if_false] <;> omega

theorem combine_length32 (hlen : ∀ t data, (H t data).length = 32)
    (cur s : Digest) (i : Nat) : (combine H cur s i).length = 32 := by
  unfold combine nodeDigest
  split <;> exact hlen _ _

/-- Result of a soundness extraction: either the membership proposition
holds, or an explicit collision of `H` was computed. (A dedicated sum type,
since the membership side is a `Prop`.) -/
inductive Extraction (H : UInt8 → List UInt8 → Digest) (p : Prop)
    (locality : CollisionWitness H → Prop) : Type where
  | member : p → Extraction H p locality
  | collision : {w : CollisionWitness H // locality w} → Extraction H p locality

/-- Level-by-level extraction: if folding `cur` through `π` reaches the root
of the level list `L` (length `2 ^ d`), then either `cur` is the digest at
position `idx` of `L`, or the two folds disagree at some node, yielding an
explicit collision of `H`. Constructive recursion on `d`; the only
hypothesis on `H` is the 32-byte output contract. -/
def extractD (hlen : ∀ t data, (H t data).length = 32) :
    (d : Nat) → (L : List Digest) → (idx : Nat) → (cur : Digest) →
    (π : List Digest) → L.length = 2 ^ d → idx < 2 ^ d → π.length = d →
    foldProof H cur idx π = rootFrom H d L →
    (∀ x ∈ L, x.length = 32) → cur.length = 32 →
    Extraction H (cur = nthOr (paddingDigest H) idx L) (OnPath H L idx cur π)
  | 0, L, idx, cur, π, _hL, hidx, hπ, hfold, _hL32, _hcur => by
      have hidx0 : idx = 0 := by omega
      have hπ0 : π = [] := by
        cases π with
        | nil => rfl
        | cons _ _ => simp at hπ
      subst hidx0
      subst hπ0
      exact Extraction.member hfold
  | d + 1, L, idx, cur, π, hL, hidx, hπ, hfold, hL32, hcur => by
      cases π with
      | nil => simp at hπ
      | cons s π' =>
        have hpow := pow2_succ d
        have hidxL : idx < L.length := by rw [hL]; exact hidx
        have heven : L.length % 2 = 0 := by rw [hL, hpow]; omega
        have hfold' : foldProof H (combine H cur s idx) (idx / 2) π' =
            rootFrom H d (nextLevel H L) := hfold
        have hL' : (nextLevel H L).length = 2 ^ d := by
          rw [nextLevel_length, hL, hpow]; omega
        have hidx' : idx / 2 < 2 ^ d := by
          have h2 : idx < 2 * 2 ^ d := by rw [← hpow]; exact hidx
          omega
        have hπ' : π'.length = d := by simpa using hπ
        rcases extractD hlen d (nextLevel H L) (idx / 2) (combine H cur s idx) π'
            hL' hidx' hπ' hfold' (nextLevel_length32 hlen L)
            (combine_length32 hlen cur s idx) with hcur1eq | hwit
        · rw [nthOr_nextLevel L idx heven hidxL] at hcur1eq
          have hA32 : (nthOr (paddingDigest H) idx L).length = 32 :=
            hL32 _ (nthOr_mem hidxL)
          have hB32 : (nthOr (paddingDigest H) (sibIdx idx) L).length = 32 :=
            hL32 _ (nthOr_mem (sibIdx_lt heven hidxL))
          by_cases hpar : idx % 2 = 0
          · have hnode : H nodeTag (cur ++ s) =
                H nodeTag (nthOr (paddingDigest H) idx L ++
                  nthOr (paddingDigest H) (sibIdx idx) L) := by
              unfold combine at hcur1eq
              rw [if_pos hpar, if_pos hpar] at hcur1eq
              exact hcur1eq
            by_cases hcurA : cur = nthOr (paddingDigest H) idx L
            · exact Extraction.member hcurA
            · exact Extraction.collision ⟨⟨nodeTag, cur ++ s, nodeTag,
                nthOr (paddingDigest H) idx L ++ nthOr (paddingDigest H) (sibIdx idx) L,
                hnode, by
                  intro hpair
                  have happ : cur ++ s = nthOr (paddingDigest H) idx L ++
                      nthOr (paddingDigest H) (sibIdx idx) L :=
                    congrArg Prod.snd hpair
                  exact hcurA (append_eq_of_length_eq happ (by rw [hcur, hA32])).1⟩,
                Or.inl (by simp [WitnessAt, nodeInput, hpar])⟩
          · have hnode : H nodeTag (s ++ cur) =
                H nodeTag (nthOr (paddingDigest H) (sibIdx idx) L ++
                  nthOr (paddingDigest H) idx L) := by
              unfold combine at hcur1eq
              rw [if_neg hpar, if_neg hpar] at hcur1eq
              exact hcur1eq
            by_cases hcurA : cur = nthOr (paddingDigest H) idx L
            · exact Extraction.member hcurA
            · exact Extraction.collision ⟨⟨nodeTag, s ++ cur, nodeTag,
                nthOr (paddingDigest H) (sibIdx idx) L ++ nthOr (paddingDigest H) idx L,
                hnode, by
                  intro hpair
                  have happ : s ++ cur = nthOr (paddingDigest H) (sibIdx idx) L ++
                      nthOr (paddingDigest H) idx L :=
                    congrArg Prod.snd hpair
                  have hlenTot : s.length + cur.length =
                      (nthOr (paddingDigest H) (sibIdx idx) L).length +
                        (nthOr (paddingDigest H) idx L).length := by
                    have hlenEq := congrArg List.length happ
                    simpa only [List.length_append] using hlenEq
                  have hs32 : s.length = (nthOr (paddingDigest H) (sibIdx idx) L).length := by
                    rw [hcur, hA32, hB32] at hlenTot
                    omega
                  exact hcurA (append_eq_of_length_eq happ hs32).2⟩,
                Or.inl (by simp [WitnessAt, nodeInput, hpar])⟩
        · exact Extraction.collision ⟨hwit.val, Or.inr hwit.property⟩

/-- **Soundness (extraction).** A computable function: given an accepting
verification of `(bytes, i, leaves.length, π)` against `root H leaves`,
return either a proof that `bytes = leaves[i]` (with `i < leaves.length`)
or an explicit collision of `H`. -/
def soundnessExtract (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i : Nat) (π : List Digest)
    (h : verify H bytes i leaves.length π (root H leaves) = true) :
    Extraction H (bytes = nthOr [] i leaves ∧ i < leaves.length)
      (OpeningHit H leaves bytes i π) := by
  obtain ⟨hi, hπlen, _hπ32, hfold⟩ : i < leaves.length ∧
      π.length = depth leaves.length ∧ (∀ s ∈ π, s.length = 32) ∧
      foldProof H (leafDigest H bytes) i π = root H leaves := of_decide_eq_true h
  have hfold' : foldProof H (leafDigest H bytes) i π =
      rootFrom H (depth leaves.length) (paddedLeaves H leaves) := hfold
  rcases extractD hlen (depth leaves.length) (paddedLeaves H leaves) i
      (leafDigest H bytes) π (paddedLeaves_length leaves)
      (by have hle := le_pow2_depth_all leaves.length; omega)
      hπlen hfold' (paddedLeaves_length32 hlen leaves) (hlen _ _) with hcur | hwit
  · rw [nthOr_paddedLeaves_of_lt hi] at hcur
    by_cases hb : bytes = nthOr [] i leaves
    · exact Extraction.member ⟨hb, hi⟩
    · exact Extraction.collision ⟨⟨leafTag, bytes, leafTag, nthOr [] i leaves, hcur, by
        intro hpair
        exact hb (congrArg Prod.snd hpair)⟩,
        Or.inl (by simp [hi, WitnessAt])⟩
  · exact Extraction.collision ⟨hwit.val, Or.inr hwit.property⟩

/-- **Soundness (extraction, review-shaped).** The extractor in the shape
demanded by review: a computable function taking the hash (implicit `H`),
the committed leaf list, the claimed leaf bytes, the index, the committed
leaf count `n`, and an arbitrary proof `π`, together with a proof that
`verify` accepts `(bytes, i, n, π)` against `root H leaves` and that
`bytes ≠ leaves[i]` — and returning the colliding pair directly as a
`CollisionWitness H`. Built on `soundnessExtract`: the membership branch
contradicts `hne`, so the returned witness is the one `extractD` computed
level by level from the accepting fold. -/
def extractCollisionOfNe (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i n : Nat) (π : List Digest)
    (hn : n = leaves.length)
    (h : verify H bytes i n π (root H leaves) = true)
    (hne : bytes ≠ nthOr [] i leaves) : CollisionWitness H := by
  subst hn
  exact match soundnessExtract hlen leaves bytes i π h with
    | Extraction.member hm => absurd hm.1 hne
    | Extraction.collision w => w.val

/-- The review-shaped collision extractor under its short name: same
function as `extractCollisionOfNe` — takes the explicit committed leaf
count `n` and `bytes ≠ leaves[i]`, and returns the colliding pair
directly. Computable: it reduces to the concrete witness computed by
`extractD` (see the `#eval` non-vacuity checks in the PR verification). -/
def extractCollision (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i n : Nat) (π : List Digest)
    (hn : n = leaves.length)
    (h : verify H bytes i n π (root H leaves) = true)
    (hne : bytes ≠ nthOr [] i leaves) : CollisionWitness H :=
  extractCollisionOfNe hlen leaves bytes i n π hn h hne

/-- **Binding (extraction).** Two accepted openings of *different* leaves
at the same index against the same root yield an explicit collision of
`H`. The two proofs `π₁` and `π₂` are quantified independently — no
assumption that the two folds take the same steps. Via two
`soundnessExtract` calls: if both return membership then
`b₁ = leaves[i] = b₂`, contradicting `hne`; otherwise the computed
collision is returned. -/
def bindingExtract (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (i : Nat)
    (b₁ : List UInt8) (π₁ : List Digest) (b₂ : List UInt8) (π₂ : List Digest)
    (h₁ : verify H b₁ i leaves.length π₁ (root H leaves) = true)
    (h₂ : verify H b₂ i leaves.length π₂ (root H leaves) = true)
    (hne : b₁ ≠ b₂) : BindingCollision H leaves i b₁ π₁ b₂ π₂ :=
  match soundnessExtract hlen leaves b₁ i π₁ h₁,
      soundnessExtract hlen leaves b₂ i π₂ h₂ with
  | Extraction.member hm₁, Extraction.member hm₂ =>
      absurd (hm₁.1.trans hm₂.1.symm) hne
  | Extraction.collision w, _ => ⟨w.val, Or.inl w.property⟩
  | _, Extraction.collision w => ⟨w.val, Or.inr w.property⟩

/-- Binding as a proposition: two accepted openings of different leaves at
the same index against the same root imply a collision of `H`. -/
theorem binding (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (i : Nat)
    (b₁ : List UInt8) (π₁ : List Digest) (b₂ : List UInt8) (π₂ : List Digest)
    (h₁ : verify H b₁ i leaves.length π₁ (root H leaves) = true)
    (h₂ : verify H b₂ i leaves.length π₂ (root H leaves) = true)
    (hne : b₁ ≠ b₂) : Nonempty (BindingCollision H leaves i b₁ π₁ b₂ π₂) :=
  ⟨bindingExtract hlen leaves i b₁ π₁ b₂ π₂ h₁ h₂ hne⟩

/-- The binding statement (`BindingStmt`, stated in
`DomainMerkleSpec.lean` so the G1 spec-lock covers it) holds, by
`bindingExtract`. -/
theorem binding_stmt : BindingStmt :=
  fun _ hlen leaves i b₁ π₁ b₂ π₂ h₁ h₂ hne =>
    binding hlen leaves i b₁ π₁ b₂ π₂ h₁ h₂ hne

/-- Soundness as a proposition: acceptance implies membership or a
collision of `H`. -/
theorem soundness (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i : Nat) (π : List Digest)
    (h : verify H bytes i leaves.length π (root H leaves) = true) :
    (bytes = nthOr [] i leaves ∧ i < leaves.length) ∨
      Nonempty (OpeningCollision H leaves bytes i π) :=
  match soundnessExtract hlen leaves bytes i π h with
  | Extraction.member x => Or.inl x
  | Extraction.collision w => Or.inr ⟨w⟩

/-- The soundness statement (`SoundnessStmt`, stated in
`DomainMerkleSpec.lean` so the G1 spec-lock covers it) holds, by
`soundnessExtract`. -/
theorem soundness_stmt : SoundnessStmt :=
  fun _ hlen leaves bytes i π h => soundness hlen leaves bytes i π h

/-! ## Padding -/

/-- **Padding (rejection).** No input verifies at an index `≥ leaf_count`:
the `leaf_index < leaf_count` check rejects it outright. -/
theorem verify_reject_of_ge (bytes : List UInt8) {i n : Nat} (h : n ≤ i)
    (π : List Digest) (r : Digest) : verify H bytes i n π r = false := by
  have hnot : ¬ (i < n ∧ π.length = depth n ∧ (∀ s ∈ π, s.length = 32) ∧
      foldProof H (leafDigest H bytes) i π = r) := fun hh => by omega
  unfold verify
  rw [decide_eq_false_iff_not]
  exact hnot

/-- **Padding (extraction, same-depth counts).** Even if `leaf_count` is
overstated to any claimed count `n'` of the *same depth* as the true
count `n = leaves.length` (e.g. `n = 5` with `n' = 6` or `7`, the case
the `merkle.rs` doc comment calls out), acceptance at a padding index
`i ≥ n` against the true root yields an explicit collision of `H` — in
the extraction's base case, a collision of the claimed leaf digest with
the padding sentinel `H 0x02 []`. Same depth is what matters: it forces
`π.length = depth n`, so the attacker's fold and the honest fold have the
same number of levels and `extractD` applies unchanged. (Counts of another
depth change the fold length; `crossDepthExtract` covers them.) -/
def paddingExtract (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i n' : Nat) (π : List Digest)
    (h : verify H bytes i n' π (root H leaves) = true)
    (hdepth : depth n' = depth leaves.length)
    (hi : leaves.length ≤ i) : OpeningCollision H leaves bytes i π := by
  obtain ⟨hi2, hπlen, _hπ32, hfold⟩ : i < n' ∧ π.length = depth n' ∧
      (∀ s ∈ π, s.length = 32) ∧
      foldProof H (leafDigest H bytes) i π = root H leaves := of_decide_eq_true h
  rw [hdepth] at hπlen
  have hi2' : i < 2 ^ depth leaves.length := by
    have hle := le_pow2_depth_all n'
    rw [hdepth] at hle
    omega
  have hfold' : foldProof H (leafDigest H bytes) i π =
      rootFrom H (depth leaves.length) (paddedLeaves H leaves) := hfold
  rcases extractD hlen (depth leaves.length) (paddedLeaves H leaves) i
      (leafDigest H bytes) π (paddedLeaves_length leaves) hi2'
      hπlen hfold' (paddedLeaves_length32 hlen leaves) (hlen _ _) with hcur | hwit
  · rw [nthOr_paddedLeaves_of_ge hi hi2'] at hcur
    exact ⟨⟨leafTag, bytes, paddingTag, [], hcur, by
      intro hpair
      have htag : leafTag = paddingTag := congrArg Prod.fst hpair
      exact absurd htag (by decide)⟩,
      Or.inl (by simp [Nat.not_lt.mpr hi, WitnessAt])⟩
  · exact ⟨hwit.val, Or.inr hwit.property⟩

/-- **Padding (extraction, full width).** Corollary of `paddingExtract`
for the maximal same-depth lie, `leaf_count` overstated to the full
padded width `2 ^ depth n`. -/
def paddingExtract_full (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i : Nat) (π : List Digest)
    (h : verify H bytes i (2 ^ depth leaves.length) π (root H leaves) = true)
    (hi : leaves.length ≤ i) : OpeningCollision H leaves bytes i π :=
  paddingExtract hlen leaves bytes i (2 ^ depth leaves.length) π h
    (depth_pow2 _) hi

/-- Padding as a proposition: acceptance at a padding index under any
same-depth overstated `leaf_count` implies a collision of `H`. -/
theorem padding_soundness (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i n' : Nat) (π : List Digest)
    (h : verify H bytes i n' π (root H leaves) = true)
    (hdepth : depth n' = depth leaves.length)
    (hi : leaves.length ≤ i) : Nonempty (OpeningCollision H leaves bytes i π) :=
  ⟨paddingExtract hlen leaves bytes i n' π h hdepth hi⟩

/-- Padding as a proposition, full-width case. -/
theorem padding_soundness_full (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i : Nat) (π : List Digest)
    (h : verify H bytes i (2 ^ depth leaves.length) π (root H leaves) = true)
    (hi : leaves.length ≤ i) : Nonempty (OpeningCollision H leaves bytes i π) :=
  ⟨paddingExtract_full hlen leaves bytes i π h hi⟩

/-- The padding statement (`PaddingStmt`, same-depth form, stated in
`DomainMerkleSpec.lean` so the G1 spec-lock covers it) holds, by
`paddingExtract`. -/
theorem padding_stmt : PaddingStmt :=
  fun _ hlen leaves bytes i n' π h hdepth hi =>
    padding_soundness hlen leaves bytes i n' π h hdepth hi

/-- A collision elsewhere cannot discharge a singleton opening. Both
calls must be leaf calls with the actual presented and committed bytes. -/
theorem singleton_locality (a b : List UInt8)
    (w : OpeningCollision H [a] b 0 []) : WitnessAt w.val leafTag b leafTag a := by
  have hw := w.property
  simpa [OpeningHit, OnPath, nthOr] using hw

/-! ## Cross-depth soundness -/

theorem levelUp_succ (k : Nat) : ∀ L : List Digest,
    levelUp H (k + 1) L = nextLevel H (levelUp H k L) := by
  induction k with
  | zero => intro L; rfl
  | succ k ih => intro L; exact ih (nextLevel H L)

theorem levelUp_length (d : Nat) : ∀ (k : Nat) (L : List Digest),
    L.length = 2 ^ (d + k) → (levelUp H k L).length = 2 ^ d
  | 0, _, h => h
  | k + 1, L, h => by
      refine levelUp_length d k (nextLevel H L) ?_
      have hp := pow2_succ (d + k)
      rw [nextLevel_length, h, ← Nat.add_assoc, hp]
      omega

theorem levelUp_length32 (hlen : ∀ t data, (H t data).length = 32) :
    ∀ (k : Nat) (L : List Digest), (∀ x ∈ L, x.length = 32) →
      ∀ x ∈ levelUp H k L, x.length = 32
  | 0, _, h => h
  | k + 1, L, _ => levelUp_length32 hlen k (nextLevel H L) (nextLevel_length32 hlen L)

theorem rootFrom_levelUp (d : Nat) : ∀ (k : Nat) (L : List Digest),
    rootFrom H (d + k) L = rootFrom H d (levelUp H k L)
  | 0, _ => rfl
  | k + 1, L => rootFrom_levelUp d k (nextLevel H L)

/-- Node `i` of the next level is the node call on entries `2i` and `2i + 1`. -/
theorem nthOr_nextLevel_children {L : List Digest} {i : Nat}
    (heven : L.length % 2 = 0) (hi : 2 * i < L.length) :
    nthOr (paddingDigest H) i (nextLevel H L) =
      H nodeTag (nthOr (paddingDigest H) (2 * i) L ++
        nthOr (paddingDigest H) (2 * i + 1) L) := by
  have h := nthOr_nextLevel (H := H) L (2 * i) heven hi
  have hdiv : 2 * i / 2 = i := by omega
  have hmod : 2 * i % 2 = 0 := by omega
  rw [hdiv] at h
  rw [h]
  simp [combine, sibIdx, nodeDigest, hmod]

theorem combine_eq_nodeInput (cur s : Digest) (i : Nat) :
    combine H cur s i = H nodeTag (nodeInput cur s i) := by
  unfold combine nodeInput nodeDigest
  split <;> rfl

/-- Folding `π` is folding its first `k` siblings, then the rest. -/
theorem foldProof_split : ∀ (k : Nat) (π : List Digest) (cur : Digest) (i : Nat),
    k ≤ π.length →
    foldProof H cur i π =
      foldProof H (foldProof H cur i (π.take k)) (i / 2 ^ k) (π.drop k)
  | 0, π, cur, i, _ => by simp [foldProof]
  | k + 1, [], _, _, h => by simp at h
  | k + 1, s :: rest, cur, i, h => by
      have ih := foldProof_split k rest (combine H cur s i) (i / 2) (by simpa using h)
      have hdiv : i / 2 ^ (k + 1) = i / 2 / 2 ^ k := by
        rw [pow2_succ, Nat.div_div_eq_div_mul]
      rw [hdiv]
      exact ih

/-- The running digest after sibling `k` is the node call on the running
digest before it. -/
theorem foldProof_take_succ : ∀ (k : Nat) (π : List Digest) (cur : Digest) (i : Nat),
    k < π.length →
    foldProof H cur i (π.take (k + 1)) =
      H nodeTag (nodeInput (foldProof H cur i (π.take k)) (nthOr [] k π) (i / 2 ^ k))
  | _, [], _, _, h => by simp at h
  | 0, s :: rest, cur, i, _ => by
      simp [foldProof, nthOr, combine_eq_nodeInput]
  | k + 1, s :: rest, cur, i, h => by
      have ih := foldProof_take_succ k rest (combine H cur s i) (i / 2) (by simpa using h)
      have hdiv : i / 2 ^ (k + 1) = i / 2 / 2 ^ k := by
        rw [pow2_succ, Nat.div_div_eq_div_mul]
      rw [hdiv]
      exact ih

/-- Claimed depth below the committed depth. The two folds are aligned at the
root, so the claimed leaf meets a committed internal node. -/
def shallowExtract (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i : Nat) (π : List Digest) (k : Nat)
    (hd : depth leaves.length = π.length + (k + 1)) (hi : i < 2 ^ π.length)
    (hfold : foldProof H (leafDigest H bytes) i π = root H leaves) :
    {w : CollisionWitness H // ShallowHit H leaves bytes i π k w} := by
  have hfold' : foldProof H (leafDigest H bytes) i π =
      rootFrom H π.length (levelUp H (k + 1) (paddedLeaves H leaves)) := by
    rw [hfold, ← rootFrom_levelUp, ← hd]
    rfl
  have hpad : (paddedLeaves H leaves).length = 2 ^ (π.length + (k + 1)) := by
    rw [paddedLeaves_length, hd]
  rcases extractD hlen π.length (levelUp H (k + 1) (paddedLeaves H leaves)) i
      (leafDigest H bytes) π (levelUp_length _ _ _ hpad) hi rfl hfold'
      (levelUp_length32 hlen _ _ (paddedLeaves_length32 hlen leaves)) (hlen _ _)
    with hcur | hwit
  · have hbelow : (levelUp H k (paddedLeaves H leaves)).length = 2 * 2 ^ π.length := by
      rw [← pow2_succ]
      apply levelUp_length
      rw [hpad]
      congr 1
      omega
    rw [levelUp_succ, nthOr_nextLevel_children (by omega) (by omega)] at hcur
    exact ⟨⟨leafTag, bytes, nodeTag, _, hcur, fun hpair =>
      absurd (show leafTag = nodeTag from congrArg Prod.fst hpair) (by decide)⟩,
      Or.inl ⟨rfl, rfl, rfl, rfl⟩⟩
  · exact ⟨hwit.val, Or.inr hwit.property⟩

/-- Claimed depth above the committed depth. A presented internal node meets a
committed leaf or the padding sentinel. -/
def deepExtract (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i : Nat) (π : List Digest) (k : Nat)
    (hd : π.length = depth leaves.length + (k + 1)) (hi : i < 2 ^ π.length)
    (hfold : foldProof H (leafDigest H bytes) i π = root H leaves) :
    {w : CollisionWitness H // DeepHit H leaves bytes i π k w} := by
  have hj : i / 2 ^ (k + 1) < 2 ^ depth leaves.length := by
    apply Nat.div_lt_of_lt_mul
    rw [← Nat.pow_add, Nat.add_comm, ← hd]
    exact hi
  have hrun : runningDigest H bytes i π (k + 1) =
      H nodeTag (nodeInput (runningDigest H bytes i π k) (nthOr [] k π) (i / 2 ^ k)) :=
    foldProof_take_succ k π _ i (by omega)
  have hfold' : foldProof H (runningDigest H bytes i π (k + 1)) (i / 2 ^ (k + 1))
      (π.drop (k + 1)) = rootFrom H (depth leaves.length) (paddedLeaves H leaves) :=
    (foldProof_split (k + 1) π _ i (by omega)).symm.trans hfold
  rcases extractD hlen (depth leaves.length) (paddedLeaves H leaves) (i / 2 ^ (k + 1))
      (runningDigest H bytes i π (k + 1)) (π.drop (k + 1)) (paddedLeaves_length leaves) hj
      (by rw [List.length_drop]; omega) hfold' (paddedLeaves_length32 hlen leaves)
      (by rw [hrun]; exact hlen _ _) with hcur | hwit
  · rw [hrun] at hcur
    by_cases hlt : i / 2 ^ (k + 1) < leaves.length
    · rw [nthOr_paddedLeaves_of_lt hlt] at hcur
      exact ⟨⟨nodeTag, _, leafTag, _, hcur, fun hpair =>
        absurd (show nodeTag = leafTag from congrArg Prod.fst hpair) (by decide)⟩,
        Or.inl (by rw [ite_eq_left hlt]; exact ⟨rfl, rfl, rfl, rfl⟩)⟩
    · rw [nthOr_paddedLeaves_of_ge (by omega) hj] at hcur
      exact ⟨⟨nodeTag, _, paddingTag, _, hcur, fun hpair =>
        absurd (show nodeTag = paddingTag from congrArg Prod.fst hpair) (by decide)⟩,
        Or.inl (by rw [ite_eq_right hlt]; exact ⟨rfl, rfl, rfl, rfl⟩)⟩
  · exact ⟨hwit.val, Or.inr hwit.property⟩

/-- **Cross-depth soundness (extraction).** A computable function from an
accepted opening at the wrong depth to a collision on that opening's path. -/
def crossDepthExtract (hlen : ∀ t data, (H t data).length = 32)
    (leaves : List (List UInt8)) (bytes : List UInt8) (i n' : Nat) (π : List Digest)
    (h : verify H bytes i n' π (root H leaves) = true)
    (hdepth : depth n' ≠ depth leaves.length) :
    CrossDepthCollision H leaves bytes i π := by
  obtain ⟨hi, hπlen, _hπ32, hfold⟩ : i < n' ∧ π.length = depth n' ∧
      (∀ s ∈ π, s.length = 32) ∧
      foldProof H (leafDigest H bytes) i π = root H leaves := of_decide_eq_true h
  have hi2 : i < 2 ^ π.length := by
    have hle := le_pow2_depth_all n'
    rw [← hπlen] at hle
    omega
  by_cases hlt : π.length < depth leaves.length
  · have w := shallowExtract hlen leaves bytes i π (depth leaves.length - π.length - 1)
      (by omega) hi2 hfold
    exact ⟨w.val, by unfold CrossDepthHit; rw [ite_eq_left hlt]; exact w.property⟩
  · have hgt : depth leaves.length < π.length := by omega
    have w := deepExtract hlen leaves bytes i π (π.length - depth leaves.length - 1)
      (by omega) hi2 hfold
    exact ⟨w.val, by
      unfold CrossDepthHit; rw [ite_eq_right hlt, ite_eq_left hgt]; exact w.property⟩

/-- The cross-depth statement (`CrossDepthSoundnessStmt`, stated in
`DomainMerkleSpec.lean` so the G1 spec-lock covers it) holds, by
`crossDepthExtract`. -/
theorem cross_depth_soundness_stmt : CrossDepthSoundnessStmt :=
  fun _ hlen leaves bytes i n' π h hdepth =>
    ⟨crossDepthExtract hlen leaves bytes i n' π h hdepth⟩

/-! ### Non-vacuity (`L-261216-qzii`)

The tags are fixed definitions, so another node tag `nt` is modelled on the
hash side: `retag nt H` sends every node call to `H nt` and leaves the other
tags alone. Running the unchanged definitions on `retag nt H` therefore makes
exactly the calls to `H` that they would make with `nodeTag := nt`.

A witness must then be a collision of `H` itself, so its two inputs must
still differ after retagging (`RetaggedStmt`). No assumption that `H` is
injective is used. None could be: 32-byte outputs always collide somewhere,
which is why the statement has to say where. -/

/-- The tag actually passed to `H` when nodes are tagged `nt`. -/
def retagged (nt t : UInt8) : UInt8 := if t = nodeTag then nt else t

def retag (nt : UInt8) (H : UInt8 → List UInt8 → Digest) : UInt8 → List UInt8 → Digest :=
  fun t data => H (retagged nt t) data

/-- `CrossDepthSoundnessStmt` for a tree whose node tag is `nt`. -/
def RetaggedStmt (nt : UInt8) (H : UInt8 → List UInt8 → Digest) : Prop :=
  ∀ (_hlen : ∀ t data, (H t data).length = 32) (leaves : List (List UInt8))
    (bytes : List UInt8) (i n' : Nat) (π : List Digest),
    verify (retag nt H) bytes i n' π (root (retag nt H) leaves) = true →
    depth n' ≠ depth leaves.length →
    ∃ w : CollisionWitness (retag nt H), CrossDepthHit (retag nt H) leaves bytes i π w ∧
      (retagged nt w.tag1, w.data1) ≠ (retagged nt w.tag2, w.data2)

theorem retagged_nodeTag (t : UInt8) : retagged nodeTag t = t := by
  unfold retagged
  split
  · next h => exact h.symm
  · rfl

/-- With the real node tag, the retagged statement is the locked one. -/
theorem retaggedStmt_nodeTag_iff : (∀ H, RetaggedStmt nodeTag H) ↔ CrossDepthSoundnessStmt := by
  have hH : ∀ H, retag nodeTag H = H := by
    intro H
    funext t data
    unfold retag
    rw [retagged_nodeTag]
  constructor
  · intro h H hlen leaves bytes i n' π hv hd
    have h := h H
    unfold RetaggedStmt at h
    rw [hH] at h
    obtain ⟨w, hw, _⟩ := h hlen leaves bytes i n' π hv hd
    exact ⟨⟨w, hw⟩⟩
  · intro h H
    unfold RetaggedStmt
    rw [hH]
    simp only [retagged_nodeTag]
    intro hlen leaves bytes i n' π hv hd
    obtain ⟨w, hw⟩ := h H hlen leaves bytes i n' π hv hd
    exact ⟨w, hw, w.ne⟩

theorem depth_two : depth 2 = 1 := depth_pow2 1

theorem depth_one : depth 1 = 0 := depth_le_one (by omega)

/-- The PR #46 forgery, for every `H`: if nodes are tagged like leaves, the
64-byte preimage of the root of a two-leaf tree opens as its only leaf
(claimed count 1, empty proof). It is not a committed leaf, and the opening
contains no collision of `H`. -/
theorem shallow_forgery_if_node_tag_is_leaf_tag
    (hlen : ∀ t data, (H t data).length = 32) :
    let leaves : List (List UInt8) := [[], [0]]
    let bytes := H leafTag [] ++ H leafTag [0]
    bytes ∉ leaves ∧
    verify (retag leafTag H) bytes 0 1 [] (root (retag leafTag H) leaves) = true ∧
    ¬ ∃ w : CollisionWitness (retag leafTag H),
        CrossDepthHit (retag leafTag H) leaves bytes 0 [] w ∧
          (retagged leafTag w.tag1, w.data1) ≠ (retagged leafTag w.tag2, w.data2) := by
  intro leaves bytes
  have hb : bytes.length = 64 := by simp [bytes, hlen]
  have hd : depth leaves.length = 1 := depth_two
  have hp : paddedLeaves (retag leafTag H) leaves = [H leafTag [], H leafTag [0]] := by
    unfold paddedLeaves
    rw [hd]
    rfl
  refine ⟨?_, ?_, ?_⟩
  · intro hm
    simp only [leaves, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with h | h <;> rw [h] at hb <;> simp at hb
  · unfold verify root
    rw [hd, hp, decide_eq_true_eq]
    exact ⟨by omega, depth_one.symm, by simp, rfl⟩
  · rintro ⟨w, hw, hne⟩
    unfold CrossDepthHit at hw
    rw [hd, ite_eq_left (by simp)] at hw
    simp only [ShallowHit, OnPath, or_false, hp] at hw
    obtain ⟨h1, h2, h3, h4⟩ := hw
    apply hne
    rw [h1, h2, h3, h4]
    rfl

/-- The mirrored forgery, for every `H`: a one-leaf tree whose leaf has the
form `H 0x00 x ++ s` opens to `x` under the claimed count 2. -/
theorem deep_forgery_if_node_tag_is_leaf_tag
    (hlen : ∀ t data, (H t data).length = 32) :
    let s := H leafTag [0]
    let leaves : List (List UInt8) := [H leafTag [] ++ s]
    ([] : List UInt8) ∉ leaves ∧
    verify (retag leafTag H) [] 0 2 [s] (root (retag leafTag H) leaves) = true ∧
    ¬ ∃ w : CollisionWitness (retag leafTag H),
        CrossDepthHit (retag leafTag H) leaves [] 0 [s] w ∧
          (retagged leafTag w.tag1, w.data1) ≠ (retagged leafTag w.tag2, w.data2) := by
  intro s leaves
  have hd : depth leaves.length = 0 := depth_one
  have hp : paddedLeaves (retag leafTag H) leaves = [H leafTag (H leafTag [] ++ s)] := by
    unfold paddedLeaves
    rw [hd]
    rfl
  refine ⟨?_, ?_, ?_⟩
  · intro hm
    simp only [leaves, List.mem_cons, List.not_mem_nil, or_false] at hm
    have h := congrArg List.length hm
    simp only [List.length_nil, List.length_append, hlen] at h
    omega
  · unfold verify root
    rw [hd, hp, decide_eq_true_eq]
    exact ⟨by omega, depth_two.symm, by simp [s, hlen], rfl⟩
  · rintro ⟨w, hw, hne⟩
    unfold CrossDepthHit at hw
    rw [hd, ite_eq_right (by simp), ite_eq_left (by simp)] at hw
    have hk : [s].length - 0 - 1 = 0 := rfl
    simp only [DeepHit, hk] at hw
    rcases hw with hw | hw
    · rw [ite_eq_left (by simp [leaves])] at hw
      obtain ⟨h1, h2, h3, h4⟩ := hw
      apply hne
      rw [h1, h2, h3, h4]
      rfl
    · simp [OnPath] at hw

/-- **Refutation.** With `nodeTag := leafTag` the locked statement is false,
for every `H` that meets the hash contract. -/
theorem cross_depth_fails_if_node_tag_is_leaf_tag
    (hlen : ∀ t data, (H t data).length = 32) : ¬ RetaggedStmt leafTag H := by
  intro h
  obtain ⟨_, hv, hno⟩ := shallow_forgery_if_node_tag_is_leaf_tag hlen
  refine hno (h hlen _ _ 0 1 [] hv ?_)
  show depth 1 ≠ depth 2
  rw [depth_one, depth_two]
  decide

/-- The hypotheses are satisfiable with the real tags, in both directions: a
constant hash meets the contract and accepts openings at a smaller and at a
larger depth. -/
theorem cross_depth_hypotheses_reachable :
    ∃ H : UInt8 → List UInt8 → Digest, (∀ t data, (H t data).length = 32) ∧
      (verify H [] 0 1 [] (root H [[], []]) = true ∧ depth 1 < depth 2) ∧
      (verify H [] 0 2 [List.replicate 32 0] (root H [[]]) = true ∧ depth 1 < depth 2) := by
  have hlt : depth 1 < depth 2 := by rw [depth_one, depth_two]; decide
  refine ⟨fun _ _ => List.replicate 32 0, by simp, ⟨?_, hlt⟩, ⟨?_, hlt⟩⟩
  · unfold verify root paddedLeaves
    simp only [List.length_cons, List.length_nil, Nat.zero_add]
    rw [depth_two, decide_eq_true_eq]
    exact ⟨by omega, depth_one.symm, by simp, rfl⟩
  · unfold verify root paddedLeaves
    simp only [List.length_cons, List.length_nil, Nat.zero_add]
    rw [depth_one, decide_eq_true_eq]
    exact ⟨by omega, depth_two.symm, by simp, rfl⟩

/-! ### A wrong verifier fails each locked statement

G2 (`Axioms.lean`) requires one `¬ XFor broken` per locked `XStmt`. Collisions
are the statements' other way out, so the refutations use a hash with none on
the inputs involved. -/

/-- A 32-byte hash that keeps the tag and the first data byte, so calls that
differ there do not collide. -/
def tagByteHash (t : UInt8) (data : List UInt8) : Digest :=
  t :: data.headD 0 :: List.replicate 30 0

theorem tagByteHash_length : ∀ t data, (tagByteHash t data).length = 32 := by
  intro t data
  simp [tagByteHash]

/-- Accepts every opening. -/
def acceptAll : Verifier := fun _ _ _ _ _ _ => true

/-- `verify` with an off-by-one index check. -/
def offByOneVerify : Verifier := fun H bytes i n π r =>
  decide (i + 1 < n) && verify H bytes i n π r

/-- `verify` without the check that the proof has the claimed depth. -/
def noDepthVerify : Verifier := fun H bytes i n π r =>
  decide (i < n ∧ (∀ s ∈ π, s.length = 32) ∧ foldProof H (leafDigest H bytes) i π = r)

/-- With no siblings, an opening collision is one with the leaf call at `i`. -/
theorem openingHit_nil {leaves : List (List UInt8)} {bytes : List UInt8} {i : Nat}
    {w : CollisionWitness H} (h : OpeningHit H leaves bytes i [] w) :
    H leafTag bytes = if i < leaves.length then H leafTag (nthOr [] i leaves)
      else H paddingTag [] := by
  rcases h with h | h
  · split
    · next hi =>
      rw [ite_eq_left hi] at h
      obtain ⟨h1, h2, h3, h4⟩ := h
      have he := w.eq
      rwa [h1, h2, h3, h4] at he
    · next hi =>
      rw [ite_eq_right hi] at h
      obtain ⟨h1, h2, h3, h4⟩ := h
      have he := w.eq
      rwa [h1, h2, h3, h4] at he
  · exact h.elim

/-- An off-by-one index check rejects the only leaf of a one-leaf tree. -/
theorem off_by_one_fails_completeness : ¬ CompletenessFor offByOneVerify := by
  intro h
  have := h tagByteHash tagByteHash_length [[0]] 0 (by decide)
  simp [offByOneVerify] at this

/-- Opens the one-leaf tree `[[0]]` to `[1]`. -/
theorem accept_all_fails_soundness : ¬ SoundnessFor acceptAll := by
  intro h
  rcases h tagByteHash tagByteHash_length [[0]] [1] 0 [] rfl with ⟨h, _⟩ | ⟨w, hw⟩
  · exact absurd h (by decide)
  · exact absurd (openingHit_nil hw) (by decide)

/-- Opens the one leaf to two different values. -/
theorem accept_all_fails_binding : ¬ BindingFor acceptAll := by
  intro h
  obtain ⟨w, hw⟩ := h tagByteHash tagByteHash_length [[0]] 0 [2] [] [1] [] rfl rfl (by decide)
  rcases hw with hw | hw
  · exact absurd (openingHit_nil hw) (by decide)
  · exact absurd (openingHit_nil hw) (by decide)

/-- Opens the padding position after the only leaf. -/
theorem accept_all_fails_padding : ¬ PaddingFor acceptAll := by
  intro h
  obtain ⟨w, hw⟩ := h tagByteHash tagByteHash_length [[0]] [1] 1 1 [] rfl rfl (by decide)
  exact absurd (openingHit_nil hw) (by decide)

/-- Without the depth check, the honest one-leaf opening is accepted under a
claimed count of 2, with no collision anywhere. -/
theorem no_depth_check_fails_cross_depth : ¬ CrossDepthSoundnessFor noDepthVerify := by
  intro h
  have hr : root tagByteHash [[0]] = leafDigest tagByteHash [0] := by
    unfold root paddedLeaves
    rw [show depth [[(0 : UInt8)]].length = 0 from depth_one]
    rfl
  obtain ⟨w, hw⟩ := h tagByteHash tagByteHash_length [[0]] [0] 0 2 []
    (by rw [hr]; decide) (by show depth 2 ≠ depth 1; rw [depth_one, depth_two]; decide)
  unfold CrossDepthHit at hw
  rw [show depth [[(0 : UInt8)]].length = 0 from depth_one] at hw
  simp at hw

end DomainMerkle

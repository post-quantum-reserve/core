/-
ChainProofs.lean

Proofs of the statements locked in `ChainSpec.lean`, plus non-vacuity
witnesses and refutations of strengthened candidates (`L-261216-qzii`).
-/

import ConsensusRules.ChainSpec
import ConsensusRules.AsertProofs

namespace ConsensusRules

/-! ## Digests -/

theorem beNat_foldl (bs : List UInt8) (acc : Nat) :
    bs.foldl (fun acc b => acc * 256 + b.toNat) acc = acc * 256 ^ bs.length + beNat bs := by
  induction bs generalizing acc with
  | nil => simp [beNat]
  | cons b bs ih =>
    have h0 := ih (0 * 256 + b.toNat)
    simp only [beNat, List.foldl_cons, List.length_cons] at h0 ⊢
    rw [ih, h0, Nat.pow_succ, Nat.add_mul, Nat.zero_mul, Nat.zero_add, Nat.mul_assoc,
      Nat.mul_comm 256, Nat.add_assoc]
    rfl

theorem digest_big_endian : DigestBigEndianStmt := by
  intro b bs
  have h := beNat_foldl bs (0 * 256 + b.toNat)
  rw [Nat.zero_mul, Nat.zero_add] at h
  simpa [beNat] using h

theorem beNat_lt (bs : List UInt8) : beNat bs < 256 ^ bs.length := by
  induction bs with
  | nil => decide
  | cons b bs ih =>
    rw [digest_big_endian, List.length_cons, Nat.pow_succ, Nat.mul_comm (256 ^ bs.length)]
    have hb : b.toNat + 1 ≤ 256 := b.toNat_lt
    calc b.toNat * 256 ^ bs.length + beNat bs
        < b.toNat * 256 ^ bs.length + 256 ^ bs.length := Nat.add_lt_add_left ih _
      _ = (b.toNat + 1) * 256 ^ bs.length := by rw [Nat.add_mul, Nat.one_mul]
      _ ≤ 256 * 256 ^ bs.length := Nat.mul_le_mul_right _ hb

theorem beNat_injective : ∀ {a b : List UInt8}, a.length = b.length → beNat a = beNat b → a = b
  | [], [], _, _ => rfl
  | x :: a, y :: b, hl, h => by
    have hl' : a.length = b.length := by simpa using hl
    rw [digest_big_endian, digest_big_endian, hl'] at h
    have ha := beNat_lt a
    have hb := beNat_lt b
    rw [hl'] at ha
    have hp : 0 < 256 ^ b.length := Nat.lt_of_le_of_lt (Nat.zero_le _) hb
    have hx : x.toNat = y.toNat := by
      have h1 := congrArg (· / 256 ^ b.length) h
      simp only [Nat.mul_comm _ (256 ^ b.length)] at h1
      rwa [Nat.mul_add_div hp, Nat.mul_add_div hp, Nat.div_eq_of_lt ha, Nat.div_eq_of_lt hb,
        Nat.add_zero, Nat.add_zero] at h1
    rw [hx] at h
    rw [UInt8.toNat_inj.mp hx, beNat_injective hl' (Nat.add_left_cancel h)]

theorem beNat_surjective : ∀ (k v : Nat), v < 256 ^ k →
    ∃ d : List UInt8, d.length = k ∧ beNat d = v
  | 0, v, h => ⟨[], rfl, by simp at h; simp [beNat, h]⟩
  | k + 1, v, h => by
    have hp : 0 < 256 ^ k := Nat.pow_pos (by decide)
    obtain ⟨d, hd, hv⟩ := beNat_surjective k (v % 256 ^ k) (Nat.mod_lt _ hp)
    have hq : v / 256 ^ k < 256 := by
      apply (Nat.div_lt_iff_lt_mul hp).mpr
      rwa [Nat.pow_succ, Nat.mul_comm] at h
    refine ⟨UInt8.ofNat (v / 256 ^ k) :: d, by simp [hd], ?_⟩
    rw [digest_big_endian, hd, hv, UInt8.toNat_ofNat_of_lt' hq, Nat.mul_comm]
    exact Nat.div_add_mod v _

theorem pow256_32 : 256 ^ POW_DIGEST_BYTES = 2 ^ 256 := by decide +kernel

theorem digest_bijection : DigestBijectionStmt := by
  refine ⟨fun d hd => ?_, fun v hv => ?_⟩
  · have := beNat_lt d
    rwa [hd, pow256_32] at this
  · rw [← pow256_32] at hv
    obtain ⟨d, hd, hdv⟩ := beNat_surjective _ v hv
    exact ⟨d, hd, hdv, fun d' hd' hdv' => beNat_injective (hd'.trans hd.symm) (hdv'.trans hdv.symm)⟩

/-! ## Proof of work -/

theorem powValid_iff {digest : List UInt8} {n : Nat} : powValid digest n = true ↔
    digest.length = POW_DIGEST_BYTES ∧ beNat digest ≤ expand n := by
  simp [powValid]

theorem chain_pow_iff : ChainPowIffStmt := by
  intro Header nBits powHash hs
  cases hs with
  | nil => simp [chainPowValid]
  | cons g rest =>
    simp only [chainPowValid, List.all_eq_true, powValid_iff]
    constructor
    · intro h
      refine ⟨by simp, fun i hi h1 => ?_⟩
      obtain ⟨j, rfl⟩ : ∃ j, i = j + 1 := ⟨i - 1, by omega⟩
      exact h _ (List.getElem_mem (by simpa using hi))
    · rintro ⟨_, h⟩ hdr hm
      obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hm
      exact h (j + 1) (by simpa using hj) (by omega)

theorem pow_target_monotone : PowTargetMonotoneStmt := by
  intro digest n₁ n₂ hle h
  rw [powValid_iff] at h ⊢
  exact ⟨h.1, Nat.le_trans h.2 hle⟩

/-! ## Block work -/

theorem block_work_floor : BlockWorkFloorStmt := fun t =>
  ⟨Nat.div_mul_le_self _ _, (Nat.div_lt_iff_lt_mul (Nat.succ_pos t)).mp (Nat.lt_succ_self _)⟩

theorem block_work_complement : BlockWorkComplementStmt := by
  intro t ht
  unfold blockWork
  have : 2 ^ 256 = (2 ^ 256 - 1 - t) + (t + 1) := by omega
  rw [this, Nat.add_div_right _ (Nat.succ_pos t)]
  congr 2
  omega

theorem block_work_antitone : BlockWorkAntitoneStmt := fun _ _ h =>
  Nat.div_le_div_left (Nat.succ_le_succ h) (Nat.succ_pos _)

theorem blockWork_min : blockWork MIN_TARGET = 2 ^ 255 := by decide +kernel
theorem blockWork_max : blockWork MAX_TARGET = 15 := by decide +kernel

theorem block_work_range : BlockWorkRangeStmt := by
  intro t h1 h2
  rw [← blockWork_min, ← blockWork_max]
  exact ⟨block_work_antitone _ _ h2, block_work_antitone _ _ h1⟩

theorem canonical_work {n : Nat} (h : canonicalNBits n = true) :
    15 ≤ blockWork (expand n) ∧ blockWork (expand n) ≤ 2 ^ 255 :=
  have r := expand_canonical_range n h
  block_work_range _ r.1 r.2

/-! ## Chain work -/

theorem getD_append_lt {a b : List Nat} {i : Nat} (h : i < a.length) :
    (a ++ b).getD i 0 = a.getD i 0 := by
  simp [List.getD, List.getElem?_append_left h]

theorem chain_work_prefix : ChainWorkPrefixStmt := by
  intro base ext h
  induction h with
  | zero => intro _; rfl
  | succ h ih =>
    intro hh
    simp only [chainWork]
    rw [ih (by omega), getD_append_lt hh]

theorem segmentWork_append (a b : List Nat) :
    segmentWork (a ++ b) = segmentWork a + segmentWork b := by
  simp [segmentWork]

theorem tipWork_snoc {ns : List Nat} (hne : ns ≠ []) (n : Nat) :
    tipWork (ns ++ [n]) = tipWork ns + blockWork (expand n) := by
  have hl : 0 < ns.length := List.length_pos_iff.mpr hne
  unfold tipWork
  have : (ns ++ [n]).length - 1 = (ns.length - 1) + 1 := by simp; omega
  rw [this]
  simp only [chainWork]
  rw [chain_work_prefix _ _ _ (by omega)]
  have h2 : ns.length - 1 + 1 = ns.length := by omega
  rw [h2]
  simp [List.getD]

theorem tip_work_extend : TipWorkExtendStmt := by
  intro base ext
  induction ext generalizing base with
  | nil => intro _; simp [segmentWork]
  | cons n ext ih =>
    intro hne
    have : base ++ n :: ext = (base ++ [n]) ++ ext := by simp
    rw [this, ih _ (by simp), tipWork_snoc hne]
    simp [segmentWork, Nat.add_assoc]

theorem tip_work_sum : TipWorkSumStmt := by
  intro g ns
  have := tip_work_extend [g] ns (by simp)
  simpa [tipWork, chainWork] using this

theorem tip_work_increases : TipWorkIncreasesStmt := by
  intro ns n hne hc
  rw [tipWork_snoc hne]
  have := (canonical_work hc).1
  omega

theorem segmentWork_le : ∀ ns : List Nat, (∀ n ∈ ns, canonicalNBits n = true) →
    segmentWork ns ≤ ns.length * 2 ^ 255
  | [], _ => by simp [segmentWork]
  | n :: ns, h => by
    have h1 := (canonical_work (h n (by simp))).2
    have h2 := segmentWork_le ns fun m hm => h m (by simp [hm])
    have : segmentWork (n :: ns) = blockWork (expand n) + segmentWork ns := by simp [segmentWork]
    rw [this, List.length_cons, Nat.add_mul, Nat.one_mul, Nat.add_comm]
    exact Nat.add_le_add h2 h1

set_option exponentiation.threshold 320 in
theorem work_fits : WorkFitsStmt := by
  intro ns hc hl
  cases ns with
  | nil => decide +kernel
  | cons g ns =>
    rw [tip_work_sum]
    have h := segmentWork_le ns fun m hm => hc m (by simp [hm])
    rw [List.length_cons] at hl
    calc segmentWork ns ≤ ns.length * 2 ^ 255 := h
      _ < 2 ^ 64 * 2 ^ 255 := Nat.mul_lt_mul_of_pos_right (by omega) (Nat.two_pow_pos _)
      _ = 2 ^ 319 := by rw [← Nat.pow_add]

/-! ## Fork choice -/

theorem fork_choice_iff : ForkChoiceIffStmt := by
  intro Header _ nBits candidates c
  simp [forkChoiceAllows, outworks]

theorem fork_choice_step : ForkChoiceStepStmt := by
  intro Header _ nBits known c d hc
  obtain ⟨hm, hmax⟩ := (fork_choice_iff Header nBits known c).mp hc
  constructor
  · intro ho
    have hlt : tipWork (c.map nBits) < tipWork (d.map nBits) := by simpa [outworks] using ho
    constructor
    · refine (fork_choice_iff _ _ _ _).mpr ⟨by simp, fun e he => ?_⟩
      rcases List.mem_cons.mp he with rfl | he
      · exact Nat.le_refl _
      · exact Nat.le_trans (hmax e he) (Nat.le_of_lt hlt)
    · refine Bool.eq_false_iff.mpr fun h => ?_
      exact absurd (((fork_choice_iff _ _ _ _).mp h).2 d (by simp)) (Nat.not_le.mpr hlt)
  · intro ho
    have hle : tipWork (d.map nBits) ≤ tipWork (c.map nBits) := by simpa [outworks] using ho
    refine (fork_choice_iff _ _ _ _).mpr ⟨by simp [hm], fun e he => ?_⟩
    rcases List.mem_cons.mp he with rfl | he
    · exact hle
    · exact hmax e he

theorem fork_choice_exists : ForkChoiceExistsStmt := by
  intro Header _ nBits candidates
  induction candidates with
  | nil => intro h; exact absurd rfl h
  | cons d known ih =>
    intro _
    by_cases hk : known = []
    · subst hk
      exact ⟨d, (fork_choice_iff _ _ _ _).mpr ⟨by simp, by simp⟩⟩
    · obtain ⟨c, hc⟩ := ih hk
      have hs := fork_choice_step Header nBits known c d hc
      cases ho : outworks (d.map nBits) (c.map nBits) with
      | true => exact ⟨d, (hs.1 ho).1⟩
      | false => exact ⟨c, hs.2 ho⟩

theorem fork_choice_agreement : ForkChoiceAgreementStmt := by
  intro Header _ nBits k₁ k₂ c₁ c₂ hk h₁ h₂
  obtain ⟨m₁, b₁⟩ := (fork_choice_iff _ _ _ _).mp h₁
  obtain ⟨m₂, b₂⟩ := (fork_choice_iff _ _ _ _).mp h₂
  exact Nat.le_antisymm (b₂ _ ((hk _).mp m₁)) (b₁ _ ((hk _).mpr m₂))

theorem fork_from_ancestor : ForkFromAncestorStmt := by
  intro base a b hne
  simp [outworks, tip_work_extend _ _ hne]

/-! ## Refuted wrong rules (`L-261216-qzii`)

Each locked predicate is false for a plausible wrong definition. -/

/-- Little-endian reading of a digest. -/
def leNat (bs : List UInt8) : Nat := beNat bs.reverse

theorem digest_big_endian_refutes : ¬ DigestBigEndianFor leNat := by
  intro h
  exact absurd (h 1 [0]) (by decide)

/-- Reads only the first 31 bytes. -/
def beNatShort (bs : List UInt8) : Nat := beNat (bs.take 31)

theorem digest_bijection_refutes : ¬ DigestBijectionFor beNatShort := by
  intro h
  obtain ⟨d, _, _, hu⟩ := h.2 0 (Nat.two_pow_pos _)
  have h0 := hu (List.replicate 32 0) (by decide) (by decide)
  have h1 := hu (List.replicate 31 0 ++ [1]) (by decide) (by decide)
  exact absurd (h0.trans h1.symm) (by decide)

/-- Also demands proof of work from genesis. -/
def chainPowGenesisToo (Header : Type) (nBits : Header → Nat) (powHash : Header → List UInt8)
    (hs : List Header) : Bool :=
  !hs.isEmpty && hs.all fun hdr => powValid (powHash hdr) (nBits hdr)

theorem chain_pow_iff_refutes : ¬ ChainPowIffFor chainPowGenesisToo := by
  intro h
  have := (h (Nat × List UInt8) Prod.fst Prod.snd [(MIN_NBITS, [])]).mpr
    ⟨by simp, fun i hi h1 => by simp at hi; omega⟩
  exact absurd this (by decide +kernel)

/-- The comparison the wrong way round. -/
def powValidFlipped (digest : List UInt8) (nBits : Nat) : Bool :=
  decide (digest.length = POW_DIGEST_BYTES) && decide (expand nBits ≤ beNat digest)

theorem pow_target_monotone_refutes : ¬ PowTargetMonotoneFor powValidFlipped := by
  intro h
  exact absurd (h (List.replicate 31 0 ++ [1]) MIN_NBITS MAX_NBITS (by decide +kernel)
    (by decide +kernel)) (by decide +kernel)

/-- Divides by `T` instead of `T + 1`. -/
def blockWorkOffByOne (t : Nat) : Nat := 2 ^ 256 / t

theorem block_work_floor_refutes : ¬ BlockWorkFloorFor blockWorkOffByOne := by
  intro h
  exact absurd (h 1).1 (by decide +kernel)

theorem block_work_range_refutes : ¬ BlockWorkRangeFor blockWorkOffByOne := by
  intro h
  exact absurd (h 1 (by decide) (by decide)).2 (by decide +kernel)

/-- Divides `2²⁵⁶ − 1`, the largest 256-bit value, instead of `2²⁵⁶`. -/
def blockWorkMaxNumerator (t : Nat) : Nat := (2 ^ 256 - 1) / (t + 1)

theorem block_work_complement_refutes : ¬ BlockWorkComplementFor blockWorkMaxNumerator := by
  intro h
  exact absurd (h 1 (by decide)) (by decide +kernel)

/-- Uses the target itself as the work. -/
def blockWorkTarget (t : Nat) : Nat := t

theorem block_work_antitone_refutes : ¬ BlockWorkAntitoneFor blockWorkTarget := by
  intro h
  exact absurd (h 0 1 (by decide)) (by decide)

/-- Counts the genesis header (`segmentWork` over the whole chain). -/
theorem tip_work_sum_refutes : ¬ TipWorkSumFor segmentWork := by
  intro h
  exact absurd (h MAX_NBITS []) (by decide +kernel)

/-- Counts heights down from the tip. -/
def chainWorkFromTip (ns : List Nat) (h : Nat) : Nat := chainWork ns.reverse h

theorem chain_work_prefix_refutes : ¬ ChainWorkPrefixFor chainWorkFromTip := by
  intro h
  exact absurd (h [MAX_NBITS, MAX_NBITS] [MIN_NBITS, MIN_NBITS] 1 (by decide)) (by decide +kernel)

/-- Scores a chain by its last block only. -/
def lastBlockWork (ns : List Nat) : Nat := blockWork (expand (ns.getLastD 0))

theorem tip_work_extend_refutes : ¬ TipWorkExtendFor lastBlockWork := by
  intro h
  exact absurd (h [MAX_NBITS] [MAX_NBITS] (by decide)) (by decide +kernel)

theorem tip_work_increases_refutes : ¬ TipWorkIncreasesFor lastBlockWork := by
  intro h
  exact absurd (h [MAX_NBITS] MAX_NBITS (by decide) (by decide +kernel)) (by decide +kernel)

theorem segmentWork_replicate (k n : Nat) :
    segmentWork (List.replicate k n) = k * blockWork (expand n) := by
  simp [segmentWork]

theorem canonical_replicate {n : Nat} (hc : canonicalNBits n = true) (k : Nat) :
    ∀ m ∈ List.replicate k n, canonicalNBits m = true := fun _ hm => by
  rw [List.eq_of_mem_replicate hm]; exact hc

set_option exponentiation.threshold 320 in
/-- Counting genesis reaches `2³¹⁹` at `2⁶⁴` headers. -/
theorem work_fits_refutes : ¬ WorkFitsFor segmentWork := by
  intro h
  have := h (List.replicate (2 ^ 64) MIN_NBITS) (canonical_replicate (by decide +kernel) _)
    (by rw [List.length_replicate]; exact Nat.le_refl _)
  rw [segmentWork_replicate] at this
  exact absurd this (by decide +kernel)

/-- Allows only a candidate that beats every other listed one, so a tie leaves
no choice. -/
def allowsStrictOnly (Header : Type) [DecidableEq Header] (nBits : Header → Nat)
    (candidates : List (List Header)) (c : List Header) : Bool :=
  candidates.contains c && candidates.all fun d => d == c || outworks (c.map nBits) (d.map nBits)

theorem fork_choice_exists_refutes : ¬ ForkChoiceExistsFor allowsStrictOnly := by
  intro h
  obtain ⟨c, hc⟩ := h Nat id [[MAX_NBITS, MIN_NBITS, MAX_NBITS], [MAX_NBITS, MAX_NBITS, MIN_NBITS]]
    (by decide)
  have hm : c = [MAX_NBITS, MIN_NBITS, MAX_NBITS] ∨ c = [MAX_NBITS, MAX_NBITS, MIN_NBITS] := by
    simp only [allowsStrictOnly, Bool.and_eq_true, List.contains_iff_mem] at hc
    simpa using hc.1
  rcases hm with rfl | rfl
  · exact absurd hc (by decide +kernel)
  · exact absurd hc (by decide +kernel)

/-- Longest chain instead of most work. -/
def allowsLongest (Header : Type) [DecidableEq Header] (_ : Header → Nat)
    (candidates : List (List Header)) (c : List Header) : Bool :=
  candidates.contains c && candidates.all fun d => decide (d.length ≤ c.length)

theorem fork_choice_iff_refutes : ¬ ForkChoiceIffFor allowsLongest := by
  intro h
  exact absurd ((h Nat id [[MAX_NBITS, MAX_NBITS], [MAX_NBITS, MIN_NBITS]] [MAX_NBITS, MAX_NBITS]).mp
    (by decide +kernel)).2 (by decide +kernel)

/-- Identifies a chain by its `n_bits` list. -/
def allowsByNBits (Header : Type) [DecidableEq Header] (nBits : Header → Nat)
    (candidates : List (List Header)) (c : List Header) : Bool :=
  forkChoiceAllows Nat id (candidates.map (·.map nBits)) (c.map nBits)

/-- That rule allows a sibling the node has never seen. Headers here are
`(n_bits, id)`. -/
theorem fork_choice_by_nbits_refutes : ¬ ForkChoiceIffFor allowsByNBits := by
  intro h
  exact absurd ((h (Nat × Nat) Prod.fst [[(MAX_NBITS, 0), (MAX_NBITS, 1)]]
    [(MAX_NBITS, 0), (MAX_NBITS, 2)]).mp (by decide +kernel)).1 (by decide)

theorem fork_choice_agreement_refutes : ¬ ForkChoiceAgreementFor allowsLongest := by
  intro h
  exact absurd (h Nat id [[MAX_NBITS, MAX_NBITS], [MAX_NBITS, MIN_NBITS]] _ [MAX_NBITS, MAX_NBITS]
    [MAX_NBITS, MIN_NBITS] (fun _ => Iff.rfl) (by decide +kernel) (by decide +kernel))
    (by decide +kernel)

theorem fork_choice_step_refutes : ¬ ForkChoiceStepFor allowsLongest := by
  intro h
  exact absurd ((h Nat id [[MAX_NBITS, MAX_NBITS, MAX_NBITS]] [MAX_NBITS, MAX_NBITS, MAX_NBITS]
    [MAX_NBITS, MIN_NBITS] (by decide +kernel)).1 (by decide +kernel)).1 (by decide +kernel)

/-- The longer chain wins. -/
def beatsByLength (a b : List Nat) : Bool := decide (b.length < a.length)

theorem fork_from_ancestor_refutes : ¬ ForkFromAncestorFor beatsByLength := by
  intro h
  exact absurd ((h [MAX_NBITS] [MAX_NBITS, MAX_NBITS] [MIN_NBITS] (by decide)).mp
    (by decide +kernel)) (by decide +kernel)

/-! ## Hypotheses and boundaries

For each conditional statement a variant with a hypothesis dropped is false.
The others pin boundary values. -/

/-- 32-byte big-endian digest of a value, for the witnesses below. -/
def digestOf (v : Nat) : List UInt8 :=
  (List.range POW_DIGEST_BYTES).map fun i =>
    UInt8.ofNat (v / 256 ^ (POW_DIGEST_BYTES - 1 - i) % 256)

/-- A little-endian reading gives a different value. -/
theorem little_endian_differs :
    beNat (List.replicate 31 0 ++ [1]) = 1 ∧ beNat (1 :: List.replicate 31 0) = 2 ^ 248 := by
  decide +kernel

/-- Injectivity needs the fixed length: a leading zero byte changes nothing. -/
theorem digest_injective_needs_length :
    ¬ ∀ d d' : List UInt8, beNat d = beNat d' → d = d' := by
  intro h
  exact absurd (h [0] [] (by decide)) (by decide)

/-- The comparison is `≤`: the target itself passes and the next value fails. -/
theorem pow_boundary :
    powValid (digestOf MAX_TARGET) MAX_NBITS = true ∧
      powValid (digestOf (MAX_TARGET + 1)) MAX_NBITS = false ∧
      powValid (digestOf 1) MIN_NBITS = true ∧ powValid (digestOf 2) MIN_NBITS = false := by
  decide +kernel

/-- A short digest never passes, whatever its value. -/
theorem pow_needs_digest_length : powValid (List.replicate 31 0) MAX_NBITS = false := by
  decide +kernel

/-- `PowTargetMonotoneStmt` needs the order of the targets. -/
theorem pow_monotone_needs_order :
    ¬ ∀ digest n₁ n₂, powValid digest n₁ = true → powValid digest n₂ = true := by
  intro h
  exact absurd (h (digestOf MAX_TARGET) MAX_NBITS MIN_NBITS (by decide +kernel))
    (by decide +kernel)

/-- Genesis is exempt from proof of work and height 1 is not: the same header
passes at height 0 and fails at height 1. Headers here are `(n_bits, digest)`. -/
theorem genesis_pow_exempt :
    let bad := (MIN_NBITS, digestOf 2)
    let good := (MIN_NBITS, digestOf 1)
    chainPowValid _ Prod.fst Prod.snd [bad, good] = true ∧
      chainPowValid _ Prod.fst Prod.snd [good, bad] = false := by
  decide +kernel

/-- Rounding is reached, so `W` is a floor and not an exact quotient. -/
theorem block_work_not_exact : ¬ ∀ t, blockWork t * (t + 1) = 2 ^ 256 := by
  intro h
  exact absurd (h 2) (by decide +kernel)

/-- `BlockWorkComplementStmt` needs `t < 2²⁵⁶`. -/
theorem complement_needs_bound :
    ¬ ∀ t, blockWork t = (2 ^ 256 - 1 - t) / (t + 1) + 1 := by
  intro h
  exact absurd (h (2 ^ 256)) (by decide +kernel)

/-- `BlockWorkRangeStmt` is tight at both ends. -/
theorem block_work_range_tight :
    blockWork MIN_TARGET = 2 ^ 255 ∧ blockWork MAX_TARGET = 15 :=
  ⟨blockWork_min, blockWork_max⟩

/-- `BlockWorkRangeStmt` needs `1 ≤ t`: `W(0) = 2²⁵⁶` does not fit 256 bits. -/
theorem block_work_needs_range_low :
    ¬ ∀ t, t ≤ MAX_TARGET → 15 ≤ blockWork t ∧ blockWork t ≤ 2 ^ 255 := by
  intro h
  exact absurd (h 0 (by decide)).2 (by decide +kernel)

/-- `BlockWorkRangeStmt` needs a cap: a target of `2²⁵⁶` is worth nothing. -/
theorem block_work_needs_range_high :
    ¬ ∀ t, MIN_TARGET ≤ t → 15 ≤ blockWork t ∧ blockWork t ≤ 2 ^ 255 := by
  intro h
  exact absurd (h (2 ^ 256) (by decide)).1 (by decide +kernel)

/-- `BlockWorkAntitoneStmt` needs the order. -/
theorem block_work_antitone_needs_order : ¬ ∀ t₁ t₂, blockWork t₂ ≤ blockWork t₁ := by
  intro h
  exact absurd (h MAX_TARGET MIN_TARGET) (by decide +kernel)

/-- Counting genesis would change the result. -/
theorem genesis_adds_no_work :
    tipWork [MIN_NBITS] = 0 ∧ segmentWork [MIN_NBITS] = 2 ^ 255 := by decide +kernel

/-- `ChainWorkPrefixStmt` needs `h < base.length`. -/
theorem prefix_needs_height :
    ¬ ∀ base ext h, chainWork (base ++ ext) h = chainWork base h := by
  intro h
  exact absurd (h [MAX_NBITS] [MAX_NBITS] 1) (by decide +kernel)

/-- `TipWorkExtendStmt` needs a genesis header in `base`. -/
theorem extend_needs_genesis :
    ¬ ∀ base ext, tipWork (base ++ ext) = tipWork base + segmentWork ext := by
  intro h
  exact absurd (h [] [MAX_NBITS]) (by decide +kernel)

/-- `TipWorkIncreasesStmt` needs canonical `n_bits`: with exponent byte 34 the
expansion is above `2²⁵⁶` and the block is worth nothing. -/
theorem increases_needs_canonical :
    ¬ ∀ ns n, ns ≠ [] → n < 2 ^ 32 → tipWork ns < tipWork (ns ++ [n]) := by
  intro h
  exact absurd (h [MAX_NBITS] 0x227fffff (by decide) (by decide)) (by decide +kernel)

/-- `TipWorkIncreasesStmt` needs a genesis header. -/
theorem increases_needs_genesis :
    ¬ ∀ ns n, canonicalNBits n = true → tipWork ns < tipWork (ns ++ [n]) := by
  intro h
  exact absurd (h [] MAX_NBITS (by decide +kernel)) (by decide +kernel)

/-- A 256-bit accumulator is too small: two blocks at target 1 reach `2²⁵⁶`. -/
theorem work_exceeds_256_bits :
    canonicalNBits MIN_NBITS = true ∧ tipWork [MAX_NBITS, MIN_NBITS, MIN_NBITS] = 2 ^ 256 := by
  decide +kernel

set_option exponentiation.threshold 320 in
/-- `WorkFitsStmt` is tight in the length: one more header reaches `2³¹⁹`. -/
theorem work_fits_needs_length :
    ¬ ∀ ns, (∀ n ∈ ns, canonicalNBits n = true) → ns.length ≤ 2 ^ 64 + 1 →
      tipWork ns < 2 ^ 319 := by
  intro h
  have hc : canonicalNBits MIN_NBITS = true := by decide +kernel
  have := h (MIN_NBITS :: List.replicate (2 ^ 64) MIN_NBITS)
    (by intro n hn
        rcases List.mem_cons.mp hn with rfl | hn
        · exact hc
        · rw [List.eq_of_mem_replicate hn]; exact hc)
    (by rw [List.length_cons, List.length_replicate]; exact Nat.le_refl _)
  rw [tip_work_sum, segmentWork_replicate] at this
  exact absurd this (by decide +kernel)

set_option exponentiation.threshold 330 in
/-- `WorkFitsStmt` needs canonical `n_bits`: `expand 0 = 0` is worth `2²⁵⁶`. -/
theorem work_fits_needs_canonical :
    ¬ ∀ ns : List Nat, ns.length ≤ 2 ^ 64 → tipWork ns < 2 ^ 319 := by
  intro h
  have := h (0 :: List.replicate (2 ^ 63) 0)
    (by rw [List.length_cons, List.length_replicate]; decide)
  rw [tip_work_sum, segmentWork_replicate] at this
  exact absurd this (by decide +kernel)

/-- `ForkChoiceExistsStmt` needs a candidate. -/
theorem fork_choice_needs_candidate : ¬ ∃ c, forkChoiceAllows Nat id [] c = true := by
  rintro ⟨c, h⟩
  simp [forkChoiceAllows] at h

/-- A chain of `(n_bits, timestamp)` headers that passes every rule of
`AsertSpec.lean`, so the two witnesses below are about reachable chains. -/
def asertChainValid (hs : List (Nat × Nat)) : Bool :=
  let ts := hs.map Prod.snd
  let genesis := hs.headD (0, 0)
  hs.all (fun hdr => canonicalNBits hdr.1) && timestampsValid ts &&
    (List.range hs.length).all fun h =>
      h == 0 || nBitsValid genesis.1 genesis.2 (parentTimestamp (ts.take h)) h (hs.getD h (0, 0)).1

/-- Fork choice is by work, not length. Both chains share genesis at target
`2²⁵¹`. The long one's blocks come a half-life apart, so its later targets are
`2²⁵²`: three blocks worth `31 + 15 + 15` lose to two worth `31 + 31`. -/
theorem heaviest_is_not_longest :
    let g := (0x20080000, 0)
    let long := [g, (0x20080000, 172920), (MAX_NBITS, 345840), (MAX_NBITS, 345960)]
    let short := [g, (0x20080000, 120), (0x20080000, 240)]
    asertChainValid long = true ∧ asertChainValid short = true ∧
      forkChoiceAllows _ Prod.fst [long, short] short = true ∧
      forkChoiceAllows _ Prod.fst [long, short] long = false := by
  decide +kernel

/-- Two valid children of one parent tie, and either is allowed, so agreement
is on work and not on the chain itself. -/
theorem fork_choice_tie :
    let a := [(MAX_NBITS, 0), (MAX_NBITS, 120)]
    let b := [(MAX_NBITS, 0), (MAX_NBITS, 121)]
    a ≠ b ∧ asertChainValid a = true ∧ asertChainValid b = true ∧
      forkChoiceAllows _ Prod.fst [a, b] a = true ∧
      forkChoiceAllows _ Prod.fst [a, b] b = true := by
  decide +kernel

/-- Proof of work relies on canonical `n_bits`: with exponent byte 34 the target
is above `2²⁵⁶` and the largest digest passes. -/
theorem pow_needs_canonical :
    canonicalNBits 0x227fffff = false ∧ powValid (List.replicate 32 255) 0x227fffff = true := by
  decide +kernel

/-- `ForkChoiceAgreementStmt` needs the nodes to know the same chains. -/
theorem agreement_needs_same_chains :
    ¬ ∀ known₁ known₂ c₁ c₂, forkChoiceAllows Nat id known₁ c₁ = true →
      forkChoiceAllows Nat id known₂ c₂ = true → tipWork c₁ = tipWork c₂ := by
  intro h
  exact absurd (h [[MAX_NBITS]] [[MAX_NBITS, MAX_NBITS]] [MAX_NBITS] [MAX_NBITS, MAX_NBITS]
    (by decide +kernel) (by decide +kernel)) (by decide +kernel)

/-- `ForkChoiceStepStmt` needs `c` to have been allowed before: a chain that was
already beaten stays beaten when a lighter one arrives. -/
theorem step_needs_allowed :
    ¬ ∀ known c d, outworks d c = false →
      forkChoiceAllows Nat id (d :: known) c = true := by
  intro h
  exact absurd (h [[MAX_NBITS, MIN_NBITS], [MAX_NBITS, MAX_NBITS]] [MAX_NBITS, MAX_NBITS]
    [MAX_NBITS] (by decide +kernel)) (by decide +kernel)

/-- `ForkFromAncestorStmt` needs a shared genesis header in `base`. -/
theorem ancestor_needs_genesis :
    ¬ ∀ base a b, outworks (base ++ a) (base ++ b) = true ↔ segmentWork b < segmentWork a := by
  intro h
  exact absurd ((h [] [MIN_NBITS] [MAX_NBITS]).mpr (by decide +kernel)) (by decide +kernel)

end ConsensusRules

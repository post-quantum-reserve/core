import RulesAeneas.Bytes
import DomainMerkle.DomainMerkleProofs

/-! `domain_merkle_root` in `merkle.rs` against `root` in `DomainMerkleSpec.lean`. -/

open Aeneas Aeneas.Std Result ControlFlow
open core_types

namespace RulesAeneas

theorem Hashes.step {H : Type} {inst : HashFn H} {h : H} {M} (hh : Hashes inst h M)
    (t : Std.U8) (s : Slice Std.U8) :
    inst.call h (t, s) ⦃ d => bytes d.val = M (byte t) (bytes s.val) ⦄ := by
  obtain ⟨d, hd, hm⟩ := hh t s
  rw [hd]; simpa using hm

open DomainMerkle in
theorem depth_unique {n d : Nat} (h : 1 < n) (h1 : 2 ^ d < n) (h2 : n ≤ 2 ^ (d + 1)) :
    depth n = d + 1 := by
  have a := le_pow2_depth_all n
  have b := pow2_depth_pred_lt n h
  have c := depth_gt_one h
  have p : d < depth n := (Nat.pow_lt_pow_iff_right (by decide : 1 < 2)).mp (Nat.lt_of_lt_of_le h1 a)
  have q : depth n - 1 < d + 1 := (Nat.pow_lt_pow_iff_right (by decide : 1 < 2)).mp (Nat.lt_of_lt_of_le b h2)
  omega

/-- The digests of a level, as the specification sees them. -/
def digests (l : List Digest32) : List (List UInt8) := l.map fun d => bytes d.val

section
variable {H : Type} {inst : HashFn H} {h : H} {M : UInt8 → List UInt8 → List UInt8}

theorem bytes_append (a b : List Std.U8) : bytes (a ++ b) = bytes a ++ bytes b := List.map_append

theorem usize_bits : Usize.numBits = System.Platform.numBits := by rw [Usize.numBits]; rfl

theorem two_halves {buf buf1 buf2 : List Std.U8} {a b : List Std.U8} (hb : buf.length = 64)
    (ha : a.length = 32) (hb' : b.length = 32) (h1 : buf1 = buf.setSlice! 0 a)
    (h2 : buf2 = buf1.setSlice! 32 b) : buf2 = a ++ b := by
  subst h1 h2
  apply List.ext_getElem (by simp [ha, hb', hb])
  intro i hi hi'
  have hi64 : i < 64 := by simpa [ha, hb'] using hi'
  rw [← getElem!_pos, ← getElem!_pos]
  by_cases h : i < 32
  · rw [List.getElem!_setSlice!_prefix _ _ _ _ h,
      List.getElem!_setSlice!_middle _ _ _ _ ⟨Nat.zero_le _, by omega, by omega⟩,
      getElem!_pos _ _ (by omega), getElem!_pos _ _ (by simp; omega), List.getElem_append_left (by omega)]
    simp
  · rw [List.getElem!_setSlice!_middle _ _ _ _ ⟨by omega, by omega, by simp; omega⟩,
      getElem!_pos _ _ (by omega), getElem!_pos _ _ (by simp; omega), List.getElem_append_right (by omega)]
    simp [ha]

theorem node_spec (hh : Hashes inst h M) (a b : Digest32) :
    merkle.hash_internal_node inst h a b
    ⦃ d => bytes d.val = DomainMerkle.nodeDigest M (bytes a.val) (bytes b.val) ⦄ := by
  unfold merkle.hash_internal_node
  simp only [lift]
  step as ⟨s, back, hs, hsl, hback⟩
  step as ⟨s2, hs2⟩
  step as ⟨s3, back1, hs3, hsl3, hback1⟩
  step as ⟨s5, hs5⟩
  have hbuf := two_halves (buf := (Array.repeat 64#usize 0#u8).val) (a := a.val) (b := b.val)
    (by simp) (by simp) (by simp) (hback s2 |>.trans (by rw [hs2]; simp)) (hback1 s5 |>.trans (by rw [hs5]; simp))
  apply WP.spec_mono (hh.step _ _)
  intro d hd
  rw [hd, Array.val_to_slice, hbuf, bytes_append]
  unfold merkle.NODE_DOMAIN_TAG
  rfl

theorem padding_spec (hh : Hashes inst h M) :
    merkle.padding_digest inst h ⦃ d => bytes d.val = DomainMerkle.paddingDigest M ⦄ := by
  unfold merkle.padding_digest
  simp only [lift, bind_ok]
  apply WP.spec_mono (hh.step _ _)
  intro d hd
  refine hd.trans ?_
  unfold merkle.PADDING_DOMAIN_TAG
  rfl

theorem depth_spec (n : Std.U64) :
    merkle.expected_merkle_depth n ⦃ o =>
      if n.val = 0 then o = none
      else ∃ d : Std.Usize, o = some d ∧ d.val = DomainMerkle.depth n.val ⦄ := by
  unfold merkle.expected_merkle_depth
  by_cases h0 : n = 0#u64
  · subst h0; simp
  have h0' : n.val ≠ 0 := fun h => h0 (UScalar.eq_of_val_eq h)
  simp only [h0, h0', ↓reduceIte]
  by_cases h1 : n = 1#u64
  · subst h1; simp [DomainMerkle.depth]
  have h1' : n.val ≠ 1 := fun h => h1 (UScalar.eq_of_val_eq h)
  simp only [h1, ↓reduceIte]
  have hn : n.val < 2 ^ 64 := by have := n.hBounds; simpa using this
  step as ⟨i, hi⟩
  have hlog : Nat.log 2 i.val < 64 := Nat.log_lt_of_lt_pow (by omega) (by omega)
  have hlz : (core.num.U64.leading_zeros i).val = 63 - Nat.log 2 i.val := by
    have hne : ¬ i.bv = 0 := fun h => by
      have : i.val = 0 := by change i.bv.toNat = 0; simp [h]
      omega
    have : (core.num.U64.leading_zeros i).val = BitVec.leadingZeros i.bv % 2 ^ 32 := rfl
    rw [this, BitVec.leadingZeros, ite_eq_right hne, show i.bv.toNat = i.val from rfl]
    change (64 - Nat.log 2 i.val - 1) % 2 ^ 32 = _
    omega
  simp only [lift]
  step as ⟨i2, hi2⟩
  refine ⟨_, rfl, ?_⟩
  rw [U32.cast_Usize_val_eq, hi2, hlz]
  have := Nat.pow_log_le_self 2 (show i.val ≠ 0 by omega)
  have := Nat.lt_pow_succ_log_self (by decide : 1 < 2) i.val
  rw [depth_unique (n := n.val) (d := Nat.log 2 i.val) (by omega) (by omega) (by omega)]
  omega

/-- The parents of a list of pairs. -/
def parents (M : UInt8 → List UInt8 → List UInt8) (cs : List (Slice Digest32)) : List (List UInt8) :=
  cs.map fun c => DomainMerkle.nodeDigest M (bytes c.val[0]!.val) (bytes c.val[1]!.val)

theorem chunks_parents : ∀ l : List Digest32,
    (∀ c ∈ (List.toChunksExact 2 (by decide) l).1, c.length = 2) ∧
    (List.toChunksExact 2 (by decide) l).1.length ≤ l.length ∧
    ((List.toChunksExact 2 (by decide) l).1.map fun c =>
      DomainMerkle.nodeDigest M (bytes c[0]!.val) (bytes c[1]!.val)) =
      DomainMerkle.nextLevel M (digests l)
  | [] => by unfold List.toChunksExact; simp [digests, DomainMerkle.nextLevel]
  | [a] => by unfold List.toChunksExact; simp [digests, DomainMerkle.nextLevel]
  | a :: b :: l => by
    obtain ⟨h1, h2, h3⟩ := chunks_parents l
    unfold List.toChunksExact
    simp only [List.length_cons, show ¬ l.length + 1 + 1 < 2 by omega, ↓reduceDIte,
      List.drop_succ_cons, List.drop_zero, List.take_succ_cons, List.take_zero, List.map_cons, h3]
    refine ⟨?_, by omega, rfl⟩
    intro c hc
    rcases List.mem_cons.mp hc with rfl | hc
    · rfl
    · exact h1 c hc

theorem next_level_spec (hh : Hashes inst h M) (l : Slice Digest32) :
    merkle.next_level inst h l
    ⦃ v => digests v.val = DomainMerkle.nextLevel M (digests l.val) ⦄ := by
  obtain ⟨h1, h2, h3⟩ := chunks_parents (M := M) l.val
  unfold merkle.next_level
  have hc : core.slice.Slice.chunks_exact l 2#usize ⦃ it =>
      (∀ c ∈ it.chunks, c.val.length = 2) ∧ it.chunks.length ≤ l.val.length ∧
      parents M it.chunks = DomainMerkle.nextLevel M (digests l.val) ⦄ := by
    unfold core.slice.Slice.chunks_exact
    rw [dite_eq_left (by simp)]
    refine (WP.spec_ok _).mpr ⟨?_, ?_, ?_⟩
    · intro c hc
      obtain ⟨⟨c', hc'⟩, -, rfl⟩ := List.mem_map.mp hc
      simpa using h1 _ hc'
    · simpa using h2
    · rw [← h3, parents]
      simp only [List.map_map]
      conv => rhs; rw [← List.attach_map_subtype_val (List.toChunksExact _ _ l.val).1, List.map_map]
      apply List.map_congr_left
      intro x _
      simp
  step with hc as ⟨it, hlen, hle, hpar⟩
  unfold merkle.next_level_loop
  apply loop.spec_decr_nat
    (measure := fun (s : core.slice.iter.ChunksExact Digest32 × alloc.vec.Vec Digest32) =>
      s.1.chunks.length)
    (inv := fun s => (∀ c ∈ s.1.chunks, c.val.length = 2) ∧
      s.2.val.length + s.1.chunks.length ≤ l.val.length ∧
      digests s.2.val ++ parents M s.1.chunks = DomainMerkle.nextLevel M (digests l.val))
  · rintro ⟨⟨cs, rem⟩, next⟩ ⟨hl2, hroom, hinv⟩
    simp only at *
    unfold merkle.next_level_loop.body core.slice.iter.IteratorChunksExact.next
    cases cs with
    | nil =>
      simp only [bind_ok]
      refine (WP.spec_ok _).mpr ?_
      simpa [parents] using hinv
    | cons c cs =>
      have hc2 := hl2 c (by simp)
      simp only [bind_ok]
      step as ⟨a, ha⟩
      step as ⟨b, hb⟩
      step with node_spec hh as ⟨d, hd⟩
      have hmax := l.property
      step as ⟨v, hv⟩
      refine ⟨fun c' hc' => hl2 c' (List.mem_cons_of_mem _ hc'), ?_, ?_, by simp⟩
      · rw [hv]; simp at hroom ⊢; omega
      · rw [← hinv, hv]
        simp only [digests, parents, List.map_append, List.map_cons, List.map_nil, List.append_assoc,
          List.cons_append, List.nil_append]
        rw [hd, ha, hb, getElem!_pos _ _ (by omega), getElem!_pos _ _ (by omega)]
  · exact ⟨hlen, by simpa using hle, by simpa [digests] using hpar⟩

theorem Reads.step {L : Type} {inst : core.convert.AsRef L (Slice Std.U8)} {f : L → List UInt8}
    (hr : Reads inst f) (l : L) : inst.as_ref l ⦃ s => bytes s.val = f l ⦄ := by
  obtain ⟨s, hs, hf⟩ := hr l
  rw [hs]; simpa using hf

theorem leaf_loop_spec {L : Type} {ref : core.convert.AsRef L (Slice Std.U8)} {f : L → List UInt8}
    (hh : Hashes inst h M) (hr : Reads ref f) (leaves : Slice L) :
    merkle.padded_leaf_level_loop inst ref ⟨leaves, 0⟩ h (alloc.vec.Vec.new Digest32)
    ⦃ v => digests v.val = (leaves.val.map f).map (DomainMerkle.leafDigest M) ⦄ := by
  unfold merkle.padded_leaf_level_loop
  have hmax := leaves.property
  apply loop.spec_decr_nat
    (measure := fun (s : core.slice.iter.Iter L × alloc.vec.Vec Digest32) => leaves.val.length - s.1.i)
    (inv := fun s => s.1.slice = leaves ∧ s.1.i ≤ leaves.val.length ∧ s.2.val.length = s.1.i ∧
      digests s.2.val = ((leaves.val.take s.1.i).map f).map (DomainMerkle.leafDigest M))
  · rintro ⟨⟨sl, i⟩, v⟩ ⟨rfl, hi, hlen, hinv⟩
    simp only at *
    unfold merkle.padded_leaf_level_loop.body core.slice.iter.IteratorSliceIter.next
    by_cases hlt : i < sl.val.length
    · rw [dite_eq_left (by simpa using hlt)]
      simp only [bind_ok]
      step with Reads.step hr as ⟨s, hs⟩
      step with Hashes.step hh as ⟨d, hd⟩
      step as ⟨v', hv'⟩
      refine ⟨by omega, by rw [hv']; simp [hlen], ?_, by omega⟩
      rw [List.take_succ_eq_append_getElem hlt, hv']
      simp only [digests, List.map_append, List.map_cons, List.map_nil] at hinv ⊢
      rw [hinv, hd, hs]
      unfold merkle.LEAF_DOMAIN_TAG
      rfl
    · rw [dite_eq_right (by simpa using hlt)]
      simp only [bind_ok]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [hinv, List.take_of_length_le (by omega)]
  · exact ⟨rfl, Nat.zero_le _, by simp, by simp [digests]⟩

theorem leaf_level_spec {L : Type} {ref : core.convert.AsRef L (Slice Std.U8)} {f : L → List UInt8}
    (hh : Hashes inst h M) (hr : Reads ref f) (leaves : Slice L) :
    merkle.padded_leaf_level inst ref h leaves
    ⦃ o =>
      if leaves.val.length = 0 ∨ 2 ^ (System.Platform.numBits - 1) < leaves.val.length then o = none
      else ∃ v, o = some v ∧ digests v.val = DomainMerkle.paddedLeaves M (leaves.val.map f) ⦄ := by
  unfold merkle.padded_leaf_level
  have hmax := leaves.property
  have hnb := System.Platform.numBits_eq
  have hlen : (UScalar.cast UScalarTy.U64 (Slice.len leaves)).val = leaves.val.length := by
    rw [UScalar.cast_val_eq, Slice.len_val]
    apply Nat.mod_eq_of_lt
    simp only [UScalarTy.U64_numBits_eq]
    have : Usize.max < 2 ^ 64 := by
      rw [Usize.max, usize_bits]
      rcases hnb with e | e <;> rw [e] <;> decide
    exact Nat.lt_of_le_of_lt hmax this
  simp only [lift, bind_ok]
  step with depth_spec as ⟨o, ho⟩
  rw [hlen] at ho
  by_cases h0 : leaves.val.length = 0
  · rw [ite_eq_left h0] at ho
    subst ho
    simp [h0]
  rw [ite_eq_right h0] at ho
  obtain ⟨d, rfl, hd⟩ := ho
  have hbits : (UScalar.cast UScalarTy.Usize core.num.Usize.BITS).val = System.Platform.numBits := by
    rw [U32.cast_Usize_val_eq]; rfl
  have hle := DomainMerkle.le_pow2_depth_all leaves.val.length
  have hiff : 2 ^ (System.Platform.numBits - 1) < leaves.val.length ↔ System.Platform.numBits ≤ d.val := by
    rw [hd]
    constructor
    · intro hlt
      have := (Nat.pow_lt_pow_iff_right (by decide : 1 < 2)).mp (Nat.lt_of_lt_of_le hlt hle)
      omega
    · intro hge
      have h1 : 1 < leaves.val.length := by
        refine Nat.lt_of_not_le fun h => ?_
        rw [DomainMerkle.depth_le_one h] at hge
        omega
      exact Nat.lt_of_le_of_lt (Nat.pow_le_pow_right (by decide) (by omega))
        (DomainMerkle.pow2_depth_pred_lt _ h1)
  simp only [h0, false_or, hiff]
  by_cases hbig : System.Platform.numBits ≤ d.val
  · simp only [hbig, ↓reduceIte]
    rw [ite_eq_left (by rw [ge_iff_le, UScalar.le_equiv, hbits]; exact hbig)]
    simp
  · simp only [hbig, ↓reduceIte]
    rw [ite_eq_right (by rw [ge_iff_le, UScalar.le_equiv, hbits]; exact hbig)]
    step as ⟨w, hw⟩
    have ew : w.val = 2 ^ d.val := by
      rw [hw, Nat.shiftLeft_eq, Nat.one_mul]
      apply Nat.mod_eq_of_lt
      rw [Usize.size_def]
      exact Nat.pow_lt_pow_right (by decide) (by rw [usize_bits]; omega)
    simp only [SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter, bind_ok]
    step with leaf_loop_spec hh hr as ⟨v, hv⟩
    step with padding_spec hh as ⟨p, hp⟩
    have hclone : (core.clone.CloneArray 32#usize core.clone.CloneU8).clone p = ok p := by
      obtain ⟨p', h1, h2⟩ := returns (core.array.CloneArray.clone_spec core.clone.CloneU8 p
        (fun x _ => rfl))
      rw [h2]; exact h2 ▸ h1
    step as ⟨v', hv'⟩
    have hvl : v.val.length = leaves.val.length := by simpa [digests] using congrArg List.length hv
    refine ⟨v', rfl, ?_⟩
    rw [hv', ew]
    simp only [List.resize, ge_iff_le, Nat.zero_le, ↓reduceIte, DomainMerkle.paddedLeaves]
    rw [List.take_of_length_le (by rw [hvl, hd]; exact hle), List.length_map, ← hd, ← hv, ← hp, hvl]
    simp [digests]

theorem root_loop_spec (hh : Hashes inst h M) (d : Nat) (level : alloc.vec.Vec Digest32)
    (hl : level.val.length = 2 ^ d) :
    merkle.domain_merkle_root_loop inst h level
    ⦃ v => ∃ r : Digest32, v.val = [r] ∧ bytes r.val = DomainMerkle.rootFrom M d (digests level.val) ⦄ := by
  unfold merkle.domain_merkle_root_loop
  apply loop.spec_decr_nat (measure := fun (v : alloc.vec.Vec Digest32) => v.val.length)
    (inv := fun v => ∃ k, v.val.length = 2 ^ k ∧
      DomainMerkle.rootFrom M k (digests v.val) = DomainMerkle.rootFrom M d (digests level.val))
  · rintro v ⟨k, hk, hinv⟩
    unfold merkle.domain_merkle_root_loop.body
    have hlen : (alloc.vec.Vec.len v).val = v.val.length := by simp
    simp only
    by_cases h1 : 1 < v.val.length
    · rw [ite_eq_left (by rw [gt_iff_lt, UScalar.lt_equiv, hlen]; exact h1)]
      obtain ⟨k, rfl⟩ : ∃ j, k = j + 1 := ⟨k - 1, by
        rcases k with _ | k
        · simp at hk; omega
        · rfl⟩
      step with next_level_spec hh as ⟨v', hv'⟩
      have hd : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
      rw [hd] at hv'
      have hl' := congrArg List.length hv'
      rw [DomainMerkle.nextLevel_length] at hl'
      simp only [digests, List.length_map] at hl'
      rw [Nat.pow_succ] at hk
      refine ⟨⟨k, by omega, ?_⟩, by omega⟩
      rw [hv', ← hinv]; rfl
    · rw [ite_eq_right (by rw [gt_iff_lt, UScalar.lt_equiv, hlen]; exact h1)]
      have hpos : 0 < 2 ^ k := Nat.pow_pos (by decide)
      obtain ⟨r, hr⟩ := List.length_eq_one_iff.mp (show v.val.length = 1 by omega)
      obtain rfl : k = 0 := by
        rcases k with _ | k
        · rfl
        · rw [Nat.pow_succ] at hk; omega
      refine (WP.spec_ok _).mpr ⟨r, hr, ?_⟩
      rw [← hinv, hr]; rfl
  · exact ⟨d, hl, rfl⟩

theorem merkle_root_spec {L : Type} {ref : core.convert.AsRef L (Slice Std.U8)} {f : L → List UInt8}
    (hh : Hashes inst h M) (hr : Reads ref f) (leaves : Slice L) :
    merkle.domain_merkle_root inst ref h leaves
    ⦃ o =>
      if leaves.val.length = 0 ∨ 2 ^ (System.Platform.numBits - 1) < leaves.val.length then o = none
      else ∃ r, o = some r ∧ bytes r.val = DomainMerkle.root M (leaves.val.map f) ⦄ := by
  unfold merkle.domain_merkle_root
  step with leaf_level_spec hh hr as ⟨o, ho⟩
  by_cases hc : leaves.val.length = 0 ∨ 2 ^ (System.Platform.numBits - 1) < leaves.val.length
  · rw [ite_eq_left hc] at ho
    subst ho
    simp only [hc, ↓reduceIte]
    exact (WP.spec_ok _).mpr rfl
  · rw [ite_eq_right hc] at ho
    obtain ⟨v, rfl, hv⟩ := ho
    simp only [hc, ↓reduceIte]
    have hl := congrArg List.length hv
    rw [DomainMerkle.paddedLeaves_length] at hl
    simp only [digests, List.length_map] at hl
    step with root_loop_spec hh _ v hl as ⟨v', r, hv', hroot⟩
    step as ⟨x, hx⟩
    refine ⟨x, rfl, ?_⟩
    have : x = r := by rw [hx]; simp [hv']
    rw [this, hroot, hv, DomainMerkle.root, List.length_map]
end

end RulesAeneas

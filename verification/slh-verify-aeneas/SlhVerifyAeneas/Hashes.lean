import SlhVerifyAeneas.Verify

/-! `hashes.rs` against §11: the compressed address, MGF1 and what each hash function reads. -/

open Aeneas Aeneas.Std Result ControlFlow
open slh_verify

namespace SlhVerifyAeneas

@[simp] theorem join_cons (x : Node) (l : List Node) : join (x :: l) = bytes x.val ++ join l := List.flatMap_cons
@[simp] theorem join_nil : join [] = [] := rfl

theorem join_one (a : Node) (h) : join (Array.to_slice (Array.make 1#usize [a] h)).val = bytes a.val := by
  rw [Array.val_to_slice, Array.make_val]; simp
theorem join_two (a b : Node) (h) :
    join (Array.to_slice (Array.make 2#usize [a, b] h)).val = bytes a.val ++ bytes b.val := by
  rw [Array.val_to_slice, Array.make_val]; simp

theorem zeros_bytes (n : Std.Usize) : bytes (Array.repeat n 0#u8).val = List.replicate n.val 0 := by
  simp [bytes]

/-- `for part in parts { state.update(part) }`, for any function `update` that adds a piece. -/
theorem parts_loop {T : Type} {Read : T → Fips205.Bytes → Prop} {update : T → Slice Std.U8 → Result T}
    (hu : ∀ t X piece, Read t X → ∃ t', update t piece = ok t' ∧ Read t' (X ++ bytes piece.val))
    (body : core.slice.iter.Iter Node × T → Result (ControlFlow (core.slice.iter.Iter Node × T) T))
    (hbody : ∀ it t, body (it, t) = do
      let (o, it1) ← core.slice.iter.IteratorSliceIter.next it
      match o with
      | none => ok (done t)
      | some part =>
        let t1 ← update t (Array.to_slice part)
        ok (cont (it1, t1)))
    (parts : Slice Node) (t : T) (X : Fips205.Bytes) (h : Read t X) :
    ∃ t', loop body (⟨parts, 0⟩, t) = ok t' ∧ Read t' (X ++ join parts.val) := by
  apply returns
  apply loop.spec_decr_nat
    (measure := fun s : core.slice.iter.Iter Node × T => parts.val.length - s.1.i)
    (inv := fun s => s.1.slice = parts ∧ s.1.i ≤ parts.val.length ∧ Read s.2 (X ++ join (parts.val.take s.1.i)))
  · rintro ⟨⟨sl, i⟩, t⟩ ⟨rfl, hi, hr⟩
    simp only at hi hr
    rw [hbody]
    unfold core.slice.iter.IteratorSliceIter.next
    by_cases hlt : i < sl.val.length
    · rw [dite_eq_left (by simpa using hlt)]
      obtain ⟨t1, e1, r1⟩ := hu t _ (Array.to_slice (sl.val[i])) hr
      simp only [bind_ok]
      change (do
        let t1 ← update t (Array.to_slice (sl.val[i]))
        ok (cont ((⟨sl, i + 1⟩ : core.slice.iter.Iter Node), t1))) ⦃ _ ⦄
      rw [e1, bind_ok]
      refine (WP.spec_ok _).mpr ?_
      refine ⟨⟨rfl, hlt, ?_⟩, by simp only; omega⟩
      rw [List.take_succ_eq_append_getElem hlt]
      rw [show join (sl.val.take i ++ [sl.val[i]]) = join (sl.val.take i) ++ bytes (sl.val[i]).val by
        rw [join, List.flatMap_append]; simp [join], ← List.append_assoc]
      rwa [Array.val_to_slice] at r1
    · rw [dite_eq_right (by simpa using hlt)]
      simp only [bind_ok]
      refine (WP.spec_ok _).mpr ?_
      rwa [List.take_of_length_le (by omega)] at hr
  · exact ⟨rfl, Nat.zero_le _, by simpa using h⟩

/-- `array[start..end]` -/
theorem index_spec {N : Std.Usize} (a : Std.Array Std.U8 N) (r : core.ops.range.Range Std.Usize)
    (h1 : r.start.val ≤ r.end.val) (h2 : r.end.val ≤ N.val) :
    core.array.Array.index (core.ops.index.IndexSlice (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) a r
    ⦃ s => s.val = a.val.slice r.start.val r.end.val ⦄ := by
  have hN : a.val.length = N.val := by simp
  unfold core.array.Array.index
  simp only [core.ops.index.IndexSlice, core.slice.index.Slice.index, core.slice.index.SliceIndexRangeUsizeSlice]
  step as ⟨s, hs, hl⟩
  simpa using hs

theorem u8_slice_length (l : List Std.U8) (i j : Nat) (h : j ≤ l.length) : (l.slice i j).length = j - i := by
  simp [List.slice]; omega

theorem into_array {N : Std.Usize} (a : Std.Array Std.U8 N) {x : Result (Slice Std.U8)} {o : Slice Std.U8}
    (h : x = ok o) : (do let s ← x; ok (Array.from_slice a s)) = ok (Array.from_slice a o) := by
  rw [h, bind_ok]

/-- The first `n` bytes of a digest, copied to an array. -/
theorem take_spec {N : Std.Usize} (n : Std.Usize) (d : Std.Array Std.U8 N) (h : n.val ≤ N.val) :
    ∃ s1, core.array.Array.index (core.ops.index.IndexSlice
        (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) d { start := 0#usize, «end» := n } = ok s1 ∧
      (do
        let s2 ← core.slice.Slice.copy_from_slice core.marker.CopyU8 (Array.to_slice (Array.repeat n 0#u8)) s1
        ok (Array.from_slice (Array.repeat n 0#u8) s2)) = ok (Array.from_slice (Array.repeat n 0#u8) s1) ∧
      bytes (Array.from_slice (Array.repeat n 0#u8) s1).val = (bytes d.val).take n.val := by
  obtain ⟨s1, e1, h1⟩ := returns (index_spec d { start := 0#usize, «end» := n } (by simp) h)
  have hl : s1.val.length = n.val := by
    rw [h1, u8_slice_length _ _ _ (by simpa using h)]; simp
  refine ⟨s1, e1, ?_, ?_⟩
  · obtain ⟨u, e, rfl⟩ := returns (core.slice.Slice.copy_from_slice.step_spec core.marker.CopyU8
      (Array.to_slice (Array.repeat n 0#u8)) s1 (by simp [hl]))
    exact into_array _ e
  · rw [Array.from_slice_val _ _ hl, h1, slice_bytes]
    simp [Fips205.slice]

theorem slice_head (X : Fips205.Bytes) (i j : Nat) (h : i < X.length) (hj : i < j) :
    Fips205.slice X i j = X[i]! :: Fips205.slice X (i + 1) j := by
  unfold Fips205.slice
  rw [List.drop_eq_getElem_cons h, show j - i = (j - (i + 1)) + 1 by omega, List.take_succ_cons,
    getElem!_pos X i h]

theorem compress_spec (adrs : Std.Array Std.U8 32#usize) :
    ∃ o, hashes.compress adrs = ok o ∧ bytes o.val = Fips205.compress (bytes adrs.val) := by
  apply returns
  have hl : adrs.val.length = 32 := by simp
  unfold hashes.compress
  step as ⟨i, hi⟩
  step as ⟨out1, ho1⟩
  step with index_mut_spec as ⟨s1, b1, l1, e1⟩
  step as ⟨p1, hp1, _⟩
  have c1 : p1.val.length = 8 := by rw [hp1, u8_slice_length _ _ _ (by simp)]
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l1.trans c1.symm) as ⟨u1, hu1⟩
  subst hu1
  replace e1 := e1 _ c1
  clear l1
  step with index_mut_spec as ⟨s2, b2, l2, e2⟩
  step as ⟨p2, hp2, _⟩
  have c2 : p2.val.length = 13 := by rw [hp2, u8_slice_length _ _ _ (by simp)]
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l2.trans c2.symm) as ⟨u2, hu2⟩
  subst hu2
  replace e2 := e2 _ c2
  have hz : ((Array.repeat 22#usize 0#u8).set 0#usize i).val = i :: List.replicate 21 0#u8 := by
    simp [List.replicate_succ]
  have hb : ∀ l : List Std.U8, bytes (i :: l) = (bytes adrs.val)[3]! :: bytes l := fun l => by
    rw [hi]; simp [bytes]
  rw [e2, e1, ho1, hz]
  have cut : (List.take 9 (List.take 1 (i :: List.replicate 21 0#u8) ++
      (u1.val ++ List.drop 9 (i :: List.replicate 21 0#u8)))) = i :: u1.val := by
    rw [← List.append_assoc]
    exact List.take_left' (by simp [c1])
  have rest : List.drop 22 (List.take 1 (i :: List.replicate 21 0#u8) ++
      (u1.val ++ List.drop 9 (i :: List.replicate 21 0#u8))) = [] :=
    List.drop_eq_nil_of_le (by simp [c1])
  refine (congrArg bytes (congrArg₂ (· ++ ·) cut (congrArg (u2.val ++ ·) rest))).trans ?_
  rw [List.append_nil, List.cons_append, hb, bytes_append, hp1, hp2, Array.val_to_slice, slice_bytes, slice_bytes]
  unfold Fips205.compress
  rw [show Fips205.slice (bytes adrs.val) 19 32 =
      (bytes adrs.val)[19]! :: Fips205.slice (bytes adrs.val) 20 32 from slice_head _ _ _ (by simp) (by decide)]
  simp

/-! ## SHA-256 -/

section
variable {T : Type} {inst : hashes.Sha256 T} {Read : T → Fips205.Bytes → Prop}
  {SHA256 : Fips205.Bytes → Fips205.Bytes}

/-- What `Sha2::hash` gives, once `seeded` has read `X`. -/
theorem sha2_hash_spec (h : ReadsSha256 inst Read SHA256) (self : hashes.Sha2 T) (X : Fips205.Bytes)
    (h0 : Read self.seeded X) (adrs : Std.Array Std.U8 32#usize) (parts : Slice Node) :
    ∃ o, hashes.Sha2.hash inst self adrs parts = ok o ∧
      bytes o.val = Fips205.Trunc 16 (SHA256 (X ++ Fips205.compress (bytes adrs.val) ++ join parts.val)) := by
  obtain ⟨t0, e0, r0⟩ := h.copy _ _ h0
  obtain ⟨c, ec, hc⟩ := compress_spec adrs
  obtain ⟨t1, e1, r1⟩ := h.update _ _ (Array.to_slice c) r0
  obtain ⟨t2, e2, r2⟩ := parts_loop h.update
    (fun (it, s) => hashes.Sha2.hash_loop.body inst it s)
    (fun it _ => by
      simp only [hashes.Sha2.hash_loop.body, lift, bind_ok]
      unfold core.slice.iter.IteratorSliceIter.next
      split <;> rfl) parts t1 _ r1
  obtain ⟨d, e3, hd⟩ := h.finish _ _ r2
  obtain ⟨s1, e4, e5, hs⟩ := take_spec 16#usize d (by decide)
  unfold hashes.Sha2.hash hashes.Sha2.hash_loop
  simp only [lift, bind_ok, e0, ec, e1, SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter,
    e2, e3, Array.to_slice_mut, e4]
  refine ⟨_, e5, ?_⟩
  rw [hs, hd, Array.val_to_slice, hc]
  rfl

theorem sha2_h_msg_spec (h : ReadsSha256 inst Read SHA256) (self : hashes.Sha2 T) (r root : Node)
    (m : Slice Std.U8) :
    ∃ o, hashes.Sha2.Insts.Slh_verifyHashes.h_msg inst self r root m = ok o ∧
      bytes o.val = (Fips205.sha2_128s SHA256).Hmsg (bytes r.val) (bytes self.pk_seed.val) (bytes root.val)
        (bytes m.val) := by
  obtain ⟨t0, e0, r0⟩ := h.new
  obtain ⟨t1, e1, r1⟩ := h.update _ _ (Array.to_slice r) r0
  obtain ⟨t2, e2, r2⟩ := h.update _ _ (Array.to_slice self.pk_seed) r1
  obtain ⟨t3, e3, r3⟩ := h.update _ _ (Array.to_slice root) r2
  obtain ⟨t4, e4, r4⟩ := h.update _ _ m r3
  obtain ⟨d, e5, hd⟩ := h.finish _ _ r4
  obtain ⟨t5, e6, r5⟩ := h.update _ _ (Array.to_slice d) r2
  obtain ⟨t6, e7, r6⟩ := h.update _ _ (Array.to_slice (Array.repeat 4#usize 0#u8)) r5
  obtain ⟨mask, e8, hmask⟩ := h.finish _ _ r6
  obtain ⟨s1, e9, e10, hs⟩ := take_spec 30#usize mask (by decide)
  unfold hashes.Sha2.Insts.Slh_verifyHashes.h_msg
  simp only [lift, bind_ok, e0, e1, e2, e3, e4, e5, e6, e7, e8, Array.to_slice_mut, e9]
  refine ⟨_, e10, ?_⟩
  rw [hs, hmask]
  simp only [Array.val_to_slice, zeros_bytes, hd, List.nil_append]
  rfl

theorem sha2_implements : Sha2ImplementsStmt := by
  rintro T inst SHA256 ⟨Read, h⟩ seed
  obtain ⟨t0, e0, r0⟩ := h.new
  obtain ⟨t1, e1, r1⟩ := h.update _ _ (Array.to_slice seed) r0
  obtain ⟨t2, e2, r2⟩ := h.update _ _ (Array.to_slice (Array.repeat 48#usize 0#u8)) r1
  refine ⟨⟨t2, seed⟩, ?_, ?_⟩
  · show hashes.Sha2.Insts.Slh_verifyHashes.new inst seed = _
    unfold hashes.Sha2.Insts.Slh_verifyHashes.new
    simp only [lift, bind_ok, e0, e1, e2]
  · have rd := sha2_hash_spec h ⟨t2, seed⟩ (bytes seed.val ++ Fips205.toByte 0 48) (by
      rwa [List.nil_append, Array.val_to_slice, Array.val_to_slice, zeros_bytes,
        show List.replicate (48#usize).val 0 = Fips205.toByte 0 48 by decide] at r2)
    constructor
    · exact fun r root m => sha2_h_msg_spec h ⟨t2, seed⟩ r root m
    · intro a m
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice (Array.make 1#usize [m]))
      exact ⟨o, by simpa only [hashes.Sha2.Insts.Slh_verifyHashes.f, lift, bind_ok] using e, by rw [ho, join_one]; rfl⟩
    · intro a l r
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice (Array.make 2#usize [l, r]))
      exact ⟨o, by simpa only [hashes.Sha2.Insts.Slh_verifyHashes.h, lift, bind_ok] using e, by rw [ho, join_two]; rfl⟩
    · intro a m
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice m)
      exact ⟨o, by simpa only [hashes.Sha2.Insts.Slh_verifyHashes.t_len, lift, bind_ok] using e, by rw [ho, Array.val_to_slice]; rfl⟩
    · intro a m
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice m)
      exact ⟨o, by simpa only [hashes.Sha2.Insts.Slh_verifyHashes.t_k, lift, bind_ok] using e, by rw [ho, Array.val_to_slice]; rfl⟩

end

/-! ## SHAKE256 -/

section
variable {T : Type} {inst : hashes.Shake256 T} {Read : T → Fips205.Bytes → Prop}
  {SHAKE256 : Fips205.Bytes → Nat → Fips205.Bytes}

/-- What `Shake::hash` gives, once `seeded` has read `X`. -/
theorem shake_hash_spec (h : ReadsShake256 inst Read SHAKE256) (self : hashes.Shake T) (X : Fips205.Bytes)
    (h0 : Read self.seeded X) (adrs : Std.Array Std.U8 32#usize) (parts : Slice Node) :
    ∃ o, hashes.Shake.hash inst self adrs parts = ok o ∧
      bytes o.val = SHAKE256 (X ++ bytes adrs.val ++ join parts.val) (8 * 16) := by
  obtain ⟨t0, e0, r0⟩ := h.copy _ _ h0
  obtain ⟨t1, e1, r1⟩ := h.update _ _ (Array.to_slice adrs) r0
  obtain ⟨t2, e2, r2⟩ := parts_loop h.update
    (fun (it, s) => hashes.Shake.hash_loop.body inst it s)
    (fun it _ => by
      simp only [hashes.Shake.hash_loop.body, lift, bind_ok]
      unfold core.slice.iter.IteratorSliceIter.next
      split <;> rfl) parts t1 _ r1
  obtain ⟨o, e3, hl, ho⟩ := h.finish _ _ (Array.to_slice (Array.repeat 16#usize 0#u8)) r2
  unfold hashes.Shake.hash hashes.Shake.hash_loop
  simp only [lift, bind_ok, e0, e1, SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter,
    e2, Array.to_slice_mut]
  refine ⟨Array.from_slice (Array.repeat 16#usize 0#u8) o, ?_, ?_⟩
  · exact into_array _ e3
  rw [Array.from_slice_val _ _ (by rw [hl]; simp), ho]
  simp

theorem shake_h_msg_spec (h : ReadsShake256 inst Read SHAKE256) (self : hashes.Shake T) (r root : Node)
    (m : Slice Std.U8) :
    ∃ o, hashes.Shake.Insts.Slh_verifyHashes.h_msg inst self r root m = ok o ∧
      bytes o.val = (Fips205.shake_128s SHAKE256).Hmsg (bytes r.val) (bytes self.pk_seed.val)
        (bytes root.val) (bytes m.val) := by
  obtain ⟨t0, e0, r0⟩ := h.new
  obtain ⟨t1, e1, r1⟩ := h.update _ _ (Array.to_slice r) r0
  obtain ⟨t2, e2, r2⟩ := h.update _ _ (Array.to_slice self.pk_seed) r1
  obtain ⟨t3, e3, r3⟩ := h.update _ _ (Array.to_slice root) r2
  obtain ⟨t4, e4, r4⟩ := h.update _ _ m r3
  obtain ⟨o, e5, hl, ho⟩ := h.finish _ _ (Array.to_slice (Array.repeat 30#usize 0#u8)) r4
  unfold hashes.Shake.Insts.Slh_verifyHashes.h_msg
  simp only [lift, bind_ok, e0, e1, e2, e3, e4, Array.to_slice_mut]
  refine ⟨Array.from_slice (Array.repeat 30#usize 0#u8) o, ?_, ?_⟩
  · exact into_array _ e5
  rw [Array.from_slice_val _ _ (by rw [hl]; simp), ho]
  simp [Fips205.shake_128s, Fips205.m]

theorem shake_implements : ShakeImplementsStmt := by
  rintro T inst SHAKE256 ⟨Read, h⟩ seed
  obtain ⟨t0, e0, r0⟩ := h.new
  obtain ⟨t1, e1, r1⟩ := h.update _ _ (Array.to_slice seed) r0
  refine ⟨⟨t1, seed⟩, ?_, ?_⟩
  · show hashes.Shake.Insts.Slh_verifyHashes.new inst seed = _
    unfold hashes.Shake.Insts.Slh_verifyHashes.new
    simp only [lift, bind_ok, e0, e1]
  · have rd := shake_hash_spec h ⟨t1, seed⟩ (bytes seed.val) (by simpa using r1)
    constructor
    · exact fun r root m => shake_h_msg_spec h ⟨t1, seed⟩ r root m
    · intro a m
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice (Array.make 1#usize [m]))
      exact ⟨o, by simpa only [hashes.Shake.Insts.Slh_verifyHashes.f, lift, bind_ok] using e, by rw [ho, join_one]; rfl⟩
    · intro a l r
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice (Array.make 2#usize [l, r]))
      exact ⟨o, by simpa only [hashes.Shake.Insts.Slh_verifyHashes.h, lift, bind_ok] using e, by rw [ho, join_two]; rfl⟩
    · intro a m
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice m)
      exact ⟨o, by simpa only [hashes.Shake.Insts.Slh_verifyHashes.t_len, lift, bind_ok] using e, by rw [ho, Array.val_to_slice]; rfl⟩
    · intro a m
      obtain ⟨o, e, ho⟩ := rd a (Array.to_slice m)
      exact ⟨o, by simpa only [hashes.Shake.Insts.Slh_verifyHashes.t_k, lift, bind_ok] using e, by rw [ho, Array.val_to_slice]; rfl⟩

end

/-! ## Both together -/

theorem verify_sha2_matches : VerifySha2MatchesStmt := fun inst SHA256 h pk msg sig =>
  verify_matches _ _ (sha2_implements inst SHA256 h) pk msg sig

theorem verify_shake_matches : VerifyShakeMatchesStmt := fun inst SHAKE256 h pk msg sig =>
  verify_matches _ _ (shake_implements inst SHAKE256 h) pk msg sig

end SlhVerifyAeneas

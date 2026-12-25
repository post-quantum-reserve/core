import SlhVerifyAeneas.Statements
import SlhVerifyAeneas.Math

/-! Bytes, nodes, addresses and digits: the Rust helpers against the standard's. -/

open Aeneas Aeneas.Std Result ControlFlow
open slh_verify

namespace SlhVerifyAeneas

abbrev Node := Array Std.U8 16#usize

theorem returns {α : Type} {x : Result α} {P : α → Prop} (h : x ⦃ a => P a ⦄) :
    ∃ a, x = ok a ∧ P a := by
  cases x with
  | ret a => exact ⟨a, rfl, (WP.spec_ok _).mp h⟩
  | vis e k => exact ((WP.spec_vis e k).mp h).elim
  | div => exact (WP.spec_div.mp h).elim

theorem of_returns {α : Type} {x : Result α} {P : α → Prop} (h : ∃ a, x = ok a ∧ P a) :
    x ⦃ a => P a ⦄ := by
  obtain ⟨a, rfl, h⟩ := h
  exact (WP.spec_ok _).mpr h

@[simp] theorem bytes_append (a b : List Std.U8) : bytes (a ++ b) = bytes a ++ bytes b := List.map_append
@[simp] theorem bytes_length (a : List Std.U8) : (bytes a).length = a.length := List.length_map _

theorem bytes_inj {a b : List Std.U8} (h : bytes a = bytes b) : a = b := by
  refine List.map_injective_iff.mpr (fun x y h => ?_) h
  have := congrArg UInt8.toNat h
  have hx : x.val < 256 := by scalar_tac
  have hy : y.val < 256 := by scalar_tac
  simp [Nat.mod_eq_of_lt hx, Nat.mod_eq_of_lt hy] at this
  scalar_tac

theorem byteAt_bytes (l : List Std.U8) (i : Nat) (h : i < l.length) :
    Fips205.byteAt (bytes l) i = (l[i]!).val := by
  have hb : l[i].val < 256 := by scalar_tac
  unfold Fips205.byteAt
  rw [getElem!_pos (bytes l) _ (by simpa using h), getElem!_pos l _ h]
  simp [bytes, Nat.mod_eq_of_lt hb]

theorem splice {l s : List Std.U8} {i : Nat} (h : i + s.length ≤ l.length) :
    l.setSlice! i s = l.take i ++ s ++ l.drop (i + s.length) := by
  unfold List.setSlice!
  simp only [Nat.min_eq_left (show s.length ≤ l.length - i by omega), List.take_length]

theorem slice_bytes (l : List Std.U8) (i j : Nat) : bytes (l.slice i j) = Fips205.slice (bytes l) i j := by
  simp [bytes, List.slice, Fips205.slice, List.map_take, List.map_drop]

@[step]
theorem node_at_spec (s : Slice Std.U8) (i : Std.Usize) (h : 16 * i.val + 16 ≤ s.val.length) :
    node_at s i ⦃ r => bytes r.val = Fips205.slice (bytes s.val) (16 * i.val) (16 * i.val + 16) ⦄ := by
  have := s.property
  unfold node_at
  step as ⟨start, hs⟩
  step as ⟨s1, back, hs1, hback⟩
  step as ⟨e, he⟩
  step as ⟨s2, hs2, hl⟩
  step as ⟨s3, hs3⟩
  rw [hback, Array.from_slice_val _ _ (by rw [hs3]; simpa [he] using hl), hs3, hs2, slice_bytes, he, hs]

/-! ## Addresses -/

theorem be_bytes : ∀ (l : Nat) {w : Nat} (v : BitVec w), w = 8 * l →
    bytes ((v.toBEBytes).map (@UScalar.mk UScalarTy.U8)) = Fips205.toByte v.toNat l
  | 0, _, v, rfl => by simp [BitVec.toBEBytes, BitVec.toLEBytes, bytes, Fips205.toByte]
  | l + 1, w, v, h => by
    have hv := v.isLt
    have hd : v.toNat / 256 < 2 ^ (w - 8) := by
      apply Nat.div_lt_of_lt_mul
      rw [show (256:Nat) = 2 ^ 8 from rfl, ← Nat.pow_add, show 8 + (w - 8) = w by omega]
      exact hv
    have ih := be_bytes l ((v >>> 8).setWidth (w - 8)) (by omega)
    unfold BitVec.toBEBytes at *
    unfold BitVec.toLEBytes
    rw [ite_eq_left (by omega), List.reverse_cons, List.map_append, bytes_append]
    rw [ih, Fips205.toByte]
    congr 1
    · rw [BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow,
        show (2:Nat) ^ 8 = 256 from rfl, Nat.mod_eq_of_lt hd]
    · simp only [List.map_cons, List.map_nil, bytes, UScalar.val]
      congr 2
      exact BitVec.toNat_setWidth ..

theorem u32_be (x : Std.U32) : bytes (x.bv.toBEBytes.map (@UScalar.mk UScalarTy.U8)) = Fips205.toByte x.val 4 :=
  be_bytes 4 x.bv rfl
theorem u64_be (x : Std.U64) : bytes (x.bv.toBEBytes.map (@UScalar.mk UScalarTy.U8)) = Fips205.toByte x.val 8 :=
  be_bytes 8 x.bv rfl

theorem toByte_12 (t : Nat) (h : t < 2 ^ 64) :
    Fips205.toByte t 12 = List.replicate 4 0 ++ Fips205.toByte t 8 := by
  have e : t / 256 / 256 / 256 / 256 / 256 / 256 / 256 / 256 = 0 := by omega
  simp [Fips205.toByte, e]

/-- The 32 bytes of a Rust address. -/
def encA (A : Address) : Fips205.Bytes :=
  Fips205.enc A.layer.val A.tree.val A.kind.val A.word1.val A.word2.val A.word3.val

/-- `out[start..end].copy_from_slice(..)` on an array. -/
theorem index_mut_spec {N : Std.Usize} (out : Std.Array Std.U8 N) (r : core.ops.range.Range Std.Usize)
    (h1 : r.start.val ≤ r.end.val) (h2 : r.end.val ≤ N.val) :
    core.array.Array.index_mut (core.ops.index.IndexMutSlice
      (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) out r
    ⦃ (s : Slice Std.U8) (back : Slice Std.U8 → Std.Array Std.U8 N) => s.val.length = r.end.val - r.start.val ∧
      ∀ s2 : Slice Std.U8, s2.val.length = r.end.val - r.start.val →
        (back s2).val = out.val.take r.start.val ++ (s2.val ++ out.val.drop r.end.val) ⦄ := by
  have hN : out.val.length = N.val := by simp
  unfold core.array.Array.index_mut
  simp only [core.ops.index.IndexMutSlice, core.slice.index.Slice.index_mut, core.slice.index.SliceIndexRangeUsizeSlice]
  step as ⟨s, hs, hl, hback⟩
  refine ⟨by simpa using hl, fun s2 h => ?_⟩
  have e : ((Array.to_slice out).setSlice! r.start.val s2.val).val =
      out.val.take r.start.val ++ (s2.val ++ out.val.drop r.end.val) := by
    rw [show ((Array.to_slice out).setSlice! r.start.val s2.val).val = (Array.to_slice out).val.setSlice! r.start.val s2.val by simp [Slice.setSlice!], Array.val_to_slice, splice (by omega), List.append_assoc, h,
      show r.start.val + (r.end.val - r.start.val) = r.end.val by omega]
  rw [hback, Array.from_slice_val _ _ (by rw [e]; simp; omega), e]

@[step]
theorem address_bytes_spec (A : Address) : Address.bytes A ⦃ o => bytes o.val = encA A ⦄ := by
  unfold Address.bytes
  simp only [lift, bind_ok]
  step with index_mut_spec as ⟨s1, b1, l1, e1⟩
  have c1 : (Array.to_slice (core.num.U32.to_be_bytes A.layer)).val.length = 4 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l1.trans c1.symm) as ⟨u1, hu1⟩
  subst hu1
  replace e1 := e1 _ c1
  rw [Array.val_to_slice] at e1
  clear l1 c1
  step with index_mut_spec as ⟨s2, b2, l2, e2⟩
  have c2 : (Array.to_slice (core.num.U64.to_be_bytes A.tree)).val.length = 8 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l2.trans c2.symm) as ⟨u2, hu2⟩
  subst hu2
  replace e2 := e2 _ c2
  rw [Array.val_to_slice] at e2
  clear l2 c2
  step with index_mut_spec as ⟨s3, b3, l3, e3⟩
  have c3 : (Array.to_slice (core.num.U32.to_be_bytes A.kind)).val.length = 4 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l3.trans c3.symm) as ⟨u3, hu3⟩
  subst hu3
  replace e3 := e3 _ c3
  rw [Array.val_to_slice] at e3
  clear l3 c3
  step with index_mut_spec as ⟨s4, b4, l4, e4⟩
  have c4 : (Array.to_slice (core.num.U32.to_be_bytes A.word1)).val.length = 4 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l4.trans c4.symm) as ⟨u4, hu4⟩
  subst hu4
  replace e4 := e4 _ c4
  rw [Array.val_to_slice] at e4
  clear l4 c4
  step with index_mut_spec as ⟨s5, b5, l5, e5⟩
  have c5 : (Array.to_slice (core.num.U32.to_be_bytes A.word2)).val.length = 4 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l5.trans c5.symm) as ⟨u5, hu5⟩
  subst hu5
  replace e5 := e5 _ c5
  rw [Array.val_to_slice] at e5
  clear l5 c5
  step with index_mut_spec as ⟨s6, b6, l6, e6⟩
  have c6 : (Array.to_slice (core.num.U32.to_be_bytes A.word3)).val.length = 4 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l6.trans c6.symm) as ⟨u6, hu6⟩
  subst hu6
  replace e6 := e6 _ c6
  rw [Array.val_to_slice] at e6
  clear l6 c6
  have hr : (Array.repeat 32#usize 0#u8).val = List.replicate 32 0#u8 := by simp
  rw [e6, e5, e4, e3, e2, e1, hr]
  have b32 : ∀ x : Std.U32, bytes (core.num.U32.to_be_bytes x).val = Fips205.toByte x.val 4 := fun x => by
    rw [core.num.U32.to_be_bytes, Array.from_val]; exact u32_be x
  have b64 : ∀ x : Std.U64, bytes (core.num.U64.to_be_bytes x).val = Fips205.toByte x.val 8 := fun x => by
    rw [core.num.U64.to_be_bytes, Array.from_val]; exact u64_be x
  have ht : A.tree.val < 2 ^ 64 := by scalar_tac
  simp [List.take_append, List.drop_append, List.take_of_length_le, b32, encA,
    Fips205.enc, toByte_12 _ ht]
  have h0 : ∀ l : List Std.U8, bytes (0#u8 :: l) = 0 :: bytes l := fun l => by simp [bytes]
  simp only [h0, bytes_append, b32, b64]

theorem u32_size : U32.size = 4294967296 := by simp [U32.size, U32.numBits]

/-! ## Digits -/

@[step]
theorem digit4_spec (m : Node) (i : Std.Usize) (h : i.val < 32) :
    digit4 m i ⦃ o => o.val = Fips205.digit4 (bytes m.val) i.val ⦄ := by
  unfold digit4
  have hl : m.val.length = 16 := by simp
  step as ⟨i1, h1⟩
  step as ⟨b, hb⟩
  simp only [lift, bind_ok]
  step as ⟨i3, h3⟩
  have e : (UScalar.cast UScalarTy.U32 b).val = Fips205.byteAt (bytes m.val) (i.val / 2) := by
    rw [byteAt_bytes _ _ (by omega), U8.cast_U32_val_eq, hb, getElem!_pos _ _ (by omega)]
    simp [h1]
  unfold Fips205.digit4
  split
  · rename_i h0
    rw [ite_eq_left (by rw [← h3, h0]; rfl)]
    step as ⟨o, ho⟩
    rw [ho, e, Nat.shiftRight_eq_div_pow]
  · rename_i h0
    rw [ite_eq_right (by rw [← h3]; exact fun h => h0 (UScalar.eq_of_val_eq h))]
    refine (WP.spec_ok _).mpr ?_
    rw [UScalar.val_and, e, show (15#u32).val = 2 ^ 4 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]

@[step]
theorem digit12_spec (m : Array Std.U8 30#usize) (i : Std.Usize) (h : i.val < 14) :
    digit12 m i ⦃ o => o.val = Fips205.digit12 (bytes m.val) i.val ⦄ := by
  unfold digit12
  have hl : m.val.length = 30 := by simp
  have at' : ∀ (b : Std.U8) (j : Nat), (hj : j < 30) → b = m.val[j]'(by omega) →
      (UScalar.cast UScalarTy.U32 b).val = Fips205.byteAt (bytes m.val) j := by
    intro b j hj hb
    rw [byteAt_bytes _ _ (by omega), U8.cast_U32_val_eq, hb, getElem!_pos _ _ (by omega)]
  step as ⟨i1, h1⟩
  step as ⟨st, hst⟩
  step as ⟨i2, h2⟩
  step as ⟨b, hb⟩
  simp only [lift, bind_ok]
  step as ⟨i4, h4⟩
  have hm := at' b (3 * (i.val / 2) + 1) (by omega) (by rw [hb]; simp [h2, hst, h1])
  have b0 := Fips205.byteAt_lt (bytes m.val) (3 * (i.val / 2))
  have b1 := Fips205.byteAt_lt (bytes m.val) (3 * (i.val / 2) + 1)
  have b2 := Fips205.byteAt_lt (bytes m.val) (3 * (i.val / 2) + 2)
  unfold Fips205.digit12
  split
  · rename_i h0
    rw [ite_eq_left (by rw [← h4, h0]; rfl)]
    step as ⟨c, hc⟩
    have hf := at' c (3 * (i.val / 2)) (by omega) (by rw [hc]; simp [hst, h1])
    step as ⟨i7, h7⟩
    step as ⟨i8, h8⟩
    rw [UScalar.val_or, h7, h8, hf, hm, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt (by
      rw [Nat.shiftLeft_eq]; have := u32_size; omega), ← Nat.shiftLeft_add_eq_or_of_lt (by omega), Nat.shiftLeft_eq]
  · rename_i h0
    rw [ite_eq_right (by rw [← h4]; exact fun h => h0 (UScalar.eq_of_val_eq h))]
    have ha : (UScalar.cast UScalarTy.U32 b &&& 15#u32).val =
        Fips205.byteAt (bytes m.val) (3 * (i.val / 2) + 1) % 16 := by
      rw [UScalar.val_and, hm, show (15#u32).val = 2 ^ 4 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    step as ⟨i6, h6⟩
    step as ⟨i7, h7⟩
    step as ⟨c, hc⟩
    have hf := at' c (3 * (i.val / 2) + 2) (by omega) (by rw [hc]; simp [h7, hst, h1])
    rw [UScalar.val_or, h6, hf, ha, Nat.mod_eq_of_lt (by
      rw [Nat.shiftLeft_eq]; have := u32_size; omega), ← Nat.shiftLeft_add_eq_or_of_lt (by omega), Nat.shiftLeft_eq]

end SlhVerifyAeneas

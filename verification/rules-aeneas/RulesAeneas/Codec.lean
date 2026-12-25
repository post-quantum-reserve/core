import RulesAeneas.NBits
import RulesAeneas.Bytes
import WireCodec.CodecProofs

/-!
`BlockHeader::read` in `codec.rs` against `headerCodec` in `CodecSpec.lean`.

One theorem per type, each saying `Agrees`, so the readers that are left in `codec.rs` can use the
same shape.
-/

open Aeneas Aeneas.Std Result
open core_types

namespace RulesAeneas

theorem bytes_take (l : List Std.U8) (n : Nat) : bytes (l.take n) = (bytes l).take n :=
  List.map_take

theorem bytes_drop (l : List Std.U8) (n : Nat) : bytes (l.drop n) = (bytes l).drop n :=
  List.map_drop

theorem bytes_length (l : List Std.U8) : (bytes l).length = l.length := List.length_map _

@[step]
theorem take_spec (r : codec.Reader) (n : Std.Usize) :
    codec.Reader.take r n ⦃ out r' =>
      if n.val ≤ r.rest.val.length then
        ∃ s, out = .Ok s ∧ s.val = r.rest.val.take n ∧ r'.rest.val = r.rest.val.drop n
      else out = .Err codec.CodecError.UnexpectedEnd ⦄ := by
  unfold codec.Reader.take
  by_cases h : n.val ≤ r.rest.val.length
  · simp only [h, ↓reduceIte]
    rw [ite_eq_right (by simp; omega)]
    step as ⟨hd, tl, h1, h2, h3, h4⟩
    exact ⟨_, rfl, h3, h4⟩
  · simp only [h, ↓reduceIte]
    rw [ite_eq_left (by simp; omega)]
    simp

theorem fixed_some {n : Nat} {l : List Std.U8} (h : n ≤ l.length) :
    (WireCodec.fixedCodec n).decode (bytes l) =
      some (⟨bytes (l.take n), by rw [bytes_length, List.length_take]; omega⟩, bytes (l.drop n)) := by
  have hl : ((bytes l).take n).length = n := by rw [List.length_take, bytes_length]; omega
  simp only [WireCodec.fixedCodec]
  rw [dite_eq_left hl]
  simp only [bytes_take, bytes_drop]

theorem fixed_none {n : Nat} {l : List Std.U8} (h : ¬ n ≤ l.length) :
    (WireCodec.fixedCodec n).decode (bytes l) = none := by
  have hl : ¬ ((bytes l).take n).length = n := by rw [List.length_take, bytes_length]; omega
  simp only [WireCodec.fixedCodec]
  rw [dite_eq_right hl]

/-- `Reader::array` takes the next `N` bytes, or fails. -/
@[step]
theorem array_spec (N : Std.Usize) (r : codec.Reader) :
    codec.Reader.array N r ⦃ out r' =>
      if N.val ≤ r.rest.val.length then
        ∃ a : Std.Array Std.U8 N, out = .Ok a ∧ a.val = r.rest.val.take N.val ∧
          r'.rest.val = r.rest.val.drop N.val
      else ∃ e, out = .Err e ⦄ := by
  unfold codec.Reader.array
  step as ⟨s, back, hs, hback⟩
  step as ⟨o, r1, ho⟩
  by_cases h : N.val ≤ r.rest.val.length
  · simp only [h, ↓reduceIte] at ho ⊢
    obtain ⟨t, rfl, ht, hr⟩ := ho
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
    step as ⟨s1, hs1⟩
    refine ⟨_, rfl, ?_, hr⟩
    have hl : t.val.length = N.val := by rw [ht, List.length_take]; omega
    rw [hback, hs1, Array.from_slice_val _ _ (by scalar_tac), ht]
  · simp only [h, ↓reduceIte] at ho ⊢
    subst ho
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

@[step]
theorem hash_read_spec (r : codec.Reader) :
    ArrayU8N.Insts.Core_typesCodecWire.read 32#usize r ⦃ out r' =>
      Agrees (fun (a : WireCodec.Hash32) (v : Std.Array Std.U8 32#usize) => bytes v.val = a.1)
        (WireCodec.hashCodec.decode (bytes r.rest.val)) (out, r') ⦄ := by
  unfold ArrayU8N.Insts.Core_typesCodecWire.read
  step as ⟨o, r1, ho⟩
  unfold WireCodec.hashCodec
  by_cases h : 32 ≤ r.rest.val.length
  · rw [ite_eq_left h] at ho
    obtain ⟨a, rfl, ha, hr⟩ := ho
    rw [fixed_some h]
    exact ⟨_, _, rfl, congrArg bytes ha, congrArg bytes hr⟩
  · rw [ite_eq_right h] at ho
    obtain ⟨e, rfl⟩ := ho
    rw [fixed_none h]
    exact ⟨_, _, rfl⟩

theorem leVal_eq : ∀ l : List Std.U8, leVal (l.map U8.bv) = WireCodec.leValue (bytes l)
  | [] => rfl
  | b :: l => by
    have hb : (byte b).toNat = BitVec.toNat (w := 8) b.bv := byte_toNat b
    simp only [bytes, List.map_cons, leVal, WireCodec.leValue]
    rw [hb, leVal_eq l]; rfl

theorem u32_from_le (a : Std.Array Std.U8 4#usize) :
    (core.num.U32.from_le_bytes a).val = WireCodec.leValue (bytes a.val) := by
  rw [← leVal_eq, ← fromLEBytes_toNat]; rfl

theorem u64_from_le (a : Std.Array Std.U8 8#usize) :
    (core.num.U64.from_le_bytes a).val = WireCodec.leValue (bytes a.val) := by
  rw [← leVal_eq, ← fromLEBytes_toNat]; rfl

theorem uint_some {k : Nat} {l : List Std.U8} (h : k ≤ l.length)
    (hv : WireCodec.leValue (bytes (l.take k)) < 256 ^ k) :
    (WireCodec.uintCodec k).decode (bytes l) =
      some (⟨WireCodec.leValue (bytes (l.take k)), hv⟩, bytes (l.drop k)) := by
  have hc : k ≤ (bytes l).length ∧ WireCodec.leValue ((bytes l).take k) < 256 ^ k :=
    ⟨by rw [bytes_length]; exact h, by rw [← bytes_take]; exact hv⟩
  simp only [WireCodec.uintCodec]
  rw [dite_eq_left hc]
  simp only [bytes_take, bytes_drop]

theorem uint_none {k : Nat} {l : List Std.U8} (h : ¬ k ≤ l.length) :
    (WireCodec.uintCodec k).decode (bytes l) = none := by
  simp only [WireCodec.uintCodec]
  rw [dite_eq_right (by rw [bytes_length]; exact fun hc => h hc.1)]

@[step]
theorem u32_read_spec (r : codec.Reader) :
    U32.Insts.Core_typesCodecWire.read r ⦃ out r' =>
      Agrees (fun (a : WireCodec.U32) (v : Std.U32) => v.val = a.1)
        (WireCodec.u32Codec.decode (bytes r.rest.val)) (out, r') ⦄ := by
  unfold U32.Insts.Core_typesCodecWire.read
  step as ⟨o, r1, ho⟩
  unfold WireCodec.u32Codec
  by_cases h : 4 ≤ r.rest.val.length
  · rw [ite_eq_left h] at ho
    obtain ⟨a, rfl, ha, hr⟩ := ho
    have hv := u32_from_le a
    have hlt : (core.num.U32.from_le_bytes a).val < 256 ^ 4 := by scalar_tac
    rw [hv, ha] at hlt
    rw [uint_some h hlt]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok, lift]
    refine (WP.spec_ok _).mpr ⟨_, _, rfl, hv.trans (by rw [ha]), congrArg bytes hr⟩
  · rw [ite_eq_right h] at ho
    obtain ⟨e, rfl⟩ := ho
    rw [uint_none h]
    simp [core.result.Result.Insts.CoreOpsTry.branch, Agrees,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

@[step]
theorem u64_read_spec (r : codec.Reader) :
    U64.Insts.Core_typesCodecWire.read r ⦃ out r' =>
      Agrees (fun (a : WireCodec.U64) (v : Std.U64) => v.val = a.1)
        (WireCodec.u64Codec.decode (bytes r.rest.val)) (out, r') ⦄ := by
  unfold U64.Insts.Core_typesCodecWire.read
  step as ⟨o, r1, ho⟩
  unfold WireCodec.u64Codec
  by_cases h : 8 ≤ r.rest.val.length
  · rw [ite_eq_left h] at ho
    obtain ⟨a, rfl, ha, hr⟩ := ho
    have hv := u64_from_le a
    have hlt : (core.num.U64.from_le_bytes a).val < 256 ^ 8 := by scalar_tac
    rw [hv, ha] at hlt
    rw [uint_some h hlt]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok, lift]
    refine (WP.spec_ok _).mpr ⟨_, _, rfl, hv.trans (by rw [ha]), congrArg bytes hr⟩
  · rw [ite_eq_right h] at ho
    obtain ⟨e, rfl⟩ := ho
    rw [uint_none h]
    simp [core.result.Result.Insts.CoreOpsTry.branch, Agrees,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

/-- What the three facts of `Agrees` say once the decoder's answer is known. -/
theorem agrees_none {α ρ : Type} {R : α → ρ → Prop}
    {out : core.result.Result ρ codec.CodecError × codec.Reader} (h : Agrees R none out) :
    ∃ e r, out = (.Err e, r) := h

theorem agrees_some {α ρ : Type} {R : α → ρ → Prop} {a : α} {rest : WireCodec.Bytes}
    {out : core.result.Result ρ codec.CodecError × codec.Reader} (h : Agrees R (some (a, rest)) out) :
    ∃ v r, out = (.Ok v, r) ∧ R a v ∧ bytes r.rest.val = rest := h

theorem max_timestamp : codec.MAX_CONSENSUS_TIMESTAMP ⦃ m => m.val = WireCodec.MAX_CONSENSUS_TIMESTAMP ⦄ := by
  unfold codec.MAX_CONSENSUS_TIMESTAMP
  step as ⟨i, hi⟩
  rw [hi]; simp [WireCodec.MAX_CONSENSUS_TIMESTAMP, U64.size_eq]

@[step]
theorem timestamp_new_spec (t : Std.U64) :
    codec.Timestamp.new t ⦃ o =>
      if t.val ≤ WireCodec.MAX_CONSENSUS_TIMESTAMP then o = .Ok t else ∃ e, o = .Err e ⦄ := by
  unfold codec.Timestamp.new
  step with max_timestamp as ⟨m, hm⟩
  by_cases h : t.val ≤ WireCodec.MAX_CONSENSUS_TIMESTAMP
  · simp only [h, ↓reduceIte]
    rw [ite_eq_left (by rw [UScalar.le_equiv, hm]; exact h)]
    exact (WP.spec_ok _).mpr rfl
  · simp only [h, ↓reduceIte]
    rw [ite_eq_right (by rw [UScalar.le_equiv, hm]; exact h)]
    exact (WP.spec_ok _).mpr ⟨_, rfl⟩

@[step]
theorem nbits_new_spec (n : Std.U32) :
    codec.NBits.new n ⦃ o =>
      if WireCodec.canonicalNBits n.val = true then o = .Ok n else ∃ e, o = .Err e ⦄ := by
  unfold codec.NBits.new
  step as ⟨o, ho⟩
  split at ho
  · next hc =>
    simp only [hc, ↓reduceIte]
    cases o with
    | none => simp at ho
    | some v => exact (WP.spec_ok _).mpr rfl
  · next hc =>
    simp only [hc, ↓reduceIte]
    cases o with
    | none => exact (WP.spec_ok _).mpr ⟨_, rfl⟩
    | some v => simp at ho

@[step]
theorem timestamp_read_spec (r : codec.Reader) :
    codec.Timestamp.Insts.Core_typesCodecWire.read r ⦃ out r' =>
      Agrees (fun (a : WireCodec.Timestamp) (v : Std.U64) => v.val = a.1.1)
        (WireCodec.timestampCodec.decode (bytes r.rest.val)) (out, r') ⦄ := by
  unfold codec.Timestamp.Insts.Core_typesCodecWire.read
  step as ⟨o, r1, ho⟩
  simp only [WireCodec.timestampCodec, WireCodec.refineCodec]
  cases hd : WireCodec.u64Codec.decode (bytes r.rest.val) with
  | none =>
    rw [hd] at ho
    obtain ⟨e, r2, h⟩ := agrees_none ho
    cases h
    simp [core.result.Result.Insts.CoreOpsTry.branch, Agrees,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  | some p =>
    obtain ⟨a, rest⟩ := p
    rw [hd] at ho
    obtain ⟨v, r2, h, hv, hr⟩ := agrees_some ho
    cases h
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
    step as ⟨o, ho⟩
    by_cases hc : v.val ≤ WireCodec.MAX_CONSENSUS_TIMESTAMP
    · rw [ite_eq_left hc] at ho
      rw [dite_eq_left (by rw [decide_eq_true_iff, ← hv]; exact hc)]
      exact ⟨_, _, by rw [ho], hv, hr⟩
    · rw [ite_eq_right hc] at ho
      rw [dite_eq_right (by rw [decide_eq_true_iff, ← hv]; exact hc)]
      obtain ⟨e, rfl⟩ := ho
      exact ⟨_, _, rfl⟩

@[step]
theorem nbits_read_spec (r : codec.Reader) :
    codec.NBits.Insts.Core_typesCodecWire.read r ⦃ out r' =>
      Agrees (fun (a : WireCodec.NBits) (v : Std.U32) => v.val = a.1.1)
        (WireCodec.nBitsCodec.decode (bytes r.rest.val)) (out, r') ⦄ := by
  unfold codec.NBits.Insts.Core_typesCodecWire.read
  step as ⟨o, r1, ho⟩
  simp only [WireCodec.nBitsCodec, WireCodec.refineCodec]
  cases hd : WireCodec.u32Codec.decode (bytes r.rest.val) with
  | none =>
    rw [hd] at ho
    obtain ⟨e, r2, h⟩ := agrees_none ho
    cases h
    simp [core.result.Result.Insts.CoreOpsTry.branch, Agrees,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  | some p =>
    obtain ⟨a, rest⟩ := p
    rw [hd] at ho
    obtain ⟨v, r2, h, hv, hr⟩ := agrees_some ho
    cases h
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
    step as ⟨o, ho⟩
    by_cases hc : WireCodec.canonicalNBits v.val = true
    · rw [ite_eq_left hc] at ho
      rw [dite_eq_left (by rw [← hv]; exact hc)]
      exact ⟨_, _, by rw [ho], hv, hr⟩
    · rw [ite_eq_right hc] at ho
      rw [dite_eq_right (by rw [← hv]; exact hc)]
      obtain ⟨e, rfl⟩ := ho
      exact ⟨_, _, rfl⟩

@[step]
theorem literal_spec (r : codec.Reader) (want : Slice Std.U8) :
    codec.Reader.literal r want ⦃ out r' =>
      if (bytes r.rest.val).take want.val.length = bytes want.val then
        out = .Ok () ∧ bytes r'.rest.val = (bytes r.rest.val).drop want.val.length
      else ∃ e, out = .Err e ⦄ := by
  unfold codec.Reader.literal
  step as ⟨o, r1, ho⟩
  rw [show (Slice.len want).val = want.val.length from Slice.len_val want] at ho
  by_cases h : want.val.length ≤ r.rest.val.length
  · rw [ite_eq_left h] at ho
    obtain ⟨s, rfl, hs, hr⟩ := ho
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
    step with core.slice.cmp.PartialEqSlice.eq_homo_spec as ⟨b, hb⟩
    by_cases hw : s = want
    · have e : (bytes r.rest.val).take want.val.length = bytes want.val := by
        rw [← bytes_take, ← hs, hw]
      simp only [hb.mpr hw, e, ↓reduceIte]
      exact (WP.spec_ok _).mpr ⟨rfl, by rw [hr, bytes_drop]⟩
    · have e : ¬ (bytes r.rest.val).take want.val.length = bytes want.val := by
        rw [← bytes_take, ← hs]
        exact fun h => hw ((Slice.eq_iff _ _).mpr (bytes_inj h))
      rw [ite_eq_right (fun h => hw (hb.mp h))]
      simp only [e, ↓reduceIte]
      exact (WP.spec_ok _).mpr ⟨_, rfl⟩
  · rw [ite_eq_right h] at ho
    subst ho
    have e : ¬ (bytes r.rest.val).take want.val.length = bytes want.val := fun hc => by
      have := congrArg List.length hc
      rw [List.length_take, bytes_length, bytes_length] at this
      omega
    simp only [e, ↓reduceIte]
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

theorem version_one : bytes (Array.to_slice codec.VERSION_ONE).val = WireCodec.versionOne := by
  unfold codec.VERSION_ONE; rfl

/-- Finishes a branch of `BlockHeader::read` in which a field was refused. -/
macro "refused" : tactic => `(tactic|
  simp [core.result.Result.Insts.CoreOpsTry.branch, Agrees,
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual])

theorem header_read_spec (r : codec.Reader) :
    codec.BlockHeader.Insts.Core_typesCodecWire.read r ⦃ out r' =>
      Agrees SameHeader (WireCodec.headerCodec.decode (bytes r.rest.val)) (out, r') ⦄ := by
  unfold codec.BlockHeader.Insts.Core_typesCodecWire.read
  simp only [WireCodec.headerCodec, WireCodec.isoCodec, WireCodec.suffixed, WireCodec.seqCodec]
  step as ⟨o1, r1, h1⟩
  cases d1 : WireCodec.hashCodec.decode (bytes r.rest.val) with
  | none => rw [d1] at h1; obtain ⟨e, r', h⟩ := agrees_none h1; cases h; refused
  | some p1 =>
  obtain ⟨a1, b1⟩ := p1
  rw [d1] at h1; obtain ⟨v1, r', h, e1, rfl⟩ := agrees_some h1; cases h
  simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
  step as ⟨o2, r2, h2⟩
  cases d2 : WireCodec.hashCodec.decode (bytes r1.rest.val) with
  | none => rw [d2] at h2; obtain ⟨e, r', h⟩ := agrees_none h2; cases h; refused
  | some p2 =>
  obtain ⟨a2, b2⟩ := p2
  rw [d2] at h2; obtain ⟨v2, r', h, e2, rfl⟩ := agrees_some h2; cases h
  simp only [bind_ok]
  step as ⟨o3, r3, h3⟩
  cases d3 : WireCodec.hashCodec.decode (bytes r2.rest.val) with
  | none => rw [d3] at h3; obtain ⟨e, r', h⟩ := agrees_none h3; cases h; refused
  | some p3 =>
  obtain ⟨a3, b3⟩ := p3
  rw [d3] at h3; obtain ⟨v3, r', h, e3, rfl⟩ := agrees_some h3; cases h
  simp only [bind_ok]
  step as ⟨o4, r4, h4⟩
  cases d4 : WireCodec.hashCodec.decode (bytes r3.rest.val) with
  | none => rw [d4] at h4; obtain ⟨e, r', h⟩ := agrees_none h4; cases h; refused
  | some p4 =>
  obtain ⟨a4, b4⟩ := p4
  rw [d4] at h4; obtain ⟨v4, r', h, e4, rfl⟩ := agrees_some h4; cases h
  simp only [bind_ok]
  step as ⟨o5, r5, h5⟩
  cases d5 : WireCodec.timestampCodec.decode (bytes r4.rest.val) with
  | none => rw [d5] at h5; obtain ⟨e, r', h⟩ := agrees_none h5; cases h; refused
  | some p5 =>
  obtain ⟨a5, b5⟩ := p5
  rw [d5] at h5; obtain ⟨v5, r', h, e5, rfl⟩ := agrees_some h5; cases h
  simp only [bind_ok]
  step as ⟨o6, r6, h6⟩
  cases d6 : WireCodec.nBitsCodec.decode (bytes r5.rest.val) with
  | none => rw [d6] at h6; obtain ⟨e, r', h⟩ := agrees_none h6; cases h; refused
  | some p6 =>
  obtain ⟨a6, b6⟩ := p6
  rw [d6] at h6; obtain ⟨v6, r', h, e6, rfl⟩ := agrees_some h6; cases h
  simp only [bind_ok, lift]
  step as ⟨o7, r7, h7⟩
  rw [version_one, show (Array.to_slice codec.VERSION_ONE).val.length = 4 by simp] at h7
  rw [show WireCodec.versionOne.length = 4 from rfl]
  by_cases hv : (bytes r6.rest.val).take 4 = WireCodec.versionOne
  · rw [ite_eq_left hv] at h7
    obtain ⟨rfl, hr⟩ := h7
    simp only [hv, ↓reduceIte, bind_ok]
    exact (WP.spec_ok _).mpr ⟨_, _, rfl, ⟨e1, e2, e3, e4, e5, e6⟩, hr⟩
  · rw [ite_eq_right hv] at h7
    obtain ⟨e, rfl⟩ := h7
    simp only [hv, ↓reduceIte]
    refused

end RulesAeneas

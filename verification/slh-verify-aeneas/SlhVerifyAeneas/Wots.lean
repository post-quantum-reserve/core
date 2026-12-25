import SlhVerifyAeneas.Basics

/-! `chain_to_end`, `wots_digits` and `wots_pk_from_sig` against Algorithms 5 and 8. -/

open Aeneas Aeneas.Std Result ControlFlow
open slh_verify

namespace SlhVerifyAeneas

section
variable {T : Type} {inst : Hashes T} {t : T} {S : Fips205.HashFunctions} {seed : Fips205.Bytes}

theorem chain_spec (hb : Behaves inst t S seed) (x : Node) (start : Std.U32) (A : Address)
    (hs : start.val ≤ 15) :
    chain_to_end inst t x start A
    ⦃ r => bytes r.val = Fips205.chain S (bytes x.val) start.val (15 - start.val) seed (encA A) ⦄ := by
  unfold chain_to_end chain_to_end_loop Fips205.chain
  apply loop.spec_decr_nat
    (measure := fun (s : core.ops.range.Range Std.U32 × Address × Node) => 15 - s.1.start.val)
    (inv := fun s => s.1.end = 15#u32 ∧ start.val ≤ s.1.start.val ∧ s.1.start.val ≤ 15 ∧
      (List.range' start.val (s.1.start.val - start.val)).foldl (fun (ADRS, tmp) j =>
        (Fips205.setHashAddress ADRS j, S.F seed (Fips205.setHashAddress ADRS j) tmp))
        (encA A, bytes x.val) = (encA s.2.1, bytes s.2.2.val))
  · rintro ⟨⟨s, e⟩, A', tmp⟩ ⟨rfl, h1, h2, hinv⟩
    simp only at *
    unfold chain_to_end_loop.body
    step as ⟨opt, it', ho, hend⟩
    by_cases h : s.val < 15
    · rw [ite_eq_left (by simpa using h)] at ho
      obtain ⟨rfl, hs'⟩ := ho
      simp only
      step as ⟨a, ha⟩
      step with of_returns (hb.f a tmp) as ⟨r, hr⟩
      refine ⟨hend, by omega, by omega, ?_, by omega⟩
      rw [show it'.start.val - start.val = (s.val - start.val) + 1 by omega, List.range'_1_concat,
        List.foldl_append, hinv, show start.val + (s.val - start.val) = s.val by omega]
      simp only [List.foldl_cons, List.foldl_nil]
      have e : Fips205.setHashAddress (encA A') s.val = encA { A' with word3 := s } :=
        Fips205.setHash_enc ..
      rw [e, hr, ha]
    · rw [ite_eq_right (by simpa using h)] at ho
      obtain ⟨rfl, -⟩ := ho
      refine (WP.spec_ok _).mpr ?_
      rw [show s.val = 15 by omega] at hinv
      simp only [hinv]
  · exact ⟨rfl, Nat.le_refl _, hs, by simp⟩

theorem get_set {l : List Std.U32} {i j : Nat} (v : Std.U32) (hi : i < l.length) :
    (l.set i v)[j]! = if i = j then v else l[j]! := by
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_set]
  split <;> simp_all

@[step]
theorem wots_digits_spec (m : Node) : wots_digits m
    ⦃ o => ∀ i, i < 35 → (o.val[i]!).val = (Fips205.wots_msg (bytes m.val))[i]! ∧ (o.val[i]!).val ≤ 15 ⦄ := by
  unfold wots_digits
  have hl : wots_digits_loop { start := 0#usize, «end» := 32#usize } m (Array.repeat 35#usize 0#u32) 0#u32
      ⦃ o => (∀ i, i < 32 → (o.1.val[i]!).val = Fips205.digit4 (bytes m.val) i) ∧
        o.2.val = Fips205.csum (bytes m.val) 32 ⦄ := by
    unfold wots_digits_loop
    apply loop.spec_decr_nat
      (measure := fun (s : core.ops.range.Range Std.Usize × Std.Array Std.U32 35#usize × Std.U32) =>
        32 - s.1.start.val)
      (inv := fun s => s.1.end = 32#usize ∧ s.1.start.val ≤ 32 ∧
        (∀ i, i < s.1.start.val → (s.2.1.val[i]!).val = Fips205.digit4 (bytes m.val) i) ∧
        s.2.2.val = Fips205.csum (bytes m.val) s.1.start.val)
    · rintro ⟨⟨s, e⟩, digits, c⟩ ⟨rfl, h2, hd, hc⟩
      simp only at *
      unfold wots_digits_loop.body
      step as ⟨opt, it', ho, hend⟩
      by_cases h : s.val < 32
      · rw [ite_eq_left (by simpa using h)] at ho
        obtain ⟨rfl, hs'⟩ := ho
        simp only
        have hlt := Fips205.digit4_lt (bytes m.val) s.val
        have hle := Fips205.csum_le (bytes m.val) s.val
        step as ⟨g, hg⟩
        step as ⟨i1, hi1⟩
        step as ⟨c1, hc1⟩
        step as ⟨a, ha⟩
        refine ⟨hend, by omega, ?_, ?_, by omega⟩
        · intro i hi
          rw [ha, Array.set_val_eq, get_set _ (by simp; omega)]
          split
          · rename_i e; rw [← e, hg]
          · exact hd i (by omega)
        · rw [hs', Fips205.csum_succ, hc1, hc, hi1, hg]
      · rw [ite_eq_right (by simpa using h)] at ho
        obtain ⟨rfl, -⟩ := ho
        refine (WP.spec_ok _).mpr ?_
        rw [show s.val = 32 by omega] at hd hc
        exact ⟨hd, hc⟩
    · exact ⟨rfl, by simp, by simp, by simp [Fips205.csum]⟩
  have hle := Fips205.csum_le (bytes m.val) 32
  step with hl as ⟨digits, c, hd, hc⟩
  step as ⟨i0, h0⟩
  step as ⟨d1, hd1⟩
  step as ⟨i1, h1⟩
  simp only [lift, bind_ok]
  step as ⟨d2, hd2⟩
  step as ⟨d3, hd3⟩
  have and15 : ∀ x : Std.U32, (x &&& 15#u32).val = x.val % 16 := fun x => by
    rw [UScalar.val_and, show (15#u32).val = 2 ^ 4 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  rename_i i hi
  rw [Fips205.wots_msg_eq, hd3, Array.set_val_eq, get_set _ (by simp [hd2, hd1]), hd2, Array.set_val_eq,
    get_set _ (by simp [hd1]), hd1, Array.set_val_eq, get_set _ (by simp)]
  by_cases h32 : i < 32
  · rw [ite_eq_right (by simp; omega), ite_eq_right (by simp; omega), ite_eq_right (by simp; omega), hd i h32,
      getElem!_pos _ _ (by simp; omega), List.getElem_append_left (by simpa using h32)]
    have := Fips205.digit4_lt (bytes m.val) i
    simp; omega
  · rw [getElem!_pos (_ ++ _) _ (by simp; omega), List.getElem_append_right (by simpa using h32)]
    have : i = 32 ∨ i = 33 ∨ i = 34 := by omega
    rcases this with rfl | rfl | rfl
    · simp [h0, hc, Nat.shiftRight_eq_div_pow]; omega
    · simp [and15, h1, hc, Nat.shiftRight_eq_div_pow]; omega
    · simp [and15, hc]; omega

/-- Writing node `i` extends the first `i` nodes by one. -/
theorem join_set (l : List Node) (i : Nat) (x : Node) (h : i < l.length) :
    join ((l.set i x).take (i + 1)) = join (l.take i) ++ bytes x.val := by
  rw [List.take_succ_eq_append_getElem (by simpa using h), List.take_set_of_le (Nat.le_refl i)]
  simp [join]

theorem wots_pk_spec (hb : Behaves inst t S seed) (sig : Slice Std.U8) («at» : Std.Usize) (m : Node)
    (A : Address) (hs : 16 * («at».val + 35) ≤ sig.val.length) :
    wots_pk_from_sig inst t sig «at» m A
    ⦃ r => bytes r.val = Fips205.wots_pkFromSig S
      (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + 35))) (bytes m.val) seed (encA A) ⦄ := by
  have hmax := sig.property
  unfold wots_pk_from_sig
  step as ⟨D, hD⟩
  let F := fun (s : Fips205.Bytes × Fips205.Bytes) (i : Nat) =>
    (Fips205.setChainAddress s.1 i, s.2 ++ Fips205.chain S
      (Fips205.slice (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + 35))) (i * 16) ((i + 1) * 16))
      (Fips205.wots_msg (bytes m.val))[i]! (15 - (Fips205.wots_msg (bytes m.val))[i]!) seed
      (Fips205.setChainAddress s.1 i))
  have hl : wots_pk_from_sig_loop inst { start := 0#usize, «end» := WOTS_CHAINS } t sig «at» D A
      (Array.repeat 35#usize (Array.repeat 16#usize 0#u8))
      ⦃ o => o.1.word1 = A.word1 ∧ o.1.layer = A.layer ∧ o.1.tree = A.tree ∧
        (List.range 35).foldl F (encA A, []) = (encA o.1, join o.2.val) ⦄ := by
    unfold wots_pk_from_sig_loop
    apply loop.spec_decr_nat
      (measure := fun (s : core.ops.range.Range Std.Usize × Address × Std.Array Node 35#usize) =>
        35 - s.1.start.val)
      (inv := fun s => s.1.end = 35#usize ∧ s.1.start.val ≤ 35 ∧
        s.2.1.word1 = A.word1 ∧ s.2.1.layer = A.layer ∧ s.2.1.tree = A.tree ∧
        (List.range s.1.start.val).foldl F (encA A, []) =
          (encA s.2.1, join (s.2.2.val.take s.1.start.val)))
    · rintro ⟨⟨s, e⟩, A', tmp⟩ ⟨rfl, h2, w1, w2, w3, hinv⟩
      simp only at *
      unfold wots_pk_from_sig_loop.body
      step as ⟨opt, it', ho, hend⟩
      by_cases h : s.val < 35
      · rw [ite_eq_left (by simpa using h)] at ho
        obtain ⟨rfl, hs'⟩ := ho
        obtain ⟨d1, d2⟩ := hD s.val h
        simp only [lift, bind_ok]
        step as ⟨i2, hi2⟩
        step as ⟨a, ha⟩
        step as ⟨i3, hi3⟩
        have hi3' : i3.val = (D.val[s.val]!).val := by rw [hi3, getElem!_pos _ _ (by simp; omega)]
        step with chain_spec hb a i3 _ (by omega) as ⟨r, hr⟩
        step as ⟨tmp', htmp⟩
        refine ⟨hend, by omega, w1, w2, w3, ?_, by omega⟩
        have hc : (UScalar.cast UScalarTy.U32 s).val = s.val := by
          rw [UScalar.cast_val_eq]; apply Nat.mod_eq_of_lt; simp; omega
        rw [hs', List.range_succ, List.foldl_append, hinv, htmp, Array.set_val_eq,
          join_set _ _ _ (by simp; omega)]
        simp only [List.foldl_cons, List.foldl_nil, F]
        have e : Fips205.setChainAddress (encA A') s.val =
            encA { A' with word2 := UScalar.cast UScalarTy.U32 s } := by
          simp only [encA, Fips205.setChain_enc, hc]
        rw [e, hr, ha, hi3', d1, Fips205.slice_slice _ _ _ _ _ (by omega)]
        congr 4 <;> omega
      · rw [ite_eq_right (by simpa using h)] at ho
        obtain ⟨rfl, -⟩ := ho
        refine (WP.spec_ok _).mpr ?_
        rw [show s.val = 35 by omega, List.take_of_length_le (by simp)] at hinv
        exact ⟨w1, w2, w3, hinv⟩
    · exact ⟨by simp [WOTS_CHAINS], by simp, rfl, rfl, rfl, by simp [join]⟩
  step with hl as ⟨A', tmp, w1, w2, w3, hf⟩
  step as ⟨a, ha⟩
  apply WP.spec_mono (of_returns (hb.t_len a tmp))
  intro r hr
  rw [hr, ha]
  have hw : A.word1.val < 2 ^ 32 := by scalar_tac
  have key : ∀ G : Fips205.Bytes × Fips205.Bytes → Nat → Fips205.Bytes × Fips205.Bytes, (∀ s i, G s i = F s i) →
      (List.range Fips205.len).foldl G (encA A, []) = (encA A', join tmp.val) := fun G h => by
    rw [show G = F from funext fun s => funext (h s)]; exact hf
  unfold Fips205.wots_pkFromSig
  extract_lets msg
  rw [key _ (by rintro ⟨_, _⟩ i; rfl)]
  simp only [encA, Fips205.setType_enc, Fips205.getKeyPair_enc _ _ _ _ _ _ (w1 ▸ hw), Fips205.setKeyPair_enc]
  simp [WOTS_PK, Fips205.WOTS_PK]

end
end SlhVerifyAeneas

import SlhVerifyAeneas.Trees

/-! `verify_internal` and `verify` against Algorithms 20 and 24. -/

open Aeneas Aeneas.Std Result ControlFlow
open slh_verify

namespace SlhVerifyAeneas

theorem to_int_spec (X : Slice Std.U8) (start e : Std.Usize) (h1 : start.val ≤ e.val)
    (h2 : e.val ≤ start.val + 8) (h3 : e.val ≤ X.val.length) :
    to_int X start e ⦃ r => r.val = Fips205.toInt (Fips205.slice (bytes X.val) start.val e.val) ⦄ := by
  have lt : ∀ Y : Fips205.Bytes, Fips205.toInt Y < 256 ^ Y.length := by
    intro Y
    induction Y using List.reverseRecOn with
    | nil => simp [Fips205.toInt]
    | append_singleton Y b ih =>
      have := b.toNat_lt
      rw [Fips205.toInt_append, List.length_append, List.length_singleton, Nat.pow_succ]; omega
  unfold to_int to_int_loop
  apply loop.spec_decr_nat
    (measure := fun (s : core.ops.range.Range Std.Usize × Std.U64) => e.val - s.1.start.val)
    (inv := fun s => s.1.end = e ∧ start.val ≤ s.1.start.val ∧ s.1.start.val ≤ e.val ∧
      s.2.val = Fips205.toInt (Fips205.slice (bytes X.val) start.val s.1.start.val))
  · rintro ⟨⟨s, e⟩, total⟩ ⟨rfl, a1, a2, hinv⟩
    simp only at *
    unfold to_int_loop.body
    step as ⟨opt, it', ho, hend⟩
    by_cases h : s.val < e.val
    · rw [ite_eq_left (by simpa using h)] at ho
      obtain ⟨rfl, hs'⟩ := ho
      have hb := lt (Fips205.slice (bytes X.val) start.val s.val)
      rw [Fips205.slice_length _ _ _ (by simp; omega), ← hinv] at hb
      have hb' : total.val < 2 ^ 56 := Nat.lt_of_lt_of_le hb (by
        rw [show (256:Nat) = 2 ^ 8 from rfl, ← Nat.pow_mul]
        exact Nat.pow_le_pow_right (by decide) (by omega))
      simp only
      step as ⟨i1, hi1⟩
      step as ⟨i2, hi2⟩
      simp only [lift, bind_ok]
      refine (WP.spec_ok _).mpr ?_
      simp only
      refine ⟨hend, by omega, by omega, ?_, by omega⟩
      have hs1 : Fips205.slice (bytes X.val) start.val (s.val + 1) =
          Fips205.slice (bytes X.val) start.val s.val ++ [(bytes X.val)[s.val]!] := by
        unfold Fips205.slice
        rw [show s.val + 1 - start.val = (s.val - start.val) + 1 by omega,
          List.take_succ_eq_append_getElem (by simp; omega), getElem!_pos _ _ (by simp; omega)]
        simp [show start.val + (s.val - start.val) = s.val by omega]
      have hbyte : ((bytes X.val)[s.val]!).toNat = i2.val := by
        have := byteAt_bytes X.val s.val (by omega)
        rw [Fips205.byteAt] at this
        rw [this, hi2, getElem!_pos _ _ (by omega)]
      have h2lt : i2.val < 2 ^ 8 := by scalar_tac
      rw [hs', hs1, Fips205.toInt_append, ← hinv, hbyte, UScalar.val_or, U8.cast_U64_val_eq, hi1,
        Nat.mod_eq_of_lt (by rw [Nat.shiftLeft_eq]; simp [U64.size, U64.numBits]; omega),
        ← Nat.shiftLeft_add_eq_or_of_lt h2lt, Nat.shiftLeft_eq]
      omega
    · rw [ite_eq_right (by simpa using h)] at ho
      obtain ⟨rfl, -⟩ := ho
      refine (WP.spec_ok _).mpr ?_
      rw [show s.val = e.val by omega] at hinv
      exact hinv
  · exact ⟨rfl, Nat.le_refl _, h1, by simp [Fips205.slice, Fips205.toInt]⟩

/-- The comparison of two lists of bytes, one pair after another. -/
theorem all_eq (f : Std.U8 × Std.U8 → Result Bool) (hf : ∀ x y, f (x, y) = ok (decide (x = y))) :
    ∀ l m : List Std.U8, l.length = m.length → List.allM f (l.zip m) = ok (decide (l = m))
  | [], [], _ => rfl
  | x :: l, y :: m, h => by
    have ih := all_eq f hf l m (by simpa using h)
    rw [List.zip_cons_cons, List.allM, hf]
    by_cases e : x = y
    · simp [e, ih]
    · simp [e]; rfl

theorem node_eq (a b : Node) :
    core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b = ok (bytes a.val == bytes b.val) := by
  unfold core.array.equality.PartialEqArray.eq
  rw [ite_eq_left (by simp), all_eq _ (fun x y => by simp [UScalar.eq_equiv]) _ _ (by simp)]
  congr 1
  by_cases e : a.val = b.val
  · simp [e]
  · simp only [e, decide_false]
    exact (beq_eq_false_iff_ne.mpr fun h => e (bytes_inj h)).symm

theorem verify_internal_matches : VerifyInternalMatchesStmt := by
  intro T inst S hi pk m sig
  suffices h : verify_internal inst pk m sig
      ⦃ r => r = Fips205.slh_verify_internal S (bytes m.val) (bytes sig.val) (bytes pk.val) ⦄ by
    obtain ⟨r, h, rfl⟩ := returns h; exact h
  have hsl : sig.val.length = 7856 := by simp
  have hpl : pk.val.length = 32 := by simp
  unfold verify_internal
  simp only [lift, bind_ok]
  step as ⟨root, hroot⟩
  step as ⟨sd, hsd⟩
  step with of_returns (hi sd) as ⟨t, ht⟩
  step as ⟨r, hr⟩
  step with of_returns (ht.h_msg r root m) as ⟨digest, hdigest⟩
  step with to_int_spec (Array.to_slice digest) 21#usize 28#usize (by simp) (by simp) (by simp) as ⟨i, hti⟩
  step as ⟨i1, hi1⟩
  step as ⟨tree, htree⟩
  step with to_int_spec (Array.to_slice digest) 28#usize 30#usize (by simp) (by simp) (by simp) as ⟨i2, hi2⟩
  step as ⟨i3, hi3⟩
  step with fors_spec ht (Array.to_slice sig) digest tree _ (by simp) as ⟨pf, hpf⟩
  step with hypertree_spec ht (Array.to_slice sig) pf tree _ (by simp) as ⟨top, htop⟩
  rw [node_eq, WP.spec_ok]
  have hc : (UScalar.cast UScalarTy.U32 i3).val = i2.val % 512 := by
    rw [UScalar.cast_val_eq, hi3]; apply Nat.mod_eq_of_lt; simp; omega
  simp only [Array.val_to_slice] at *
  simp at hroot hsd hr hti hi2
  unfold Fips205.slh_verify_internal
  rw [ite_eq_right (by simp [Fips205.n, Fips205.k, Fips205.a, Fips205.d, Fips205.h', Fips205.len, Fips205.len₁, Fips205.len₂])]
  simp only [ht_verify_eq, Fips205.enc_zero, Fips205.setTree_enc, Fips205.setType_enc, Fips205.setKeyPair_enc]
  have hi1' : i1.val = 2 ^ 54 := by rw [hi1]; simp [U64.size, U64.numBits]
  rw [htree, hi1', hc, hti, hi2, hdigest, hroot, hsd, hr] at hpf htop
  rw [hpf] at htop
  rw [htop, hroot]
  rfl

theorem verify_matches : VerifyMatchesStmt := by
  intro T inst S hi pk msg sig
  suffices h : verify inst pk msg sig
      ⦃ r => r = Fips205.slh_verify S (bytes msg.val) (bytes sig.val) [] (bytes pk.val) ⦄ by
    obtain ⟨r, h, rfl⟩ := returns h; exact h
  unfold verify
  simp only [lift, bind_ok]
  step with index_mut_spec as ⟨s1, b1, l1, e1⟩
  have c1 : (Array.to_slice msg).val.length = 32 := by simp
  step with core.slice.Slice.copy_from_slice.step_spec _ _ _ (l1.trans c1.symm) as ⟨u1, hu1⟩
  subst hu1
  replace e1 := e1 _ c1
  rw [Array.val_to_slice] at e1
  rw [verify_internal_matches inst S hi, WP.spec_ok, Fips205.slh_verify, ite_eq_right (by simp)]
  congr 1
  rw [Array.val_to_slice, e1]
  simp [Fips205.toByte, bytes]

end SlhVerifyAeneas

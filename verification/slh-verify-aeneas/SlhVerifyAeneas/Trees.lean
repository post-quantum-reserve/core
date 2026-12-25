import SlhVerifyAeneas.Wots

/-! `climb`, `xmss_pk_from_sig`, `hypertree_root` and `fors_pk_from_sig` against Algorithms 11, 13 and 17. -/

open Aeneas Aeneas.Std Result ControlFlow
open slh_verify

namespace SlhVerifyAeneas

section
variable {T : Type} {inst : Hashes T} {t : T} {S : Fips205.HashFunctions} {seed : Fips205.Bytes}

/-- The Rust keeps the index beside the address. The standard reads it back from the address. `idx`
is the number whose bits choose left or right: the index itself, or its last `height` bits. -/
theorem climb_spec (hb : Behaves inst t S seed) (sig : Slice Std.U8) («at» height : Std.Usize) (leaf : Node)
    (index : Std.U32) (A : Address) (idx b0 : Nat) (hh : height.val ≤ 32)
    (hs : 16 * («at».val + height.val) ≤ sig.val.length)
    (hidx : ∀ j, j < height.val → idx / 2 ^ j % 2 = index.val / 2 ^ j % 2) :
    climb inst t sig «at» height leaf index A
    ⦃ r => ∃ b c, Fips205.climb S idx (bytes leaf.val)
      (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + height.val))) height.val seed
      (Fips205.enc A.layer.val A.tree.val A.kind.val A.word1.val b0 index.val) =
      (Fips205.enc A.layer.val A.tree.val A.kind.val A.word1.val b c, bytes r.val) ⦄ := by
  have hmax := sig.property
  let F := fun (s : Fips205.Bytes × Fips205.Bytes) (j : Nat) =>
    if idx / 2 ^ j % 2 = 0 then
      let ADRS := Fips205.setTreeIndex (Fips205.setTreeHeight s.1 (j + 1))
        (Fips205.getTreeIndex (Fips205.setTreeHeight s.1 (j + 1)) / 2)
      (ADRS, S.H seed ADRS (s.2 ++ Fips205.slice
        (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + height.val))) (j * 16) ((j + 1) * 16)))
    else
      let ADRS := Fips205.setTreeIndex (Fips205.setTreeHeight s.1 (j + 1))
        ((Fips205.getTreeIndex (Fips205.setTreeHeight s.1 (j + 1)) - 1) / 2)
      (ADRS, S.H seed ADRS (Fips205.slice
        (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + height.val))) (j * 16) ((j + 1) * 16) ++ s.2))
  have key : ∀ G : Fips205.Bytes × Fips205.Bytes → Nat → Fips205.Bytes × Fips205.Bytes, (∀ s i, G s i = F s i) →
      ∀ l x, List.foldl G x l = List.foldl F x l := fun G h l x => by
    rw [show G = F from funext fun s => funext (h s)]
  unfold climb climb_loop Fips205.climb
  rw [key _ (by rintro ⟨_, _⟩ i; rfl)]
  apply loop.spec_decr_nat
    (measure := fun (s : core.ops.range.Range Std.Usize × Address × Node × Std.U32) =>
      height.val - s.1.start.val)
    (inv := fun s => s.1.end = height ∧ s.1.start.val ≤ height.val ∧
      s.2.1.layer = A.layer ∧ s.2.1.tree = A.tree ∧ s.2.1.kind = A.kind ∧ s.2.1.word1 = A.word1 ∧
      s.2.2.2.val = index.val / 2 ^ s.1.start.val ∧
      ∃ b, (List.range s.1.start.val).foldl F
        (Fips205.enc A.layer.val A.tree.val A.kind.val A.word1.val b0 index.val, bytes leaf.val) =
        (Fips205.enc A.layer.val A.tree.val A.kind.val A.word1.val b s.2.2.2.val, bytes s.2.2.1.val))
  · rintro ⟨⟨s, e⟩, A', node, ix⟩ ⟨he, h2, a1, a2, a3, a4, hix, b, hinv⟩
    simp only at he h2 a1 a2 a3 a4 hix hinv
    subst he
    unfold climb_loop.body
    step as ⟨opt, it', ho, hend⟩
    by_cases h : s.val < e.val
    · rw [ite_eq_left (by simpa using h)] at ho
      obtain ⟨rfl, hs'⟩ := ho
      have hc : (UScalar.cast UScalarTy.U32 s).val = s.val := by
        rw [UScalar.cast_val_eq]; apply Nat.mod_eq_of_lt; simp; omega
      simp only [lift, bind_ok]
      step as ⟨i, hi⟩
      step as ⟨sib, hsib⟩
      step as ⟨i1, h1⟩
      step as ⟨ix1, hix1⟩
      step as ⟨i3, hi3⟩
      have hx : ix.val < 2 ^ 32 := by scalar_tac
      have hbit := hidx s.val h
      rw [← hix] at hbit
      have hnext : ix1.val = index.val / 2 ^ it'.start.val := by
        rw [hs', Nat.pow_succ, ← Nat.div_div_eq_div_mul, ← hix, hix1]
      have hsl : Fips205.slice (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + e.val)))
          (s.val * 16) ((s.val + 1) * 16) = bytes sib.val := by
        rw [Fips205.slice_slice _ _ _ _ _ (by omega), hsib]; congr 1 <;> omega
      split
      · rename_i hr
        have hr' : ix.val % 2 = 1 := by rw [← h1, hr]; rfl
        step as ⟨a, ha⟩
        step with of_returns (hb.h a sib node) as ⟨nd, hnd⟩
        refine ⟨hend, by omega, a1, a2, a3, a4, hnext, ⟨s.val + 1, ?_⟩, by omega⟩
        rw [hs', List.range_succ, List.foldl_append, hinv]
        simp only [List.foldl_cons, List.foldl_nil, F, hbit, hr', Fips205.setHeight_enc,
          Fips205.getIndex_enc _ _ _ _ _ _ hx, Fips205.setIndex_enc, hsl]
        rw [ite_eq_right (by decide), hnd, ha]
        simp only [encA, a1, a2, a3, a4, hi3, hc, show (ix.val - 1) / 2 = ix1.val by omega]
      · rename_i hr
        have hr' : ix.val % 2 = 0 := by
          have : i1.val ≠ 1 := fun h => hr (UScalar.eq_of_val_eq h)
          omega
        step as ⟨a, ha⟩
        step with of_returns (hb.h a node sib) as ⟨nd, hnd⟩
        refine ⟨hend, by omega, a1, a2, a3, a4, hnext, ⟨s.val + 1, ?_⟩, by omega⟩
        rw [hs', List.range_succ, List.foldl_append, hinv]
        simp only [List.foldl_cons, List.foldl_nil, F, hbit, hr', Fips205.setHeight_enc,
          Fips205.getIndex_enc _ _ _ _ _ _ hx, Fips205.setIndex_enc, hsl]
        rw [ite_eq_left trivial, hnd, ha]
        simp only [encA, a1, a2, a3, a4, hi3, hc, ← hix1]
    · rw [ite_eq_right (by simpa using h)] at ho
      obtain ⟨rfl, -⟩ := ho
      refine (WP.spec_ok _).mpr ?_
      rw [show s.val = e.val by omega] at hinv
      exact ⟨_, _, hinv⟩
  · exact ⟨rfl, by simp, rfl, rfl, rfl, rfl, by simp, b0, by simp⟩

theorem xmss_spec (hb : Behaves inst t S seed) (sig : Slice Std.U8) («at» : Std.Usize) (m : Node)
    (layer : Std.U32) (tree : Std.U64) (leaf : Std.U32) (y a b c : Nat)
    (hs : 16 * («at».val + 44) ≤ sig.val.length) :
    xmss_pk_from_sig inst t sig «at» m layer tree leaf
    ⦃ r => bytes r.val = Fips205.xmss_pkFromSig S leaf.val
      (Fips205.slice (bytes sig.val) (16 * «at».val) (16 * («at».val + 44))) (bytes m.val) seed
      (Fips205.enc layer.val tree.val y a b c) ⦄ := by
  have hmax := sig.property
  unfold xmss_pk_from_sig
  step with wots_pk_spec hb sig «at» m _ (by omega) as ⟨node, hnode⟩
  have h35 : WOTS_CHAINS.val = 35 := by simp [WOTS_CHAINS]
  step as ⟨i, hi⟩
  have hi' : i.val = «at».val + 35 := by rw [hi, h35]
  have h9 : XMSS_HEIGHT.val = 9 := by simp [XMSS_HEIGHT]
  apply WP.spec_mono (climb_spec hb sig i XMSS_HEIGHT node leaf _ leaf.val 0 (by omega) (by omega) (fun _ _ => rfl))
  rintro r ⟨b', c', hr⟩
  rw [h9, hi'] at hr
  unfold Fips205.xmss_pkFromSig
  simp only [Fips205.setType_enc, Fips205.setKeyPair_enc, Fips205.setIndex_enc]
  rw [Fips205.slice_slice _ _ _ _ _ (by simp only [Fips205.len, Fips205.len₁, Fips205.len₂, Fips205.n]; omega),
    Fips205.slice_slice _ _ _ _ _ (by simp only [Fips205.h', Fips205.len, Fips205.len₁, Fips205.len₂, Fips205.n]; omega)]
  have e : Fips205.enc layer.val tree.val Fips205.WOTS_HASH leaf.val 0 0 =
    encA { layer, tree, kind := WOTS_HASH, word1 := leaf, word2 := 0#u32, word3 := 0#u32 } := by
    simp [encA, WOTS_HASH, Fips205.WOTS_HASH]
  rw [e, show 16 * «at».val + 0 = 16 * «at».val by omega,
    show 16 * «at».val + Fips205.len * Fips205.n = 16 * («at».val + 35) by simp only [Fips205.h', Fips205.len, Fips205.len₁, Fips205.len₂, Fips205.n]; omega, ← hnode,
    show 16 * «at».val + (Fips205.len + Fips205.h') * Fips205.n = 16 * («at».val + 35 + 9) by simp only [Fips205.h', Fips205.len, Fips205.len₁, Fips205.len₂, Fips205.n]; omega]
  simp only [TREE, show (2#u32).val = Fips205.TREE from rfl, show (0#u32).val = 0 from rfl] at hr
  rw [show Fips205.h' = 9 from rfl, hr]

/-! ## The hypertree -/

/-- The node, tree and leaf before layer `j`, as one recursion. -/
def layers (S : Fips205.HashFunctions) (M SIG_HT seed : Fips205.Bytes) (tree leaf : Nat) :
    Nat → Fips205.Bytes × Nat × Nat
  | 0 => (M, tree, leaf)
  | j + 1 =>
    let (node, tree, leaf) := layers S M SIG_HT seed tree leaf j
    (Fips205.xmss_pkFromSig S leaf (Fips205.getXMSSSignature SIG_HT j) node seed
      (Fips205.enc j tree 0 0 0 0), tree / 512, tree % 512)

theorem layers_succ (S : Fips205.HashFunctions) (M SIG_HT seed : Fips205.Bytes) (tree leaf j : Nat) :
    layers S M SIG_HT seed tree leaf (j + 1) =
      (Fips205.xmss_pkFromSig S (layers S M SIG_HT seed tree leaf j).2.2 (Fips205.getXMSSSignature SIG_HT j)
        (layers S M SIG_HT seed tree leaf j).1 seed (Fips205.enc j (layers S M SIG_HT seed tree leaf j).2.1 0 0 0 0),
        (layers S M SIG_HT seed tree leaf j).2.1 / 512, (layers S M SIG_HT seed tree leaf j).2.1 % 512) := rfl

theorem ht_verify_eq (S : Fips205.HashFunctions) (M SIG_HT seed : Fips205.Bytes) (tree leaf : Nat)
    (root : Fips205.Bytes) : Fips205.ht_verify S M SIG_HT seed tree leaf root =
      ((layers S M SIG_HT seed tree leaf 7).1 == root) := by
  unfold Fips205.ht_verify
  simp only [Fips205.enc_zero, Fips205.setTree_enc]
  have h : ∀ m, (List.range' 1 m).foldl (fun (s : Fips205.Bytes × Nat × Fips205.Bytes) j =>
      (Fips205.setTreeAddress (Fips205.setLayerAddress s.1 j) (s.2.1 >>> 9), s.2.1 >>> 9,
        Fips205.xmss_pkFromSig S (s.2.1 % 2 ^ 9) (Fips205.getXMSSSignature SIG_HT j) s.2.2 seed
          (Fips205.setTreeAddress (Fips205.setLayerAddress s.1 j) (s.2.1 >>> 9))))
      (Fips205.enc 0 tree 0 0 0 0, tree, Fips205.xmss_pkFromSig S leaf (Fips205.getXMSSSignature SIG_HT 0) M seed
        (Fips205.enc 0 tree 0 0 0 0)) =
      (Fips205.enc m (tree / 512 ^ m) 0 0 0 0, tree / 512 ^ m, (layers S M SIG_HT seed tree leaf (m + 1)).1) ∧
      (layers S M SIG_HT seed tree leaf (m + 1)).2 = (tree / 512 ^ m / 512, tree / 512 ^ m % 512) := by
    intro m
    induction m with
    | zero => simp [layers]
    | succ m ih =>
      have e : tree / 512 ^ m / 512 = tree / 512 ^ (m + 1) := by rw [Nat.div_div_eq_div_mul, Nat.pow_succ]
      rw [List.range'_1_concat, List.foldl_append, ih.1]
      simp only [List.foldl_cons, List.foldl_nil, Fips205.setLayer_enc, Fips205.setTree_enc,
        Nat.shiftRight_eq_div_pow, show 2 ^ 9 = 512 from rfl, e, Nat.add_comm 1 m]
      rw [layers_succ _ _ _ _ _ _ (m + 1), ih.2]
      simp only [e, and_self]
  have key : ∀ G : Fips205.Bytes × Nat × Fips205.Bytes → Nat → Fips205.Bytes × Nat × Fips205.Bytes,
      (∀ s j, G s j = (Fips205.setTreeAddress (Fips205.setLayerAddress s.1 j) (s.2.1 >>> 9), s.2.1 >>> 9,
        Fips205.xmss_pkFromSig S (s.2.1 % 2 ^ 9) (Fips205.getXMSSSignature SIG_HT j) s.2.2 seed
          (Fips205.setTreeAddress (Fips205.setLayerAddress s.1 j) (s.2.1 >>> 9)))) →
      (List.range' 1 (Fips205.d - 1)).foldl G (Fips205.enc 0 tree 0 0 0 0, tree,
        Fips205.xmss_pkFromSig S leaf (Fips205.getXMSSSignature SIG_HT 0) M seed (Fips205.enc 0 tree 0 0 0 0)) =
      (Fips205.enc 6 (tree / 512 ^ 6) 0 0 0 0, tree / 512 ^ 6, (layers S M SIG_HT seed tree leaf 7).1) := fun G hG => by
    rw [funext fun s => funext (hG s)]; exact (h 6).1
  rw [key _ (by rintro ⟨_, _, _⟩ j; rfl)]

theorem hypertree_spec (hb : Behaves inst t S seed) (sig : Slice Std.U8) (m : Node)
    (tree : Std.U64) (leaf : Std.U32) (hs : sig.val.length = 7856) :
    hypertree_root inst t sig m tree leaf
    ⦃ r => bytes r.val = (layers S (bytes m.val) (Fips205.slice (bytes sig.val) (183 * 16) (491 * 16)) seed
      tree.val leaf.val 7).1 ⦄ := by
  unfold hypertree_root hypertree_root_loop
  apply loop.spec_decr_nat
    (measure := fun (s : core.ops.range.Range Std.Usize × Node × Std.U64 × Std.U32) => 7 - s.1.start.val)
    (inv := fun s => s.1.end = 7#usize ∧ s.1.start.val ≤ 7 ∧
      layers S (bytes m.val) (Fips205.slice (bytes sig.val) (183 * 16) (491 * 16)) seed tree.val leaf.val
        s.1.start.val = (bytes s.2.1.val, s.2.2.1.val, s.2.2.2.val))
  · rintro ⟨⟨s, e⟩, node, tr, lf⟩ ⟨rfl, h2, hinv⟩
    simp only at *
    unfold hypertree_root_loop.body
    step as ⟨opt, it', ho, hend⟩
    by_cases h : s.val < 7
    · rw [ite_eq_left (by simpa using h)] at ho
      obtain ⟨rfl, hs'⟩ := ho
      have hc : (UScalar.cast UScalarTy.U32 s).val = s.val := by
        rw [UScalar.cast_val_eq]; apply Nat.mod_eq_of_lt; simp; omega
      have hx : XMSS_NODES ⦃ x => x.val = 44 ⦄ := by
        unfold XMSS_NODES WOTS_CHAINS XMSS_HEIGHT; step as ⟨x, hx⟩; simpa using hx
      have hy : HYPERTREE_START ⦃ x => x.val = 183 ⦄ := by
        unfold HYPERTREE_START FORS_TREES FORS_HEIGHT; step*
      simp only
      step with hx as ⟨i, hi⟩
      step as ⟨i1, hi1⟩
      step with hy as ⟨i2, hi2⟩
      step as ⟨p, hp⟩
      simp only [lift, bind_ok]
      rw [hi] at hi1
      step with xmss_spec hb sig p node (UScalar.cast UScalarTy.U32 s) tr lf 0 0 0 0 (by omega) as ⟨nd, hnd⟩
      step as ⟨i4, hi4⟩
      step as ⟨tr1, htr1⟩
      refine ⟨hend, by omega, ?_, by omega⟩
      have hc4 : (UScalar.cast UScalarTy.U32 i4).val = tr.val % 512 := by
        rw [UScalar.cast_val_eq, hi4]; apply Nat.mod_eq_of_lt; simp; omega
      rw [hs', layers, hinv]
      simp only [hnd, hc, hc4, htr1, Fips205.getXMSSSignature]
      simp only [Fips205.h', Fips205.len, Fips205.len₁, Fips205.len₂, Fips205.n]
      rw [Fips205.slice_slice _ _ _ _ _ (by omega)]
      congr 3 <;> omega
    · rw [ite_eq_right (by simpa using h)] at ho
      obtain ⟨rfl, -⟩ := ho
      refine (WP.spec_ok _).mpr ?_
      rw [show s.val = 7 by omega] at hinv
      simp only [hinv]
  · exact ⟨by simp [LAYERS], by simp, rfl⟩

/-! ## FORS -/

theorem byteAt_slice (X : Fips205.Bytes) (j i : Nat) (h : i < j) (hl : j ≤ X.length) :
    Fips205.byteAt (Fips205.slice X 0 j) i = Fips205.byteAt X i := by
  unfold Fips205.byteAt
  rw [getElem!_pos _ _ (by rw [Fips205.slice_length _ _ _ hl]; omega), getElem!_pos _ _ (by omega)]
  simp [Fips205.slice]

theorem digit12_slice (X : Fips205.Bytes) (i : Nat) (h : i < 14) (hl : 21 ≤ X.length) :
    Fips205.digit12 (Fips205.slice X 0 21) i = Fips205.digit12 X i := by
  unfold Fips205.digit12
  rw [byteAt_slice _ _ _ (by omega) hl, byteAt_slice _ _ _ (by omega) hl]
  by_cases h0 : i % 2 = 0
  · simp [h0]
  · simp only [h0, ↓reduceIte]; rw [byteAt_slice _ _ _ (by omega) hl]

/-- The bits below the height of the tree are those of the digit alone. -/
theorem fors_bits (i x j : Nat) (hj : j < 12) : x / 2 ^ j % 2 = (i * 4096 + x) / 2 ^ j % 2 := by
  have e : 4096 = 2 ^ j * (2 * 2 ^ (11 - j)) := by
    rw [← Nat.pow_succ', ← Nat.pow_add, show j + (11 - j + 1) = 12 by omega]
  rw [e, ← Nat.mul_assoc, Nat.mul_comm i, Nat.mul_assoc, Nat.add_comm, Nat.add_mul_div_left _ _ (Nat.pow_pos (by decide)),
    ← Nat.mul_assoc, Nat.mul_comm i 2, Nat.mul_assoc, Nat.add_mul_mod_self_left]

theorem fors_spec (hb : Behaves inst t S seed) (sig : Slice Std.U8) (digest : Std.Array Std.U8 30#usize)
    (tree : Std.U64) (leaf : Std.U32) (hs : sig.val.length = 7856) :
    fors_pk_from_sig inst t sig digest tree leaf
    ⦃ r => bytes r.val = Fips205.fors_pkFromSig S (Fips205.slice (bytes sig.val) 16 (183 * 16))
      (Fips205.slice (bytes digest.val) 0 21) seed (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val 0 0) ⦄ := by
  have hdl : (bytes digest.val).length = 30 := by simp
  unfold fors_pk_from_sig
  let sg := Fips205.slice (bytes sig.val) 16 (183 * 16)
  let ix := Fips205.base_2b (Fips205.slice (bytes digest.val) 0 21) 12 14
  let F := fun (s : Fips205.Bytes × Fips205.Bytes) (i : Nat) =>
    let A := Fips205.setTreeIndex (Fips205.setTreeHeight s.1 0) (i * 2 ^ 12 + ix[i]!)
    let o := Fips205.climb S ix[i]! (S.F seed A (Fips205.slice sg (i * (12 + 1) * 16) ((i * (12 + 1) + 1) * 16)))
      (Fips205.slice sg ((i * (12 + 1) + 1) * 16) ((i + 1) * (12 + 1) * 16)) 12 seed A
    (o.1, s.2 ++ o.2)
  have hix : ∀ i, i < 14 → ix[i]! = Fips205.digit12 (bytes digest.val) i := by
    intro i hi
    simp only [ix]
    rw [Fips205.base12, getElem!_pos _ _ (by simpa using hi)]
    simp [digit12_slice _ _ hi (by omega : 21 ≤ (bytes digest.val).length)]
  have hl : fors_pk_from_sig_loop inst { start := 0#usize, «end» := FORS_TREES } t sig digest tree FORS_TREE leaf
      (Array.repeat 14#usize (Array.repeat 16#usize 0#u8))
      ⦃ o => ∃ b c, (List.range 14).foldl F (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val 0 0, []) =
        (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val b c, join o.val) ⦄ := by
    unfold fors_pk_from_sig_loop
    apply loop.spec_decr_nat
      (measure := fun (s : core.ops.range.Range Std.Usize × Std.Array Node 14#usize) => 14 - s.1.start.val)
      (inv := fun s => s.1.end = 14#usize ∧ s.1.start.val ≤ 14 ∧
        ∃ b c, (List.range s.1.start.val).foldl F (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val 0 0, []) =
          (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val b c, join (s.2.val.take s.1.start.val)))
    · rintro ⟨⟨s, e⟩, roots⟩ ⟨rfl, h2, b, c, hinv⟩
      simp only at *
      unfold fors_pk_from_sig_loop.body
      step as ⟨opt, it', ho, hend⟩
      by_cases h : s.val < 14
      · rw [ite_eq_left (by simpa using h)] at ho
        obtain ⟨rfl, hs'⟩ := ho
        have hc : (UScalar.cast UScalarTy.U32 s).val = s.val := by
          rw [UScalar.cast_val_eq]; apply Nat.mod_eq_of_lt; simp; omega
        have h12 : FORS_HEIGHT.val = 12 := by simp [FORS_HEIGHT]
        have hdig := Fips205.digit12_lt (bytes digest.val) s.val
        simp only
        step as ⟨i2, hi2⟩
        step as ⟨i3, hi3⟩
        step as ⟨p, hp⟩
        simp only [lift, bind_ok]
        step as ⟨i5, hi5⟩
        step as ⟨i6, hi6⟩
        step as ⟨index, hindex⟩
        step as ⟨a, ha⟩
        step as ⟨sk, hsk⟩
        step with of_returns (hb.f a sk) as ⟨node, hnode⟩
        step as ⟨i7, hi7⟩
        have hp' : p.val = 1 + 13 * s.val := by rw [hp, hi3, hi2, h12]; omega
        have hindex' : index.val = s.val * 4096 + ix[s.val]! := by
          rw [hindex, hi5, hc, hi6, hix _ h]
        step with climb_spec hb sig i7 FORS_HEIGHT node index _ ix[s.val]! 0 (by omega) (by omega)
          (fun j hj => by rw [hindex']; exact fors_bits _ _ _ (by omega)) as ⟨r, b', c', hr⟩
        step as ⟨roots', hroots⟩
        refine ⟨hend, by omega, ⟨b', c', ?_⟩, by omega⟩
        rw [hs', List.range_succ, List.foldl_append, hinv, hroots, Array.set_val_eq, join_set _ _ _ (by simp; omega)]
        simp only [List.foldl_cons, List.foldl_nil, F, Fips205.setHeight_enc, Fips205.setIndex_enc, sg]
        rw [Fips205.slice_slice _ _ _ _ _ (by omega), Fips205.slice_slice _ _ _ _ _ (by omega)]
        rw [h12, hnode, hsk, ha] at hr
        simp only [encA, hindex', show FORS_TREE.val = Fips205.FORS_TREE by simp [FORS_TREE, Fips205.FORS_TREE],
          show (0#u32).val = 0 from rfl] at hr
        rw [show 16 + s.val * (12 + 1) * 16 = 16 * p.val by omega,
          show 16 + (s.val * (12 + 1) + 1) * 16 = 16 * p.val + 16 by omega,
          show 16 + (s.val + 1) * (12 + 1) * 16 = 16 * (i7.val + 12) by omega,
          show s.val * 2 ^ 12 = s.val * 4096 from rfl]
        rw [show 16 * i7.val = 16 * p.val + 16 by omega] at hr
        rw [hr]
      · rw [ite_eq_right (by simpa using h)] at ho
        obtain ⟨rfl, -⟩ := ho
        refine (WP.spec_ok _).mpr ?_
        rw [show s.val = 14 by omega, List.take_of_length_le (by simp)] at hinv
        exact ⟨b, c, hinv⟩
    · exact ⟨by simp [FORS_TREES], by simp, 0, 0, by simp [join]⟩
  step with hl as ⟨roots, b, c, hf⟩
  step as ⟨a, ha⟩
  apply WP.spec_mono (of_returns (hb.t_k a roots))
  intro r hr
  rw [hr, ha]
  have hw : leaf.val < 2 ^ 32 := by scalar_tac
  have key : ∀ G : Fips205.Bytes × Fips205.Bytes → Nat → Fips205.Bytes × Fips205.Bytes, (∀ s i, G s i = F s i) →
      (List.range Fips205.k).foldl G (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val 0 0, []) =
        (Fips205.enc 0 tree.val Fips205.FORS_TREE leaf.val b c, join roots.val) := fun G h => by
    rw [show G = F from funext fun s => funext (h s)]; exact hf
  unfold Fips205.fors_pkFromSig
  extract_lets indices
  rw [key _ (by rintro ⟨_, _⟩ i; rfl)]
  simp only [encA, Fips205.setType_enc, Fips205.getKeyPair_enc _ _ _ _ _ _ hw, Fips205.setKeyPair_enc]
  simp [FORS_ROOTS, Fips205.FORS_ROOTS]

end
end SlhVerifyAeneas

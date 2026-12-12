/-
CodecProofs.lean — lawfulness proofs for the RFC-006 wire codecs
(#87). Every primitive and combinator is proved to satisfy Law1 and
Law2; the payload codecs are then assembled compositionally. Only
core tactics (`simp`, `omega`, `cases`, `induction`, `rfl`, `decide`
on small literals) are used, for Lean v4.14 compatibility.
-/

import WireCodec.CodecSpec

namespace WireCodec

/-! ## Helper lemmas -/

theorem pow256_pos : ∀ k : Nat, 0 < 256 ^ k
  | 0 => by decide
  | k + 1 => by
      have h := pow256_pos k
      show 0 < 256 ^ k * 256
      omega

theorem pow256_succ (k : Nat) : 256 ^ (k + 1) = 256 ^ k * 256 := Nat.pow_succ 256 k

theorem pow256_add : ∀ a b : Nat, 256 ^ (a + b) = 256 ^ a * 256 ^ b
  | a, 0 => by rw [Nat.add_zero]; show 256 ^ a = 256 ^ a * 1; rw [Nat.mul_one]
  | a, b + 1 => by
      have ih := pow256_add a b
      show 256 ^ (a + b) * 256 = 256 ^ a * (256 ^ b * 256)
      rw [ih]
      exact Nat.mul_assoc _ _ _

theorem pow256_le {a b : Nat} (h : a ≤ b) : 256 ^ a ≤ 256 ^ b :=
  Nat.pow_le_pow_right (by omega) h

theorem pow256_lt {a b : Nat} (h : a < b) : 256 ^ a < 256 ^ b := by
  obtain ⟨k, hk⟩ : ∃ k, b = a + (k + 1) := ⟨b - a - 1, by omega⟩
  rw [hk, Nat.pow_add]
  have h1 : 0 < 256 ^ a := Nat.pow_pos (by omega)
  have h2 : 256 ≤ 256 ^ (k + 1) := by
    calc 256 = 256 ^ 1 := (Nat.pow_one 256).symm
    _ ≤ 256 ^ (k + 1) := Nat.pow_le_pow_right (by omega) (by omega)
  have h3 : (1 : Nat) < 256 ^ (k + 1) := by omega
  calc 256 ^ a = 256 ^ a * 1 := (Nat.mul_one _).symm
  _ < 256 ^ a * 256 ^ (k + 1) := Nat.mul_lt_mul_of_pos_left h3 h1

/-- `take` of an append at the left length. -/
theorem take_append_length {α : Type} :
    ∀ (l₁ l₂ : List α), (l₁ ++ l₂).take l₁.length = l₁
  | [], _ => rfl
  | _ :: xs, l₂ => by
      simp only [List.length_cons, List.cons_append, List.take_succ_cons]
      exact congrArg _ (take_append_length xs l₂)

/-- `drop` of an append at the left length. -/
theorem drop_append_length {α : Type} :
    ∀ (l₁ l₂ : List α), (l₁ ++ l₂).drop l₁.length = l₂
  | [], _ => rfl
  | _ :: xs, l₂ => by
      simp only [List.length_cons, List.cons_append, List.drop_succ_cons]
      exact drop_append_length xs l₂

theorem toNat_ofNat (n : Nat) : (UInt8.ofNat n).toNat = n % 256 := rfl

/-- `UInt8` extensionality via `toNat` (core lemma name differs
across Lean versions; this form builds on v4.14 and v4.36). -/
theorem uint8_ext (a b : UInt8) (h : a.toNat = b.toNat) : a = b := by
  have h2 : a.toBitVec = b.toBitVec := BitVec.eq_of_toNat_eq h
  cases a; cases b; simp_all

theorem ofNat_toNat (b : UInt8) : UInt8.ofNat b.toNat = b := by
  apply uint8_ext
  rw [toNat_ofNat]
  have hb : b.toNat < 256 := b.toBitVec.isLt
  omega

/-! ## Fixed-width little-endian laws -/

theorem natLEBytes_length : ∀ (k n : Nat), (natLEBytes k n).length = k
  | 0, _ => rfl
  | k + 1, n => by
      simp only [natLEBytes, List.length_cons]
      rw [natLEBytes_length k (n / 256)]

theorem natLEValue_natLEBytes :
    ∀ (k n : Nat), n < 256 ^ k → natLEValue (natLEBytes k n) = n
  | 0, n, h => by
      have hn : n = 0 := by omega
      subst hn; rfl
  | k + 1, n, h => by
      have hpos := pow256_pos k
      have hdiv : n / 256 < 256 ^ k := by
        rw [pow256_succ] at h; omega
      simp only [natLEBytes, natLEValue, toNat_ofNat]
      rw [natLEValue_natLEBytes k (n / 256) hdiv]
      omega

theorem natLEBytes_natLEValue :
    ∀ (k : Nat) (bs : Bytes), bs.length = k → natLEBytes k (natLEValue bs) = bs
  | 0, [], _ => rfl
  | 0, _ :: _, h => by simp at h
  | k + 1, [], h => by simp at h
  | k + 1, b :: bs, h => by
      have hlen : bs.length = k := by simp at h; omega
      have hb : b.toNat < 256 := b.toBitVec.isLt
      have ih := natLEBytes_natLEValue k bs hlen
      simp only [natLEValue, natLEBytes]
      have hmod : (b.toNat + 256 * natLEValue bs) % 256 = b.toNat := by omega
      have hdiv : (b.toNat + 256 * natLEValue bs) / 256 = natLEValue bs := by
        omega
      have hbyte : UInt8.ofNat (b.toNat + 256 * natLEValue bs) = b := by
        apply uint8_ext
        rw [toNat_ofNat, hmod]
      rw [hbyte, hdiv, ih]

theorem natLEValue_bound :
    ∀ (k : Nat) (bs : Bytes), bs.length = k → natLEValue bs < 256 ^ k
  | 0, [], _ => by decide
  | 0, _ :: _, h => by simp at h
  | k + 1, [], h => by simp at h
  | k + 1, b :: bs, h => by
      have hlen : bs.length = k := by simp at h; omega
      have hb : b.toNat < 256 := b.toBitVec.isLt
      have ih := natLEValue_bound k bs hlen
      have hpos := pow256_pos k
      simp only [natLEValue]
      rw [pow256_succ]
      omega

theorem natLEDecode_encode (k n : Nat) (rest : Bytes) (h : n < 256 ^ k) :
    natLEDecode k (natLEBytes k n ++ rest) = some (n, rest) := by
  unfold natLEDecode
  rw [if_pos]
  · have htake : (natLEBytes k n ++ rest).take k = natLEBytes k n := by
      have h1 : (natLEBytes k n ++ rest).take k
          = (natLEBytes k n ++ rest).take (natLEBytes k n).length := by
        rw [natLEBytes_length]
      rw [h1]; exact take_append_length _ _
    have hdrop : (natLEBytes k n ++ rest).drop k = rest := by
      have h1 : (natLEBytes k n ++ rest).drop k
          = (natLEBytes k n ++ rest).drop (natLEBytes k n).length := by
        rw [natLEBytes_length]
      rw [h1]; exact drop_append_length _ _
    rw [htake, hdrop, natLEValue_natLEBytes k n h]
  · rw [List.length_append, natLEBytes_length]; omega

theorem natLEDecode_spec (k : Nat) (bs : Bytes) (v : Nat) (rest : Bytes)
    (h : natLEDecode k bs = some (v, rest)) :
    v < 256 ^ k ∧ natLEBytes k v ++ rest = bs ∧ bs.length = k + rest.length := by
  unfold natLEDecode at h
  by_cases hle : k ≤ bs.length
  · rw [if_pos hle] at h
    injection h with h1
    injection h1 with h2 h3
    subst h2; subst h3
    have htake_len : (bs.take k).length = k := by
      rw [List.length_take]; exact Nat.min_eq_left hle
    refine ⟨natLEValue_bound k _ htake_len, ?_, ?_⟩
    · rw [natLEBytes_natLEValue k _ htake_len]
      exact List.take_append_drop k bs
    · have hsum : (bs.take k).length + (bs.drop k).length = bs.length := by
        rw [← List.length_append, List.take_append_drop]
      omega
  · simp [hle] at h

theorem natLE_law1 (k : Nat) : Law1 (natLECodec k) := by
  intro a rest
  show (natLECodec k).decode ((natLECodec k).encode a ++ rest) = some (a, rest)
  unfold natLECodec
  dsimp only
  rw [natLEDecode_encode k a.1 rest a.2]
  dsimp only
  rw [dif_pos a.2]

theorem natLE_law2 (k : Nat) : Law2 (natLECodec k) := by
  intro bs a rest h
  unfold natLECodec at h
  dsimp only at h
  match hdec : natLEDecode k bs with
  | none => rw [hdec] at h; dsimp only at h; cases h
  | some (v, r) =>
    rw [hdec] at h; dsimp only at h
    by_cases hv : v < 256 ^ k
    · rw [dif_pos hv] at h
      injection h with h1
      injection h1 with h2 h3
      subst h3
      have hspec := (natLEDecode_spec k bs v r hdec).2.1
      have : a.1 = v := by
        have h4 : (⟨v, hv⟩ : { n : Nat // n < 256 ^ k }) = a := h2
        rw [← h4]
      show natLEBytes k a.1 ++ r = bs
      rw [this]; exact hspec
    · rw [dif_neg hv] at h; cases h

/-- The fixed-width little-endian bijective codec. -/
def natLEBijective (k : Nat) : BijectiveCodec { n : Nat // n < 256 ^ k } where
  toCodec := natLECodec k
  law1 := natLE_law1 k
  law2 := natLE_law2 k

theorem u32le_law1 : Law1 u32leCodec := natLE_law1 4

theorem u32le_law2 : Law2 u32leCodec := natLE_law2 4

theorem u64le_law1 : Law1 u64leCodec := natLE_law1 8

theorem u64le_law2 : Law2 u64leCodec := natLE_law2 8

theorem u8_law1 : Law1 u8Codec := by
  intro a rest
  cases rest with
  | nil => rfl
  | cons b bs => rfl

theorem u8_law2 : Law2 u8Codec := by
  intro bs a rest h
  cases bs with
  | nil => cases h
  | cons b bs =>
    injection h with h1
    injection h1 with h2 h3
    subst h2; subst h3; rfl

/-- The `u8` bijective codec. -/
def u8Bijective : BijectiveCodec UInt8 where
  toCodec := u8Codec
  law1 := u8_law1
  law2 := u8_law2

theorem bytesFixed_law1 (N : Nat) : Law1 (bytesFixedCodec N) := by
  intro a rest
  unfold bytesFixedCodec
  dsimp only
  have hle : N ≤ (a.1 ++ rest).length := by
    rw [List.length_append, a.2]; omega
  rw [dif_pos hle]
  have htake : (a.1 ++ rest).take N = a.1 := by
    have h1 : (a.1 ++ rest).take N = (a.1 ++ rest).take a.1.length := by
      rw [a.2]
    rw [h1]; exact take_append_length _ _
  have hdrop : (a.1 ++ rest).drop N = rest := by
    have h1 : (a.1 ++ rest).drop N = (a.1 ++ rest).drop a.1.length := by
      rw [a.2]
    rw [h1]; exact drop_append_length _ _
  congr 1
  apply Prod.ext
  · exact Subtype.ext htake
  · exact hdrop

theorem bytesFixed_law2 (N : Nat) : Law2 (bytesFixedCodec N) := by
  intro bs a rest h
  unfold bytesFixedCodec at h
  dsimp only at h
  by_cases hle : N ≤ bs.length
  · rw [dif_pos hle] at h
    injection h with h1
    injection h1 with h2 h3
    subst h3
    have : a.1 = bs.take N := by rw [← h2]
    show a.1 ++ bs.drop N = bs
    rw [this]
    exact List.take_append_drop N bs
  · rw [dif_neg hle] at h; cases h

/-- The fixed-length byte string bijective codec. -/
def bytesFixedBijective (N : Nat) :
    BijectiveCodec { bs : Bytes // bs.length = N } where
  toCodec := bytesFixedCodec N
  law1 := bytesFixed_law1 N
  law2 := bytesFixed_law2 N

/-- Encode lengths of the fixed-width primitives. -/
theorem natLE_encode_length (k : Nat) (a : { n : Nat // n < 256 ^ k }) :
    ((natLECodec k).encode a).length = k :=
  natLEBytes_length k a.1

theorem bytesFixed_encode_length (N : Nat)
    (a : { bs : Bytes // bs.length = N }) :
    ((bytesFixedCodec N).encode a).length = N := a.2

/-! ## compactSize laws -/

theorem compactSizeEncode_of_lt_253 (n : U64) (h : n.1 < 253) :
    compactSizeEncode n = [UInt8.ofNat n.1] := by
  unfold compactSizeEncode; rw [if_pos h]

theorem compactSizeEncode_of_mid (n : U64) (h1 : 253 ≤ n.1) (h2 : n.1 < 65536) :
    compactSizeEncode n = 0xFD :: natLEBytes 2 n.1 := by
  unfold compactSizeEncode
  rw [if_neg (by omega), if_pos h2]

theorem compactSizeEncode_of_high (n : U64) (h1 : 65536 ≤ n.1)
    (h2 : n.1 < 4294967296) :
    compactSizeEncode n = 0xFE :: natLEBytes 4 n.1 := by
  unfold compactSizeEncode
  rw [if_neg (by omega), if_neg (by omega), if_pos h2]

theorem compactSizeEncode_of_top (n : U64) (h : 4294967296 ≤ n.1) :
    compactSizeEncode n = 0xFF :: natLEBytes 8 n.1 := by
  unfold compactSizeEncode
  rw [if_neg (by omega), if_neg (by omega), if_neg (by omega)]

theorem compactSize_law1 : Law1 compactSizeCodec := by
  intro a rest
  show compactSizeDecode (compactSizeEncode a ++ rest) = some (a, rest)
  by_cases h1 : a.1 < 253
  · rw [compactSizeEncode_of_lt_253 a h1]
    simp only [List.cons_append, List.nil_append]
    unfold compactSizeDecode
    dsimp only
    have hbyte : (UInt8.ofNat a.1).toNat = a.1 := by
      rw [toNat_ofNat]; exact Nat.mod_eq_of_lt (by omega)
    rw [if_pos (show (UInt8.ofNat a.1).toNat < 253 by rw [hbyte]; omega)]
    congr 1
    apply Prod.ext
    · exact Subtype.ext hbyte
    · rfl
  · by_cases h2 : a.1 < 65536
    · rw [compactSizeEncode_of_mid a (by omega) h2]
      simp only [List.cons_append]
      unfold compactSizeDecode
      dsimp only
      have hfd : ¬ ((0xFD : UInt8).toNat < 253) := by decide
      rw [if_neg hfd, if_pos rfl,
        natLEDecode_encode 2 a.1 rest (by omega)]
      dsimp only
      rw [dif_pos ⟨by omega, a.2⟩]
    · by_cases h3 : a.1 < 4294967296
      · rw [compactSizeEncode_of_high a (by omega) h3]
        simp only [List.cons_append]
        unfold compactSizeDecode
        dsimp only
        have hfe : ¬ ((0xFE : UInt8).toNat < 253) := by decide
        rw [if_neg hfe, if_neg (by decide), if_pos rfl,
          natLEDecode_encode 4 a.1 rest (by omega)]
        dsimp only
        rw [dif_pos ⟨by omega, a.2⟩]
      · rw [compactSizeEncode_of_top a (by omega)]
        simp only [List.cons_append]
        unfold compactSizeDecode
        dsimp only
        have hff : ¬ ((0xFF : UInt8).toNat < 253) := by decide
        rw [if_neg hff, if_neg (by decide), if_neg (by decide), if_pos rfl,
          natLEDecode_encode 8 a.1 rest a.2]
        dsimp only
        rw [dif_pos ⟨by omega, a.2⟩]

theorem compactSize_law2 : Law2 compactSizeCodec := by
  intro bs a rest h
  show compactSizeEncode a ++ rest = bs
  cases bs with
  | nil => cases h
  | cons b bs =>
    have h : compactSizeDecode (b :: bs) = some (a, rest) := h
    unfold compactSizeDecode at h
    dsimp only at h
    by_cases hb : b.toNat < 253
    · rw [if_pos hb] at h
      injection h with h1
      injection h1 with h2 h3
      subst h3
      have ha : a.1 = b.toNat := by rw [← h2]
      have hlt : a.1 < 253 := by rw [ha]; exact hb
      rw [compactSizeEncode_of_lt_253 a hlt, ha, ofNat_toNat]
      rfl
    · by_cases hfd : b = 0xFD
      · subst hfd
        rw [if_neg hb, if_pos rfl] at h
        match hdec : natLEDecode 2 bs with
        | none => rw [hdec] at h; dsimp only at h; cases h
        | some (v, r) =>
          rw [hdec] at h; dsimp only at h
          by_cases hv : 253 ≤ v ∧ v < 18446744073709551616
          · rw [dif_pos hv] at h
            injection h with h1
            injection h1 with h2 h3
            subst h3
            have ha : a.1 = v := by rw [← h2]
            have hspec := natLEDecode_spec 2 bs v r hdec
            have hvlt : v < 65536 := by
              have := hspec.1; omega
            rw [compactSizeEncode_of_mid a (by omega) (by omega), ha]
            simp only [List.cons_append]
            rw [hspec.2.1]
          · rw [dif_neg hv] at h; cases h
      · by_cases hfe : b = 0xFE
        · subst hfe
          rw [if_neg hb, if_neg hfd, if_pos rfl] at h
          match hdec : natLEDecode 4 bs with
          | none => rw [hdec] at h; dsimp only at h; cases h
          | some (v, r) =>
            rw [hdec] at h; dsimp only at h
            by_cases hv : 65536 ≤ v ∧ v < 18446744073709551616
            · rw [dif_pos hv] at h
              injection h with h1
              injection h1 with h2 h3
              subst h3
              have ha : a.1 = v := by rw [← h2]
              have hspec := natLEDecode_spec 4 bs v r hdec
              have hvlt : v < 4294967296 := by
                have := hspec.1; omega
              rw [compactSizeEncode_of_high a (by omega) (by omega), ha]
              simp only [List.cons_append]
              rw [hspec.2.1]
            · rw [dif_neg hv] at h; cases h
        · by_cases hff : b = 0xFF
          · subst hff
            rw [if_neg hb, if_neg hfd, if_neg hfe, if_pos rfl] at h
            match hdec : natLEDecode 8 bs with
            | none => rw [hdec] at h; dsimp only at h; cases h
            | some (v, r) =>
              rw [hdec] at h; dsimp only at h
              by_cases hv : 4294967296 ≤ v ∧ v < 18446744073709551616
              · rw [dif_pos hv] at h
                injection h with h1
                injection h1 with h2 h3
                subst h3
                have ha : a.1 = v := by rw [← h2]
                have hspec := natLEDecode_spec 8 bs v r hdec
                rw [compactSizeEncode_of_top a (by omega), ha]
                simp only [List.cons_append]
                rw [hspec.2.1]
              · rw [dif_neg hv] at h; cases h
          · rw [if_neg hb, if_neg hfd, if_neg hfe, if_neg hff] at h
            cases h

/-- The canonical compactSize bijective codec. -/
def compactSizeBijective : BijectiveCodec U64 where
  toCodec := compactSizeCodec
  law1 := compactSize_law1
  law2 := compactSize_law2

theorem compactSize_nonminimal_fd (v : Nat) (rest : Bytes) (h : v < 253) :
    compactSizeDecode (0xFD :: natLEBytes 2 v ++ rest) = none := by
  simp only [List.cons_append]
  unfold compactSizeDecode
  dsimp only
  have hfd : ¬ ((0xFD : UInt8).toNat < 253) := by decide
  rw [if_neg hfd, if_pos rfl, natLEDecode_encode 2 v rest (by omega)]
  dsimp only
  rw [dif_neg (by omega)]

theorem compactSize_nonminimal_fe (v : Nat) (rest : Bytes) (h : v < 65536) :
    compactSizeDecode (0xFE :: natLEBytes 4 v ++ rest) = none := by
  simp only [List.cons_append]
  unfold compactSizeDecode
  dsimp only
  have hfe : ¬ ((0xFE : UInt8).toNat < 253) := by decide
  rw [if_neg hfe, if_neg (by decide), if_pos rfl,
    natLEDecode_encode 4 v rest (by omega)]
  dsimp only
  rw [dif_neg (by omega)]

theorem compactSize_nonminimal_ff (v : Nat) (rest : Bytes)
    (h : v < 4294967296) :
    compactSizeDecode (0xFF :: natLEBytes 8 v ++ rest) = none := by
  simp only [List.cons_append]
  unfold compactSizeDecode
  dsimp only
  have hff : ¬ ((0xFF : UInt8).toNat < 253) := by decide
  rw [if_neg hff, if_neg (by decide), if_neg (by decide), if_pos rfl,
    natLEDecode_encode 8 v rest (by omega)]
  dsimp only
  rw [dif_neg (by omega)]

/-- Non-minimal compactSize prefixes are rejected. -/
theorem compactSize_minimal : CompactSizeMinimalStmt :=
  ⟨compactSize_nonminimal_fd, compactSize_nonminimal_fe,
    compactSize_nonminimal_ff⟩

/-- compactSize encode length by tier. -/
theorem compactSizeEncode_length (n : U64) :
    (compactSizeEncode n).length =
      if n.1 < 253 then 1 else if n.1 < 65536 then 3
      else if n.1 < 4294967296 then 5 else 9 := by
  by_cases h1 : n.1 < 253
  · rw [compactSizeEncode_of_lt_253 n h1, if_pos h1]; rfl
  · by_cases h2 : n.1 < 65536
    · rw [compactSizeEncode_of_mid n (by omega) h2, if_neg h1, if_pos h2]
      simp [natLEBytes_length]
    · by_cases h3 : n.1 < 4294967296
      · rw [compactSizeEncode_of_high n (by omega) h3, if_neg h1, if_neg h2,
          if_pos h3]
        simp [natLEBytes_length]
      · rw [compactSizeEncode_of_top n (by omega), if_neg h1, if_neg h2,
          if_neg h3]
        simp [natLEBytes_length]

/-! ## Mersenne31, nBits, schemeId laws (refinements of u32le / u8) -/

theorem mersenne31_law1 : Law1 mersenne31Codec := by
  intro a rest
  show mersenne31Codec.decode (mersenne31Codec.encode a ++ rest) = some (a, rest)
  unfold mersenne31Codec u32leCodec
  dsimp only
  rw [natLE_law1 4 a.1 rest]
  dsimp only
  rw [dif_pos a.2]

theorem mersenne31_law2 : Law2 mersenne31Codec := by
  intro bs a rest h
  show mersenne31Codec.encode a ++ rest = bs
  unfold mersenne31Codec u32leCodec at h ⊢
  dsimp only at h ⊢
  match hdec : (natLECodec 4).decode bs with
  | none => rw [hdec] at h; dsimp only at h; cases h
  | some (v, r) =>
    rw [hdec] at h; dsimp only at h
    by_cases hv : v.1 < mersenneP
    · rw [dif_pos hv] at h
      injection h with h1
      injection h1 with h2 h3
      subst h3
      have : a.1 = v := by rw [← h2]
      rw [this]
      exact natLE_law2 4 bs v r hdec
    · rw [dif_neg hv] at h; cases h

/-- The canonical Mersenne31 bijective codec. -/
def mersenne31Bijective : BijectiveCodec Mersenne31 where
  toCodec := mersenne31Codec
  law1 := mersenne31_law1
  law2 := mersenne31_law2

theorem nBits_law1 : Law1 nBitsCodec := by
  intro a rest
  show nBitsCodec.decode (nBitsCodec.encode a ++ rest) = some (a, rest)
  unfold nBitsCodec u32leCodec
  dsimp only
  rw [natLE_law1 4 a.1 rest]
  dsimp only
  rw [dif_pos a.2]

theorem nBits_law2 : Law2 nBitsCodec := by
  intro bs a rest h
  show nBitsCodec.encode a ++ rest = bs
  unfold nBitsCodec u32leCodec at h ⊢
  dsimp only at h ⊢
  match hdec : (natLECodec 4).decode bs with
  | none => rw [hdec] at h; dsimp only at h; cases h
  | some (v, r) =>
    rw [hdec] at h; dsimp only at h
    by_cases hv : IsCanonicalNBits v
    · rw [dif_pos hv] at h
      injection h with h1
      injection h1 with h2 h3
      subst h3
      have : a.1 = v := by rw [← h2]
      rw [this]
      exact natLE_law2 4 bs v r hdec
    · rw [dif_neg hv] at h; cases h

/-- The canonical nBits bijective codec. -/
def nBitsBijective : BijectiveCodec CanonicalNBits where
  toCodec := nBitsCodec
  law1 := nBits_law1
  law2 := nBits_law2

theorem schemeId_law1 : Law1 schemeIdCodec := by
  intro a rest
  cases a with
  | sha2 => rfl
  | shake => rfl

theorem schemeId_law2 : Law2 schemeIdCodec := by
  intro bs a rest h
  cases bs with
  | nil => cases h
  | cons b bs =>
    unfold schemeIdCodec at h
    dsimp only at h
    by_cases h1 : b = 0x01
    · rw [if_pos h1] at h
      injection h with hh
      injection hh with h2 h3
      subst h2; subst h3; subst h1; rfl
    · by_cases h2 : b = 0x02
      · rw [if_neg h1, if_pos h2] at h
        injection h with hh
        injection hh with h3 h4
        subst h3; subst h4; subst h2; rfl
      · rw [if_neg h1, if_neg h2] at h; cases h

/-- The genesis schemeId bijective codec. -/
def schemeIdBijective : BijectiveCodec SchemeId where
  toCodec := schemeIdCodec
  law1 := schemeId_law1
  law2 := schemeId_law2

theorem schemeId_encode_length (s : SchemeId) :
    (schemeIdCodec.encode s).length = 1 := by cases s <;> rfl

theorem mersenne31_encode_length (a : Mersenne31) :
    (mersenne31Codec.encode a).length = 4 :=
  natLE_encode_length 4 a.1

theorem nBits_encode_length (a : CanonicalNBits) :
    (nBitsCodec.encode a).length = 4 :=
  natLE_encode_length 4 a.1

/-! ## nBits canonicity: normalised mantissas are canonical (§7#3) -/

theorem byteLenAux_eq : ∀ (f₁ f₂ t : Nat), t ≤ f₁ → t ≤ f₂ →
    byteLenAux f₁ t = byteLenAux f₂ t := by
  intro f₁
  induction f₁ with
  | zero =>
    intro f₂ t h1 h2
    have ht : t = 0 := by omega
    subst ht
    cases f₂ with
    | zero => rfl
    | succ f₂ => rfl
  | succ f₁ ih =>
    intro f₂ t h1 h2
    cases f₂ with
    | zero =>
      have ht : t = 0 := by omega
      subst ht; rfl
    | succ f₂ =>
      by_cases ht : t = 0
      · subst ht; rfl
      · simp only [byteLenAux, if_neg ht]
        rw [ih f₂ (t / 256) (by omega) (by omega)]

theorem byteLen_succ (t : Nat) (ht : 0 < t) :
    byteLen t = byteLen (t / 256) + 1 := by
  unfold byteLen
  cases t with
  | zero => omega
  | succ t =>
    simp only [byteLenAux, if_neg (by omega : ¬ (t + 1 = 0))]
    have h := byteLenAux_eq t ((t + 1) / 256) ((t + 1) / 256)
      (by omega) (Nat.le_refl _)
    rw [h]

theorem byteLen_zero : byteLen 0 = 0 := rfl

theorem byteLen_spec_aux : ∀ (n t : Nat), t ≤ n → 0 < t →
    256 ^ (byteLen t - 1) ≤ t ∧ t < 256 ^ byteLen t
  | 0, t, hle, ht => by omega
  | n + 1, t, hle, ht => by
      by_cases hd : t / 256 = 0
      · have hbl : byteLen t = 1 := by
          rw [byteLen_succ t ht, hd, byteLen_zero]
        rw [hbl]
        constructor <;> omega
      · have ih := byteLen_spec_aux n (t / 256) (by omega) (by omega)
        rw [byteLen_succ t ht]
        have hsucc : 256 ^ (byteLen (t / 256) + 1)
            = 256 ^ byteLen (t / 256) * 256 := Nat.pow_succ 256 _
        have hsub : byteLen (t / 256) + 1 - 1 = byteLen (t / 256) := by omega
        have hbl1 : 1 ≤ byteLen (t / 256) := by
          rw [byteLen_succ (t / 256) (by omega)]; omega
        have heq : 256 ^ byteLen (t / 256)
            = 256 ^ (byteLen (t / 256) - 1) * 256 := by
          have h1 : byteLen (t / 256) = (byteLen (t / 256) - 1) + 1 := by omega
          exact (congrArg (fun k : Nat => 256 ^ k) h1).trans (Nat.pow_succ 256 _)
        rw [hsub, hsucc]
        constructor <;> omega

theorem byteLen_spec (t : Nat) (ht : 0 < t) :
    256 ^ (byteLen t - 1) ≤ t ∧ t < 256 ^ byteLen t :=
  byteLen_spec_aux t t (Nat.le_refl t) ht

theorem byteLen_eq_of_bounds (t k : Nat) (hk : 1 ≤ k)
    (h1 : 256 ^ (k - 1) ≤ t) (h2 : t < 256 ^ k) : byteLen t = k := by
  have ht : 0 < t := by
    have := pow256_pos (k - 1); omega
  have spec := byteLen_spec t ht
  by_cases hlt : byteLen t < k
  · have hle : byteLen t ≤ k - 1 := by omega
    have hpow := pow256_le hle
    omega
  · by_cases hgt : k < byteLen t
    · have hle : k ≤ byteLen t - 1 := by omega
      have hpow := pow256_le hle
      omega
    · omega

/-- Normalised `nBits` values satisfy `compress (expand x) = x`:
exponent at least 4 and mantissa in `[0x8000, 0x800000)`. The proof
splits on whether the mantissa reaches `0x10000`: below it, the
expanded target has one fewer byte and the sign-bit adjustment in
`compress` restores the exponent. -/
theorem nBits_canonical_of_normalized (x : Nat) (hx : x < 4294967296)
    (he : 4 ≤ x / 16777216) (hm1 : 32768 ≤ x % 16777216)
    (hm2 : x % 16777216 < 8388608) :
    nBitsCompress (nBitsExpand x) = x := by
  generalize he_def : x / 16777216 = e
  generalize hm_def : x % 16777216 = m
  have hx_eq : x = e * 16777216 + m := by omega
  have he_le : e ≤ 255 := by omega
  have h_expand : nBitsExpand x = m * 256 ^ (e - 3) := by
    unfold nBitsExpand
    dsimp only
    rw [he_def, hm_def, if_neg (show ¬ (e ≤ 3) by omega)]
  have hpow_e3 : 0 < 256 ^ (e - 3) := pow256_pos _
  have hpow_e1 : 256 ^ (e - 1) = 65536 * 256 ^ (e - 3) := by
    calc 256 ^ (e - 1) = 256 ^ ((e - 3) + 2) :=
          congrArg (fun k : Nat => 256 ^ k) (by omega)
      _ = 256 ^ (e - 3) * 256 ^ 2 := pow256_add _ _
      _ = 65536 * 256 ^ (e - 3) := Nat.mul_comm _ _
  have hpow_e : 256 ^ e = 16777216 * 256 ^ (e - 3) := by
    calc 256 ^ e = 256 ^ ((e - 3) + 3) :=
          congrArg (fun k : Nat => 256 ^ k) (by omega)
      _ = 256 ^ (e - 3) * 256 ^ 3 := pow256_add _ _
      _ = 16777216 * 256 ^ (e - 3) := Nat.mul_comm _ _
  by_cases hm3 : 65536 ≤ m
  · -- byteLen (expand x) = e, mantissa recovered directly.
    have hbl : byteLen (m * 256 ^ (e - 3)) = e := by
      apply byteLen_eq_of_bounds _ e (by omega)
      · rw [hpow_e1]
        exact Nat.mul_le_mul_right _ hm3
      · rw [hpow_e]
        exact (Nat.mul_lt_mul_right hpow_e3).mpr (by omega)
    unfold nBitsCompress
    rw [h_expand, hbl]
    dsimp only
    have hdiv : m * 256 ^ (e - 3) / 256 ^ (e - 3) = m :=
      Nat.mul_div_cancel m hpow_e3
    rw [if_neg (show ¬ (e ≤ 3) by omega), hdiv,
      if_neg (show ¬ (8388608 ≤ m) by omega)]
    omega
  · -- byteLen (expand x) = e - 1; the sign-bit shift restores e.
    have hbl : byteLen (m * 256 ^ (e - 3)) = e - 1 := by
      apply byteLen_eq_of_bounds _ (e - 1) (by omega)
      · have h1 : 256 ^ (e - 1 - 1) = 256 * 256 ^ (e - 3) := by
          calc 256 ^ (e - 1 - 1) = 256 ^ ((e - 3) + 1) :=
                congrArg (fun k : Nat => 256 ^ k) (by omega)
            _ = 256 ^ (e - 3) * 256 ^ 1 := pow256_add _ _
            _ = 256 * 256 ^ (e - 3) := Nat.mul_comm _ _
        rw [h1]
        exact Nat.mul_le_mul_right _ (by omega)
      · rw [hpow_e1]
        exact (Nat.mul_lt_mul_right hpow_e3).mpr (by omega)
    have hm256 : m * 256 / 256 = m := Nat.mul_div_cancel m (by omega)
    by_cases he4 : e = 4
    · subst he4
      unfold nBitsCompress
      rw [h_expand, hbl]
      dsimp only
      rw [if_pos (show (3 : Nat) ≤ 3 by omega)]
      have h5 : m * 256 ^ 1 * 256 ^ (3 - 3) = m * 256 := by
        rw [show (256 : Nat) ^ (3 - 3) = 1 from rfl, Nat.mul_one,
          show (256 : Nat) ^ 1 = 256 from rfl]
      rw [h5, if_pos (show 8388608 ≤ m * 256 by omega), hm256]
      omega
    · unfold nBitsCompress
      rw [h_expand, hbl]
      dsimp only
      have hdiv : m * 256 ^ (e - 3) / 256 ^ (e - 1 - 3) = m * 256 := by
        have h1 : 256 ^ (e - 3) = 256 ^ (e - 1 - 3) * 256 := by
          calc 256 ^ (e - 3) = 256 ^ ((e - 1 - 3) + 1) :=
                congrArg (fun k : Nat => 256 ^ k) (by omega)
            _ = 256 ^ (e - 1 - 3) * 256 ^ 1 := pow256_add _ _
            _ = 256 ^ (e - 1 - 3) * 256 := rfl
        rw [h1, Nat.mul_comm (256 ^ (e - 1 - 3)) 256, ← Nat.mul_assoc]
        exact Nat.mul_div_cancel _ (pow256_pos _)
      rw [if_neg (show ¬ (e - 1 ≤ 3) by omega), hdiv,
        if_pos (show 8388608 ≤ m * 256 by omega), hm256]
      omega

/-- §3.3 canonicity components of a canonical `nBits`. -/
theorem canonicalNBits_components {x : Nat}
    (h : canonicalNBitsB x = true) :
    1 ≤ x / 16777216 ∧ x / 16777216 ≤ 32 ∧ x % 16777216 ≠ 0 ∧
    x % 16777216 < 8388608 ∧ nBitsCompress (nBitsExpand x) = x ∧
    nBitsExpand x ≤ maxTarget := by
  simp only [canonicalNBitsB, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1.1.1.1, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- The §3.3 `canonicalNBits` statement (v5.2): normalised values
under the cap are canonical, `MIN_NBITS`/`MAX_NBITS` are canonical
with targets `1`/`2^252`, the spec's rejected examples are not
canonical, and every canonical target lies in `[1, 2^252]`. -/
theorem nBits_canonical : NBitsCanonicalStmt := by
  refine ⟨?_, ⟨by decide, by decide⟩, ⟨by decide, by decide⟩,
    ⟨by decide, by decide, by decide, by decide, by decide, by decide,
      by decide⟩, ?_⟩
  · intro x hx he4 he32 hm1 hm2 hcap
    show canonicalNBitsB x = true
    simp only [canonicalNBitsB, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨⟨⟨⟨⟨by omega, he32⟩, by omega⟩, hm2⟩,
      nBits_canonical_of_normalized x hx he4 hm1 hm2⟩, hcap⟩
  · intro x
    have hc := canonicalNBits_components x.2
    refine ⟨?_, hc.2.2.2.2.2⟩
    have hne : nBitsExpand x.1.1 ≠ 0 := by
      intro hexp
      have hrt := hc.2.2.2.2.1
      rw [hexp] at hrt
      have hcomp : nBitsCompress 0 = 0 := by decide
      rw [hcomp] at hrt
      omega
    omega

/-- A normalised `nBits` under the cap as a canonical value (for
vectors/tests). -/
def canonicalNBitsOfNormalized (x : Nat) (hx : x < 4294967296)
    (he4 : 4 ≤ x / 16777216) (he32 : x / 16777216 ≤ 32)
    (hm1 : 32768 ≤ x % 16777216) (hm2 : x % 16777216 < 8388608)
    (hcap : nBitsExpand x ≤ 2 ^ 252) : CanonicalNBits :=
  ⟨⟨x, hx⟩, nBits_canonical.1 x hx he4 he32 hm1 hm2 hcap⟩

/-! ## Combinator laws -/

theorem seq_law1 {α β : Type} {c₁ : Codec α} {c₂ : Codec β}
    (h₁ : Law1 c₁) (h₂ : Law1 c₂) : Law1 (seqCodec c₁ c₂) := by
  intro p rest
  show (seqCodec c₁ c₂).decode ((seqCodec c₁ c₂).encode p ++ rest) = some (p, rest)
  unfold seqCodec
  dsimp only
  rw [List.append_assoc, h₁ p.1 (c₂.encode p.2 ++ rest)]
  dsimp only
  rw [h₂ p.2 rest]

theorem seq_law2 {α β : Type} {c₁ : Codec α} {c₂ : Codec β}
    (h₁ : Law2 c₁) (h₂ : Law2 c₂) : Law2 (seqCodec c₁ c₂) := by
  intro bs p rest h
  show (seqCodec c₁ c₂).encode p ++ rest = bs
  unfold seqCodec at h ⊢
  dsimp only at h ⊢
  match hd1 : c₁.decode bs with
  | none => rw [hd1] at h; dsimp only at h; cases h
  | some (a, r1) =>
    rw [hd1] at h; dsimp only at h
    match hd2 : c₂.decode r1 with
    | none => rw [hd2] at h; dsimp only at h; cases h
    | some (b, r2) =>
      rw [hd2] at h; dsimp only at h
      injection h with hh
      injection hh with h3 h4
      subst h3; subst h4
      rw [List.append_assoc, h₂ r1 b r2 hd2]
      exact h₁ bs a r1 hd1

/-- Sequential composition of bijective codecs. -/
def seqBijective {α β : Type} (c₁ : BijectiveCodec α) (c₂ : BijectiveCodec β) :
    BijectiveCodec (α × β) where
  toCodec := seqCodec c₁.toCodec c₂.toCodec
  law1 := seq_law1 c₁.law1 c₂.law1
  law2 := seq_law2 c₁.law2 c₂.law2

theorem mapIso_law1 {α β : Type} {f : α → β} {g : β → α} {c : Codec α}
    (hfg : ∀ b, f (g b) = b) (h : Law1 c) :
    Law1 (mapIsoCodec f g c) := by
  intro b rest
  show (mapIsoCodec f g c).decode ((mapIsoCodec f g c).encode b ++ rest)
    = some (b, rest)
  unfold mapIsoCodec
  dsimp only
  rw [h (g b) rest]
  dsimp only
  rw [hfg b]

theorem mapIso_law2 {α β : Type} {f : α → β} {g : β → α} {c : Codec α}
    (hgf : ∀ a, g (f a) = a) (h : Law2 c) :
    Law2 (mapIsoCodec f g c) := by
  intro bs b rest hd
  show (mapIsoCodec f g c).encode b ++ rest = bs
  unfold mapIsoCodec at hd ⊢
  dsimp only at hd ⊢
  match hdec : c.decode bs with
  | none => rw [hdec] at hd; dsimp only at hd; cases hd
  | some (a, r) =>
    rw [hdec] at hd; dsimp only at hd
    injection hd with hh
    injection hh with h2 h3
    subst h3
    have : g b = a := by rw [← h2, hgf a]
    rw [this]
    exact h bs a r hdec

/-- Transport of a bijective codec along an isomorphism. -/
def mapIsoBijective {α β : Type} (f : α → β) (g : β → α)
    (hfg : ∀ b, f (g b) = b) (hgf : ∀ a, g (f a) = a)
    (c : BijectiveCodec α) : BijectiveCodec β where
  toCodec := mapIsoCodec f g c.toCodec
  law1 := mapIso_law1 hfg c.law1
  law2 := mapIso_law2 hgf c.law2

theorem refine_law1 {α : Type} {p : α → Prop} [DecidablePred p] {c : Codec α}
    (h : Law1 c) : Law1 (refineCodec p c) := by
  intro a rest
  show (refineCodec p c).decode ((refineCodec p c).encode a ++ rest)
    = some (a, rest)
  unfold refineCodec
  dsimp only
  rw [h a.1 rest]
  dsimp only
  rw [dif_pos a.2]

theorem refine_law2 {α : Type} {p : α → Prop} [DecidablePred p] {c : Codec α}
    (h : Law2 c) : Law2 (refineCodec p c) := by
  intro bs a rest hd
  show (refineCodec p c).encode a ++ rest = bs
  unfold refineCodec at hd ⊢
  dsimp only at hd ⊢
  match hdec : c.decode bs with
  | none => rw [hdec] at hd; dsimp only at hd; cases hd
  | some (v, r) =>
    rw [hdec] at hd; dsimp only at hd
    by_cases hv : p v
    · rw [dif_pos hv] at hd
      injection hd with hh
      injection hh with h2 h3
      subst h3
      have : a.1 = v := by rw [← h2]
      rw [this]
      exact h bs v r hdec
    · rw [dif_neg hv] at hd; cases hd

/-- Refinement of a bijective codec by a decidable predicate. -/
def refineBijective {α : Type} (p : α → Prop) [DecidablePred p]
    (c : BijectiveCodec α) : BijectiveCodec { a : α // p a } where
  toCodec := refineCodec p c.toCodec
  law1 := refine_law1 c.law1
  law2 := refine_law2 c.law2

theorem seq_encode_length {α β : Type} (c₁ : Codec α) (c₂ : Codec β)
    (p : α × β) :
    ((seqCodec c₁ c₂).encode p).length
      = (c₁.encode p.1).length + (c₂.encode p.2).length := by
  show (c₁.encode p.1 ++ c₂.encode p.2).length = _
  rw [List.length_append]

theorem mapIso_encode_length {α β : Type} (f : α → β) (g : β → α)
    (c : Codec α) (b : β) :
    ((mapIsoCodec f g c).encode b).length = (c.encode (g b)).length := rfl

/-! ## Bounded vectors -/

theorem decodeN_encode {α : Type} {c : Codec α} (h : Law1 c) :
    ∀ (xs : List α) (rest : Bytes),
      decodeN c xs.length (encList c xs ++ rest) = some (xs, rest)
  | [], rest => rfl
  | a :: xs, rest => by
      simp only [List.length_cons, encList]
      show decodeN c (xs.length + 1) (c.encode a ++ encList c xs ++ rest) = _
      unfold decodeN
      rw [List.append_assoc, h a (encList c xs ++ rest)]
      dsimp only
      rw [decodeN_encode h xs rest]

theorem decodeN_spec {α : Type} {c : Codec α} (h : Law2 c) :
    ∀ (n : Nat) (bs : Bytes) (xs : List α) (rest : Bytes),
      decodeN c n bs = some (xs, rest) →
      xs.length = n ∧ encList c xs ++ rest = bs
  | 0, bs, xs, rest, hd => by
      injection hd with hh
      injection hh with h1 h2
      subst h1; subst h2
      exact ⟨rfl, rfl⟩
  | n + 1, bs, xs, rest, hd => by
      unfold decodeN at hd
      match hdec : c.decode bs with
      | none => rw [hdec] at hd; dsimp only at hd; cases hd
      | some (a, r1) =>
        rw [hdec] at hd; dsimp only at hd
        match hdN : decodeN c n r1 with
        | none => rw [hdN] at hd; dsimp only at hd; cases hd
        | some (ys, r2) =>
          rw [hdN] at hd; dsimp only at hd
          injection hd with hh
          injection hh with h1 h2
          subst h1; subst h2
          have ih := decodeN_spec h n r1 ys r2 hdN
          refine ⟨by simp [ih.1], ?_⟩
          show c.encode a ++ encList c ys ++ r2 = bs
          rw [List.append_assoc, ih.2]
          exact h bs a r1 hdec

theorem vecBounded_law1 {α : Type} {c : Codec α} (h : Law1 c)
    (maxLen : Nat) (hmax : maxLen < 18446744073709551616) :
    Law1 (vecBoundedCodec c maxLen hmax) := by
  intro xs rest
  show (vecBoundedCodec c maxLen hmax).decode
      ((vecBoundedCodec c maxLen hmax).encode xs ++ rest) = some (xs, rest)
  unfold vecBoundedCodec
  dsimp only
  rw [List.append_assoc]
  have hcs : compactSizeDecode
        (compactSizeEncode ⟨xs.1.length, Nat.lt_of_le_of_lt xs.2 hmax⟩ ++
          (encList c xs.1 ++ rest))
      = some (⟨xs.1.length, Nat.lt_of_le_of_lt xs.2 hmax⟩,
          encList c xs.1 ++ rest) :=
    compactSize_law1 _ _
  rw [hcs]
  dsimp only
  rw [decodeN_encode h xs.1 rest]
  dsimp only
  rw [dif_pos xs.2]

theorem vecBounded_law2 {α : Type} {c : Codec α} (h : Law2 c)
    (maxLen : Nat) (hmax : maxLen < 18446744073709551616) :
    Law2 (vecBoundedCodec c maxLen hmax) := by
  intro bs xs rest hd
  show (vecBoundedCodec c maxLen hmax).encode xs ++ rest = bs
  unfold vecBoundedCodec at hd ⊢
  dsimp only at hd ⊢
  match hdec : compactSizeDecode bs with
  | none => rw [hdec] at hd; dsimp only at hd; cases hd
  | some (n, r1) =>
    rw [hdec] at hd; dsimp only at hd
    match hdN : decodeN c n.1 r1 with
    | none => rw [hdN] at hd; dsimp only at hd; cases hd
    | some (ys, r2) =>
      rw [hdN] at hd; dsimp only at hd
      by_cases hys : ys.length ≤ maxLen
      · rw [dif_pos hys] at hd
        injection hd with hh
        injection hh with h2 h3
        subst h3
        have hspec := decodeN_spec h n.1 r1 ys r2 hdN
        have hxsys : xs.1 = ys := by rw [← h2]
        have hn : n.1 = xs.1.length := by rw [hxsys]; exact hspec.1.symm
        have hcs : compactSizeEncode ⟨xs.1.length,
            Nat.lt_of_le_of_lt xs.2 hmax⟩ = compactSizeEncode n := by
          congr 1
          apply Subtype.ext
          exact hn.symm
        have hcs2 : compactSizeEncode n ++ r1 = bs := by
          have h2 : compactSizeCodec.encode n ++ r1 = bs :=
            compactSize_law2 bs n r1 hdec
          exact h2
        rw [List.append_assoc, hcs, hxsys, hspec.2]
        exact hcs2
      · rw [dif_neg hys] at hd; cases hd

/-- The bounded-vector bijective codec. -/
def vecBoundedBijective {α : Type} (c : BijectiveCodec α) (maxLen : Nat)
    (hmax : maxLen < 18446744073709551616) :
    BijectiveCodec { xs : List α // xs.length ≤ maxLen } where
  toCodec := vecBoundedCodec c.toCodec maxLen hmax
  law1 := vecBounded_law1 c.law1 maxLen hmax
  law2 := vecBounded_law2 c.law2 maxLen hmax

/-! ## Non-empty vectors, dependent seq, tagged sums, domain bytes -/

theorem vecBoundedNonEmpty_law1 {α : Type} {c : Codec α} (h : Law1 c)
    (maxLen : Nat) (hmax : maxLen < 18446744073709551616) :
    Law1 (vecBoundedNonEmptyCodec c maxLen hmax) := by
  intro xs rest
  show (vecBoundedNonEmptyCodec c maxLen hmax).decode
      ((vecBoundedNonEmptyCodec c maxLen hmax).encode xs ++ rest) =
    some (xs, rest)
  unfold vecBoundedNonEmptyCodec
  dsimp only
  rw [List.append_assoc]
  have hcs : compactSizeDecode
        (compactSizeEncode ⟨xs.1.length, Nat.lt_of_le_of_lt xs.2.2 hmax⟩ ++
          (encList c xs.1 ++ rest))
      = some (⟨xs.1.length, Nat.lt_of_le_of_lt xs.2.2 hmax⟩,
          encList c xs.1 ++ rest) :=
    compactSize_law1 _ _
  rw [hcs]
  dsimp only
  rw [decodeN_encode h xs.1 rest]
  dsimp only
  rw [dif_pos xs.2]

theorem vecBoundedNonEmpty_law2 {α : Type} {c : Codec α} (h : Law2 c)
    (maxLen : Nat) (hmax : maxLen < 18446744073709551616) :
    Law2 (vecBoundedNonEmptyCodec c maxLen hmax) := by
  intro bs xs rest hd
  show (vecBoundedNonEmptyCodec c maxLen hmax).encode xs ++ rest = bs
  unfold vecBoundedNonEmptyCodec at hd ⊢
  dsimp only at hd ⊢
  match hdec : compactSizeDecode bs with
  | none => rw [hdec] at hd; dsimp only at hd; cases hd
  | some (n, r1) =>
    rw [hdec] at hd; dsimp only at hd
    match hdN : decodeN c n.1 r1 with
    | none => rw [hdN] at hd; dsimp only at hd; cases hd
    | some (ys, r2) =>
      rw [hdN] at hd; dsimp only at hd
      by_cases hys : 1 ≤ ys.length ∧ ys.length ≤ maxLen
      · rw [dif_pos hys] at hd
        injection hd with hh
        injection hh with h2 h3
        subst h3
        have hspec := decodeN_spec h n.1 r1 ys r2 hdN
        have hxsys : xs.1 = ys := by rw [← h2]
        have hn : n.1 = xs.1.length := by rw [hxsys]; exact hspec.1.symm
        have hcs : compactSizeEncode ⟨xs.1.length,
            Nat.lt_of_le_of_lt xs.2.2 hmax⟩ = compactSizeEncode n := by
          congr 1
          apply Subtype.ext
          exact hn.symm
        have hcs2 : compactSizeEncode n ++ r1 = bs :=
          compactSize_law2 bs n r1 hdec
        rw [List.append_assoc, hcs, hxsys, hspec.2]
        exact hcs2
      · rw [dif_neg hys] at hd; cases hd

/-- The non-empty bounded-vector bijective codec. -/
def vecBoundedNonEmptyBijective {α : Type} (c : BijectiveCodec α)
    (maxLen : Nat) (hmax : maxLen < 18446744073709551616) :
    BijectiveCodec { xs : List α // 1 ≤ xs.length ∧ xs.length ≤ maxLen }
    where
  toCodec := vecBoundedNonEmptyCodec c.toCodec maxLen hmax
  law1 := vecBoundedNonEmpty_law1 c.law1 maxLen hmax
  law2 := vecBoundedNonEmpty_law2 c.law2 maxLen hmax

theorem depSeq_law1 {α : Type} {β : α → Type} {c₁ : Codec α}
    {c₂ : (a : α) → Codec (β a)} (h₁ : Law1 c₁)
    (h₂ : ∀ a, Law1 (c₂ a)) : Law1 (depSeqCodec c₁ c₂) := by
  intro p rest
  obtain ⟨a, b⟩ := p
  show (depSeqCodec c₁ c₂).decode ((depSeqCodec c₁ c₂).encode ⟨a, b⟩ ++
    rest) = some (⟨a, b⟩, rest)
  unfold depSeqCodec
  dsimp only
  rw [List.append_assoc, h₁ a ((c₂ a).encode b ++ rest)]
  dsimp only
  rw [h₂ a b rest]

theorem depSeq_law2 {α : Type} {β : α → Type} {c₁ : Codec α}
    {c₂ : (a : α) → Codec (β a)} (h₁ : Law2 c₁)
    (h₂ : ∀ a, Law2 (c₂ a)) : Law2 (depSeqCodec c₁ c₂) := by
  intro bs p rest h
  obtain ⟨a, b⟩ := p
  show (depSeqCodec c₁ c₂).encode ⟨a, b⟩ ++ rest = bs
  unfold depSeqCodec at h ⊢
  dsimp only at h ⊢
  match hd1 : c₁.decode bs with
  | none => rw [hd1] at h; dsimp only at h; cases h
  | some (a', r1) =>
    rw [hd1] at h; dsimp only at h
    match hd2 : (c₂ a').decode r1 with
    | none => rw [hd2] at h; dsimp only at h; cases h
    | some (b', r2) =>
      rw [hd2] at h; dsimp only at h
      injection h with hh
      injection hh with h3 h4
      subst h4
      obtain ⟨haa, hbb⟩ := Sigma.ext_iff.mp h3
      subst haa
      cases hbb
      rw [List.append_assoc, h₂ a' r1 b' r2 hd2]
      exact h₁ bs a' r1 hd1

/-- Dependent sequential composition of bijective codecs. -/
def depSeqBijective {α : Type} {β : α → Type} (c₁ : BijectiveCodec α)
    (c₂ : (a : α) → BijectiveCodec (β a)) :
    BijectiveCodec (Σ a, β a) where
  toCodec := depSeqCodec c₁.toCodec (fun a => (c₂ a).toCodec)
  law1 := depSeq_law1 c₁.law1 (fun a => (c₂ a).law1)
  law2 := depSeq_law2 c₁.law2 (fun a => (c₂ a).law2)

theorem domainByte_law1 (d : UInt8) : Law1 (domainByteCodec d) := by
  intro a rest
  cases a
  show (domainByteCodec d).decode ([d] ++ rest) = some ((), rest)
  simp only [List.cons_append, List.nil_append]
  unfold domainByteCodec
  dsimp only
  rw [if_pos rfl]

theorem domainByte_law2 (d : UInt8) : Law2 (domainByteCodec d) := by
  intro bs a rest h
  cases a
  cases bs with
  | nil => cases h
  | cons b bs =>
    unfold domainByteCodec at h
    dsimp only at h
    by_cases hb : b = d
    · rw [if_pos hb] at h
      injection h with hh
      injection hh with _ h3
      subst h3
      show [d] ++ bs = b :: bs
      rw [hb]
      simp only [List.cons_append, List.nil_append]
    · rw [if_neg hb] at h; cases h

theorem domainByte_encode_length (d : UInt8) (a : Unit) :
    ((domainByteCodec d).encode a).length = 1 := by cases a; rfl

theorem taggedSum_law1 {α β : Type} {t₁ t₂ : UInt8} (ht : t₁ ≠ t₂)
    {c₁ : Codec α} {c₂ : Codec β} (h₁ : Law1 c₁) (h₂ : Law1 c₂) :
    Law1 (taggedSumCodec t₁ t₂ c₁ c₂) := by
  intro a rest
  cases a with
  | inl a =>
    show (taggedSumCodec t₁ t₂ c₁ c₂).decode
        ((t₁ :: c₁.encode a) ++ rest) = some (.inl a, rest)
    simp only [List.cons_append]
    unfold taggedSumCodec
    dsimp only
    rw [if_pos rfl, h₁ a rest]
  | inr b =>
    show (taggedSumCodec t₁ t₂ c₁ c₂).decode
        ((t₂ :: c₂.encode b) ++ rest) = some (.inr b, rest)
    simp only [List.cons_append]
    unfold taggedSumCodec
    dsimp only
    rw [if_neg (fun h => ht h.symm), if_pos rfl, h₂ b rest]

theorem taggedSum_law2 {α β : Type} {t₁ t₂ : UInt8} (ht : t₁ ≠ t₂)
    {c₁ : Codec α} {c₂ : Codec β} (h₁ : Law2 c₁) (h₂ : Law2 c₂) :
    Law2 (taggedSumCodec t₁ t₂ c₁ c₂) := by
  intro bs a rest h
  cases bs with
  | nil => cases h
  | cons b bs =>
    unfold taggedSumCodec at h
    dsimp only at h
    by_cases hb1 : b = t₁
    · rw [if_pos hb1] at h
      match hd : c₁.decode bs with
      | none => rw [hd] at h; dsimp only at h; cases h
      | some (a', r) =>
        rw [hd] at h; dsimp only at h
        injection h with hh
        injection hh with h2 h3
        subst h3
        rw [← h2]
        show (t₁ :: c₁.encode a') ++ r = b :: bs
        rw [hb1]
        simp only [List.cons_append]
        congr 1
        exact h₁ bs a' r hd
    · by_cases hb2 : b = t₂
      · rw [if_neg hb1, if_pos hb2] at h
        match hd : c₂.decode bs with
        | none => rw [hd] at h; dsimp only at h; cases h
        | some (b', r) =>
          rw [hd] at h; dsimp only at h
          injection h with hh
          injection hh with h2 h3
          subst h3
          rw [← h2]
          show (t₂ :: c₂.encode b') ++ r = b :: bs
          rw [hb2]
          simp only [List.cons_append]
          congr 1
          exact h₂ bs b' r hd
      · rw [if_neg hb1, if_neg hb2] at h; cases h

/-- Tagged sum of bijective codecs (distinct tags). -/
def taggedSumBijective {α β : Type} {t₁ t₂ : UInt8} (ht : t₁ ≠ t₂)
    (c₁ : BijectiveCodec α) (c₂ : BijectiveCodec β) :
    BijectiveCodec (α ⊕ β) where
  toCodec := taggedSumCodec t₁ t₂ c₁.toCodec c₂.toCodec
  law1 := taggedSum_law1 ht c₁.law1 c₂.law1
  law2 := taggedSum_law2 ht c₁.law2 c₂.law2

/-! ## Element-list lemmas (sub-digest preimages) -/

/-- Encodings of equal-length element lists under a Law1 codec are
injective: the concatenated encoding determines the list. -/
theorem encList_injective {α : Type} {c : Codec α} (h : Law1 c)
    {xs ys : List α} (hlen : xs.length = ys.length)
    (heq : encList c xs = encList c ys) : xs = ys := by
  have h1 := decodeN_encode h xs []
  have h2 := decodeN_encode h ys []
  rw [List.append_nil] at h1 h2
  rw [heq, hlen] at h1
  rw [h2] at h1
  injection h1 with h3
  injection h3 with h4 _
  exact h4.symm

/-- Length of a concatenated encoding of fixed-width elements. -/
theorem encList_length_const {α : Type} {c : Codec α} {k : Nat}
    (hk : ∀ a, (c.encode a).length = k) :
    ∀ xs : List α, (encList c xs).length = k * xs.length
  | [] => rfl
  | a :: xs => by
      simp only [encList, List.length_append, hk a,
        encList_length_const hk xs, List.length_cons]
      rw [Nat.mul_add, Nat.mul_one]
      omega

/-- Refined codecs keep the underlying encode length. -/
theorem refine_encode_length {α : Type} {p : α → Prop} [DecidablePred p]
    (c : Codec α) (a : { a : α // p a }) :
    ((refineCodec p c).encode a).length = (c.encode a.1).length := rfl

theorem versionOne_law1 : Law1 versionOneCodec := refine_law1 u32le_law1

theorem versionOne_law2 : Law2 versionOneCodec := refine_law2 u32le_law2

theorem versionOne_encode_length (v : VersionOne) :
    (versionOneCodec.encode v).length = 4 :=
  natLE_encode_length 4 v.1

theorem consensusTimestamp_law1 : Law1 consensusTimestampCodec :=
  refine_law1 u64le_law1

theorem consensusTimestamp_law2 : Law2 consensusTimestampCodec :=
  refine_law2 u64le_law2

theorem consensusTimestamp_encode_length (t : ConsensusTimestamp) :
    (consensusTimestampCodec.encode t).length = 8 :=
  natLE_encode_length 8 t.1

theorem spendableAmount_law1 : Law1 spendableAmountCodec :=
  refine_law1 u64le_law1

theorem spendableAmount_law2 : Law2 spendableAmountCodec :=
  refine_law2 u64le_law2

theorem spendableAmount_encode_length (a : SpendableAmount) :
    (spendableAmountCodec.encode a).length = 8 :=
  natLE_encode_length 8 a.1

theorem burnAmount_law1 : Law1 burnAmountCodec := refine_law1 u64le_law1

theorem burnAmount_law2 : Law2 burnAmountCodec := refine_law2 u64le_law2

theorem burnAmount_encode_length (a : BurnAmount) :
    (burnAmountCodec.encode a).length = 8 :=
  natLE_encode_length 8 a.1

theorem spendBranchTag_law1 : Law1 spendBranchTagCodec :=
  refine_law1 u8_law1

theorem spendBranchTag_law2 : Law2 spendBranchTagCodec :=
  refine_law2 u8_law2

theorem spendBranchTag_encode_length (b : SpendBranchTag) :
    (spendBranchTagCodec.encode b).length = 1 := rfl

/-! ## Top-level bijection and non-malleability -/

theorem decodeExact_encode {α : Type} (c : BijectiveCodec α) (a : α) :
    decodeExact c.toCodec (c.toCodec.encode a) = some a := by
  unfold decodeExact
  have h := c.law1 a []
  rw [List.append_nil] at h
  rw [h]

theorem encode_of_decodeExact {α : Type} (c : BijectiveCodec α)
    (bs : Bytes) (a : α) (h : decodeExact c.toCodec bs = some a) :
    c.toCodec.encode a = bs := by
  unfold decodeExact at h
  match hdec : c.toCodec.decode bs with
  | none => rw [hdec] at h; dsimp only at h; cases h
  | some (v, []) =>
    rw [hdec] at h; dsimp only at h
    injection h with h2
    subst h2
    have := c.law2 bs v [] hdec
    rw [List.append_nil] at this
    exact this
  | some (v, _ :: _) => rw [hdec] at h; dsimp only at h; cases h

/-- Exact bijection between values and canonical byte streams. -/
theorem exact_bijection : ExactBijectionStmt := by
  intro α c a
  exact ⟨decodeExact_encode c a, fun bs h => encode_of_decodeExact c bs a h⟩

/-- Non-malleability: distinct byte streams never decode to the same
value, and trailing garbage is rejected. -/
theorem non_malleability : NonMalleabilityStmt := by
  constructor
  · intro α c bs₁ bs₂ a h1 h2
    have e1 := encode_of_decodeExact c bs₁ a h1
    have e2 := encode_of_decodeExact c bs₂ a h2
    rw [← e1, ← e2]
  · intro α c a rest hrest
    unfold decodeExact
    rw [c.law1 a rest]
    cases rest with
    | nil => exact absurd rfl hrest
    | cons b bs => rfl

/-- Encoding is injective for every bijective codec. -/
theorem encode_injective : EncodeInjectiveStmt := by
  intro α c a b h
  have h1 := decodeExact_encode c a
  rw [h] at h1
  have h2 := decodeExact_encode c b
  rw [h2] at h1
  injection h1 with h3
  exact h3.symm

/-! ## Payload codecs are bijective -/

theorem headerFields_law1 : Law1 headerFieldsCodec :=
  seq_law1 (bytesFixed_law1 32)
    (seq_law1 (bytesFixed_law1 32)
      (seq_law1 (bytesFixed_law1 32)
        (seq_law1 (bytesFixed_law1 32)
          (seq_law1 consensusTimestamp_law1
            (seq_law1 nBits_law1 versionOne_law1)))))

theorem headerFields_law2 : Law2 headerFieldsCodec :=
  seq_law2 (bytesFixed_law2 32)
    (seq_law2 (bytesFixed_law2 32)
      (seq_law2 (bytesFixed_law2 32)
        (seq_law2 (bytesFixed_law2 32)
          (seq_law2 consensusTimestamp_law2
            (seq_law2 nBits_law2 versionOne_law2)))))

theorem header_iso_fg (h : BlockHeader) :
    headerOfFields (headerToFields h) = h := by
  cases h; rfl

theorem header_iso_gf (f : HeaderFields) :
    headerToFields (headerOfFields f) = f := by
  obtain ⟨a, b, c, d, e, g, i⟩ := f
  rfl

theorem blockHeader_law1 : Law1 blockHeaderCodec :=
  mapIso_law1 header_iso_fg headerFields_law1

theorem blockHeader_law2 : Law2 blockHeaderCodec :=
  mapIso_law2 header_iso_gf headerFields_law2

/-- The `BlockHeader` bijective codec. -/
def blockHeaderBijective : BijectiveCodec BlockHeader where
  toCodec := blockHeaderCodec
  law1 := blockHeader_law1
  law2 := blockHeader_law2

theorem spendableFields_law1 : Law1 spendableFieldsCodec :=
  seq_law1 spendableAmount_law1 (bytesFixed_law1 32)

theorem spendableFields_law2 : Law2 spendableFieldsCodec :=
  seq_law2 spendableAmount_law2 (bytesFixed_law2 32)

theorem burnFields_law1 : Law1 burnFieldsCodec :=
  seq_law1 burnAmount_law1 (vecBounded_law1 u8_law1 80 (by decide))

theorem burnFields_law2 : Law2 burnFieldsCodec :=
  seq_law2 burnAmount_law2 (vecBounded_law2 u8_law2 80 (by decide))

theorem txOut_iso_fg (t : TxOut) : txOutOfSum (txOutToSum t) = t := by
  cases t <;> rfl

theorem txOut_iso_gf (x : SpendableFields ⊕ BurnFields) :
    txOutToSum (txOutOfSum x) = x := by
  cases x with
  | inl p => obtain ⟨a, d⟩ := p; rfl
  | inr p => obtain ⟨a, d⟩ := p; rfl

theorem txOut_law1 : Law1 txOutCodec :=
  mapIso_law1 txOut_iso_fg
    (taggedSum_law1 (by decide) spendableFields_law1 burnFields_law1)

theorem txOut_law2 : Law2 txOutCodec :=
  mapIso_law2 txOut_iso_gf
    (taggedSum_law2 (by decide) spendableFields_law2 burnFields_law2)

/-- The `TxOut` bijective codec. -/
def txOutBijective : BijectiveCodec TxOut where
  toCodec := txOutCodec
  law1 := txOut_law1
  law2 := txOut_law2

theorem txIn_law1 : Law1 txInCodec :=
  mapIso_law1 (fun i => by cases i; rfl)
    (seq_law1 (bytesFixed_law1 32)
      (seq_law1 (natLE_law1 4) (natLE_law1 4)))

theorem txIn_law2 : Law2 txInCodec :=
  mapIso_law2 (fun p => by obtain ⟨a, b, c⟩ := p; rfl)
    (seq_law2 (bytesFixed_law2 32)
      (seq_law2 (natLE_law2 4) (natLE_law2 4)))

/-- The `TxIn` bijective codec. -/
def txInBijective : BijectiveCodec TxIn where
  toCodec := txInCodec
  law1 := txIn_law1
  law2 := txIn_law2

theorem coinbaseFields_law1 : Law1 coinbaseFieldsCodec :=
  depSeq_law1 u64le_law1 (fun _ =>
    seq_law1 (vecBounded_law1 u8_law1 100 (by decide))
      (refine_law1 (vecBounded_law1 txOut_law1 1024 (by decide))))

theorem coinbaseFields_law2 : Law2 coinbaseFieldsCodec :=
  depSeq_law2 u64le_law2 (fun _ =>
    seq_law2 (vecBounded_law2 u8_law2 100 (by decide))
      (refine_law2 (vecBounded_law2 txOut_law2 1024 (by decide))))

theorem spendFields_law1 : Law1 spendFieldsCodec :=
  seq_law1 versionOne_law1
    (seq_law1 u64le_law1
      (seq_law1 (vecBoundedNonEmpty_law1 txIn_law1 1024 (by decide))
        (vecBoundedNonEmpty_law1 txOut_law1 1024 (by decide))))

theorem spendFields_law2 : Law2 spendFieldsCodec :=
  seq_law2 versionOne_law2
    (seq_law2 u64le_law2
      (seq_law2 (vecBoundedNonEmpty_law2 txIn_law2 1024 (by decide))
        (vecBoundedNonEmpty_law2 txOut_law2 1024 (by decide))))

theorem baseTx_iso_fg (b : BaseTx) : baseTxOfSum (baseTxToSum b) = b := by
  cases b <;> rfl

theorem baseTx_iso_gf (x : CoinbaseFields ⊕ SpendFields) :
    baseTxToSum (baseTxOfSum x) = x := by
  cases x with
  | inl p => obtain ⟨h, tag, outs⟩ := p; rfl
  | inr p => obtain ⟨v, m, ins, outs⟩ := p; rfl

theorem baseTx_law1 : Law1 baseTxCodec :=
  mapIso_law1 baseTx_iso_fg
    (taggedSum_law1 (by decide) coinbaseFields_law1 spendFields_law1)

theorem baseTx_law2 : Law2 baseTxCodec :=
  mapIso_law2 baseTx_iso_gf
    (taggedSum_law2 (by decide) coinbaseFields_law2 spendFields_law2)

/-- The `BaseTx` bijective codec. -/
def baseTxBijective : BijectiveCodec BaseTx where
  toCodec := baseTxCodec
  law1 := baseTx_law1
  law2 := baseTx_law2

theorem inputWitness_iso_fg (w : InputWitness) :
    (fun p => InputWitness.singleSig p.2.1 p.2.2.1 p.2.2.2)
      ((fun w => match w with
        | .singleSig s pk sig => ((), s, pk, sig)) w) = w := by
  cases w <;> rfl

theorem inputWitness_iso_gf
    (p : Unit × SchemeId × Hash32 × { bs : Bytes // bs.length = 7856 }) :
    (fun w => match w with
      | .singleSig s pk sig => ((), s, pk, sig))
      ((fun p => InputWitness.singleSig p.2.1 p.2.2.1 p.2.2.2) p) = p := by
  obtain ⟨u, s, pk, sig⟩ := p
  cases u
  rfl

theorem inputWitness_law1 : Law1 inputWitnessCodec :=
  mapIso_law1 inputWitness_iso_fg
    (seq_law1 (domainByte_law1 0x00)
      (seq_law1 schemeId_law1
        (seq_law1 (bytesFixed_law1 32) (bytesFixed_law1 7856))))

theorem inputWitness_law2 : Law2 inputWitnessCodec :=
  mapIso_law2 inputWitness_iso_gf
    (seq_law2 (domainByte_law2 0x00)
      (seq_law2 schemeId_law2
        (seq_law2 (bytesFixed_law2 32) (bytesFixed_law2 7856))))

/-- The `InputWitness` bijective codec. -/
def inputWitnessBijective : BijectiveCodec InputWitness where
  toCodec := inputWitnessCodec
  law1 := inputWitness_law1
  law2 := inputWitness_law2

theorem txWitness_law1 : Law1 txWitnessCodec :=
  vecBounded_law1 inputWitness_law1 1024 (by decide)

theorem txWitness_law2 : Law2 txWitnessCodec :=
  vecBounded_law2 inputWitness_law2 1024 (by decide)

/-- The `TxWitness` bijective codec. -/
def txWitnessBijective : BijectiveCodec TxWitness where
  toCodec := txWitnessCodec
  law1 := txWitness_law1
  law2 := txWitness_law2

theorem transaction_law1 : Law1 transactionCodec :=
  refine_law1 (seq_law1 baseTx_law1 txWitness_law1)

theorem transaction_law2 : Law2 transactionCodec :=
  refine_law2 (seq_law2 baseTx_law2 txWitness_law2)

/-- The `Transaction` bijective codec. -/
def transactionBijective : BijectiveCodec Transaction where
  toCodec := transactionCodec
  law1 := transaction_law1
  law2 := transaction_law2

/-- `Transaction` decode rejects every witness/base mismatch. -/
theorem transaction_rejects_mismatch : TransactionRejectsMismatchStmt := by
  intro bs b w rest hd hnc
  unfold transactionCodec refineCodec
  dsimp only
  rw [hd]
  dsimp only
  rw [dif_neg hnc]

theorem block_law1 : Law1 blockCodec :=
  mapIso_law1 (fun b => by cases b; rfl)
    (seq_law1 blockHeader_law1
      (vecBoundedNonEmpty_law1 transaction_law1 4096 (by decide)))

theorem block_law2 : Law2 blockCodec :=
  mapIso_law2 (fun p => by obtain ⟨a, b⟩ := p; rfl)
    (seq_law2 blockHeader_law2
      (vecBoundedNonEmpty_law2 transaction_law2 4096 (by decide)))

/-- The `Block` bijective codec. -/
def blockBijective : BijectiveCodec Block where
  toCodec := blockCodec
  law1 := block_law1
  law2 := block_law2

theorem sighashFields_law1 : Law1 sighashFieldsCodec :=
  seq_law1 (domainByte_law1 0x20)
    (seq_law1 (bytesFixed_law1 32)
      (seq_law1 versionOne_law1
        (seq_law1 (natLE_law1 8)
          (seq_law1 (bytesFixed_law1 32)
            (seq_law1 (bytesFixed_law1 32)
              (seq_law1 (bytesFixed_law1 32)
                (seq_law1 (bytesFixed_law1 32)
                  (seq_law1 (bytesFixed_law1 32)
                    (seq_law1 (natLE_law1 8)
                      (seq_law1 (natLE_law1 8)
                        (seq_law1 (natLE_law1 4)
                          (seq_law1 schemeId_law1
                            spendBranchTag_law1))))))))))))

theorem sighashFields_law2 : Law2 sighashFieldsCodec :=
  seq_law2 (domainByte_law2 0x20)
    (seq_law2 (bytesFixed_law2 32)
      (seq_law2 versionOne_law2
        (seq_law2 (natLE_law2 8)
          (seq_law2 (bytesFixed_law2 32)
            (seq_law2 (bytesFixed_law2 32)
              (seq_law2 (bytesFixed_law2 32)
                (seq_law2 (bytesFixed_law2 32)
                  (seq_law2 (bytesFixed_law2 32)
                    (seq_law2 (natLE_law2 8)
                      (seq_law2 (natLE_law2 8)
                        (seq_law2 (natLE_law2 4)
                          (seq_law2 schemeId_law2
                            spendBranchTag_law2))))))))))))

theorem sighash_iso_fg (s : SighashPreimage) :
    sighashOfFields (sighashToFields s) = s := by
  cases s; rfl

theorem sighash_iso_gf (f : SighashFields) :
    sighashToFields (sighashOfFields f) = f := by
  obtain ⟨a, b, c, d, e, g, i, j, k, l, m, n, o, q⟩ := f
  cases a
  rfl

theorem sighash_law1 : Law1 sighashPreimageCodec :=
  mapIso_law1 sighash_iso_fg sighashFields_law1

theorem sighash_law2 : Law2 sighashPreimageCodec :=
  mapIso_law2 sighash_iso_gf sighashFields_law2

/-- The sighash-preimage bijective codec. -/
def sighashBijective : BijectiveCodec SighashPreimage where
  toCodec := sighashPreimageCodec
  law1 := sighash_law1
  law2 := sighash_law2

/-- All payload codecs are bijective. -/
theorem payload_codecs_bijective : PayloadCodecsBijectiveStmt :=
  ⟨blockHeader_law1, blockHeader_law2, txOut_law1, txOut_law2,
    txIn_law1, txIn_law2, baseTx_law1, baseTx_law2,
    inputWitness_law1, inputWitness_law2, txWitness_law1,
    txWitness_law2, transaction_law1, transaction_law2, block_law1,
    block_law2, sighash_law1, sighash_law2⟩

/-! ## Payload lengths -/

theorem headerFields_encode_length (f : HeaderFields) :
    (headerFieldsCodec.encode f).length = 144 := by
  unfold headerFieldsCodec hash32Codec
  rw [seq_encode_length, seq_encode_length, seq_encode_length,
    seq_encode_length, seq_encode_length, seq_encode_length]
  rw [bytesFixed_encode_length, bytesFixed_encode_length,
    bytesFixed_encode_length, bytesFixed_encode_length,
    consensusTimestamp_encode_length, nBits_encode_length,
    versionOne_encode_length]

theorem blockHeader_encode_length (h : BlockHeader) :
    (blockHeaderCodec.encode h).length = 144 :=
  headerFields_encode_length (headerToFields h)

/-- Header encodings are exactly 144 bytes. -/
theorem header_length : HeaderLengthStmt := blockHeader_encode_length

theorem txIn_encode_length (i : TxIn) :
    (txInCodec.encode i).length = 40 := by
  show ((seqCodec hash32Codec
    (seqCodec u32leCodec u32leCodec)).encode
    (i.prevTxid, i.prevVout, i.minInputAgeBlocks)).length = 40
  rw [seq_encode_length, seq_encode_length]
  show (hash32Codec.encode i.prevTxid).length +
    ((u32leCodec.encode i.prevVout).length +
      (u32leCodec.encode i.minInputAgeBlocks).length) = 40
  unfold hash32Codec u32leCodec
  rw [bytesFixed_encode_length, natLE_encode_length, natLE_encode_length]

theorem txOut_spendable_length (a : SpendableAmount) (d : Hash32) :
    (txOutCodec.encode (TxOut.spendable a d)).length = 41 := by
  show (0x00 :: spendableFieldsCodec.encode (a, d)).length = 41
  simp only [List.length_cons]
  unfold spendableFieldsCodec
  rw [seq_encode_length, spendableAmount_encode_length]
  unfold hash32Codec
  rw [bytesFixed_encode_length]

theorem txOut_burnData_length (a : BurnAmount)
    (p : { xs : List UInt8 // xs.length ≤ 80 }) :
    (txOutCodec.encode (TxOut.burnData a p)).length =
      10 + p.1.length := by
  show (0x01 :: burnFieldsCodec.encode (a, p)).length = 10 + p.1.length
  simp only [List.length_cons]
  unfold burnFieldsCodec
  rw [seq_encode_length, burnAmount_encode_length]
  have hvec : ((vecBoundedCodec u8Codec 80 (by decide)).encode p).length
      = 1 + p.1.length := by
    show (compactSizeEncode ⟨p.1.length,
        Nat.lt_of_le_of_lt p.2 (by decide)⟩ ++ encList u8Codec p.1).length
      = 1 + p.1.length
    rw [List.length_append,
      compactSizeEncode_of_lt_253 _
        (by show p.1.length < 253; have := p.2; omega)]
    simp only [List.length_cons, List.length_nil]
    have henc : (encList u8Codec p.1).length = p.1.length := by
      have h := encList_length_const (c := u8Codec) (k := 1)
        (fun b => rfl) p.1
      simpa using h
    rw [henc]
  rw [hvec]
  omega

theorem inputWitness_encode_length (w : InputWitness) :
    (inputWitnessCodec.encode w).length = 7890 := by
  cases w with
  | singleSig s pk sig =>
    show ((seqCodec (domainByteCodec 0x00)
      (seqCodec schemeIdCodec
        (seqCodec hash32Codec (bytesFixedCodec 7856)))).encode
      ((), s, pk, sig)).length = 7890
    rw [seq_encode_length, seq_encode_length, seq_encode_length]
    rw [domainByte_encode_length, schemeId_encode_length]
    show 1 + (1 + ((hash32Codec.encode pk).length +
      ((bytesFixedCodec 7856).encode sig).length)) = 7890
    unfold hash32Codec
    rw [bytesFixed_encode_length, bytesFixed_encode_length]

theorem txWitness_empty_encode :
    txWitnessCodec.encode ⟨[], by decide⟩ = [0x00] := by
  show compactSizeEncode ⟨0, by decide⟩ ++ encList inputWitnessCodec []
    = [0x00]
  rw [compactSizeEncode_of_lt_253 _ (by decide)]
  rfl

/-- Fixed payload lengths (§4.1/§4.2). -/
theorem payload_lengths : PayloadLengthsStmt :=
  ⟨txIn_encode_length, txOut_spendable_length, txOut_burnData_length,
    inputWitness_encode_length, txWitness_empty_encode⟩

/-- Sighash injectivity: distinct field tuples, distinct
preimages. -/
theorem sighash_injective : SighashInjectiveStmt :=
  fun s₁ s₂ h => encode_injective sighashBijective s₁ s₂ h

/-! ## Sighash preimage length: exactly 227 bytes -/

theorem sighashFields_encode_length (f : SighashFields) :
    (sighashFieldsCodec.encode f).length = 227 := by
  obtain ⟨a, b, c, d, e, g, i, j, k, l, m, n, o, q⟩ := f
  unfold sighashFieldsCodec hash32Codec u32leCodec u64leCodec
  rw [seq_encode_length, seq_encode_length, seq_encode_length,
    seq_encode_length, seq_encode_length, seq_encode_length,
    seq_encode_length, seq_encode_length, seq_encode_length,
    seq_encode_length, seq_encode_length, seq_encode_length,
    seq_encode_length]
  rw [domainByte_encode_length, bytesFixed_encode_length,
    versionOne_encode_length, natLE_encode_length,
    bytesFixed_encode_length, bytesFixed_encode_length,
    bytesFixed_encode_length, bytesFixed_encode_length,
    bytesFixed_encode_length, natLE_encode_length,
    natLE_encode_length, natLE_encode_length, schemeId_encode_length,
    spendBranchTag_encode_length]

/-- The sighash preimage encoding is exactly 227 bytes:
`1+32+4+8+5×32+8+8+4+1+1`. -/
theorem sighash_length : SighashLengthStmt :=
  fun s => sighashFields_encode_length (sighashToFields s)

/-! ## Coinbase height separation, registry, identifiers -/

/-- Coinbase height separation: distinct block heights give
distinct base encodings and distinct `txid` preimages. -/
theorem coinbase_height_separation : CoinbaseHeightSeparationStmt := by
  intro h₁ h₂ tag outs₁ outs₂ hne _
  have hbase : BaseTx.coinbase h₁ tag outs₁ ≠
      BaseTx.coinbase h₂ tag outs₂ := by
    intro heq
    apply hne
    have hc := congrArg BaseTx.coinbaseHeight heq
    simp only [BaseTx.coinbaseHeight, Option.some.injEq] at hc
    exact hc
  constructor
  · intro henc
    exact hbase (encode_injective baseTxBijective _ _ henc)
  · intro hpre
    apply hbase
    apply encode_injective baseTxBijective
    unfold txidPreimage at hpre
    exact congrArg List.tail hpre

/-- The §2.3 domain-tag registry: pairwise prefix-disjointness and
reserved-tag exclusion. -/
theorem domain_tag_registry : DomainTagRegistryStmt := by
  refine ⟨by decide, ?_, by decide, ?_⟩
  · intro t₁ _ t₂ _ hne p q h
    apply hne
    have hh := congrArg (fun l : Bytes => l.head?.getD 0) h
    simp only [tagPreimage, List.head?_cons, Option.getD_some] at hh
    exact hh
  · intro t ht
    simp only [registryTags, List.mem_cons, List.mem_nil_iff,
      or_false] at ht
    rcases ht with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

/-- Take/drop at a fixed prefix length for appends. -/
theorem take_append_of_length_eq {l₁ l₂ : Bytes} {n : Nat}
    (h : l₁.length = n) : (l₁ ++ l₂).take n = l₁ := by
  have h1 := take_append_length l₁ l₂
  rwa [h] at h1

theorem drop_append_of_length_eq {l₁ l₂ : Bytes} {n : Nat}
    (h : l₁.length = n) : (l₁ ++ l₂).drop n = l₂ := by
  have h1 := drop_append_length l₁ l₂
  rwa [h] at h1

/-- A `u32le` count prefix determines the count (below `2^32`) and
the remainder. -/
theorem count32_prefix_injective {n₁ n₂ : Nat} {r₁ r₂ : Bytes}
    (h1 : n₁ < 4294967296) (h2 : n₂ < 4294967296)
    (h : natLEBytes 4 n₁ ++ r₁ = natLEBytes 4 n₂ ++ r₂) :
    n₁ = n₂ ∧ r₁ = r₂ := by
  have hpow : (256 : Nat) ^ 4 = 4294967296 := by decide
  have htake : natLEBytes 4 n₁ = natLEBytes 4 n₂ := by
    have h1 : (natLEBytes 4 n₁ ++ r₁).take 4 =
        (natLEBytes 4 n₂ ++ r₂).take 4 := congrArg _ h
    rw [take_append_of_length_eq (natLEBytes_length 4 n₁),
      take_append_of_length_eq (natLEBytes_length 4 n₂)] at h1
    exact h1
  have hn : n₁ = n₂ := by
    have h1 := congrArg natLEValue htake
    rw [natLEValue_natLEBytes 4 n₁ (by omega),
      natLEValue_natLEBytes 4 n₂ (by omega)] at h1
    exact h1
  have hdrop : r₁ = r₂ := by
    have h1 : (natLEBytes 4 n₁ ++ r₁).drop 4 =
        (natLEBytes 4 n₂ ++ r₂).drop 4 := congrArg _ h
    rw [drop_append_of_length_eq (natLEBytes_length 4 n₁),
      drop_append_of_length_eq (natLEBytes_length 4 n₂)] at h1
    exact h1
  exact ⟨hn, hdrop⟩

/-- A `u64le` count prefix plus a 32-byte root determines both. -/
theorem count64_root_injective {c₁ c₂ : Nat} {r₁ r₂ : Hash32}
    (h1 : c₁ < 18446744073709551616) (h2 : c₂ < 18446744073709551616)
    (h : natLEBytes 8 c₁ ++ r₁.1 = natLEBytes 8 c₂ ++ r₂.1) :
    c₁ = c₂ ∧ r₁ = r₂ := by
  have hpow : (256 : Nat) ^ 8 = 18446744073709551616 := by decide
  have htake : natLEBytes 8 c₁ = natLEBytes 8 c₂ := by
    have h1 : (natLEBytes 8 c₁ ++ r₁.1).take 8 =
        (natLEBytes 8 c₂ ++ r₂.1).take 8 := congrArg _ h
    rw [take_append_of_length_eq (natLEBytes_length 8 c₁),
      take_append_of_length_eq (natLEBytes_length 8 c₂)] at h1
    exact h1
  have hc : c₁ = c₂ := by
    have h1 := congrArg natLEValue htake
    rw [natLEValue_natLEBytes 8 c₁ (by omega),
      natLEValue_natLEBytes 8 c₂ (by omega)] at h1
    exact h1
  have hdrop : r₁.1 = r₂.1 := by
    have h1 : (natLEBytes 8 c₁ ++ r₁.1).drop 8 =
        (natLEBytes 8 c₂ ++ r₂.1).drop 8 := congrArg _ h
    rw [drop_append_of_length_eq (natLEBytes_length 8 c₁),
      drop_append_of_length_eq (natLEBytes_length 8 c₂)] at h1
    exact h1
  exact ⟨hc, Subtype.ext hdrop⟩

/-- Identifier preimage injectivity, lengths and separation. -/
theorem identifier_preimages : IdentifierPreimagesStmt := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro b₁ b₂ h
    apply encode_injective baseTxBijective
    unfold txidPreimage at h
    exact congrArg List.tail h
  · intro w₁ w₂ h
    apply encode_injective txWitnessBijective
    unfold witnessHashPreimage at h
    exact congrArg List.tail h
  · intro a b c d h
    unfold wtxidPreimage at h
    have htail : a.1 ++ b.1 = c.1 ++ d.1 := congrArg List.tail h
    have htake : a.1 = c.1 := by
      have h1 : (a.1 ++ b.1).take 32 = (c.1 ++ d.1).take 32 :=
        congrArg _ htail
      rw [take_append_of_length_eq a.2,
        take_append_of_length_eq c.2] at h1
      exact h1
    have hdrop : b.1 = d.1 := by
      have h1 : (a.1 ++ b.1).drop 32 = (c.1 ++ d.1).drop 32 :=
        congrArg _ htail
      rw [drop_append_of_length_eq a.2,
        drop_append_of_length_eq c.2] at h1
      exact h1
    exact ⟨Subtype.ext htake, Subtype.ext hdrop⟩
  · intro h₁ h₂ h
    apply encode_injective blockHeaderBijective
    unfold blockIdPreimage at h
    exact congrArg List.tail h
  · intro c₁ c₂ r₁ r₂ hc1 hc2 h
    unfold txMerkleRootPreimage at h
    exact count64_root_injective hc1 hc2 (congrArg List.tail h)
  · intro c₁ c₂ r₁ r₂ hc1 hc2 h
    unfold witnessCommitmentRootPreimage at h
    exact count64_root_injective hc1 hc2 (congrArg List.tail h)
  · intro s₁ s₂ p₁ p₂ h
    unfold singleSigLockingPreimage lockingDigestPreimage at h
    have htail : schemeIdByte s₁ :: p₁.1 = schemeIdByte s₂ :: p₂.1 :=
      congrArg List.tail (congrArg List.tail h)
    have hhead : schemeIdByte s₁ = schemeIdByte s₂ :=
      congrArg (fun l => l.head?.getD 0) htail
    have hs : s₁ = s₂ := by
      cases s₁ <;> cases s₂
      · rfl
      · exact absurd hhead (by decide)
      · exact absurd hhead (by decide)
      · rfl
    have hp : p₁.1 = p₂.1 := congrArg List.tail htail
    exact ⟨hs, Subtype.ext hp⟩
  · intro b w h
    unfold txidPreimage witnessHashPreimage at h
    have hhead : (0x10 : UInt8) = 0x11 :=
      congrArg (fun l => l.head?.getD 0) h
    exact absurd hhead (by decide)
  · intro a b
    unfold wtxidPreimage
    simp only [List.length_cons, List.length_append, a.2, b.2]
  · intro h
    unfold blockIdPreimage
    simp only [List.length_cons, blockHeader_encode_length]
  · intro c r
    constructor <;>
      simp [txMerkleRootPreimage, witnessCommitmentRootPreimage,
        natLEBytes_length, r.2]
  · intro s p
    simp [singleSigLockingPreimage, lockingDigestPreimage, p.2]

theorem prevoutElem_law1 : Law1 prevoutElemCodec :=
  seq_law1 (bytesFixed_law1 32) (natLE_law1 4)

theorem prevoutElem_encode_length (p : Hash32 × U32) :
    (prevoutElemCodec.encode p).length = 36 := by
  show ((seqCodec hash32Codec u32leCodec).encode p).length = 36
  rw [seq_encode_length]
  show (hash32Codec.encode p.1).length +
    (u32leCodec.encode p.2).length = 36
  unfold hash32Codec u32leCodec
  rw [bytesFixed_encode_length, natLE_encode_length]

/-- §4.4.1 sub-digest preimage injectivity and lengths. -/
theorem subdigest_preimages : SubDigestPreimagesStmt := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro xs ys hx hy h
    unfold prevoutsDigestPreimage at h
    have htail := congrArg List.tail h
    have hcount := count32_prefix_injective (by omega) (by omega) htail
    apply encList_injective prevoutElem_law1 _ hcount.2
    rw [List.length_map, List.length_map]
    exact hcount.1
  · intro xs ys hx hy h
    unfold amountsDigestPreimage at h
    have htail := congrArg List.tail h
    have hcount := count32_prefix_injective (by omega) (by omega) htail
    exact encList_injective u64le_law1 hcount.1 hcount.2
  · intro xs ys hx hy h
    unfold lockingDigestsPreimage at h
    have htail := congrArg List.tail h
    have hcount := count32_prefix_injective (by omega) (by omega) htail
    exact encList_injective (bytesFixed_law1 32) hcount.1 hcount.2
  · intro xs ys hx hy h
    unfold inputAgesDigestPreimage at h
    have htail := congrArg List.tail h
    have hcount := count32_prefix_injective (by omega) (by omega) htail
    apply encList_injective u32le_law1 _ hcount.2
    rw [List.length_map, List.length_map]
    exact hcount.1
  · intro xs ys hx hy h
    unfold outputsDigestPreimage at h
    have htail := congrArg List.tail h
    have hcount := count32_prefix_injective (by omega) (by omega) htail
    exact encList_injective txOut_law1 hcount.1 hcount.2
  · intro xs
    constructor
    · show (0x21 :: (natLEBytes 4 xs.length ++
        encList prevoutElemCodec
          (xs.map (fun i => (i.prevTxid, i.prevVout))))).length
        = 5 + 36 * xs.length
      simp only [List.length_cons, List.length_append,
        natLEBytes_length]
      rw [encList_length_const prevoutElem_encode_length,
        List.length_map]
      omega
    · show (0x24 :: (natLEBytes 4 xs.length ++
        encList u32leCodec
          (xs.map (fun i => i.minInputAgeBlocks)))).length
        = 5 + 4 * xs.length
      simp only [List.length_cons, List.length_append,
        natLEBytes_length]
      have h32 : ∀ a : U32, (u32leCodec.encode a).length = 4 :=
        fun a => natLE_encode_length 4 a
      rw [encList_length_const h32, List.length_map]
      omega
  · intro xs
    show (0x22 :: (natLEBytes 4 xs.length ++
      encList u64leCodec xs)).length = 5 + 8 * xs.length
    simp only [List.length_cons, List.length_append, natLEBytes_length]
    have h64 : ∀ a : U64, (u64leCodec.encode a).length = 8 :=
      fun a => natLE_encode_length 8 a
    rw [encList_length_const h64]
    omega
  · intro xs
    show (0x23 :: (natLEBytes 4 xs.length ++
      encList hash32Codec xs)).length = 5 + 32 * xs.length
    simp only [List.length_cons, List.length_append, natLEBytes_length]
    have h32 : ∀ a : Hash32, (hash32Codec.encode a).length = 32 :=
      fun a => bytesFixed_encode_length 32 a
    rw [encList_length_const h32]
    omega

/-! ## Domain-Merkle executable instantiation

`CodecSpec` states the root wrappers for an arbitrary imported
`domain_merkle_root` (#91/#101). The padded-tree instantiation
below mirrors `crates/core-types/src/merkle.rs` so the wrappers can
be exercised concretely (single-leaf and padding shapes are
checked against the Python reference in `verify/verify_vectors.py`);
when `DomainMerkleSpec.lean` lands in #101, the wrappers import it
directly and this instantiation is retired. Explicit split (review
2026-12-12): #101 was still open, so the shared-tree import
acceptance item of #87 is split out and stays tracked on #87/#101;
this PR does not close #87 until that wiring lands. -/

/-- One pairwise folding level of the padded Merkle tree. -/
def merklePairLevel (H : Bytes → Hash32) : List Hash32 → List Hash32
  | [] => []
  | [x] => [x]
  | a :: b :: rest => H (0x01 :: (a.1 ++ b.1)) :: merklePairLevel H rest

/-- Fold a padded leaf level to its root (fuel-bounded). -/
def merkleFold (H : Bytes → Hash32) : Nat → List Hash32 → Hash32
  | 0, level => level.head?.getD ⟨List.replicate 32 0, by simp⟩
  | fuel + 1, level =>
      if level.length ≤ 1 then
        level.head?.getD ⟨List.replicate 32 0, by simp⟩
      else merkleFold H fuel (merklePairLevel H level)

/-- The `merkle.rs` padded tree as a `DomainMerkleRootFn`: leaf
digests `H(0x00 ‖ leaf)`, padding sentinel `H([0x02])` up to the
next power of two (the last leaf is never duplicated), internal
nodes `H(0x01 ‖ L ‖ R)`. -/
def domainMerkleRootImpl : DomainMerkleRootFn := fun H leaves =>
  match leaves with
  | [] => none
  | _ :: _ =>
      let n := leaves.length
      let width := if n = 1 then 1 else 2 ^ (Nat.log2 (n - 1) + 1)
      let level := leaves.map (fun l => H (0x00 :: l.1)) ++
        List.replicate (width - n) (H [0x02])
      some (merkleFold H width level)

theorem domainMerkleRootImpl_single (H : Bytes → Hash32) (x : Hash32) :
    domainMerkleRootImpl H [x] = some (H (0x00 :: x.1)) := by
  simp [domainMerkleRootImpl, merkleFold]

theorem domainMerkleRootImpl_two (H : Bytes → Hash32)
    (a b : Hash32) :
    domainMerkleRootImpl H [a, b] =
      some (H (0x01 :: ((H (0x00 :: a.1)).1 ++ (H (0x00 :: b.1)).1))) := by
  have hw : (2 : Nat) ^ (Nat.log2 1 + 1) = 2 := by first | decide | simp [Nat.log2]
  simp [domainMerkleRootImpl, merkleFold, merklePairLevel, hw]

theorem domainMerkleRootImpl_three (H : Bytes → Hash32)
    (a b c : Hash32) :
    domainMerkleRootImpl H [a, b, c] =
      some (H (0x01 ::
        ((H (0x01 :: ((H (0x00 :: a.1)).1 ++ (H (0x00 :: b.1)).1))).1 ++
          (H (0x01 :: ((H (0x00 :: c.1)).1 ++ (H [0x02]).1))).1))) := by
  have hw : (2 : Nat) ^ (Nat.log2 2 + 1) = 4 := by first | decide | simp [Nat.log2]
  simp [domainMerkleRootImpl, merkleFold, merklePairLevel, hw]

theorem txMerkleRootOf_single (H : Bytes → Hash32) (x : Hash32) :
    txMerkleRootOf H domainMerkleRootImpl [x] =
      some (H (txMerkleRootPreimage 1 (H (0x00 :: x.1)))) := by
  simp [txMerkleRootOf, domainMerkleRootImpl_single]

/-! ## Adversarial spot-checks (machine-checked rejections) -/

example : decodeExact compactSizeCodec [0xFD, 0x01, 0x00] = none := by
  decide

example : decodeExact compactSizeCodec [0xFE, 0xFF, 0xFF, 0x00, 0x00] = none := by
  decide

example : decodeExact mersenne31Codec [0xFF, 0xFF, 0xFF, 0x7F] = none := by
  decide

example : decodeExact schemeIdCodec [0x03] = none := by
  decide

example : decodeExact schemeIdCodec [0x00] = none := by
  decide

example : decodeExact u8Codec [0x2A, 0x00] = none := by
  decide

/-- §3.3 rejects: above the `2^252` cap (`0x2010_0001`,
`0x207f_ffff`), round-trip failure (`0x0101_2345`), zero mantissa
(`0x2000_0000`), sign bit set (`0x2080_0000`), `exp = 0`
(`0x0010_0000`), `exp > 32` (`0x2101_0000`). -/
example : decodeExact nBitsCodec [0x01, 0x00, 0x10, 0x20] = none := by
  decide

example : decodeExact nBitsCodec [0xFF, 0xFF, 0x7F, 0x20] = none := by
  decide

example : decodeExact nBitsCodec [0x45, 0x23, 0x01, 0x01] = none := by
  decide

example : decodeExact nBitsCodec [0x00, 0x00, 0x00, 0x20] = none := by
  decide

example : decodeExact nBitsCodec [0x00, 0x00, 0x80, 0x20] = none := by
  decide

example : decodeExact nBitsCodec [0x00, 0x00, 0x10, 0x00] = none := by
  decide

example : decodeExact nBitsCodec [0x00, 0x00, 0x01, 0x21] = none := by
  decide

/-- `MIN_NBITS` and `MAX_NBITS` decode. -/
example :
    decodeExact nBitsCodec [0x00, 0x00, 0x01, 0x01] =
      some ⟨⟨0x01010000, by decide⟩, by decide⟩ := by
  decide

example :
    decodeExact nBitsCodec [0x00, 0x00, 0x10, 0x20] =
      some ⟨⟨0x20100000, by decide⟩, by decide⟩ := by
  decide

/-- The `G-0` header (spec §8 roots computed in Python, see
`verify/verify_vectors.py`). -/
def g0Header : BlockHeader where
  nonce := ⟨List.replicate 32 0, by simp⟩
  prevHash := ⟨List.replicate 32 0, by simp⟩
  txMerkleRoot := ⟨[0x58, 0x54, 0xc7, 0x9a, 0x55, 0x8c, 0x35, 0x16, 0x89, 0x39, 0x88, 0xf6, 0xc6, 0xa6, 0x8c, 0x44, 0x51, 0x84, 0xa0, 0x9b, 0xdf, 0x86, 0x45, 0xb7, 0x86, 0x0b, 0xb4, 0x16, 0x19, 0x6a, 0x44, 0x00], by decide⟩
  witnessCommitmentRoot := ⟨[0x0a, 0x74, 0xc2, 0x05, 0x7b, 0xb3, 0x62, 0xd0, 0xd8, 0x80, 0x55, 0xeb, 0x59, 0x6d, 0x9d, 0x6f, 0xd5, 0x74, 0x1b, 0x8c, 0x96, 0x2a, 0x5e, 0xcf, 0x87, 0xce, 0x1f, 0x0e, 0xea, 0x3e, 0x60, 0x9c], by decide⟩
  timestamp := ⟨⟨0, by decide⟩, by decide⟩
  nBits := ⟨⟨0x20100000, by decide⟩, by decide⟩
  version := ⟨⟨1, by decide⟩, rfl⟩

/-- The `G-0` header encodes to the §8 bytes, and its `block_id`
preimage is `0x06` followed by them. -/
example : blockHeaderCodec.encode g0Header = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x54, 0xc7, 0x9a, 0x55, 0x8c, 0x35, 0x16, 0x89, 0x39, 0x88, 0xf6, 0xc6, 0xa6, 0x8c, 0x44, 0x51, 0x84, 0xa0, 0x9b, 0xdf, 0x86, 0x45, 0xb7, 0x86, 0x0b, 0xb4, 0x16, 0x19, 0x6a, 0x44, 0x00, 0x0a, 0x74, 0xc2, 0x05, 0x7b, 0xb3, 0x62, 0xd0, 0xd8, 0x80, 0x55, 0xeb, 0x59, 0x6d, 0x9d, 0x6f, 0xd5, 0x74, 0x1b, 0x8c, 0x96, 0x2a, 0x5e, 0xcf, 0x87, 0xce, 0x1f, 0x0e, 0xea, 0x3e, 0x60, 0x9c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x20, 0x01, 0x00, 0x00, 0x00] := by
  decide

example : blockIdPreimage g0Header = 0x06 :: [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x54, 0xc7, 0x9a, 0x55, 0x8c, 0x35, 0x16, 0x89, 0x39, 0x88, 0xf6, 0xc6, 0xa6, 0x8c, 0x44, 0x51, 0x84, 0xa0, 0x9b, 0xdf, 0x86, 0x45, 0xb7, 0x86, 0x0b, 0xb4, 0x16, 0x19, 0x6a, 0x44, 0x00, 0x0a, 0x74, 0xc2, 0x05, 0x7b, 0xb3, 0x62, 0xd0, 0xd8, 0x80, 0x55, 0xeb, 0x59, 0x6d, 0x9d, 0x6f, 0xd5, 0x74, 0x1b, 0x8c, 0x96, 0x2a, 0x5e, 0xcf, 0x87, 0xce, 0x1f, 0x0e, 0xea, 0x3e, 0x60, 0x9c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x20, 0x01, 0x00, 0x00, 0x00] := by
  decide

set_option maxRecDepth 10000 in
/-- Header `version ≠ 1` rejects. -/
example :
    decodeExact blockHeaderCodec
      ((blockHeaderCodec.encode g0Header).take 140 ++ [0x02, 0x00, 0x00, 0x00]) =
      none := by
  decide

set_option maxRecDepth 10000 in
/-- Header `timestamp > 2^40` rejects. -/
example :
    decodeExact blockHeaderCodec
      ((blockHeaderCodec.encode g0Header).take 128 ++
        natLEBytes 8 1099511627777 ++
        (blockHeaderCodec.encode g0Header).drop 136) = none := by
  decide

/-- The `G-0` coinbase is 11 zero bytes; its `txid`/`witness_hash`
preimages carry the `0x10`/`0x11` domain bytes. -/
example :
    baseTxCodec.encode genesisCoinbaseTx.base = List.replicate 11 0 := by
  decide

example :
    txidPreimage genesisCoinbaseTx.base =
      0x10 :: List.replicate 11 0 := by
  decide

example :
    witnessHashPreimage genesisCoinbaseTx.witness = [0x11, 0x00] := by
  decide

/-- The `G-2` coinbase (79-byte miner tag) encodes to the §8
bytes. -/
example :
    baseTxCodec.encode
      (BaseTx.coinbase ⟨0, by decide⟩
        ⟨[80, 81, 82, 45, 77, 65, 73, 78, 78, 69, 84, 45, 86, 49, 58] ++
          (List.range 32).map (fun i => UInt8.ofNat i) ++
          (List.range 32).map (fun i => UInt8.ofNat (160 + i)), by decide⟩
        ⟨⟨[], by decide⟩, rfl⟩) = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4f, 0x50, 0x51, 0x52, 0x2d, 0x4d, 0x41, 0x49, 0x4e, 0x4e, 0x45, 0x54, 0x2d, 0x56, 0x31, 0x3a, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0x00] := by
  decide

/-- Coinbase cases (§4.2): height 0 with a 1-atom `Spendable`
rejects; height 1 with no outputs accepts; a `BurnData` coinbase
output rejects. -/
example : decodeExact baseTxCodec [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] = none := by
  decide

example :
    decodeExact baseTxCodec
      [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] =
      some (BaseTx.coinbase ⟨1, by decide⟩ ⟨[], by decide⟩
        ⟨⟨[], by decide⟩, rfl⟩) := by
  decide

example : decodeExact baseTxCodec [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x78] = none := by
  decide

/-- `Spendable.amount = 0` rejects; the `S-1` `BurnData` output
decodes. -/
example :
    decodeExact txOutCodec
      ([0x00] ++ List.replicate 8 0 ++ List.replicate 32 0) = none := by
  decide

example :
    decodeExact txOutCodec
      [0x01, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x70, 0x71, 0x72] =
      some (TxOut.burnData ⟨⟨1000, by decide⟩, by decide⟩
        ⟨[0x70, 0x71, 0x72], by decide⟩) := by
  decide

/-- Unknown `template_tag` and unknown `scheme_id` reject. -/
example : decodeExact inputWitnessCodec [0x01] = none := by
  decide

example :
    decodeExact inputWitnessCodec
      ([0x00, 0x03] ++ List.replicate 32 0 ++ List.replicate 7856 0) =
      none := by
  decide

example : decodeExact txWitnessCodec [0x01, 0x01] = none := by
  decide

set_option maxRecDepth 10000 in
/-- The `S-1` spend (PR #115 §4.4.1) with an empty witness is a
witness-count mismatch and rejects; with two witnesses it is a
valid transaction shape (witness bytes are opaque to the codec). -/
example :
    decodeExact transactionCodec ([0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x03, 0x00, 0x00, 0x00, 0xd0, 0x02, 0x00, 0x00, 0x02, 0x00, 0x28, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x01, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x70, 0x71, 0x72] ++ [0x00]) = none := by
  decide

/-- Encoding an inconsistent `(BaseTx, TxWitness)` pair never
whole-object-decodes. -/
theorem transaction_encode_inconsistent (b : BaseTx) (w : TxWitness)
    (h : ¬ WitnessConsistent b w) :
    decodeExact transactionCodec
      (baseTxCodec.encode b ++ txWitnessCodec.encode w) = none := by
  have hseq := seq_law1 baseTx_law1 txWitness_law1 (b, w) []
  rw [List.append_nil] at hseq
  have hseq2 : (seqCodec baseTxCodec txWitnessCodec).decode
      (baseTxCodec.encode b ++ txWitnessCodec.encode w) =
      some ((b, w), []) := hseq
  unfold decodeExact transactionCodec refineCodec
  dsimp only
  rw [hseq2]
  dsimp only
  rw [dif_neg h]

/-- A coinbase carrying a witness rejects. -/
example :
    decodeExact transactionCodec
      (List.replicate 11 0 ++ [0x01, 0x00, 0x01] ++
        List.replicate 32 0x42 ++ List.replicate 7856 0x43) = none := by
  have hwit : txWitnessCodec.encode
        ⟨[InputWitness.singleSig .sha2
          ⟨List.replicate 32 0x42, by rw [List.length_replicate]⟩
          ⟨List.replicate 7856 0x43, by rw [List.length_replicate]⟩],
          by decide⟩ =
      [0x01, 0x00, 0x01] ++ List.replicate 32 0x42 ++
        List.replicate 7856 0x43 := by
    show compactSizeEncode ⟨1, by decide⟩ ++
        encList inputWitnessCodec
          [InputWitness.singleSig .sha2
            ⟨List.replicate 32 0x42, by rw [List.length_replicate]⟩
            ⟨List.replicate 7856 0x43, by rw [List.length_replicate]⟩] =
      [0x01, 0x00, 0x01] ++ List.replicate 32 0x42 ++
        List.replicate 7856 0x43
    rw [compactSizeEncode_of_lt_253 _ (by decide)]
    show [0x01] ++ (inputWitnessCodec.encode
        (InputWitness.singleSig .sha2
          ⟨List.replicate 32 0x42, by rw [List.length_replicate]⟩
          ⟨List.replicate 7856 0x43, by rw [List.length_replicate]⟩) ++
        []) = [0x01, 0x00, 0x01] ++ List.replicate 32 0x42 ++
        List.replicate 7856 0x43
    rw [List.append_nil]
    rfl
  have hg0 : baseTxCodec.encode genesisCoinbaseTx.base =
      List.replicate 11 0 := by decide
  rw [← hg0, List.append_assoc, List.append_assoc,
    ← List.append_assoc [0x01, 0x00, 0x01] (List.replicate 32 0x42)
      (List.replicate 7856 0x43), ← hwit]
  exact transaction_encode_inconsistent _ _
    (by decide : ¬ (witnessConsistentB genesisCoinbaseTx.base
      ⟨[InputWitness.singleSig .sha2
        ⟨List.replicate 32 0x42, by rw [List.length_replicate]⟩
        ⟨List.replicate 7856 0x43, by rw [List.length_replicate]⟩],
        by decide⟩ = true))

/-- The `S-1` sub-digest preimages (§4.4.1), byte-for-byte against
the Python reference. -/
def s1Inputs : List TxIn :=
  [⟨⟨List.replicate 32 0x11, by simp⟩, ⟨0, by decide⟩, ⟨0, by decide⟩⟩,
    ⟨⟨List.replicate 32 0x22, by simp⟩, ⟨3, by decide⟩, ⟨720, by decide⟩⟩]

def s1Outputs : List TxOut :=
  [TxOut.spendable ⟨⟨9000, by decide⟩, by decide⟩
      ⟨List.replicate 32 0xCC, by simp⟩,
    TxOut.burnData ⟨⟨1000, by decide⟩, by decide⟩
      ⟨[0x70, 0x71, 0x72], by decide⟩]

example : prevoutsDigestPreimage s1Inputs = [0x21, 0x02, 0x00, 0x00, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x03, 0x00, 0x00, 0x00] := by
  decide

example :
    amountsDigestPreimage [⟨5000, by decide⟩, ⟨7000, by decide⟩] =
      [0x22, 0x02, 0x00, 0x00, 0x00, 0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] := by
  decide

example :
    lockingDigestsPreimage
      [⟨List.replicate 32 0xAA, by simp⟩, ⟨List.replicate 32 0xBB, by simp⟩] =
      [0x23, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb] := by
  decide

example : inputAgesDigestPreimage s1Inputs = [0x24, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd0, 0x02, 0x00, 0x00] := by
  decide

example : outputsDigestPreimage s1Outputs = [0x25, 0x02, 0x00, 0x00, 0x00, 0x00, 0x28, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x01, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x70, 0x71, 0x72] := by
  decide

set_option maxRecDepth 8192 in
/-- The `S-1` sighash preimage (227 B) encodes byte-for-byte
against the Python reference (genesis = `G-0` `block_id`, digests
from §4.4.1, `input_index = 1`). -/
example :
    sighashPreimageCodec.encode
      { genesisId := ⟨[0x1c, 0xe1, 0xc3, 0x56, 0x93, 0x31, 0xb2, 0xe1, 0x8d, 0xc0, 0x2c, 0x15, 0xbc, 0x65, 0x16, 0x3e, 0xdb, 0xa6, 0x04, 0x8f, 0x3d, 0x09, 0x5e, 0x78, 0x94, 0xcf, 0x93, 0x8d, 0x50, 0x56, 0x0a, 0xd3], by decide⟩
        txVersion := ⟨⟨1, by decide⟩, rfl⟩
        minSpendHeight := ⟨0, by decide⟩
        prevoutsDigest := ⟨[0xbf, 0x69, 0x64, 0x94, 0xea, 0x2d, 0xa8, 0xb6, 0x67, 0x05, 0x38, 0x0c, 0x73, 0xe6, 0x84, 0xae, 0xcb, 0x2b, 0xa7, 0x44, 0xa2, 0x86, 0x8e, 0x7a, 0xdd, 0xc6, 0x14, 0xf1, 0x63, 0x67, 0xd5, 0x3c], by decide⟩
        amountsDigest := ⟨[0x17, 0x32, 0xe9, 0x8c, 0x02, 0x7c, 0x1a, 0xb3, 0xbb, 0xc4, 0x06, 0x5a, 0x31, 0x9c, 0xd7, 0xc3, 0x09, 0xc3, 0x39, 0x16, 0xaa, 0x9f, 0x48, 0xee, 0xfa, 0xe1, 0xd1, 0x50, 0x3c, 0x9f, 0x2b, 0x9c], by decide⟩
        lockingDigestsDigest := ⟨[0x8f, 0xaa, 0x63, 0x42, 0xbb, 0x8b, 0x59, 0x62, 0xbc, 0xac, 0x62, 0xbf, 0x1b, 0x8d, 0x89, 0xdf, 0x95, 0xa7, 0xfa, 0x14, 0xbe, 0x50, 0x37, 0x55, 0x13, 0x55, 0xed, 0x4e, 0x6c, 0x6e, 0xbc, 0x6a], by decide⟩
        inputAgesDigest := ⟨[0x07, 0x01, 0xf2, 0x17, 0x3b, 0xe5, 0x94, 0x8b, 0x20, 0x17, 0x98, 0xc3, 0xf2, 0xc0, 0xcb, 0x3e, 0xd7, 0xea, 0x2f, 0x0a, 0x50, 0x27, 0xb9, 0x26, 0x07, 0xf5, 0x61, 0xd6, 0xc1, 0x91, 0xee, 0xc8], by decide⟩
        outputsDigest := ⟨[0xaa, 0xd7, 0x6d, 0xd4, 0x22, 0x81, 0xc5, 0xf9, 0x35, 0x2a, 0x12, 0xb0, 0xe4, 0xd0, 0xbc, 0x0d, 0x1d, 0xb9, 0x3c, 0xae, 0xa7, 0x0d, 0xd5, 0x27, 0xd4, 0x68, 0x07, 0x8a, 0x00, 0xb6, 0x2c, 0xe8], by decide⟩
        totalInputAtoms := ⟨12000, by decide⟩
        feeAtoms := ⟨2000, by decide⟩
        inputIndex := ⟨1, by decide⟩
        scheme := .sha2
        spendBranchTag := ⟨0x00, rfl⟩ } = [0x20, 0x1c, 0xe1, 0xc3, 0x56, 0x93, 0x31, 0xb2, 0xe1, 0x8d, 0xc0, 0x2c, 0x15, 0xbc, 0x65, 0x16, 0x3e, 0xdb, 0xa6, 0x04, 0x8f, 0x3d, 0x09, 0x5e, 0x78, 0x94, 0xcf, 0x93, 0x8d, 0x50, 0x56, 0x0a, 0xd3, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x69, 0x64, 0x94, 0xea, 0x2d, 0xa8, 0xb6, 0x67, 0x05, 0x38, 0x0c, 0x73, 0xe6, 0x84, 0xae, 0xcb, 0x2b, 0xa7, 0x44, 0xa2, 0x86, 0x8e, 0x7a, 0xdd, 0xc6, 0x14, 0xf1, 0x63, 0x67, 0xd5, 0x3c, 0x17, 0x32, 0xe9, 0x8c, 0x02, 0x7c, 0x1a, 0xb3, 0xbb, 0xc4, 0x06, 0x5a, 0x31, 0x9c, 0xd7, 0xc3, 0x09, 0xc3, 0x39, 0x16, 0xaa, 0x9f, 0x48, 0xee, 0xfa, 0xe1, 0xd1, 0x50, 0x3c, 0x9f, 0x2b, 0x9c, 0x8f, 0xaa, 0x63, 0x42, 0xbb, 0x8b, 0x59, 0x62, 0xbc, 0xac, 0x62, 0xbf, 0x1b, 0x8d, 0x89, 0xdf, 0x95, 0xa7, 0xfa, 0x14, 0xbe, 0x50, 0x37, 0x55, 0x13, 0x55, 0xed, 0x4e, 0x6c, 0x6e, 0xbc, 0x6a, 0x07, 0x01, 0xf2, 0x17, 0x3b, 0xe5, 0x94, 0x8b, 0x20, 0x17, 0x98, 0xc3, 0xf2, 0xc0, 0xcb, 0x3e, 0xd7, 0xea, 0x2f, 0x0a, 0x50, 0x27, 0xb9, 0x26, 0x07, 0xf5, 0x61, 0xd6, 0xc1, 0x91, 0xee, 0xc8, 0xaa, 0xd7, 0x6d, 0xd4, 0x22, 0x81, 0xc5, 0xf9, 0x35, 0x2a, 0x12, 0xb0, 0xe4, 0xd0, 0xbc, 0x0d, 0x1d, 0xb9, 0x3c, 0xae, 0xa7, 0x0d, 0xd5, 0x27, 0xd4, 0x68, 0x07, 0x8a, 0x00, 0xb6, 0x2c, 0xe8, 0xe0, 0x2e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd0, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00] := by
  decide

/-- A sighash preimage with the wrong domain byte rejects. -/
example :
    decodeExact sighashPreimageCodec (0x21 :: List.replicate 226 0) =
      none := by
  decide

/-- An unknown base-transaction tag rejects. -/
example : decodeExact baseTxCodec [0x02] = none := by
  decide

/-- A `Spend` with an empty input vector rejects
(`VecBoundedNonEmpty`). -/
example :
    decodeExact baseTxCodec
      [0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] =
      none := by
  decide

end WireCodec

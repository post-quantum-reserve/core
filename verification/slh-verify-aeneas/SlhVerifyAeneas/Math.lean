import SlhVerifyAeneas.Fips205

/-! Facts about the definitions in `Fips205.lean` alone: addresses, digits and slices. -/

namespace Fips205

@[simp] theorem toByte_length : ∀ l x, (toByte x l).length = l
  | 0, _ => rfl
  | l + 1, x => by simp [toByte, toByte_length l]

theorem slice_length (X : Bytes) (i j : Nat) (h : j ≤ X.length) : (slice X i j).length = j - i := by
  simp [slice]; omega

theorem slice_slice (X : Bytes) (i j a b : Nat) (h : i + b ≤ j) :
    slice (slice X i j) a b = slice X (i + a) (i + b) := by
  simp only [slice, List.drop_take, List.drop_drop, List.take_take]
  congr 1; omega

theorem toInt_append (X : Bytes) (b : UInt8) : toInt (X ++ [b]) = 256 * toInt X + b.toNat := by
  simp [toInt]

theorem toInt_toByte : ∀ l x, toInt (toByte x l) = x % 256 ^ l
  | 0, x => by simp [toByte, toInt, Nat.mod_one]
  | l + 1, x => by
    rw [toByte, toInt_append, toInt_toByte l, Nat.pow_succ', Nat.mod_mul]
    simp; omega

/-! ## Addresses -/

/-- The bytes of an address with these fields. -/
def enc (l t y a b c : Nat) : Bytes :=
  toByte l 4 ++ (toByte t 12 ++ (toByte y 4 ++ (toByte a 4 ++ (toByte b 4 ++ toByte c 4))))

theorem enc_zero : toByte 0 32 = enc 0 0 0 0 0 0 := by decide

section
variable (l t y a b c x : Nat)

local macro "fields" : tactic => `(tactic|
  simp [enc, slice, List.take_append, List.drop_append, List.take_of_length_le, List.drop_eq_nil_of_le])

theorem setLayer_enc : setLayerAddress (enc l t y a b c) x = enc x t y a b c := by
  unfold setLayerAddress; fields
theorem setTree_enc : setTreeAddress (enc l t y a b c) x = enc l x y a b c := by
  unfold setTreeAddress; fields
theorem setType_enc : setTypeAndClear (enc l t y a b c) x = enc l t x 0 0 0 := by
  unfold setTypeAndClear; fields; decide
theorem setKeyPair_enc : setKeyPairAddress (enc l t y a b c) x = enc l t y x b c := by
  unfold setKeyPairAddress; fields
theorem setChain_enc : setChainAddress (enc l t y a b c) x = enc l t y a x c := by
  unfold setChainAddress; fields
theorem setHeight_enc : setTreeHeight (enc l t y a b c) x = enc l t y a x c := setChain_enc ..
theorem setHash_enc : setHashAddress (enc l t y a b c) x = enc l t y a b x := by
  unfold setHashAddress; fields
theorem setIndex_enc : setTreeIndex (enc l t y a b c) x = enc l t y a b x := setHash_enc ..

theorem getKeyPair_enc (h : a < 2 ^ 32) : getKeyPairAddress (enc l t y a b c) = a := by
  have : slice (enc l t y a b c) 20 24 = toByte a 4 := by fields
  rw [getKeyPairAddress, this, toInt_toByte, Nat.mod_eq_of_lt h]
theorem getIndex_enc (h : c < 2 ^ 32) : getTreeIndex (enc l t y a b c) = c := by
  have : slice (enc l t y a b c) 28 32 = toByte c 4 := by fields
  rw [getTreeIndex, this, toInt_toByte, Nat.mod_eq_of_lt h]
end

/-! ## Digits -/

def byteAt (X : Bytes) (i : Nat) : Nat := (X[i]!).toNat

theorem byteAt_lt (X : Bytes) (i : Nat) : byteAt X i < 256 := (X[i]!).toNat_lt

theorem fill_done {X b i bits total} (h : b ≤ bits) : base_2b.fill X b i bits total = (i, bits, total) := by
  rw [base_2b.fill, ite_eq_right (by omega)]
theorem fill_more {X b i bits total} (h : bits < b) : base_2b.fill X b i bits total =
    base_2b.fill X b (i + 1) (bits + 8) (256 * total + byteAt X i) := by
  rw [base_2b.fill, ite_eq_left h, Nat.shiftLeft_eq, Nat.mul_comm]; rfl

/-- Two 4-bit digits for each byte. -/
theorem go4 (X : Bytes) : ∀ m i total, base_2b.go X 4 (2 * m) i 0 total =
    (List.range' i m).flatMap fun i => [byteAt X i / 16, byteAt X i % 16]
  | 0, _, _ => rfl
  | m + 1, i, total => by
    have h := byteAt_lt X i
    rw [show 2 * (m + 1) = 2 * m + 1 + 1 by omega]
    simp only [base_2b.go, fill_more (show 0 < 4 by decide), fill_done (show 4 ≤ 0 + 8 by decide),
      fill_done (show 4 ≤ 0 + 8 - 4 by decide), Nat.shiftRight_eq_div_pow]
    rw [show 0 + 8 - 4 - 4 = 0 from rfl, go4 X m, List.range'_succ, List.flatMap_cons]
    simp only [List.cons_append, List.nil_append]
    congr 1
    · omega
    · congr 1; omega

/-- Two 12-bit digits for each three bytes. -/
theorem go12 (X : Bytes) : ∀ m i total, base_2b.go X 12 (2 * m) i 0 total =
    (List.range m).flatMap fun j => [byteAt X (i + 3 * j) * 16 + byteAt X (i + 3 * j + 1) / 16,
      byteAt X (i + 3 * j + 1) % 16 * 256 + byteAt X (i + 3 * j + 2)]
  | 0, _, _ => rfl
  | m + 1, i, total => by
    have h := byteAt_lt X i
    have h1 := byteAt_lt X (i + 1)
    have h2 := byteAt_lt X (i + 2)
    rw [show 2 * (m + 1) = 2 * m + 1 + 1 by omega]
    simp only [base_2b.go, fill_more (show 0 < 12 by decide), fill_more (show 0 + 8 < 12 by decide),
      fill_done (show 12 ≤ 0 + 8 + 8 by decide), fill_more (show 0 + 8 + 8 - 12 < 12 by decide),
      fill_done (show 12 ≤ 0 + 8 + 8 - 12 + 8 by decide), Nat.shiftRight_eq_div_pow]
    rw [show 0 + 8 + 8 - 12 + 8 - 12 = 0 from rfl, go12 X m, List.range_succ_eq_map, List.flatMap_cons,
      List.flatMap_map]
    simp only [List.cons_append, List.nil_append]
    congr 1
    · simp only [Nat.mul_zero, Nat.add_zero]; omega
    · congr 1
      · simp only [Nat.mul_zero, Nat.add_zero, Nat.add_assoc, Nat.reduceAdd]; omega
      · congr 1; funext j
        rw [show i + 1 + 1 + 1 + 3 * j = i + 3 * (j + 1) by omega]

def digit4 (M : Bytes) (i : Nat) : Nat := if i % 2 = 0 then byteAt M (i / 2) / 16 else byteAt M (i / 2) % 16

theorem base4 (M : Bytes) : base_2b M 4 32 = (List.range 32).map (digit4 M) := by
  rw [base_2b, show 32 = 2 * 16 from rfl, go4]
  simp [List.range'_succ, List.range_succ_eq_map, digit4]

def digit12 (M : Bytes) (i : Nat) : Nat :=
  if i % 2 = 0 then byteAt M (3 * (i / 2)) * 16 + byteAt M (3 * (i / 2) + 1) / 16
  else byteAt M (3 * (i / 2) + 1) % 16 * 256 + byteAt M (3 * (i / 2) + 2)

theorem base12 (M : Bytes) : base_2b M 12 14 = (List.range 14).map (digit12 M) := by
  rw [base_2b, show 14 = 2 * 7 from rfl, go12]
  simp [List.range_succ_eq_map, digit12]

theorem digit4_lt (M : Bytes) (i : Nat) : digit4 M i < 16 := by
  have := byteAt_lt M (i / 2); unfold digit4; split <;> omega
theorem digit12_lt (M : Bytes) (i : Nat) : digit12 M i < 4096 := by
  have := byteAt_lt M (3 * (i / 2)); have := byteAt_lt M (3 * (i / 2) + 1)
  have := byteAt_lt M (3 * (i / 2) + 2); unfold digit12; split <;> omega

/-- The three digits of the checksum. -/
theorem base_csum (c : Nat) (h : c < 4096) : base_2b (toByte (c <<< 4) 2) 4 3 = [c / 256, c / 16 % 16, c % 16] := by
  have e : toByte (c <<< 4) 2 = [UInt8.ofNat (c * 16 / 256 % 256), UInt8.ofNat (c * 16 % 256)] := by
    simp [toByte, Nat.shiftLeft_eq]
  have b0 : byteAt (toByte (c <<< 4) 2) 0 = c * 16 / 256 % 256 := by rw [e]; simp [byteAt]
  have b1 : byteAt (toByte (c <<< 4) 2) 1 = c * 16 % 256 := by rw [e]; simp [byteAt]
  simp only [base_2b, base_2b.go, fill_more (show 0 < 4 by decide), fill_done (show 4 ≤ 0 + 8 by decide),
    fill_done (show 4 ≤ 0 + 8 - 4 by decide), Nat.shiftRight_eq_div_pow, b0, b1]
  simp; omega

/-- The checksum of the first `i` digits. -/
def csum (M : Bytes) (i : Nat) : Nat := (List.range i).foldl (fun c j => c + (15 - digit4 M j)) 0

theorem csum_succ (M : Bytes) (i : Nat) : csum M (i + 1) = csum M i + (15 - digit4 M i) := by
  simp [csum, List.range_succ]
theorem csum_le (M : Bytes) : ∀ i, csum M i ≤ 15 * i
  | 0 => by simp [csum]
  | i + 1 => by have := csum_le M i; rw [csum_succ]; omega

theorem wots_msg_eq (M : Bytes) : wots_msg M = (List.range 32).map (digit4 M) ++
    [csum M 32 / 256, csum M 32 / 16 % 16, csum M 32 % 16] := by
  have h := csum_le M 32
  have e : ((List.range 32).map (digit4 M)).foldl (fun c x => c + (w - 1 - x)) 0 = csum M 32 := by
    rw [List.foldl_map]; rfl
  unfold wots_msg
  simp only [show lg_w = 4 from rfl, show len₁ = 32 from rfl, base4, e]
  rw [show (8 - (len₂ * 4) % 8) % 8 = 4 from rfl, show (len₂ * 4 + 7) / 8 = 2 from rfl,
    show len₂ = 3 from rfl, base_csum _ (by omega)]

end Fips205

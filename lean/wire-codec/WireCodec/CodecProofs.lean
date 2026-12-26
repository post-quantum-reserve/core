/-
CodecProofs.lean

Proofs of the statements locked in `CodecSpec.lean`. The primitive and
combinator lemmas follow the structure of #116 by @georgeonweb3.
-/
import WireCodec.CodecSpec
import DomainMerkle.DomainMerkleProofs

namespace WireCodec

/-! ## Little-endian integers -/

theorem leBytes_length (k n : Nat) : (leBytes k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [leBytes, ih]

theorem leValue_leBytes (k n : Nat) (h : n < 256 ^ k) : leValue (leBytes k n) = n := by
  induction k generalizing n with
  | zero => simp at h; simp [leBytes, leValue, h]
  | succ k ih =>
    have : n / 256 < 256 ^ k := by rw [Nat.pow_succ] at h; omega
    simp only [leBytes, leValue, ih _ this, UInt8.toNat_ofNat']
    omega

theorem leBytes_leValue (bs : Bytes) : leBytes bs.length (leValue bs) = bs := by
  induction bs with
  | nil => rfl
  | cons b bs ih =>
    have hb := b.toNat_lt
    have h1 : (b.toNat + 256 * leValue bs) / 256 = leValue bs := by omega
    have h2 : UInt8.ofNat (b.toNat + 256 * leValue bs) = b := by
      apply UInt8.toNat_inj.mp
      rw [UInt8.toNat_ofNat']
      omega
    simp only [List.length_cons, leBytes, leValue, h1, h2, ih]

theorem take_append_eq {α : Type} {a b : List α} {k : Nat} (h : a.length = k) :
    (a ++ b).take k = a := by rw [← h, List.take_left']; rfl

theorem drop_append_eq {α : Type} {a b : List α} {k : Nat} (h : a.length = k) :
    (a ++ b).drop k = b := by rw [← h, List.drop_left']; rfl

/-! ## Primitives -/

instance lawful_uint (k : Nat) : Lawful (uintCodec k) where
  decode_encode n rest := by
    have hl := leBytes_length k n.1
    have hv := leValue_leBytes k n.1 n.2
    simp [uintCodec, take_append_eq hl, drop_append_eq hl, hv, n.2, hl]
  encode_decode bs n rest h := by
    simp only [uintCodec] at h ⊢
    split at h
    · next hk =>
      cases h
      have : (bs.take k).length = k := by simp [hk.1]
      have e := leBytes_leValue (bs.take k)
      rw [this] at e
      rw [e, List.take_append_drop]
    · cases h

instance : Lawful u32Codec := lawful_uint 4
instance : Lawful u64Codec := lawful_uint 8

instance : Lawful byteCodec where
  decode_encode _ _ := rfl
  encode_decode bs a rest h := by
    cases bs with
    | nil => cases h
    | cons b bs => cases h; rfl

instance lawful_fixed (n : Nat) : Lawful (fixedCodec n) where
  decode_encode b rest := by
    simp [fixedCodec, take_append_eq b.2, drop_append_eq b.2, b.2]
  encode_decode bs a rest h := by
    simp only [fixedCodec] at h ⊢
    split at h
    · cases h; exact List.take_append_drop _ _
    · cases h

instance : Lawful hashCodec := lawful_fixed 32

theorem compactSizeTail_some {k least : Nat} {bs rest : Bytes} {n : U64}
    (h : compactSizeTail k least bs = some (n, rest)) :
    least ≤ n.1 ∧ n.1 < 256 ^ k ∧ leBytes k n.1 ++ rest = bs := by
  unfold compactSizeTail at h
  split at h
  · next v r hd =>
    split at h
    · next hv =>
      cases h
      exact ⟨hv.1, v.2, (lawful_uint k).encode_decode _ _ _ hd⟩
    · cases h
  · cases h

theorem compactSizeBytes_2 {n : Nat} (l : 0xfd ≤ n) (u : n < 2 ^ 16) :
    compactSizeBytes n = 0xfd :: leBytes 2 n := by
  rw [compactSizeBytes, ite_eq_right (by omega), ite_eq_left u]

theorem compactSizeBytes_4 {n : Nat} (l : 2 ^ 16 ≤ n) (u : n < 2 ^ 32) :
    compactSizeBytes n = 0xfe :: leBytes 4 n := by
  rw [compactSizeBytes, ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_left u]

theorem compactSizeBytes_8 {n : Nat} (l : 2 ^ 32 ≤ n) :
    compactSizeBytes n = 0xff :: leBytes 8 n := by
  rw [compactSizeBytes, ite_eq_right (by omega), ite_eq_right (by omega),
    ite_eq_right (by omega)]

theorem compactSize_decode_2 (r : Bytes) :
    compactSizeCodec.decode (0xfd :: r) = compactSizeTail 2 0xfd r := rfl

theorem compactSize_decode_4 (r : Bytes) :
    compactSizeCodec.decode (0xfe :: r) = compactSizeTail 4 (2 ^ 16) r := rfl

theorem compactSize_decode_8 (r : Bytes) :
    compactSizeCodec.decode (0xff :: r) = compactSizeTail 8 (2 ^ 32) r := rfl

theorem compactSizeTail_leBytes {k least : Nat} {n : U64} (rest : Bytes)
    (hl : least ≤ n.1) (hk : n.1 < 256 ^ k) :
    compactSizeTail k least (leBytes k n.1 ++ rest) = some (n, rest) := by
  have := (lawful_uint k).decode_encode ⟨n.1, hk⟩ rest
  simp only [uintCodec] at this
  simp only [compactSizeTail, uintCodec, this]
  rw [dite_eq_left ⟨hl, n.2⟩]

instance lawful_compactSize : Lawful compactSizeCodec where
  decode_encode n rest := by
    have hn := n.2
    show compactSizeCodec.decode (compactSizeBytes n.1 ++ rest) = _
    by_cases h1 : n.1 < 0xfd
    · have hb : (UInt8.ofNat n.1).toNat = n.1 := by rw [UInt8.toNat_ofNat']; omega
      have ne : ∀ c : UInt8, 0xfd ≤ c.toNat → UInt8.ofNat n.1 ≠ c := by
        intro c hc e; rw [← e, hb] at hc; omega
      rw [compactSizeBytes, ite_eq_left h1]
      simp only [compactSizeCodec, List.cons_append, List.nil_append]
      rw [ite_eq_right (ne _ (by decide)), ite_eq_right (ne _ (by decide)),
        ite_eq_right (ne _ (by decide))]
      exact congrArg some (Prod.ext (Subtype.ext hb) rfl)
    · by_cases h2 : n.1 < 2 ^ 16
      · rw [compactSizeBytes_2 (Nat.not_lt.mp h1) h2, List.cons_append, compactSize_decode_2]
        exact compactSizeTail_leBytes rest (Nat.not_lt.mp h1)
          (Nat.lt_of_lt_of_le h2 (by decide))
      · by_cases h3 : n.1 < 2 ^ 32
        · rw [compactSizeBytes_4 (Nat.not_lt.mp h2) h3, List.cons_append, compactSize_decode_4]
          exact compactSizeTail_leBytes rest (Nat.not_lt.mp h2)
            (Nat.lt_of_lt_of_le h3 (by decide))
        · rw [compactSizeBytes_8 (Nat.not_lt.mp h3), List.cons_append, compactSize_decode_8]
          exact compactSizeTail_leBytes rest (Nat.not_lt.mp h3) hn
  encode_decode bs n rest h := by
    show compactSizeBytes n.1 ++ rest = bs
    cases bs with
    | nil => cases h
    | cons b bs =>
      simp only [compactSizeCodec] at h
      by_cases h1 : b = 0xfd
      · rw [ite_eq_left h1] at h
        have t := compactSizeTail_some h
        rw [compactSizeBytes_2 t.1 (Nat.lt_of_lt_of_le t.2.1 (by decide)), h1, List.cons_append,
          t.2.2]
      rw [ite_eq_right h1] at h
      by_cases h2 : b = 0xfe
      · rw [ite_eq_left h2] at h
        have t := compactSizeTail_some h
        rw [compactSizeBytes_4 t.1 (Nat.lt_of_lt_of_le t.2.1 (by decide)), h2, List.cons_append,
          t.2.2]
      rw [ite_eq_right h2] at h
      by_cases h3 : b = 0xff
      · rw [ite_eq_left h3] at h
        have t := compactSizeTail_some h
        rw [compactSizeBytes_8 t.1, h3, List.cons_append, t.2.2]
      rw [ite_eq_right h3] at h
      injection h with h
      injection h with hn hr
      have e : ∀ c : UInt8, b ≠ c → b.toNat ≠ c.toNat := fun c h' e => h' (UInt8.toNat_inj.mp e)
      have hb := b.toNat_lt
      have e1 : b.toNat ≠ 253 := e _ h1
      have e2 : b.toNat ≠ 254 := e _ h2
      have e3 : b.toNat ≠ 255 := e _ h3
      have hv : n.1 = b.toNat := by rw [← hn]
      rw [hv, compactSizeBytes, ite_eq_left (by omega), ← hr]
      simp

/-! ## Combinators -/

section
variable {α β : Type}

instance lawful_seq (c : Codec α) (d : Codec β) [hc : Lawful c] [hd : Lawful d] :
    Lawful (c ⋄ d) where
  decode_encode p rest := by
    simp [seqCodec, List.append_assoc, hc.decode_encode, hd.decode_encode]
  encode_decode bs p rest h := by
    simp only [seqCodec] at h ⊢
    split at h
    · next a r ha =>
      split at h
      · next b r' hb =>
        cases h
        rw [List.append_assoc, hd.encode_decode _ _ _ hb, hc.encode_decode _ _ _ ha]
      · cases h
    · cases h

instance lawful_prefixed (l : Bytes) (c : Codec α) [hc : Lawful c] : Lawful (prefixed l c) where
  decode_encode a rest := by
    simp [prefixed, List.append_assoc, hc.decode_encode]
  encode_decode bs a rest h := by
    simp only [prefixed] at h ⊢
    split at h
    · next hl =>
      rw [List.append_assoc, hc.encode_decode _ _ _ h]
      conv => lhs; lhs; rw [← hl]
      exact List.take_append_drop _ _
    · cases h

instance lawful_suffixed (c : Codec α) (l : Bytes) [hc : Lawful c] : Lawful (suffixed c l) where
  decode_encode a rest := by
    simp [suffixed, List.append_assoc, hc.decode_encode]
  encode_decode bs a rest h := by
    simp only [suffixed] at h ⊢
    split at h
    · next a' r ha =>
      split at h
      · next hl =>
        cases h
        rw [← hc.encode_decode _ _ _ ha, List.append_assoc]
        congr 1
        conv => lhs; lhs; rw [← hl]
        exact List.take_append_drop _ _
      · cases h
    · cases h

theorem lawful_iso {f : α → β} {g : β → α} (c : Codec α) [hc : Lawful c]
    (fg : ∀ b, f (g b) = b) (gf : ∀ a, g (f a) = a) : Lawful (isoCodec f g c) where
  decode_encode b rest := by simp [isoCodec, hc.decode_encode, fg]
  encode_decode bs b rest h := by
    simp only [isoCodec] at h ⊢
    split at h
    · next a r ha => cases h; rw [gf]; exact hc.encode_decode _ _ _ ha
    · cases h

instance lawful_refine (p : α → Bool) (c : Codec α) [hc : Lawful c] :
    Lawful (refineCodec p c) where
  decode_encode a rest := by simp [refineCodec, hc.decode_encode, a.2]
  encode_decode bs a rest h := by
    simp only [refineCodec] at h ⊢
    split at h
    · next a' r ha =>
      split at h
      · cases h; exact hc.encode_decode _ _ _ ha
      · cases h
    · cases h

theorem lawful_sum {s t : UInt8} (hst : t ≠ s) (c : Codec α) (d : Codec β)
    [hc : Lawful c] [hd : Lawful d] : Lawful (sumCodec s t c d) where
  decode_encode x rest := by
    cases x with
    | inl a => simp [sumCodec, hc.decode_encode]
    | inr b => simp [sumCodec, hd.decode_encode, hst]
  encode_decode bs x rest h := by
    cases bs with
    | nil => cases h
    | cons y bs =>
      simp only [sumCodec] at h ⊢
      split at h
      · next hy =>
        split at h
        · next a r ha =>
          cases h
          simp [hy, hc.encode_decode _ _ _ ha]
        · cases h
      · split at h
        · next hy =>
          split at h
          · next b r hb =>
            cases h
            simp [hy, hd.encode_decode _ _ _ hb]
          · cases h
        · cases h

theorem decodeN_listBytes (c : Codec α) [hc : Lawful c] (xs : List α) (rest : Bytes) :
    decodeN c xs.length (listBytes c xs ++ rest) = some (xs, rest) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [listBytes] at ih
    simp [decodeN, listBytes, List.append_assoc, hc.decode_encode, ih]

theorem decodeN_some (c : Codec α) [hc : Lawful c] {n : Nat} {bs rest : Bytes} {xs : List α}
    (h : decodeN c n bs = some (xs, rest)) : xs.length = n ∧ listBytes c xs ++ rest = bs := by
  induction n generalizing bs xs with
  | zero => cases h; exact ⟨rfl, rfl⟩
  | succ n ih =>
    simp only [decodeN] at h
    split at h
    · next a r ha =>
      split at h
      · next as r' has =>
        cases h
        obtain ⟨h1, h2⟩ := ih has
        refine ⟨by simp [h1], ?_⟩
        simp only [listBytes, List.flatMap_cons, List.append_assoc] at h2 ⊢
        rw [h2, hc.encode_decode _ _ _ ha]
      · cases h
    · cases h

theorem lawful_vec {lo hi : Nat} (hh : hi < 256 ^ 8) (c : Codec α) [Lawful c] :
    Lawful (vecCodec lo hi c) where
  decode_encode xs rest := by
    have hx : xs.1.length < 256 ^ 8 := Nat.lt_of_le_of_lt xs.2.2 hh
    have e := lawful_compactSize.decode_encode ⟨_, hx⟩
      (listBytes c xs.1 ++ rest)
    have e' : compactSizeCodec.decode (compactSizeBytes xs.1.length ++ (listBytes c xs.1 ++ rest))
      = some (⟨_, hx⟩, listBytes c xs.1 ++ rest) := e
    simp only [vecCodec, List.append_assoc, e', ite_eq_left xs.2, decodeN_listBytes, dite_eq_left xs.2]
  encode_decode bs xs rest h := by
    simp only [vecCodec] at h ⊢
    split at h
    · next n r hn =>
      split at h
      · split at h
        · next as r' has =>
          split at h
          · cases h
            obtain ⟨h1, h2⟩ := decodeN_some c has
            have := lawful_compactSize.encode_decode _ _ _ hn
            rw [List.append_assoc, h2, ← this]
            simp only [compactSizeCodec, h1]
          · cases h
        · cases h
      · cases h
    · cases h

end

/-! ## Payload codecs -/

instance : Lawful timestampCodec := lawful_refine _ _
instance : Lawful nBitsCodec := lawful_refine _ _
instance : Lawful headerCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful amountCodec := lawful_refine _ _
instance : Lawful burnAmountCodec := lawful_refine _ _
instance : Lawful spendableCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful (vecCodec 0 MAX_BURN_PAYLOAD byteCodec) := lawful_vec (by decide) _
instance : Lawful (vecCodec 0 MAX_MINER_TAG byteCodec) := lawful_vec (by decide) _
instance : Lawful burnCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful (sumCodec 0x00 0x01 spendableCodec burnCodec) := lawful_sum (by decide) _ _
instance : Lawful txOutCodec :=
  lawful_iso _ (fun x => by cases x <;> rfl) (fun x => by cases x <;> rfl)
instance : Lawful outPointCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful txInCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful (vecCodec 0 MAX_TX_OUTPUTS txOutCodec) := lawful_vec (by decide) _
instance : Lawful (vecCodec 1 MAX_TX_OUTPUTS txOutCodec) := lawful_vec (by decide) _
instance : Lawful (vecCodec 1 MAX_TX_INPUTS txInCodec) := lawful_vec (by decide) _
instance : Lawful coinbaseCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful spendCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful (sumCodec 0x00 0x01 coinbaseCodec spendCodec) := lawful_sum (by decide) _ _
instance : Lawful baseTxCodec :=
  lawful_iso _ (fun x => by cases x <;> rfl) (fun x => by cases x <;> rfl)

instance : Lawful schemeCodec where
  decode_encode s rest := by cases s <;> simp [schemeCodec, SchemeId.byte]
  encode_decode bs s rest h := by
    cases bs with
    | nil => cases h
    | cons b bs =>
      simp only [schemeCodec] at h ⊢
      split at h
      · next hb => cases h; rw [hb]; rfl
      · split at h
        · next hb => cases h; rw [hb]; rfl
        · cases h

instance : Lawful inputWitnessCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful txWitnessCodec := lawful_vec (by decide) _
instance : Lawful transactionCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful (vecCodec 1 MAX_BLOCK_TXS transactionCodec) := lawful_vec (by decide) _
instance : Lawful blockCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful spendDigestsCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)
instance : Lawful sighashCodec := lawful_iso _ (fun _ => rfl) (fun _ => rfl)

theorem lawful_stmt : LawfulStmt := by
  unfold LawfulStmt LawfulFor
  exact ⟨inferInstance, inferInstance, inferInstance, inferInstance, inferInstance, inferInstance,
    inferInstance, inferInstance, inferInstance, inferInstance⟩

theorem bijection_stmt : BijectionStmt := by
  intro α c hc bs a
  unfold Codec.decodeAll
  constructor
  · intro h
    split at h
    · next a' ha => cases h; simpa using (hc.encode_decode _ _ _ ha).symm
    · cases h
  · rintro rfl
    have := hc.decode_encode a []
    rw [List.append_nil] at this
    rw [this]

theorem Lawful.encode_inj {α : Type} (c : Codec α) [hc : Lawful c] {a b : α} {r s : Bytes}
    (h : c.encode a ++ r = c.encode b ++ s) : a = b ∧ r = s := by
  have h1 := hc.decode_encode a r
  rw [h, hc.decode_encode] at h1
  cases h1; exact ⟨rfl, rfl⟩

theorem Lawful.encode_inj' {α : Type} (c : Codec α) [Lawful c] {a b : α}
    (h : c.encode a = c.encode b) : a = b :=
  (Lawful.encode_inj c (r := []) (s := []) (by simpa using h)).1

/-! ## Layout and lengths -/

theorem compactSizeBytes_small {n : Nat} (h : n < 0xfd) : compactSizeBytes n = [UInt8.ofNat n] := by
  rw [compactSizeBytes, ite_eq_left h]

theorem listBytes_byte (xs : List UInt8) : listBytes byteCodec xs = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [listBytes, byteCodec]

theorem flatMap_byte (xs : List UInt8) : xs.flatMap byteCodec.encode = xs := listBytes_byte xs

theorem layout_stmt : LayoutStmt := by
  simp only [LayoutStmt, LayoutFor]
  refine ⟨fun _ => rfl, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro h
    simp only [headerCodec, isoCodec, suffixed, seqCodec, List.append_assoc]; rfl
  · intro o; rfl
  · intro b
    have := b.payload.2.2
    have h : b.payload.1.length < 0xfd := Nat.lt_of_le_of_lt this (by decide)
    simp only [txOutCodec, isoCodec, sumCodec, burnCodec, seqCodec, vecCodec,
      compactSizeBytes_small h, listBytes_byte]; rfl
  · intro i
    simp only [txInCodec, outPointCodec, isoCodec, seqCodec]; rfl
  · intro c
    have h : c.minerTag.1.length < 0xfd := Nat.lt_of_le_of_lt c.minerTag.2.2 (by decide)
    simp only [baseTxCodec, coinbaseCodec, refineCodec, isoCodec, sumCodec, seqCodec, vecCodec,
      compactSizeBytes_small h, List.append_assoc, listBytes, flatMap_byte]; rfl
  · intro s
    simp only [baseTxCodec, spendCodec, prefixed, isoCodec, sumCodec, seqCodec, vecCodec,
      List.append_assoc, listBytes]; rfl
  · intro w
    simp only [inputWitnessCodec, prefixed, isoCodec, seqCodec]; rfl
  · intro w; rfl
  · intro t; rfl
  · intro b
    simp only [blockCodec, isoCodec, seqCodec, vecCodec, List.append_assoc]; rfl
  · intro p
    simp only [sighashCodec, spendDigestsCodec, prefixed, suffixed, isoCodec, seqCodec,
      List.append_assoc]; rfl

theorem compactSizeBytes_length (n : Nat) : (compactSizeBytes n).length = compactSizeLength n := by
  unfold compactSizeBytes compactSizeLength
  repeat' split
  all_goals simp [leBytes_length]

theorem flatMap_length {α : Type} (f : α → Bytes) (g : α → Nat) (h : ∀ a, (f a).length = g a)
    (xs : List α) : (xs.flatMap f).length = (xs.map g).sum := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [h, ih]

theorem sum_const {α : Type} (k : Nat) (xs : List α) : (xs.map fun _ => k).sum = k * xs.length := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [ih, Nat.mul_add]; omega

theorem txOut_length (o : TxOut) : (txOutCodec.encode o).length = o.wireLength := by
  cases o with
  | spendable o =>
    rw [layout_stmt.2.2.1]; simp [leBytes_length, o.lockingDigest.2, TxOut.wireLength]
  | burnData b =>
    rw [layout_stmt.2.2.2.1]; simp [leBytes_length, TxOut.wireLength]; omega

theorem txIn_length (i : TxIn) : (txInCodec.encode i).length = 40 := by
  rw [layout_stmt.2.2.2.2.1]; simp [leBytes_length, i.prevout.txid.2]

theorem inputWitness_length (w : InputWitness) : (inputWitnessCodec.encode w).length = 7890 := by
  rw [layout_stmt.2.2.2.2.2.2.2.1]; simp [w.pubkey.2, w.signature.2, SIGNATURE_BYTES]

theorem header_length (h : BlockHeader) : (headerCodec.encode h).length = 144 := by
  rw [layout_stmt.2.1]
  simp [leBytes_length, h.nonce.2, h.prevHash.2, h.txMerkleRoot.2, h.witnessCommitmentRoot.2]

theorem lengths_stmt : LengthsStmt := by
  refine ⟨fun n => compactSizeBytes_length n.1, header_length, txOut_length, txIn_length, ?_, ?_,
    inputWitness_length, ?_, ?_⟩
  · intro c
    rw [layout_stmt.2.2.2.2.2.1]
    simp only [List.length_cons, List.length_append, leBytes_length, compactSizeBytes_length,
      flatMap_length _ _ txOut_length]
    omega
  · intro s
    rw [layout_stmt.2.2.2.2.2.2.1]
    simp only [List.length_cons, List.length_append, leBytes_length, compactSizeBytes_length,
      flatMap_length _ _ txOut_length, flatMap_length _ _ txIn_length, sum_const]
    omega
  · intro w
    rw [layout_stmt.2.2.2.2.2.2.2.2.1]
    simp only [List.length_append, compactSizeBytes_length, flatMap_length _ _ inputWitness_length,
      sum_const]
  · intro p
    rw [layout_stmt.2.2.2.2.2.2.2.2.2.2.2]
    simp [leBytes_length, p.genesisId.2, p.digests.prevouts.2, p.digests.amounts.2,
      p.digests.lockingDigests.2, p.digests.inputAges.2, p.digests.outputs.2]

/-! ## Limits -/

theorem schemeByte_cases (s : SchemeId) : s.byte = 0x01 ∨ s.byte = 0x02 := by
  cases s <;> simp [SchemeId.byte]

theorem limits_stmt : LimitsStmt := by
  unfold LimitsStmt LimitsFor fieldValues
  refine ⟨fun a b c d t n => ⟨?_, fun h => ?_⟩, fun a d => ⟨?_, fun h => ?_⟩,
    fun a p => ⟨?_, fun h => ?_⟩, fun h tag outs => ⟨?_, fun k => ?_⟩,
    fun t v a => ⟨?_, fun h => ?_⟩, fun h ins outs => ⟨?_, fun k => ?_⟩,
    fun s k g => ⟨?_, fun h => ?_⟩, fun w => ⟨?_, fun h => ?_⟩, fun c w => ⟨?_, fun h => ?_⟩,
    fun s w => ⟨?_, fun h => ?_⟩, fun hd txs => ⟨?_, fun h => ?_⟩,
    fun g h ds t f i s => ⟨?_, fun k => ?_⟩, fun o => ?_, fun b => ?_, fun t => ?_⟩
  · rintro ⟨x, rfl, rfl, rfl, rfl, rfl, rfl⟩
    exact ⟨⟨x.nonce.2, x.prevHash.2, x.txMerkleRoot.2, x.witnessCommitmentRoot.2⟩,
      of_decide_eq_true x.timestamp.2, x.nBits.2⟩
  · obtain ⟨⟨ha, hb, hc, hd⟩, ht, hn⟩ := h
    have h' : n < 256 ^ 4 := by
      simp only [canonicalNBits, Bool.and_eq_true, decide_eq_true_eq] at hn
      omega
    exact ⟨⟨⟨a, ha⟩, ⟨b, hb⟩, ⟨c, hc⟩, ⟨d, hd⟩, ⟨⟨t, by omega⟩, decide_eq_true ht⟩, ⟨⟨n, h'⟩, hn⟩⟩,
      rfl, rfl, rfl, rfl, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl⟩; exact ⟨of_decide_eq_true x.amount.2, x.lockingDigest.2⟩
  · exact ⟨⟨⟨⟨a, by omega⟩, decide_eq_true h.1⟩, ⟨d, h.2⟩⟩, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl⟩; exact ⟨of_decide_eq_true x.amount.2, x.payload.2.2⟩
  · exact ⟨⟨⟨⟨a, by omega⟩, decide_eq_true h.1⟩, ⟨p, Nat.zero_le _, h.2⟩⟩, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl, rfl⟩
    have ok := x.outputsOk
    simp only [coinbaseOutputsOk, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, bne_iff_ne,
      List.isEmpty_iff] at ok
    refine ⟨x.blockHeight.2, x.minerTag.2.2, x.outputs.2.2, fun o ho => ?_, fun h0 => ?_⟩
    · have := ok.1 o ho
      cases o with
      | spendable y => exact ⟨y, rfl⟩
      | burnData _ => cases this
    · exact ok.2.resolve_left (fun hn => hn h0)
  · obtain ⟨k1, k2, k3, k4, k5⟩ := k
    refine ⟨⟨⟨h, k1⟩, ⟨tag, Nat.zero_le _, k2⟩, ⟨outs, Nat.zero_le _, k3⟩, ?_⟩, rfl, rfl, rfl⟩
    simp only [coinbaseOutputsOk, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, bne_iff_ne,
      List.isEmpty_iff]
    refine ⟨fun o ho => ?_, ?_⟩
    · obtain ⟨y, rfl⟩ := k4 o ho; rfl
    · rcases Nat.eq_zero_or_pos h with h0 | h0
      · exact .inr (k5 h0)
      · exact .inl (Nat.ne_of_gt h0)
  · rintro ⟨x, rfl, rfl, rfl⟩; exact ⟨x.prevout.txid.2, x.prevout.vout.2, x.minAge.2⟩
  · exact ⟨⟨⟨⟨t, h.1⟩, ⟨v, h.2.1⟩⟩, ⟨a, h.2.2⟩⟩, rfl, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl, rfl⟩; exact ⟨x.minSpendHeight.2, x.inputs.2, x.outputs.2⟩
  · exact ⟨⟨⟨h, k.1⟩, ⟨ins, k.2.1⟩, ⟨outs, k.2.2⟩⟩, rfl, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl, rfl⟩; exact ⟨schemeByte_cases x.scheme, x.pubkey.2, x.signature.2⟩
  · obtain ⟨hs, hk, hg⟩ := h
    rcases hs with rfl | rfl
    · exact ⟨⟨.sha2_128s, ⟨k, hk⟩, ⟨g, hg⟩⟩, rfl, rfl, rfl⟩
    · exact ⟨⟨.shake_128s, ⟨k, hk⟩, ⟨g, hg⟩⟩, rfl, rfl, rfl⟩
  · rintro ⟨x, rfl⟩; exact x.2.2
  · exact ⟨⟨w, Nat.zero_le _, h⟩, rfl⟩
  · rintro ⟨t, hb, rfl⟩
    have ok := t.countOk
    rw [hb] at ok
    exact List.eq_nil_of_length_eq_zero (eq_of_beq ok)
  · subst h; exact ⟨⟨.coinbase c, ⟨[], by decide⟩, rfl⟩, rfl, rfl⟩
  · rintro ⟨t, hb, rfl⟩
    have ok := t.countOk
    rw [hb] at ok
    exact eq_of_beq ok
  · exact ⟨⟨.spend s, ⟨w, Nat.zero_le _, h ▸ s.inputs.2.2⟩, beq_iff_eq.mpr h⟩, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl⟩; exact x.txs.2
  · exact ⟨⟨hd, ⟨txs, h⟩⟩, rfl, rfl⟩
  · rintro ⟨x, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    refine ⟨x.genesisId.2, x.minSpendHeight.2, ⟨rfl, ?_⟩, x.totalInputAtoms.2, x.feeAtoms.2,
      x.inputIndex.2, schemeByte_cases x.scheme⟩
    simp only [List.mem_cons, List.not_mem_nil, or_false]
    rintro d (rfl | rfl | rfl | rfl | rfl)
    · exact x.digests.prevouts.2
    · exact x.digests.amounts.2
    · exact x.digests.lockingDigests.2
    · exact x.digests.inputAges.2
    · exact x.digests.outputs.2
  · obtain ⟨hg, hh, ⟨hl, hd⟩, ht, hf, hi, hs⟩ := k
    match ds, hl with
    | [a, b, c, d, e], _ =>
      have hd' : a.length = 32 ∧ b.length = 32 ∧ c.length = 32 ∧ d.length = 32 ∧ e.length = 32 := by
        simpa using hd
      obtain ⟨ha, hb, hc, hd1, he⟩ := hd'
      rcases hs with rfl | rfl
      · exact ⟨⟨⟨g, hg⟩, ⟨h, hh⟩, ⟨⟨a, ha⟩, ⟨b, hb⟩, ⟨c, hc⟩, ⟨d, hd1⟩, ⟨e, he⟩⟩, ⟨t, ht⟩, ⟨f, hf⟩,
          ⟨i, hi⟩, .sha2_128s⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
      · exact ⟨⟨⟨g, hg⟩, ⟨h, hh⟩, ⟨⟨a, ha⟩, ⟨b, hb⟩, ⟨c, hc⟩, ⟨d, hd1⟩, ⟨e, he⟩⟩, ⟨t, ht⟩, ⟨f, hf⟩,
          ⟨i, hi⟩, .shake_128s⟩, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · cases o with
    | spendable x => exact .inl ⟨x, rfl⟩
    | burnData b => exact .inr ⟨b, rfl⟩
  · cases b with
    | coinbase c => exact .inl ⟨c, rfl⟩
    | spend s => exact .inr ⟨s, rfl⟩
  · cases t with
    | singleSig s k => exact ⟨s, k, rfl⟩

/-! ## `n_bits` -/

/- `nbits_iff` below needs the byte length of a target. These lemmas repeat
`AsertProofs.lean`, which this package cannot import. -/

theorem byteLenFuel_zero (f : Nat) : byteLenFuel f 0 = 0 := by
  cases f <;> rfl

theorem byteLenFuel_spec : ∀ f t, 0 < t → t ≤ f →
    1 ≤ byteLenFuel f t ∧ 256 ^ (byteLenFuel f t - 1) ≤ t ∧ t < 256 ^ byteLenFuel f t
  | 0, t, h0, hf => absurd hf (by omega)
  | f + 1, t, h0, hf => by
    have hne : t ≠ 0 := by omega
    simp only [byteLenFuel, hne, ite_false]
    by_cases hz : t / 256 = 0
    · rw [hz, byteLenFuel_zero]
      refine ⟨by omega, by simp; omega, by simp; omega⟩
    · have ih := byteLenFuel_spec f (t / 256) (by omega) (by omega)
      obtain ⟨hb1, hlo, hhi⟩ := ih
      generalize byteLenFuel f (t / 256) = b at hb1 hlo hhi ⊢
      refine ⟨by omega, ?_, ?_⟩
      · rw [Nat.add_sub_cancel]
        have : b = b - 1 + 1 := by omega
        rw [this, Nat.pow_succ]
        rw [Nat.le_div_iff_mul_le (by decide)] at hlo
        exact hlo
      · rw [Nat.pow_succ]
        exact (Nat.div_lt_iff_lt_mul (by decide)).mp hhi

theorem byteLen_spec {t : Nat} (h : 0 < t) :
    1 ≤ byteLen t ∧ 256 ^ (byteLen t - 1) ≤ t ∧ t < 256 ^ byteLen t :=
  byteLenFuel_spec t t h (Nat.le_refl t)

theorem byteLen_unique {t k : Nat} (hk : 1 ≤ k) (hlo : 256 ^ (k - 1) ≤ t) (hhi : t < 256 ^ k) :
    byteLen t = k := by
  obtain ⟨hs, slo, shi⟩ := byteLen_spec (Nat.lt_of_lt_of_le (Nat.pow_pos (by decide)) hlo)
  generalize byteLen t = s at *
  by_cases hlt : s < k
  · have := Nat.pow_le_pow_right (by decide : 0 < 256) (show s ≤ k - 1 by omega)
    omega
  · by_cases hgt : k < s
    · have := Nat.pow_le_pow_right (by decide : 0 < 256) (show k ≤ s - 1 by omega)
      omega
    · omega

theorem compress_eq {t k : Nat} (hk : 1 ≤ k) (hlo : 256 ^ (k - 1) ≤ t) (hhi : t < 256 ^ k) :
    compress t =
      (if (if k ≤ 3 then t * 256 ^ (3 - k) else t / 256 ^ (k - 3)) < 2 ^ 23 then
        (if k ≤ 3 then t * 256 ^ (3 - k) else t / 256 ^ (k - 3)) + k * 2 ^ 24
      else (if k ≤ 3 then t * 256 ^ (3 - k) else t / 256 ^ (k - 3)) / 256 + (k + 1) * 2 ^ 24) := by
  unfold compress
  rw [byteLen_unique hk hlo hhi]

/-- The literal conditions on exponent `e` and mantissa `m`. -/
def Shortest (e m : Nat) : Prop :=
  (1 ≤ e ∧ e ≤ 32) ∧ (32768 ≤ m ∧ m < 8388608) ∧ (e = 1 → m % 65536 = 0) ∧ (e = 2 → m % 256 = 0) ∧
    (e = 32 → m ≤ 1048576)

theorem expand_large {e m : Nat} (he : 3 ≤ e) (hm : m < 2 ^ 23) :
    expand (m + 2 ^ 24 * e) = m * 256 ^ (e - 3) := by
  have h1 : nbitsExp (m + 2 ^ 24 * e) = e := by unfold nbitsExp; omega
  have h2 : nbitsMant (m + 2 ^ 24 * e) % 2 ^ 23 = m := by unfold nbitsMant; omega
  unfold expand
  rw [h1, h2]
  by_cases h : e ≤ 3
  · obtain rfl : e = 3 := by omega
    simp
  · rw [ite_eq_right h]

theorem expand_small {e m : Nat} (he : e ≤ 3) (hm : m < 2 ^ 23) :
    expand (m + 2 ^ 24 * e) = m / 256 ^ (3 - e) := by
  have h1 : nbitsExp (m + 2 ^ 24 * e) = e := by unfold nbitsExp; omega
  have h2 : nbitsMant (m + 2 ^ 24 * e) % 2 ^ 23 = m := by unfold nbitsMant; omega
  unfold expand
  rw [h1, h2, ite_eq_left he]

/-- For `e ≥ 3`: the round trip holds exactly when the mantissa has no spare byte. -/
theorem roundtrip_large {e m : Nat} (he : 3 ≤ e) (h0 : 0 < m) (hm : m < 2 ^ 23) :
    compress (m * 256 ^ (e - 3)) = m + 2 ^ 24 * e ↔ 32768 ≤ m := by
  have hP : 0 < 256 ^ (e - 3) := Nat.pow_pos (by decide)
  -- `m` has `j` bytes, so the target has `e - 3 + j`.
  have key : ∀ j, 1 ≤ j → j ≤ 3 → 256 ^ (j - 1) ≤ m → m < 256 ^ j →
      compress (m * 256 ^ (e - 3)) =
        (if m * 256 ^ (3 - j) < 2 ^ 23 then m * 256 ^ (3 - j) + (e - 3 + j) * 2 ^ 24
          else m * 256 ^ (3 - j) / 256 + (e - 3 + j + 1) * 2 ^ 24) := by
    intro j j1 j3 lo hi
    have hlo : 256 ^ (e - 3 + j - 1) ≤ m * 256 ^ (e - 3) := by
      rw [show e - 3 + j - 1 = (j - 1) + (e - 3) by omega, Nat.pow_add]
      exact Nat.mul_le_mul_right _ lo
    have hhi : m * 256 ^ (e - 3) < 256 ^ (e - 3 + j) := by
      rw [show e - 3 + j = j + (e - 3) by omega, Nat.pow_add]
      exact Nat.mul_lt_mul_of_pos_right hi hP
    have hc : (if e - 3 + j ≤ 3 then m * 256 ^ (e - 3) * 256 ^ (3 - (e - 3 + j))
        else m * 256 ^ (e - 3) / 256 ^ (e - 3 + j - 3)) = m * 256 ^ (3 - j) := by
      split
      · rw [Nat.mul_assoc, ← Nat.pow_add]; congr 2; omega
      · rw [show e - 3 = (3 - j) + (e - 3 + j - 3) by omega, Nat.pow_add, ← Nat.mul_assoc,
          show 3 - j + (e - 3 + j - 3) + j - 3 = e - 3 + j - 3 by omega,
          Nat.mul_div_cancel _ (Nat.pow_pos (by decide))]
    rw [compress_eq (by omega) hlo hhi, hc]
  -- Without the subtraction the arithmetic proofs stay small enough for every replay kernel.
  obtain ⟨q, rfl⟩ : ∃ q, e = q + 3 := ⟨e - 3, by omega⟩
  simp only [Nat.add_sub_cancel] at key ⊢
  by_cases h2 : 65536 ≤ m
  · rw [key 3 (by decide) (by decide) (by simpa using h2) (by simp; omega)]
    simp only [Nat.sub_self, Nat.pow_zero, Nat.mul_one]
    rw [ite_eq_left hm]
    omega
  · by_cases h1 : 256 ≤ m
    · rw [key 2 (by decide) (by decide) (by simpa using h1) (by simp; omega),
        show 256 ^ (3 - 2) = 256 by decide]
      by_cases hc : m * 256 < 2 ^ 23
      · rw [ite_eq_left hc]; omega
      · rw [ite_eq_right hc, Nat.mul_div_cancel _ (by decide)]; omega
    · rw [key 1 (by decide) (by decide) (by simp; omega) (by simp; omega),
        show 256 ^ (3 - 1) = 65536 by decide]
      by_cases hc : m * 65536 < 2 ^ 23
      · rw [ite_eq_left hc]; omega
      · rw [ite_eq_right hc, show m * 65536 / 256 = m * 256 by omega]; omega

theorem roundtrip_two {m : Nat} (hm : m < 2 ^ 23) :
    compress (m / 256) = m + 2 ^ 24 * 2 ↔ 32768 ≤ m ∧ m % 256 = 0 := by
  by_cases h2 : 65536 ≤ m
  · rw [compress_eq (k := 2) (by decide) (by simp; omega) (by simp; omega)]
    simp only [show (2 : Nat) ≤ 3 by decide, ite_true]
    split <;> omega
  · by_cases h1 : 256 ≤ m
    · rw [compress_eq (k := 1) (by decide) (by simp; omega) (by simp; omega)]
      simp only [show (1 : Nat) ≤ 3 by decide, ite_true]
      split <;> omega
    · rw [show m / 256 = 0 by omega, show compress 0 = 0 by decide]
      omega

theorem roundtrip_one {m : Nat} (h0 : 0 < m) (hm : m < 2 ^ 23) :
    compress (m / 65536) = m + 2 ^ 24 * 1 ↔ 32768 ≤ m ∧ m % 65536 = 0 := by
  by_cases h2 : 65536 ≤ m
  · rw [compress_eq (k := 1) (by decide) (by simp; omega) (by simp; omega)]
    simp only [show (1 : Nat) ≤ 3 by decide, ite_true]
    split <;> omega
  · rw [show m / 65536 = 0 by omega, show compress 0 = 0 by decide]
    omega

theorem target_cap {e m : Nat} (he : 3 ≤ e) (he' : e ≤ 32) (hm : m < 2 ^ 23) :
    m * 256 ^ (e - 3) ≤ MAX_TARGET ↔ (e = 32 → m ≤ 1048576) := by
  by_cases h : e = 32
  · subst h
    rw [show MAX_TARGET = 1048576 * 256 ^ (32 - 3) by decide]
    simp only [true_implies]
    exact Nat.mul_le_mul_right_iff (Nat.pow_pos (by decide))
  · have h1 : 256 ^ (e - 3) ≤ 256 ^ 28 := Nat.pow_le_pow_right (by decide) (by omega)
    have h2 : m * 256 ^ (e - 3) ≤ 2 ^ 23 * 256 ^ 28 := Nat.mul_le_mul (Nat.le_of_lt hm) h1
    have h3 : 2 ^ 23 * 256 ^ 28 ≤ MAX_TARGET := by decide
    exact ⟨fun _ h' => absurd h' h, fun _ => Nat.le_trans h2 h3⟩

theorem nbits_iff {e m : Nat} (hm : m < 2 ^ 24) :
    canonicalNBits (m + 2 ^ 24 * e) = true ↔ Shortest e m := by
  have h1 : nbitsExp (m + 2 ^ 24 * e) = e := by unfold nbitsExp; omega
  have h2 : nbitsMant (m + 2 ^ 24 * e) = m := by unfold nbitsMant; omega
  simp only [canonicalNBits, Shortest, h1, h2, Bool.and_eq_true, decide_eq_true_eq]
  by_cases hs : m < 2 ^ 23
  · by_cases h0 : 0 < m
    · by_cases he : 3 ≤ e
      · by_cases he' : e ≤ 32
        · rw [expand_large he hs, roundtrip_large he h0 hs, target_cap he he' hs]
          omega
        · omega
      · rw [expand_small (by omega) hs]
        have hc : ∀ d, m / d ≤ MAX_TARGET := fun d =>
          Nat.le_trans (Nat.div_le_self _ _) (Nat.le_trans (Nat.le_of_lt hs) (by decide))
        simp only [hc, and_true]
        by_cases e2 : e = 2
        · subst e2; rw [show 256 ^ (3 - 2) = 256 by decide, roundtrip_two hs]; omega
        · by_cases e1 : e = 1
          · subst e1; rw [show 256 ^ (3 - 1) = 65536 by decide, roundtrip_one h0 hs]; omega
          · omega
    · omega
  · omega

/-- `target × 256³ = mantissa × 256^exponent`. -/
theorem nbits_target {e m : Nat} (h : Shortest e m) :
    expand (m + 2 ^ 24 * e) * 256 ^ 3 = m * 256 ^ e := by
  obtain ⟨⟨h1, _⟩, ⟨_, hm⟩, d1, d2, _⟩ := h
  by_cases he : 3 ≤ e
  · rw [expand_large he hm, Nat.mul_assoc, ← Nat.pow_add, show e - 3 + 3 = e by omega]
  · rw [expand_small (by omega) hm]
    by_cases e2 : e = 2
    · subst e2; have := d2 rfl; simp; omega
    · obtain rfl : e = 1 := by omega
      have := d1 rfl; simp; omega

theorem nbits_stmt : NBitsStmt := by
  refine ⟨fun e m hm => nbits_iff hm, fun e m hm h => nbits_target ((nbits_iff hm).mp h), ?_⟩
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩

/-! ## Hash inputs -/

theorem leBytes_inj {k : Nat} {a b : Nat} (ha : a < 256 ^ k) (hb : b < 256 ^ k) {r s : Bytes}
    (h : leBytes k a ++ r = leBytes k b ++ s) : a = b ∧ r = s := by
  have := Lawful.encode_inj (uintCodec k) (a := ⟨a, ha⟩) (b := ⟨b, hb⟩) h
  exact ⟨congrArg Subtype.val this.1, this.2⟩

theorem listBytes_inj {α : Type} (c : Codec α) [hc : Lawful c] {xs ys : List α}
    (hl : xs.length = ys.length) (h : listBytes c xs = listBytes c ys) : xs = ys := by
  have h1 := decodeN_listBytes c xs []
  have h2 := decodeN_listBytes c ys []
  rw [hl, h, h2] at h1
  cases h1; rfl

theorem countedBytes_inj {α : Type} (c : Codec α) [Lawful c] {hi : Nat} (hh : hi < 256 ^ 4)
    {xs ys : Vec α 1 hi} (h : countedBytes c xs.1 = countedBytes c ys.1) : xs = ys := by
  have := leBytes_inj (Nat.lt_of_le_of_lt xs.2.2 hh) (Nat.lt_of_le_of_lt ys.2.2 hh) h
  exact Subtype.ext (listBytes_inj c this.1 this.2)

theorem fixed_append_inj {n : Nat} {a b : FixedBytes n} {r s : Bytes}
    (h : a.1 ++ r = b.1 ++ s) : a = b ∧ r = s := Lawful.encode_inj (fixedCodec n) h

theorem sighash_bytes (p : SighashPreimage) : ∃ r, sighashCodec.encode p = 0x20 :: r :=
  ⟨_, layout_stmt.2.2.2.2.2.2.2.2.2.2.2 p⟩

theorem hashInput_head (x : HashInput) : x.bytes.head? = some x.tag := by
  cases x with
  | sighash p =>
    obtain ⟨r, hr⟩ := sighash_bytes p
    simp only [HashInput.bytes, hr]; rfl
  | _ => rfl

theorem hashInput_inj {x y : HashInput} (h : x.bytes = y.bytes) : x = y := by
  have ht : x.tag = y.tag := by
    have := congrArg List.head? h
    rw [hashInput_head, hashInput_head] at this
    exact Option.some.inj this
  cases x <;> cases y <;> first | (exfalso; revert ht; simp [HashInput.tag]; done) | skip
  case merkleLeaf.merkleLeaf => exact congrArg _ (Subtype.ext (List.cons.inj h).2)
  case merkleNode.merkleNode =>
    obtain ⟨h1, h2⟩ := fixed_append_inj (List.cons.inj h).2
    rw [h1, Subtype.ext h2]
  case merklePadding.merklePadding => rfl
  case txRoot.txRoot n r m s =>
    obtain ⟨h1, h2⟩ := leBytes_inj n.2 m.2 (List.cons.inj h).2
    rw [Subtype.ext h1, Subtype.ext h2]
  case witnessRoot.witnessRoot n r m s =>
    obtain ⟨h1, h2⟩ := leBytes_inj n.2 m.2 (List.cons.inj h).2
    rw [Subtype.ext h1, Subtype.ext h2]
  case blockId.blockId => rw [Lawful.encode_inj' headerCodec (List.cons.inj h).2]
  case powOuter.powOuter =>
    obtain ⟨h1, h2⟩ := fixed_append_inj (by simpa only [List.append_assoc] using (List.cons.inj h).2)
    obtain ⟨h3, h4⟩ := fixed_append_inj h2
    rw [h1, h3, Subtype.ext h4]
  case powContext.powContext =>
    have h0 := (List.cons.inj h).2
    simp only [List.append_assoc] at h0
    obtain ⟨h1, h0⟩ := fixed_append_inj h0
    obtain ⟨h2, h0⟩ := fixed_append_inj h0
    obtain ⟨h3, h0⟩ := fixed_append_inj h0
    obtain ⟨h4, h0⟩ := Lawful.encode_inj timestampCodec h0
    obtain ⟨h5, -⟩ := Lawful.encode_inj nBitsCodec h0
    rw [h1, h2, h3, h4, h5]
  case txid.txid => rw [Lawful.encode_inj' baseTxCodec (List.cons.inj h).2]
  case witnessHash.witnessHash => rw [Lawful.encode_inj' txWitnessCodec (List.cons.inj h).2]
  case wtxid.wtxid =>
    obtain ⟨h1, h2⟩ := fixed_append_inj (List.cons.inj h).2
    rw [h1, Subtype.ext h2]
  case sighash.sighash => rw [Lawful.encode_inj' sighashCodec h]
  case prevouts.prevouts => rw [countedBytes_inj outPointCodec (by decide) (List.cons.inj h).2]
  case amounts.amounts => rw [countedBytes_inj amountCodec (by decide) (List.cons.inj h).2]
  case lockingDigests.lockingDigests =>
    rw [countedBytes_inj hashCodec (by decide) (List.cons.inj h).2]
  case inputAges.inputAges => rw [countedBytes_inj u32Codec (by decide) (List.cons.inj h).2]
  case outputs.outputs => rw [countedBytes_inj txOutCodec (by decide) (List.cons.inj h).2]
  case lock.lock a b =>
    obtain ⟨s, k⟩ := a
    obtain ⟨t, l⟩ := b
    have h2 := (List.cons.inj (List.cons.inj h).2).2
    have h3 := List.cons.inj h2
    rw [Subtype.ext h3.2]
    have : s = t := by cases s <;> cases t <;> first | rfl | exact absurd h3.1 (by decide)
    rw [this]

theorem hashInput_tag_kind {x y : HashInput} (h : x.tag = y.tag) : x.ctorIdx = y.ctorIdx := by
  cases x <;> cases y <;> first | rfl | (exfalso; revert h; simp [HashInput.tag])

theorem hash_input_stmt : HashInputStmt :=
  ⟨fun x => ⟨hashInput_head x, by cases x <;> simp [hashEncoding, HashInput.tag]⟩,
    fun _ _ => hashInput_tag_kind, fun _ _ => hashInput_inj⟩

/-! ## Merkle roots -/

theorem ofNat_low (a : UInt8) (m : Nat) : UInt8.ofNat (a.toNat + 256 * m) = a := by
  apply UInt8.toNat_inj.mp
  have := a.toNat_lt
  simp only [UInt8.toNat_ofNat']
  omega

theorem leBytes_cons (k : Nat) (a : UInt8) (m : Nat) :
    leBytes (k + 1) (a.toNat + 256 * m) = a :: leBytes k m := by
  have := a.toNat_lt
  rw [leBytes, ofNat_low, show (a.toNat + 256 * m) / 256 = m by omega]

theorem primitives_stmt : PrimitivesStmt := by
  unfold PrimitivesStmt PrimitivesFor primitives
  refine ⟨fun a b => ?_, fun a b c d => ?_, fun a b c d e f g h => ?_, fun n h => ?_,
    fun n h h' => ?_, fun n h h' => ?_, fun n h => ?_, rfl, rfl⟩
  · rw [show a.toNat + 2 ^ 8 * b.toNat = a.toNat + 256 * (b.toNat + 256 * 0) by omega]
    simp only [leBytes_cons]; rfl
  · rw [show a.toNat + 2 ^ 8 * b.toNat + 2 ^ 16 * c.toNat + 2 ^ 24 * d.toNat =
      a.toNat + 256 * (b.toNat + 256 * (c.toNat + 256 * (d.toNat + 256 * 0))) by omega]
    simp only [leBytes_cons]; rfl
  · rw [show a.toNat + 2 ^ 8 * b.toNat + 2 ^ 16 * c.toNat + 2 ^ 24 * d.toNat + 2 ^ 32 * e.toNat +
        2 ^ 40 * f.toNat + 2 ^ 48 * g.toNat + 2 ^ 56 * h.toNat =
      a.toNat + 256 * (b.toNat + 256 * (c.toNat + 256 * (d.toNat + 256 * (e.toNat +
        256 * (f.toNat + 256 * (g.toNat + 256 * (h.toNat + 256 * 0))))))) by omega]
    simp only [leBytes_cons]; rfl
  all_goals
    show compactSizeBytes n = _
    unfold compactSizeBytes
    repeat' split
    all_goals first | rfl | omega

theorem hash_layout_stmt : HashLayoutStmt := by
  refine ⟨fun _ => rfl, fun _ _ => rfl, rfl, fun _ _ => rfl, fun _ _ => rfl, fun _ => rfl,
    fun _ _ _ => rfl, fun _ _ _ _ _ => ?_, fun _ => rfl, fun _ => rfl, fun _ _ => rfl,
    fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl,
    fun _ _ => rfl⟩
  simp only [HashInput.bytes, List.append_assoc]; rfl

theorem identifiers_stmt : IdentifiersStmt := by
  intro H
  refine ⟨fun _ => rfl, fun _ => rfl, fun _ _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl,
    fun _ _ => rfl, ?_, ?_, fun _ => rfl, fun _ => rfl, ?_⟩
  · intro ids n hn
    obtain rfl : n = ⟨ids.1.length, Nat.lt_of_le_of_lt ids.2.2 (by decide)⟩ := Subtype.ext hn
    exact ⟨rfl, rfl⟩
  · intro x spent hs
    obtain rfl : spent = x.spent.vec := Subtype.ext hs
    rfl
  · intro b n hn
    have h1 : n.1 = (b.txids H).1.length := by simp [hn, Block.txids, Vec.map]
    have h2 : n.1 = (b.wtxids H).1.length := by simp [hn, Block.wtxids, Vec.map]
    have e1 : txMerkleRoot H (b.txids H) = hashInput H (.txRoot n (domainRoot H (b.txids H).1)) := by
      rw [show n = ⟨_, h1 ▸ n.2⟩ from Subtype.ext h1]; rfl
    have e2 : witnessCommitmentRoot H (b.wtxids H) =
        hashInput H (.witnessRoot n (domainRoot H (b.wtxids H).1)) := by
      rw [show n = ⟨_, h2 ▸ n.2⟩ from Subtype.ext h2]; rfl
    show b.rootsMatch H = true ↔ _
    rw [Block.rootsMatch, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq, e1, e2]
    rfl

theorem merkle_tags_stmt : MerkleTagsStmt :=
  fun _ => ⟨fun _ => rfl, fun _ _ => rfl, rfl⟩

theorem merkleHash_length (H : Bytes → Hash32) (t : UInt8) (d : Bytes) :
    (merkleHash H t d).length = 32 := (H (t :: d)).2

theorem rootFrom_length (H : Bytes → Hash32) (d : Nat) (L : List DomainMerkle.Digest)
    (hL : ∀ x ∈ L, x.length = 32) : (DomainMerkle.rootFrom (merkleHash H) d L).length = 32 := by
  induction d generalizing L with
  | zero =>
    exact DomainMerkle.nthOr_length32 (merkleHash_length H) hL 0
  | succ d ih => exact ih _ (DomainMerkle.nextLevel_length32 (merkleHash_length H) L)

theorem domain_root_stmt : DomainRootStmt := by
  intro H ids
  have : (DomainMerkle.root (merkleHash H) (ids.map (·.1))).length = 32 :=
    rootFrom_length H _ _ (DomainMerkle.paddedLeaves_length32 (merkleHash_length H) _)
  simp only [domainRoot, dite_eq_left this]

/-! ## What the identifiers and the signed message bind -/

section Binding
variable {H : Bytes → Hash32}

/-- Equal hashes give equal inputs or a collision. -/
theorem eq_or_collides {x y : HashInput} (h : hashInput H x = hashInput H y) :
    x = y ∨ x ≠ y ∧ hashInput H x = hashInput H y := by
  by_cases e : x = y
  · exact .inl e
  · exact .inr ⟨e, h⟩

end Binding

theorem wtxid_binds_stmt : WtxidBindsStmt := by
  intro H t₁ t₂ h
  rcases eq_or_collides (H := H) h with e | c
  · injection e with e1 e2
    rcases eq_or_collides (H := H) e1 with e1 | c
    · rcases eq_or_collides (H := H) e2 with e2 | c
      · injection e1 with e1
        injection e2 with e2
        left; cases t₁; cases t₂; cases e1; cases e2; rfl
      · exact .inr ⟨(_, _), by simp [wtxidInputs], c⟩
    · exact .inr ⟨(_, _), by simp [wtxidInputs], c⟩
  · exact .inr ⟨(_, _), by simp [wtxidInputs], c⟩

/-- The context bytes are the header without its nonce: `header[32..144]`. -/
theorem powContext_bytes (h : BlockHeader) :
    (powContextOf h).bytes = 0x08 :: (headerCodec.encode h).drop 32 := by
  rw [layout_stmt.2.1 h, powContextOf, hash_layout_stmt.2.2.2.2.2.2.2.1]
  simp only [List.append_assoc, List.drop_left' h.nonce.2]

theorem pow_binds_stmt : PowBindsStmt := by
  intro H B h₁ h₂ h
  rcases eq_or_collides (H := H) h with e | c
  · injection e with _ en ec
    rcases eq_or_collides (H := H) ec with ec | c
    · left
      injection ec with e1 e2 e3 e4 e5
      cases h₁; cases h₂
      simp only at en e1 e2 e3 e4 e5
      subst en e1 e2 e3 e4 e5; rfl
    · exact .inr ⟨(powContextOf h₁, powContextOf h₂),
        List.mem_cons_of_mem _ (List.mem_cons_self ..), c⟩
  · exact .inr ⟨(powOuterOf H B h₁, powOuterOf H B h₂), List.mem_cons_self .., c⟩

theorem map_pair_inj {α β γ : Type} {f : α → β} {g : α → γ}
    (hfg : ∀ a b, f a = f b → g a = g b → a = b) :
    ∀ {xs ys : List α}, xs.map f = ys.map f → xs.map g = ys.map g → xs = ys
  | [], [], _, _ => rfl
  | [], _ :: _, h, _ => by cases h
  | _ :: _, [], h, _ => by cases h
  | x :: xs, y :: ys, h1, h2 => by
    simp only [List.map_cons, List.cons.injEq] at h1 h2
    rw [hfg _ _ h1.1 h2.1, map_pair_inj hfg h1.2 h2.2]

theorem message_binds_stmt : MessageBindsStmt := by
  intro H x y h
  rcases eq_or_collides (H := H) h with e | c
  · injection e with e
    have e0 := congrArg SighashPreimage.genesisId e
    have e1 := congrArg SighashPreimage.minSpendHeight e
    have ed := congrArg SighashPreimage.digests e
    have e2 := congrArg SighashPreimage.totalInputAtoms e
    have e3 := congrArg SighashPreimage.feeAtoms e
    have e4 := congrArg SighashPreimage.inputIndex e
    have e5 := congrArg SighashPreimage.scheme e
    have d1 := congrArg SpendDigests.prevouts ed
    have d2 := congrArg SpendDigests.amounts ed
    have d3 := congrArg SpendDigests.lockingDigests ed
    have d4 := congrArg SpendDigests.inputAges ed
    have d5 := congrArg SpendDigests.outputs ed
    rcases eq_or_collides (H := H) d1 with d1 | c
    · rcases eq_or_collides (H := H) d2 with d2 | c
      · rcases eq_or_collides (H := H) d3 with d3 | c
        · rcases eq_or_collides (H := H) d4 with d4 | c
          · rcases eq_or_collides (H := H) d5 with d5 | c
            · left
              injection d1 with d1
              injection d2 with d2
              injection d3 with d3
              injection d4 with d4
              injection d5 with d5
              have hi : x.spend.inputs = y.spend.inputs :=
                Subtype.ext (map_pair_inj (f := TxIn.prevout) (g := TxIn.minAge)
                  (fun a b h1 h2 => by cases a; cases b; cases h1; cases h2; rfl)
                  (congrArg Subtype.val d1) (congrArg Subtype.val d4))
              have hp : x.spent.1 = y.spent.1 :=
                map_pair_inj (f := Spendable.amount) (g := Spendable.lockingDigest)
                  (fun a b h1 h2 => by cases a; cases b; cases h1; cases h2; rfl)
                  (congrArg Subtype.val d2) (congrArg Subtype.val d3)
              have ho : x.spend.outputs = y.spend.outputs := d5
              obtain ⟨xg, ⟨xh, xi, xo⟩, ⟨xp, xq⟩, xt, xf, xn, xs⟩ := x
              obtain ⟨yg, ⟨yh, yi, yo⟩, ⟨yp, yq⟩, yt, yf, yn, ys⟩ := y
              simp only [SignedSpend.preimage] at e0 e1 e2 e3 e4 e5 hi hp ho ⊢
              subst e0 e1 e2 e3 e4 e5 hi hp ho
              rfl
            · exact .inr ⟨(_, _), by simp [SignedSpend.hashInputs, digestInputs], c⟩
          · exact .inr ⟨(_, _), by simp [SignedSpend.hashInputs, digestInputs], c⟩
        · exact .inr ⟨(_, _), by simp [SignedSpend.hashInputs, digestInputs], c⟩
      · exact .inr ⟨(_, _), by simp [SignedSpend.hashInputs, digestInputs], c⟩
    · exact .inr ⟨(_, _), by simp [SignedSpend.hashInputs, digestInputs], c⟩
  · exact .inr ⟨(_, _), by simp [SignedSpend.hashInputs, digestInputs], c⟩

theorem nthOr_ids (ids : List Hash32) (i : Nat) (h : i < ids.length) :
    DomainMerkle.nthOr [] i (ids.map (·.1)) = (ids[i]).1 := by
  induction ids generalizing i with
  | nil => simp at h
  | cons x xs ih =>
    cases i with
    | zero => rfl
    | succ i => exact ih i (by simpa using h)

/-- Equal tree roots over equally many identifiers. -/
theorem domainRoot_binds (H : Bytes → Hash32) {xs ys : List Hash32} (hl : xs.length = ys.length)
    (h : domainRoot H xs = domainRoot H ys) :
    xs = ys ∨ ∃ (i : Nat) (h : i < xs.length),
      Nonempty (DomainMerkle.OpeningCollision (merkleHash H) (ys.map (·.1)) (xs[i]).1 i
        (DomainMerkle.proof (merkleHash H) (xs.map (·.1)) i)) := by
  by_cases e : ∃ (i : Nat) (h : i < xs.length),
      Nonempty (DomainMerkle.OpeningCollision (merkleHash H) (ys.map (·.1)) (xs[i]).1 i
        (DomainMerkle.proof (merkleHash H) (xs.map (·.1)) i))
  · exact .inr e
  · left
    have hr : DomainMerkle.root (merkleHash H) (xs.map (·.1)) =
        DomainMerkle.root (merkleHash H) (ys.map (·.1)) := by
      rw [← domain_root_stmt, ← domain_root_stmt, h]
    refine List.ext_getElem hl fun i h1 h2 => ?_
    have c := DomainMerkle.completeness (merkleHash_length H) (xs.map (·.1)) i (by simpa using h1)
    rw [nthOr_ids xs i h1, hr, List.length_map, hl, ← List.length_map (as := ys) (·.1)] at c
    rcases DomainMerkle.soundness (merkleHash_length H) _ _ _ _ c with m | w
    · rw [nthOr_ids ys i h2] at m; exact Subtype.ext m.1
    · exact absurd ⟨i, h1, w⟩ e

theorem root_binds (wrap : (Bytes → Hash32) → Vec Hash32 1 MAX_BLOCK_TXS → Hash32)
    (input : U64 → Hash32 → HashInput)
    (hw : ∀ H ids (n : U64), n.1 = ids.1.length →
      wrap H ids = hashInput H (input n (domainRoot H ids.1)))
    (hi : ∀ n m r s, input n r = input m s → n = m ∧ r = s) : RootBinds wrap input := by
  intro H xs ys n m hn hm h
  rw [hw H xs n hn, hw H ys m hm] at h
  rcases eq_or_collides h with e | c
  · obtain ⟨e1, e2⟩ := hi _ _ _ _ e
    rcases domainRoot_binds H (by rw [← hn, ← hm, e1]) e2 with e | w
    · exact .inl (Subtype.ext e)
    · exact .inr (.inr w)
  · exact .inr (.inl ⟨(_, _), by simp, c⟩)

theorem roots_bind_stmt : RootsBindStmt := by
  refine ⟨root_binds _ _ ?_ ?_, root_binds _ _ ?_ ?_⟩
  · intro H ids n hn
    have : n = ⟨ids.1.length, Nat.lt_of_le_of_lt ids.2.2 (by decide)⟩ := Subtype.ext hn
    rw [this]; rfl
  · intro n m r s h; injection h with h1 h2; exact ⟨h1, h2⟩
  · intro H ids n hn
    have : n = ⟨ids.1.length, Nat.lt_of_le_of_lt ids.2.2 (by decide)⟩ := Subtype.ext hn
    rw [this]; rfl
  · intro n m r s h; injection h with h1 h2; exact ⟨h1, h2⟩

/-! ## The statements are not vacuous

Each binding statement fails without its collision case, equal inputs never
count as a collision, and the unlawful codecs that reviews worry about are
really excluded by `Lawful`. -/

def zero32 : Hash32 := ⟨List.replicate 32 0, by decide⟩
def constH : Bytes → Hash32 := fun _ => zero32

theorem hashInput_constH (x y : HashInput) : hashInput constH x = hashInput constH y := rfl

theorem collision_irrefl (H : Bytes → Hash32) (xs : List HashInput) : ¬ CollisionIn H xs xs := by
  rintro ⟨p, hp, hne, -⟩
  apply hne
  induction xs with
  | nil => cases hp
  | cons x xs ih =>
    rcases List.mem_cons.mp hp with rfl | h
    · rfl
    · exact ih h

/-- Without the tag byte, inputs of different kinds have the same bytes. -/
theorem hash_input_needs_tag :
    ¬ ∀ x y : HashInput, x.bytes.tail = y.bytes.tail → x.ctorIdx = y.ctorIdx := by
  intro h
  exact absurd (h (.merkleNode zero32 zero32) (.wtxid zero32 zero32) rfl) (by decide)

def emptyCoinbase (h : U64) : Transaction where
  base := .coinbase ⟨h, ⟨[], by decide⟩, ⟨[], by decide⟩, by simp [coinbaseOutputsOk]⟩
  witness := ⟨[], by decide⟩
  countOk := rfl

theorem wtxid_needs_collision :
    ¬ ∀ (H : Bytes → Hash32) t₁ t₂, wtxid H t₁ = wtxid H t₂ → t₁ = t₂ := by
  intro h
  have := h constH (emptyCoinbase ⟨0, by decide⟩) (emptyCoinbase ⟨1, by decide⟩) rfl
  injection this with this
  injection this with this
  injection this with this
  exact absurd (congrArg Subtype.val this) (by decide)

def oneAtom : Amount := ⟨⟨1, by decide⟩, by decide⟩

def sampleSigned (i : U32) : SignedSpend where
  genesisId := zero32
  spend := ⟨⟨0, by decide⟩, ⟨[⟨⟨zero32, ⟨0, by decide⟩⟩, ⟨0, by decide⟩⟩], by decide⟩,
    ⟨[.spendable ⟨oneAtom, zero32⟩], by decide⟩⟩
  spent := ⟨[⟨oneAtom, zero32⟩], rfl⟩
  totalInputAtoms := ⟨1, by decide⟩
  feeAtoms := ⟨0, by decide⟩
  inputIndex := i
  scheme := .sha2_128s

theorem message_needs_collision :
    ¬ ∀ (H : Bytes → Hash32) (x y : SignedSpend), x.message H = y.message H → x = y := by
  intro h
  have e := h constH (sampleSigned ⟨0, by decide⟩) (sampleSigned ⟨1, by decide⟩)
    (hashInput_constH _ _)
  have : (⟨0, by decide⟩ : U32) = ⟨1, by decide⟩ := congrArg SignedSpend.inputIndex e
  exact absurd (congrArg Subtype.val this) (by decide)

theorem roots_need_collision :
    ¬ ∀ (H : Bytes → Hash32) xs ys, txMerkleRoot H xs = txMerkleRoot H ys → xs = ys := by
  intro h
  have := h constH ⟨[zero32], by decide⟩ ⟨[zero32, zero32], by decide⟩ rfl
  exact absurd (congrArg (fun x => x.1.length) this) (by decide)

/-- `compactSize` without the shortest-form rule. -/
def looseCompactSize : Codec U64 where
  encode n := compactSizeBytes n.1
  decode
    | [] => none
    | b :: rest =>
      if b = 0xfd then compactSizeTail 2 0 rest
      else if b = 0xfe then compactSizeTail 4 0 rest
      else if b = 0xff then compactSizeTail 8 0 rest
      else some (⟨b.toNat, Nat.lt_of_lt_of_le b.toNat_lt (by decide)⟩, rest)

theorem loose_compactSize_not_lawful : ¬ Lawful looseCompactSize := by
  intro h
  exact absurd (h.encode_decode [0xfd, 0, 0] ⟨0, by decide⟩ [] rfl) (by decide)

/-- A decoder that ignores a scheme byte would accept two encodings. -/
def looseScheme : Codec SchemeId where
  encode s := [s.byte]
  decode
    | [] => none
    | b :: rest => if b = 0x02 then some (.shake_128s, rest) else some (.sha2_128s, rest)

theorem loose_scheme_not_lawful : ¬ Lawful looseScheme := by
  intro h
  exact absurd (h.encode_decode [0x03] .sha2_128s [] rfl) (by decide)

theorem bijection_needs_lawful :
    ¬ ∀ {α : Type} (c : Codec α) bs a, c.decodeAll bs = some a ↔ bs = c.encode a := by
  intro h
  exact absurd ((h looseScheme [0x03] .sha2_128s).mp rfl) (by decide)

/-! ### A plausible wrong definition fails each locked statement -/

theorem loose_compactSize_fails_lawful :
    ¬ LawfulFor { wireCodecs with compactSize := looseCompactSize } :=
  fun h => loose_compactSize_not_lawful h.1

/-- A decoder that ignores trailing bytes. -/
theorem trailing_bytes_fail_bijection :
    ¬ BijectionFor (fun c bs => (c.decode bs).map (·.1)) := by
  intro h
  exact absurd ((h byteCodec inferInstance [0, 0] 0).mp rfl) (by decide)

/-- `TxIn` with its two integers swapped. -/
def swappedTxIn : Codec TxIn :=
  isoCodec (fun (t, a, v) => ⟨⟨t, v⟩, a⟩) (fun i => (i.prevout.txid, i.minAge, i.prevout.vout))
    (hashCodec ⋄ u32Codec ⋄ u32Codec)

/-- The swapped codec is lawful and has the right length, so only the layout rules it out. -/
theorem swapped_txIn_fails_layout :
    Lawful swappedTxIn ∧ ¬ LayoutFor { wireCodecs with txIn := swappedTxIn } := by
  refine ⟨?_, fun h => ?_⟩
  · unfold swappedTxIn
    exact lawful_iso _ (fun _ => rfl) (fun _ => rfl)
  · exact absurd (h.2.2.2.2.1 ⟨⟨zero32, ⟨1, by decide⟩⟩, ⟨0, by decide⟩⟩) (by decide)

/-- The 227-byte preimage of wave 2 `v5.4`, without `witness_form`. -/
def oldSighash : Codec SighashPreimage :=
  { sighashCodec with encode := fun p => (sighashCodec.encode p).take 227 }

theorem old_sighash_fails_lengths : ¬ LengthsFor { wireCodecs with sighash := oldSighash } := by
  intro h
  have h1 := h.2.2.2.2.2.2.2.2 ((sampleSigned ⟨0, by decide⟩).preimage constH)
  have h2 : (oldSighash.encode ((sampleSigned ⟨0, by decide⟩).preimage constH)).length ≤ 227 :=
    List.length_take_le _ _
  have h3 : (oldSighash.encode ((sampleSigned ⟨0, by decide⟩).preimage constH)).length = 228 := h1
  omega

/-- One more payload byte than the limit. -/
theorem long_burn_fails_limits : ¬ LimitsFor { fieldValues with
    burn := fun a p => a ≤ MAX_SUPPLY_ATOMS ∧ p.length ≤ 81 } := by
  intro h
  exact absurd ((h.2.2.1 0 (List.replicate 81 0)).mp (by decide)).2 (by decide)

/-- A transaction without the witness-count rule. -/
theorem loose_witness_count_fails_limits : ¬ LimitsFor { fieldValues with
    transaction := fun _ w => w.length ≤ MAX_TX_INPUTS } := by
  intro h
  have := (h.2.2.2.2.2.2.2.2.1 ⟨⟨0, by decide⟩, ⟨[], by decide⟩, ⟨[], by decide⟩, rfl⟩
    [⟨.sha2_128s, zero32, ⟨List.replicate SIGNATURE_BYTES 0, List.length_replicate⟩⟩]).mp (by decide)
  cases this

/-- `canonicalNBits` without the `2 ^ 252` cap at its first value above it. -/
theorem uncapped_nbits_fails :
    ¬ NBitsFor { nBitsRules with canonical := fun n => canonicalNBits n || n == 0x20100001 } := by
  intro h
  exact absurd ((h.1 0x20 0x100001 (by decide)).mp (by decide +kernel)).2.2.2.2 (by decide)

/-- `HashInput.bytes` with the `inputAges` tag changed to the `prevouts` tag. -/
def sharedTag : HashInput → UInt8
  | .inputAges _ => 0x21
  | x => x.tag

theorem shared_tag_fails_hash_input :
    ¬ HashInputFor ⟨sharedTag, fun x => sharedTag x :: x.bytes.tail⟩ := by
  intro h
  exact absurd (h.2.1 (.inputAges ⟨[⟨0, by decide⟩], by decide⟩)
    (.prevouts ⟨[⟨zero32, ⟨0, by decide⟩⟩], by decide⟩) rfl) (by decide)

/-- A hash that returns one chosen byte of its input, 32 times. -/
def byteH (pos : UInt8 → Nat) : Bytes → Hash32 := fun bs =>
  ⟨List.replicate 32 (bs.getD (pos (bs.headD 0)) 0xff), by simp⟩

theorem byteH_inj {pos : UInt8 → Nat} {xs ys : Bytes} (h : byteH pos xs = byteH pos ys) :
    xs.getD (pos (xs.headD 0)) 0xff = ys.getD (pos (ys.headD 0)) 0xff := by
  have := congrArg (fun x : Hash32 => x.1.headD 0) h
  simpa [byteH, List.replicate] using this

/-- Leaves hashed with the node tag, which would let a node pass as a leaf. -/
theorem leaf_as_node_fails_merkle_tags :
    ¬ MerkleTagsFor (fun | .merkleLeaf x => 0x01 :: x.1 | x => x.bytes) := by
  intro h
  have := (h (byteH fun _ => 0)).1 zero32
  exact absurd (byteH_inj (Subtype.ext this)) (by decide)

/-- Big-endian integers. -/
theorem big_endian_fails_primitives :
    ¬ PrimitivesFor { primitives with le := fun k n => (leBytes k n).reverse } := by
  intro h
  exact absurd (h.1 1 0) (by decide)

/-- The outer proof-of-work hash with an unassigned tag. Its inputs still differ from all others. -/
theorem moved_tag_fails_hash_layout :
    ¬ HashLayoutFor (fun | .powOuter i n c => 0x09 :: (i.1 ++ n.1 ++ c.1) | x => x.bytes) := by
  intro h
  exact absurd (h.2.2.2.2.2.2.1 zero32 zero32 zero32) (by decide)

/-- Every hash input hashed twice. -/
theorem double_hash_fails_identifiers :
    ¬ IdentifiersFor { identifiers with hashInput := fun H x => H (H x.bytes).1 } := by
  intro h
  exact absurd ((h (byteH fun t => if t = 0x12 then 1 else 33)).1 (.wtxid zero32 zero32)) (by decide)

/-- `wtxid` with its two hashes swapped. -/
theorem swapped_wtxid_fails_identifiers :
    ¬ IdentifiersFor { identifiers with
      wtxid := fun H t => hashInput H (.wtxid (witnessHash H t.witness) (txid H t.base)) } := by
  intro h
  let pos : UInt8 → Nat := fun t => if t = 0x12 then 1 else 0
  have := (h (byteH pos)).2.2.2.2.2.1 (emptyCoinbase ⟨0, by decide⟩)
  exact absurd (byteH_inj (pos := pos) this) (by decide)

/-- A root over the plain concatenation of the identifiers. -/
theorem flat_root_fails_domain_root :
    ¬ DomainRootFor (fun H ids => H (ids.flatMap (·.1))) := by
  intro h
  have := h (byteH fun _ => 0) [⟨List.replicate 32 7, by decide⟩]
  exact absurd (congrArg (fun x : Bytes => x.headD 0) this) (by decide +kernel)

theorem not_collisionIn_cons {H : Bytes → Hash32} {x y : HashInput} {xs ys : List HashInput}
    (h : hashInput H x ≠ hashInput H y ∨ x = y) (t : ¬ CollisionIn H xs ys) :
    ¬ CollisionIn H (x :: xs) (y :: ys) := by
  rintro ⟨p, hp, hn, he⟩
  rcases List.mem_cons.mp hp with rfl | hp
  · rcases h with h | h
    · exact h he
    · exact hn h
  · exact t ⟨p, hp, hn, he⟩

theorem not_collisionIn_nil {H : Bytes → Hash32} : ¬ CollisionIn H [] [] := by
  rintro ⟨p, hp, _⟩; cases hp

/-- Reads the first hash in a `wtxid` input and the height in a coinbase `txid` input. -/
def wtxidPos (t : UInt8) : Nat := if t = 0x12 then 1 else 2

/-- A `wtxid` that covers only the witness. -/
theorem witness_only_fails_wtxid :
    ¬ WtxidBindsFor (fun H t => witnessHash H t.witness) := by
  intro h
  rcases h (byteH wtxidPos) (emptyCoinbase ⟨0, by decide⟩) (emptyCoinbase ⟨1, by decide⟩) rfl with e | c
  · have := congrArg (fun t => baseTxCodec.encode t.base) e
    exact absurd this (by decide)
  · refine not_collisionIn_cons (.inl ?_) (not_collisionIn_cons (.inl ?_)
      (not_collisionIn_cons (.inr rfl) not_collisionIn_nil)) c
    · intro e; exact absurd (byteH_inj (pos := wtxidPos) e) (by decide)
    · intro e; exact absurd (byteH_inj (pos := wtxidPos) e) (by decide)

/-- A message that leaves out the input index, so one signature would serve every input. -/
theorem no_index_fails_message :
    ¬ MessageBindsFor (fun H x =>
      hashInput H (.sighash { x.preimage H with inputIndex := ⟨0, by decide⟩ })) := by
  intro h
  rcases h (byteH fun _ => 221) (sampleSigned ⟨0, by decide⟩) (sampleSigned ⟨1, by decide⟩) rfl
    with e | c
  · have : (⟨0, by decide⟩ : U32) = ⟨1, by decide⟩ := congrArg SignedSpend.inputIndex e
    exact absurd (congrArg Subtype.val this) (by decide)
  · refine not_collisionIn_cons (.inl ?_) (collision_irrefl _ _) c
    intro e; exact absurd (byteH_inj e) (by decide)

/-- Reads the Merkle root in a wrapper input and the first content byte in any other. -/
def rootPos (t : UInt8) : Nat := if t = 0x03 then 9 else 1

/-- A transaction root that commits to the transaction count only. -/
theorem count_only_fails_roots :
    ¬ RootsBindFor { headerRoots with
      tx := fun H ids => hashInput H (.txRoot ⟨ids.1.length,
        Nat.lt_of_le_of_lt ids.2.2 (by decide)⟩ zero32) } := by
  intro h
  let one32 : Hash32 := ⟨List.replicate 32 1, by decide⟩
  rcases h.1 (byteH rootPos) ⟨[zero32], by decide⟩ ⟨[one32], by decide⟩ ⟨1, by decide⟩ ⟨1, by decide⟩
    rfl rfl rfl with e | c | ⟨i, hi, ⟨w, hw⟩⟩
  · exact absurd (congrArg (fun x => x.1.map (·.1)) e) (by decide)
  · refine not_collisionIn_cons (.inl ?_) not_collisionIn_nil c
    intro e; exact absurd (byteH_inj (pos := rootPos) e) (by decide +kernel)
  · obtain rfl : i = 0 := by simpa using hi
    have he := w.eq
    rcases hw with hw | hw
    · obtain ⟨h1, h2, h3, h4⟩ := (show DomainMerkle.WitnessAt w 0 zero32.1 0 one32.1 from hw)
      rw [h1, h2, h3, h4] at he
      exact absurd (byteH_inj (pos := rootPos) (Subtype.ext he)) (by decide)
    · have hp : DomainMerkle.proof (merkleHash (byteH rootPos)) [zero32.1] 0 = [] := by
        have : DomainMerkle.depth 1 = 0 := by unfold DomainMerkle.depth; rfl
        simp only [DomainMerkle.proof, List.length_singleton, this, DomainMerkle.proofFrom]
      simp only [List.map_cons, List.map_nil, hp] at hw
      exact hw

/-! ### Proof of work -/

def one32 : Hash32 := ⟨List.replicate 32 1, by decide⟩

/-- A header with the given nonce. Every other field is fixed. -/
def powSample (n : Hash32) : BlockHeader where
  nonce := n
  prevHash := zero32
  txMerkleRoot := zero32
  witnessCommitmentRoot := zero32
  timestamp := ⟨⟨0, by decide⟩, by decide⟩
  nBits := ⟨⟨0x20100000, by decide⟩, by decide⟩

theorem powSample_ne : powSample zero32 ≠ powSample one32 :=
  fun e => absurd (congrArg BlockHeader.nonce e) (by decide)

/-- Without its collision case the binding statement fails. -/
theorem pow_needs_collision :
    ¬ ∀ (H B : Bytes → Hash32) h₁ h₂, powHash H B h₁ = powHash H B h₂ → h₁ = h₂ :=
  fun h => powSample_ne (h constH constH _ _ rfl)

/-- Reads the first nonce byte of an outer proof-of-work input. -/
def powPos (t : UInt8) : Nat := if t = 0x07 then 33 else 1

/-- The rule before `v5.7`, `SHA3-256(0x07 ‖ BLAKE3(header))`. A `BLAKE3` that
collides on two nonces gives one proof of work for two headers, and no
`SHA3-256` input collides. -/
theorem blake3_only_fails_pow_binds :
    ¬ PowBindsFor (fun H B h => H (0x07 :: (B (headerCodec.encode h)).1)) := by
  intro h
  rcases h (byteH powPos) constH (powSample zero32) (powSample one32) rfl with e | c
  · exact powSample_ne e
  · refine not_collisionIn_cons (.inl ?_) (not_collisionIn_cons (.inr rfl) not_collisionIn_nil) c
    intro e
    exact absurd (byteH_inj (pos := powPos) e) (by decide)

/-- The 65-byte alternative, `SHA3-256(0x07 ‖ BLAKE3(header) ‖ prev_hash)`. It
pins the parent, but a `BLAKE3` collision still gives one proof of work for
two nonces on the same parent. -/
theorem prev_only_fails_pow_binds :
    ¬ PowBindsFor (fun H B h => H (0x07 :: ((B (headerCodec.encode h)).1 ++ h.prevHash.1))) := by
  intro h
  rcases h (byteH powPos) constH (powSample zero32) (powSample one32) rfl with e | c
  · exact powSample_ne e
  · refine not_collisionIn_cons (.inl ?_) (not_collisionIn_cons (.inr rfl) not_collisionIn_nil) c
    intro e
    exact absurd (byteH_inj (pos := powPos) e) (by decide)

theorem nbits_range_needs_canonical : ¬ ∀ n, 1 ≤ expand n ∧ expand n ≤ MAX_TARGET :=
  fun h => absurd (h 0).1 (by decide)

end WireCodec

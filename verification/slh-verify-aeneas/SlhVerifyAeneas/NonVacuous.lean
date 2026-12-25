import SlhVerifyAeneas.Hashes

/-!
The statements say something. Hash functions that satisfy `Implements` exist, and with them the
standard accepts one key and refuses another. So a verifier that always answers the same does not
match.

For the hash functions built from SHA-256 and SHAKE256: every function with 32 bytes of output
satisfies `IsSha256` for some Rust state, and every function with the output size asked for satisfies
`IsShake256`. So the real ones do. An adapter that forgets to compress the address does not match.
-/

open Aeneas Aeneas.Std Result

namespace SlhVerifyAeneas

/-- Hash functions that always give zeros. -/
def zeroHashes : slh_verify.Hashes Unit where
  new _ := ok ()
  h_msg _ _ _ _ := ok (Array.repeat 30#usize 0#u8)
  f _ _ _ := ok (Array.repeat 16#usize 0#u8)
  h _ _ _ _ := ok (Array.repeat 16#usize 0#u8)
  t_len _ _ _ := ok (Array.repeat 16#usize 0#u8)
  t_k _ _ _ := ok (Array.repeat 16#usize 0#u8)

def zeros : Fips205.HashFunctions where
  Hmsg _ _ _ _ := List.replicate 30 0
  F _ _ _ := List.replicate 16 0
  H _ _ _ := List.replicate 16 0
  Tl _ _ _ := List.replicate 16 0

theorem zeroHashes_implements : Implements zeroHashes zeros := fun _ =>
  ⟨(), rfl, by
    constructor <;> intros <;> exact ⟨_, rfl, by simp [bytes, zeros]⟩⟩

theorem climb_zeros (idx h : Nat) (node auth seed A : Fips205.Bytes) :
    (Fips205.climb zeros idx node auth (h + 1) seed A).2 = List.replicate 16 0 := by
  unfold Fips205.climb
  rw [List.range_succ, List.foldl_append]
  simp only [List.foldl_cons, List.foldl_nil]
  split <;> rfl

/-- The byte `b`, as a key whose root is 16 times `b`. -/
def key (b : Std.U8) : Array Std.U8 32#usize := Array.repeat 32#usize b

theorem verify_zeros (b : Std.U8) (msg sig) : slh_verify.verify zeroHashes (key b) msg sig = ok (b.val == 0) := by
  have hp : bytes (key b).val = List.replicate 32 (UInt8.ofNat b.val) := by simp [key, bytes]
  rw [verify_matches _ _ zeroHashes_implements, Fips205.slh_verify, ite_eq_right (by simp),
    Fips205.slh_verify_internal, ite_eq_right (by
      simp [Fips205.n, Fips205.k, Fips205.a, Fips205.d, Fips205.h', Fips205.len, Fips205.len₁, Fips205.len₂])]
  simp only [ht_verify_eq, layers_succ _ _ _ _ _ _ 6, Fips205.xmss_pkFromSig, climb_zeros, hp]
  have h : b.val < 256 := by scalar_tac
  by_cases e : b.val = 0
  · simp [e, Fips205.slice]
  · have : (0 : UInt8) ≠ UInt8.ofNat b.val := fun h' => e (by
      have := congrArg UInt8.toNat h'; simp at this; omega)
    simp [e, Fips205.slice, this]

/-- No verifier that gives the same answer for every key can stand in `VerifyMatchesStmt`. -/
theorem not_constant (r : Bool) : ¬ ∀ pk msg sig, slh_verify.verify zeroHashes pk msg sig = ok r := by
  intro h
  have h0 := h (key 0#u8) (Array.repeat 32#usize 0#u8) (Array.repeat 7856#usize 0#u8)
  have h1 := h (key 1#u8) (Array.repeat 32#usize 0#u8) (Array.repeat 7856#usize 0#u8)
  rw [verify_zeros] at h0 h1
  cases r <;> simp at h0 h1

/-! ## SHA-256 and SHAKE256 -/

def u8 (b : UInt8) : Std.U8 := ⟨b.toBitVec⟩

theorem bytes_u8 (l : Fips205.Bytes) : bytes (l.map u8) = l := by
  unfold bytes
  rw [List.map_map]
  conv => rhs; rw [← List.map_id l]
  apply List.map_congr_left
  intro b _
  show UInt8.ofNat (u8 b).val = b
  rw [show (u8 b).val = b.toNat from rfl]
  simp

/-- A Rust SHA-256 that keeps all it has read and applies `f` at the end. -/
def sha256Of (f : Fips205.Bytes → Fips205.Bytes) (h : ∀ X, (f X).length = 32) :
    slh_verify.hashes.Sha256 Fips205.Bytes where
  new := ok []
  update t piece := ok (t ++ bytes piece.val)
  copy t := ok t
  finish t := ok (Array.make 32#usize ((f t).map u8) (by simp [h]))

theorem isSha256_exists (f h) : IsSha256 (sha256Of f h) f :=
  ⟨Eq, ⟨_, rfl, rfl⟩, by rintro _ _ p rfl; exact ⟨_, rfl, rfl⟩, by rintro _ _ rfl; exact ⟨_, rfl, rfl⟩, by
    rintro _ _ rfl; exact ⟨_, rfl, by rw [Array.make_val, bytes_u8]⟩⟩

/-- A Rust SHAKE256 that keeps all it has read and applies `f` at the end. -/
def shake256Of (f : Fips205.Bytes → Nat → Fips205.Bytes) (h : ∀ X l, (f X (8 * l)).length = l) :
    slh_verify.hashes.Shake256 Fips205.Bytes where
  new := ok []
  update t piece := ok (t ++ bytes piece.val)
  copy t := ok t
  finish t out := ok (Slice.from ((f t (8 * out.val.length)).map u8) (by simp [h]))

theorem isShake256_exists (f h) : IsShake256 (shake256Of f h) f :=
  ⟨Eq, ⟨_, rfl, rfl⟩, by rintro _ _ p rfl; exact ⟨_, rfl, rfl⟩, by rintro _ _ rfl; exact ⟨_, rfl, rfl⟩, by
    rintro _ _ out rfl; exact ⟨_, rfl, by simp [h], by simp [bytes_u8]⟩⟩

/-- A hash that only tells how much it has read. -/
def count (X : Fips205.Bytes) : Fips205.Bytes := List.replicate 32 (UInt8.ofNat X.length)

/-- `Sha2`, with an `F` that reads the whole address instead of the compressed one. -/
def uncompressed : slh_verify.Hashes (slh_verify.hashes.Sha2 Fips205.Bytes) :=
  { slh_verify.hashes.Sha2.Insts.Slh_verifyHashes (sha256Of count (by simp [count])) with
    f := fun t adrs m => ok (Array.make 16#usize
      (((count (t.seeded ++ bytes adrs.val ++ bytes m.val)).take 16).map u8) (by simp [count])) }

theorem uncompressed_refuted : ¬ Implements uncompressed (Fips205.sha2_128s count) := by
  intro h
  obtain ⟨t, e, b⟩ := h (Array.repeat 16#usize 0#u8)
  have ht : t.seeded.length = 64 := by
    change slh_verify.hashes.Sha2.Insts.Slh_verifyHashes.new (sha256Of count _) _ = _ at e
    unfold slh_verify.hashes.Sha2.Insts.Slh_verifyHashes.new sha256Of at e
    simp only [lift, bind_ok, Result.ok.injEq] at e
    rw [← e]; simp
  obtain ⟨o, e, ho⟩ := b.f (Array.repeat 32#usize 0#u8) (Array.repeat 16#usize 0#u8)
  simp only [uncompressed, Result.ok.injEq] at e
  rw [← e, Array.make_val, bytes_u8] at ho
  simp [count, Fips205.sha2_128s, Fips205.Trunc, Fips205.compress, Fips205.slice, ht] at ho
  exact absurd ho (by decide)

/-- No verifier with a constant answer can stand in the statements about the two parameter sets. -/
theorem not_constant_sha2 (r : Bool) : ¬ ∀ pk msg sig,
    slh_verify.hashes.verify_sha2_128s (sha256Of (fun _ => List.replicate 32 0) (by simp)) pk msg sig = ok r := by
  intro h
  apply not_constant r
  intro pk msg sig
  rw [← h pk msg sig, verify_sha2_matches _ _ (isSha256_exists _ _), verify_matches _ _ zeroHashes_implements]
  rfl

theorem not_constant_shake (r : Bool) : ¬ ∀ pk msg sig,
    slh_verify.hashes.verify_shake_128s (shake256Of (fun _ l => List.replicate (l / 8) 0) (by simp)) pk msg sig = ok r := by
  intro h
  apply not_constant r
  intro pk msg sig
  rw [← h pk msg sig, verify_shake_matches _ _ (isShake256_exists _ _), verify_matches _ _ zeroHashes_implements]
  rfl

end SlhVerifyAeneas

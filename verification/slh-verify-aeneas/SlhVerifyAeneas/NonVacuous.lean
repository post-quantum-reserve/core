import SlhVerifyAeneas.Verify

/-!
The statements say something. Hash functions that satisfy `Implements` exist, and with them the
standard accepts one key and refuses another. So a verifier that always answers the same does not
match.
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

end SlhVerifyAeneas

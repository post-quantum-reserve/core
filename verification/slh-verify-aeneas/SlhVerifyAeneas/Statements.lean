import SlhVerifyAeneas.Generated
import SlhVerifyAeneas.Fips205

/-!
What is proved about the translated Rust, and the definitions the statements need.

Read this file to know what the proofs say. `Generated.lean` is the translation of the Rust and
`Fips205.lean` is the standard. Every statement starts with "the function returns `ok`", so it also
says that the Rust never panics, never overflows and always finishes.
-/

open Aeneas Aeneas.Std Result

namespace SlhVerifyAeneas

/-- Rust bytes as the bytes of the specification. -/
def bytes (l : List Std.U8) : Fips205.Bytes := l.map fun b => UInt8.ofNat b.val

/-- An array of nodes as one string of bytes. -/
def join (l : List (Array Std.U8 16#usize)) : Fips205.Bytes := l.flatMap fun x => bytes x.val

/-- The five Rust hash functions always return, and give the values of `S` for this `PK.seed`. -/
structure Behaves {T : Type} (inst : slh_verify.Hashes T) (t : T) (S : Fips205.HashFunctions)
    (seed : Fips205.Bytes) : Prop where
  h_msg : ∀ r root m, ∃ o, inst.h_msg t r root m = ok o ∧
    bytes o.val = S.Hmsg (bytes r.val) seed (bytes root.val) (bytes m.val)
  f : ∀ adrs m, ∃ o, inst.f t adrs m = ok o ∧ bytes o.val = S.F seed (bytes adrs.val) (bytes m.val)
  h : ∀ adrs l r, ∃ o, inst.h t adrs l r = ok o ∧
    bytes o.val = S.H seed (bytes adrs.val) (bytes l.val ++ bytes r.val)
  t_len : ∀ adrs m, ∃ o, inst.t_len t adrs m = ok o ∧
    bytes o.val = S.Tl seed (bytes adrs.val) (join m.val)
  t_k : ∀ adrs m, ∃ o, inst.t_k t adrs m = ok o ∧
    bytes o.val = S.Tl seed (bytes adrs.val) (join m.val)

/-- The hash functions given to the Rust are the hash functions `S` of the standard. -/
def Implements {T : Type} (inst : slh_verify.Hashes T) (S : Fips205.HashFunctions) : Prop :=
  ∀ seed, ∃ t, inst.new seed = ok t ∧ Behaves inst t S (bytes seed.val)

/-- `verify_internal` is Algorithm 20, for every key, message and signature. -/
def VerifyInternalMatchesStmt : Prop :=
  ∀ {T : Type} (inst : slh_verify.Hashes T) (S : Fips205.HashFunctions), Implements inst S →
    ∀ pk m sig, slh_verify.verify_internal inst pk m sig =
      ok (Fips205.slh_verify_internal S (bytes m.val) (bytes sig.val) (bytes pk.val))

/-- `verify` is Algorithm 24 with an empty context, for every key, 32-byte message and signature. -/
def VerifyMatchesStmt : Prop :=
  ∀ {T : Type} (inst : slh_verify.Hashes T) (S : Fips205.HashFunctions), Implements inst S →
    ∀ pk msg sig, slh_verify.verify inst pk msg sig =
      ok (Fips205.slh_verify S (bytes msg.val) (bytes sig.val) [] (bytes pk.val))

end SlhVerifyAeneas

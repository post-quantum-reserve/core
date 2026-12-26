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

/-! ## The hash functions, built from SHA-256 and SHAKE256 -/

/-- The Rust `inst` always returns and gives `SHA256` of the pieces it was given, joined. `Read t X`
says that the state `t` has read `X`. -/
structure ReadsSha256 {T : Type} (inst : slh_verify.hashes.Sha256 T) (Read : T → Fips205.Bytes → Prop)
    (SHA256 : Fips205.Bytes → Fips205.Bytes) : Prop where
  new : ∃ t, inst.new = ok t ∧ Read t []
  update : ∀ t X piece, Read t X → ∃ t', inst.update t piece = ok t' ∧ Read t' (X ++ bytes piece.val)
  copy : ∀ t X, Read t X → ∃ t', inst.copy t = ok t' ∧ Read t' X
  finish : ∀ t X, Read t X → ∃ o, inst.finish t = ok o ∧ bytes o.val = SHA256 X

/-- The SHA-256 given to the Rust is the function `SHA256`. -/
def IsSha256 {T : Type} (inst : slh_verify.hashes.Sha256 T) (SHA256 : Fips205.Bytes → Fips205.Bytes) : Prop :=
  ∃ Read, ReadsSha256 inst Read SHA256

/-- As `ReadsSha256`. `finish` fills the slice it is given, whatever was in it. -/
structure ReadsShake256 {T : Type} (inst : slh_verify.hashes.Shake256 T) (Read : T → Fips205.Bytes → Prop)
    (SHAKE256 : Fips205.Bytes → Nat → Fips205.Bytes) : Prop where
  new : ∃ t, inst.new = ok t ∧ Read t []
  update : ∀ t X piece, Read t X → ∃ t', inst.update t piece = ok t' ∧ Read t' (X ++ bytes piece.val)
  copy : ∀ t X, Read t X → ∃ t', inst.copy t = ok t' ∧ Read t' X
  finish : ∀ t X out, Read t X → ∃ o, inst.finish t out = ok o ∧ o.val.length = out.val.length ∧
    bytes o.val = SHAKE256 X (8 * out.val.length)

/-- The SHAKE256 given to the Rust is the function `SHAKE256`. -/
def IsShake256 {T : Type} (inst : slh_verify.hashes.Shake256 T)
    (SHAKE256 : Fips205.Bytes → Nat → Fips205.Bytes) : Prop :=
  ∃ Read, ReadsShake256 inst Read SHAKE256

/-- `Sha2` gives the hash functions of §11.2.1, for messages of every length. -/
def Sha2ImplementsStmt : Prop :=
  ∀ {T : Type} (inst : slh_verify.hashes.Sha256 T) (SHA256 : Fips205.Bytes → Fips205.Bytes),
    IsSha256 inst SHA256 →
      Implements (slh_verify.hashes.Sha2.Insts.Slh_verifyHashes inst) (Fips205.sha2_128s SHA256)

/-- `Shake` gives the hash functions of §11.1, for messages of every length. -/
def ShakeImplementsStmt : Prop :=
  ∀ {T : Type} (inst : slh_verify.hashes.Shake256 T) (SHAKE256 : Fips205.Bytes → Nat → Fips205.Bytes),
    IsShake256 inst SHAKE256 →
      Implements (slh_verify.hashes.Shake.Insts.Slh_verifyHashes inst) (Fips205.shake_128s SHAKE256)

/-- `verify_sha2_128s` is Algorithm 24 for `SLH-DSA-SHA2-128s` with an empty context, for every key,
32-byte message and signature. -/
def VerifySha2MatchesStmt : Prop :=
  ∀ {T : Type} (inst : slh_verify.hashes.Sha256 T) (SHA256 : Fips205.Bytes → Fips205.Bytes),
    IsSha256 inst SHA256 → ∀ pk msg sig, slh_verify.hashes.verify_sha2_128s inst pk msg sig =
      ok (Fips205.slh_verify (Fips205.sha2_128s SHA256) (bytes msg.val) (bytes sig.val) [] (bytes pk.val))

/-- `verify_shake_128s` is Algorithm 24 for `SLH-DSA-SHAKE-128s` with an empty context, for every key,
32-byte message and signature. -/
def VerifyShakeMatchesStmt : Prop :=
  ∀ {T : Type} (inst : slh_verify.hashes.Shake256 T) (SHAKE256 : Fips205.Bytes → Nat → Fips205.Bytes),
    IsShake256 inst SHAKE256 → ∀ pk msg sig, slh_verify.hashes.verify_shake_128s inst pk msg sig =
      ok (Fips205.slh_verify (Fips205.shake_128s SHAKE256) (bytes msg.val) (bytes sig.val) [] (bytes pk.val))

end SlhVerifyAeneas

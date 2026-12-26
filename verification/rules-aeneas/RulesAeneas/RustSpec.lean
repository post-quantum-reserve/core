import RulesAeneas.Generated
import MonetaryInvariants.EmissionSpec
import WireCodec.CodecSpec
import DomainMerkle.DomainMerkleSpec

/-!
What is proved about the translated Rust, and the definitions the statements need.

Read this file to know what the proofs say. `Generated.lean` is the translation of the Rust. The
imported `*Spec` files are the locked rules. Every statement starts with "the function returns
`ok`", so it also says that the Rust never panics, never overflows and always finishes. Running out
of memory is left out: a translated `Vec` can hold more than a real one.

Each `XStmt` is a condition `XFor` applied to the translated function. `Refutations.lean` shows a
wrong function that fails each `XFor`, so none of them holds for every function.
-/

open Aeneas Aeneas.Std Result
open core_types

namespace RulesAeneas

/-! ## Reading Rust values -/

/-- The value of little-endian 64-bit limbs. -/
def limbs : List Std.U64 → Nat
  | [] => 0
  | a :: t => a.val + 2 ^ 64 * limbs t

/-- The number a Rust `U256` stands for. -/
def toNat (x : u256.U256) : Nat := limbs x.val

/-- A Rust byte. -/
def byte (b : Std.U8) : UInt8 := UInt8.ofNat b.val

/-- Rust bytes. -/
def bytes (l : List Std.U8) : List UInt8 := l.map byte

/-! ## Emission (`emission.rs`) -/

/-- `f` always returns, and gives the locked scheduled supply. -/
def ScheduledSupplyMatchesFor (f : Std.U64 → Result Std.U64) : Prop := ∀ h,
  ∃ r, f h = ok r ∧ r.val = MonetaryInvariants.scheduledSupplyAfter h.val

def ScheduledSupplyMatchesStmt : Prop :=
  ScheduledSupplyMatchesFor emission.scheduled_supply_after

/-- `f` always returns, and gives the locked subsidy. -/
def SubsidyMatchesFor (f : Std.U64 → Result Std.U64) : Prop := ∀ h,
  ∃ r, f h = ok r ∧ r.val = MonetaryInvariants.subsidyAtHeight h.val

def SubsidyMatchesStmt : Prop := SubsidyMatchesFor emission.subsidy_at_height

/-! ## 256-bit numbers (`u256.rs`, `asert.rs`) -/

/-- `f` is division of natural numbers, and refuses only a zero divisor. -/
def DivRemMatchesFor (f : u256.U256 → u256.U256 → Result (Option (u256.U256 × u256.U256))) :
    Prop := ∀ n d, ∃ o, f n d = ok o ∧
  o.map (fun p => (toNat p.1, toNat p.2)) =
    if toNat d = 0 then none else some (toNat n / toNat d, toNat n % toNat d)

def DivRemMatchesStmt : Prop := DivRemMatchesFor u256.U256.div_rem

/-- `f` is the locked `compress`. -/
def CompressMatchesFor (f : u256.U256 → Result Std.U32) : Prop := ∀ t, ∃ n, f t = ok n ∧
  n.val = WireCodec.compress (toNat t)

def CompressMatchesStmt : Prop := CompressMatchesFor asert.compress

/-- `f` accepts exactly the canonical `n_bits`, and its target is the locked `expand`. -/
def ExpandMatchesFor (f : Std.U32 → Result (Option u256.U256)) : Prop := ∀ n, ∃ o, f n = ok o ∧
  o.map toNat = if WireCodec.canonicalNBits n.val then some (WireCodec.expand n.val) else none

def ExpandMatchesStmt : Prop := ExpandMatchesFor asert.expand

/-! ## The block header (`codec.rs`) -/

/-- The Rust reader accepts exactly when the locked decoder does. It then returns the same
value, as far as `R` can tell, and leaves the same bytes unread. -/
def Agrees {α ρ : Type} (R : α → ρ → Prop) (spec : Option (α × WireCodec.Bytes))
    (out : core.result.Result ρ codec.CodecError × codec.Reader) : Prop :=
  match spec with
  | some (a, rest) => ∃ v r, out = (.Ok v, r) ∧ R a v ∧ bytes r.rest.val = rest
  | none => ∃ e r, out = (.Err e, r)

/-- A Rust header and a header of the specification hold the same fields. -/
structure SameHeader (h : WireCodec.BlockHeader) (v : codec.BlockHeader) : Prop where
  nonce : bytes v.nonce.val = h.nonce.1
  prevHash : bytes v.prev_hash.val = h.prevHash.1
  txMerkleRoot : bytes v.tx_merkle_root.val = h.txMerkleRoot.1
  witnessCommitmentRoot : bytes v.witness_commitment_root.val = h.witnessCommitmentRoot.1
  timestamp : v.timestamp.val = h.timestamp.1.1
  nBits : v.n_bits.val = h.nBits.1.1

/-- `f` is the locked header decoder. -/
def HeaderReadMatchesFor (f : codec.Reader →
    Result (core.result.Result codec.BlockHeader codec.CodecError × codec.Reader)) : Prop :=
  ∀ r, ∃ out, f r = ok out ∧
    Agrees SameHeader (WireCodec.headerCodec.decode (bytes r.rest.val)) out

def HeaderReadMatchesStmt : Prop :=
  HeaderReadMatchesFor codec.BlockHeader.Insts.Core_typesCodecWire.read

/-! ## The Merkle root (`merkle.rs`) -/

abbrev Digest32 := Array Std.U8 32#usize
abbrev HashFn (H : Type) := core.ops.function.Fn H (Std.U8 × Slice Std.U8) Digest32

/-- The hash argument always returns, and its result is `M` of the tag and the data. -/
def Hashes {H : Type} (inst : HashFn H) (h : H) (M : UInt8 → List UInt8 → List UInt8) : Prop :=
  ∀ t s, ∃ d, inst.call h (t, s) = ok d ∧ bytes d.val = M (byte t) (bytes s.val)

/-- Reading a leaf as bytes always returns, and `f` gives the bytes. -/
def Reads {L : Type} (inst : core.convert.AsRef L (Slice Std.U8)) (f : L → List UInt8) : Prop :=
  ∀ l, ∃ s, inst.as_ref l = ok s ∧ bytes s.val = f l

/-- `root` is the locked `root`, for every hash function and every kind of leaf that always return, with the
same answer for the same input. It answers `None` for no leaves, and for more leaves than half the address space. -/
def MerkleRootMatchesFor (root : ∀ {H L : Type}, HashFn H → core.convert.AsRef L (Slice Std.U8) →
    H → Slice L → Result (Option Digest32)) : Prop :=
  ∀ {H L : Type} (inst : HashFn H) (ref : core.convert.AsRef L (Slice Std.U8)) (h : H)
    (M : UInt8 → List UInt8 → List UInt8) (f : L → List UInt8),
    Hashes inst h M → Reads ref f → ∀ leaves : Slice L,
      ∃ o, root inst ref h leaves = ok o ∧
        if leaves.val.length = 0 ∨ 2 ^ (System.Platform.numBits - 1) < leaves.val.length then
          o = none
        else ∃ r, o = some r ∧ bytes r.val = DomainMerkle.root M (leaves.val.map f)

def MerkleRootMatchesStmt : Prop := MerkleRootMatchesFor @merkle.domain_merkle_root

end RulesAeneas

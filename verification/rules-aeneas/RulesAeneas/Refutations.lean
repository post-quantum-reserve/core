import RulesAeneas.RustSpec
import RulesAeneas.Bytes
import WireCodec.CodecProofs

/-!
For each condition in `RustSpec.lean`, a wrong function that fails it. So no condition holds for
every function, and the inputs it speaks about exist: a header that must be accepted, and a hash
and leaves that meet the assumptions about them. `Axioms.lean` requires one refutation for each
statement. That one wrong function fails does not show that every other one does. For that, read the
condition: it fixes the result for every input.
-/

open Aeneas Aeneas.Std Result
open core_types

namespace RulesAeneas

private theorem ok_inj {α : Type} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by
  simpa using h

theorem scheduled_supply_refuted : ∃ f, ¬ ScheduledSupplyMatchesFor f := ⟨fun _ => ok 0#u64, fun h => by
  obtain ⟨r, hr, hv⟩ := h 1#u64
  obtain rfl := ok_inj hr
  revert hv
  decide⟩

theorem subsidy_refuted : ∃ f, ¬ SubsidyMatchesFor f := ⟨fun _ => ok 0#u64, fun h => by
  obtain ⟨r, hr, hv⟩ := h 1#u64
  obtain rfl := ok_inj hr
  revert hv
  decide⟩

/-- The number one. -/
private def one : u256.U256 := Array.make 4#usize [1#u64, 0#u64, 0#u64, 0#u64]

private theorem toNat_one : toNat one = 1 := by decide

theorem div_rem_refuted : ∃ f, ¬ DivRemMatchesFor f := ⟨fun _ _ => ok none, fun h => by
  obtain ⟨o, ho, hv⟩ := h one one
  obtain rfl := ok_inj ho
  simp [toNat_one] at hv⟩

theorem compress_refuted : ∃ f, ¬ CompressMatchesFor f := ⟨fun _ => ok 0#u32, fun h => by
  obtain ⟨n, hn, hv⟩ := h one
  obtain rfl := ok_inj hn
  rw [toNat_one] at hv
  revert hv
  decide⟩

/-- `0x01010000`, the shortest encoding of the target one. -/
private def nBitsOne : Std.U32 := 16842752#u32

theorem expand_refuted : ∃ f, ¬ ExpandMatchesFor f := ⟨fun _ => ok none, fun h => by
  obtain ⟨o, ho, hv⟩ := h nBitsOne
  obtain rfl := ok_inj ho
  rw [show WireCodec.canonicalNBits nBitsOne.val = true by decide] at hv
  simp at hv⟩

private def zeroHash : WireCodec.Hash32 := ⟨List.replicate 32 0, by decide⟩

private def header : WireCodec.BlockHeader where
  nonce := zeroHash
  prevHash := zeroHash
  txMerkleRoot := zeroHash
  witnessCommitmentRoot := zeroHash
  timestamp := ⟨⟨0, by decide⟩, by decide⟩
  nBits := ⟨⟨16842752, by decide⟩, by decide⟩

private def toRust (b : UInt8) : Std.U8 := ⟨b.toBitVec⟩

private theorem bytes_toRust (l : List UInt8) : bytes (l.map toRust) = l := by
  simp only [bytes, List.map_map]
  conv_rhs => rw [← List.map_id l]
  refine List.map_congr_left fun b _ => UInt8.toNat_inj.mp ?_
  rw [Function.comp, byte_toNat]
  rfl

/-- The rules accept the encoding of every header, so refusing every input is wrong. -/
private theorem must_accept (x : WireCodec.BlockHeader) :
    ¬ HeaderReadMatchesFor fun r => ok (.Err codec.CodecError.UnexpectedEnd, r) := fun h => by
  have hl := WireCodec.header_length x
  obtain ⟨out, ho, hv⟩ := h ⟨.from ((WireCodec.headerCodec.encode x).map toRust) (by
    rw [List.length_map, hl]; scalar_tac)⟩
  obtain rfl := ok_inj ho
  have hd := WireCodec.lawful_stmt.2.1.decode_encode x []
  rw [List.append_nil] at hd
  simp only [Slice.from_val, bytes_toRust] at hv
  rw [show WireCodec.headerCodec.decode _ = _ from hd] at hv
  obtain ⟨_, _, hv, -⟩ := hv
  cases hv

theorem header_read_refuted : ∃ f, ¬ HeaderReadMatchesFor f := ⟨_, must_accept header⟩

/-- The rules refuse the empty input, so accepting every input is wrong too, whatever comes back. -/
theorem header_read_must_refuse (v : codec.BlockHeader) :
    ¬ HeaderReadMatchesFor fun r => ok (.Ok v, r) := fun h => by
  obtain ⟨out, ho, hv⟩ := h ⟨Slice.new Std.U8⟩
  obtain rfl := ok_inj ho
  rw [show WireCodec.headerCodec.decode (bytes (Slice.new Std.U8).val) = none by decide] at hv
  obtain ⟨_, _, hv⟩ := hv
  cases hv

/-- One leaf and a hash that always returns zeros: the rules give this a root. -/
theorem merkle_root_refuted : ∃ f, ¬ MerkleRootMatchesFor @f := ⟨fun _ _ _ _ => ok none, fun h => by
  let zeros : Digest32 := Array.repeat 32#usize 0#u8
  obtain ⟨o, ho, hv⟩ := h (BuiltinFn (Std.U8 × Slice Std.U8) Digest32)
    ⟨fun s : Slice Std.U8 => ok s⟩ (fun _ => ok zeros) (fun _ _ => bytes zeros.val)
    (fun s => bytes s.val) (fun _ _ => ⟨zeros, rfl, rfl⟩) (fun s => ⟨s, rfl, rfl⟩)
    (.from [Slice.new Std.U8] (by scalar_tac))
  obtain rfl := ok_inj ho
  rw [Slice.from_val, ite_eq_right (by simp)] at hv
  obtain ⟨_, hv, -⟩ := hv
  cases hv⟩

end RulesAeneas

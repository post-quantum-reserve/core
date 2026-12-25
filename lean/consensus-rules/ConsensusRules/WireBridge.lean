/-
WireBridge.lean

`WireCodec.CodecSpec` and `ConsensusRules.AsertSpec` each define the compact
target encoding of §3.3. These theorems say that the two definitions are the
same functions, so a header accepted by the codec has an `n_bits` that is
canonical for the difficulty rules.
-/
import ConsensusRules.AsertSpec
import WireCodec.CodecSpec

namespace ConsensusRules

theorem wire_expand_eq : WireCodec.expand = expand := rfl

private theorem wire_byteLenFuel_eq : WireCodec.byteLenFuel = byteLenFuel := by
  funext f
  induction f with
  | zero => rfl
  | succ f ih => funext t; simp only [WireCodec.byteLenFuel, byteLenFuel, ih]

theorem wire_compress_eq : WireCodec.compress = compress := by
  funext t
  simp only [WireCodec.compress, compress, WireCodec.byteLen, byteLen, wire_byteLenFuel_eq]
  rfl

theorem wire_canonicalNBits_eq : WireCodec.canonicalNBits = canonicalNBits := by
  funext n
  simp only [WireCodec.canonicalNBits, canonicalNBits, wire_compress_eq, wire_expand_eq]
  rfl

end ConsensusRules

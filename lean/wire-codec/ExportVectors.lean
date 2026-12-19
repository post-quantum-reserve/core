/-
ExportVectors.lean — emits `vectors/codec_vectors.json` for the
Rust↔Lean differential test in
`crates/core-types/tests/codec_vectors.rs` (#87).

Valid vectors are produced by the proved codecs themselves; invalid
vectors are byte streams the Rust decoder must reject with the named
error class. Coverage follows the Wave 2 Tier-1 consensus spec
(`rfcs/specs/wave2-tier1-consensus.md` v5.2 on `main`, merged #115):
spec §8 `G-0`/`G-2` genesis fixtures (coinbase, `txid`/`wtxid`
preimages with their SHA3-256 digests, both Merkle roots, headers,
`block_id` preimages), the byte-order sensitivity pair, the three
coinbase refine cases, the §3.3 `canonicalNBits` rejects, the
§4.4.1 `S-1` sub-digest and 227-byte sighash vectors, and the
malformed classes (truncated, trailing bytes, non-minimal
compactSize, unknown `scheme_id`/`template_tag`,
`Spendable.amount = 0`, amount above `MAX_SUPPLY_ATOMS`, coinbase
with a witness, witness-count mismatch, wrong domain bytes,
header version/timestamp refines, empty non-empty-vectors).
Digest fields are SHA3-256 values computed by the Python reference
in `verify/verify_vectors.py`; the Lean layer has no SHA3
dependency, so preimages are emitted by the codecs and digests are
recorded alongside for the Rust differential test. The rejection
classes are also spot-checked by `decide` examples in
`CodecProofs.lean`.
-/

import WireCodec

open WireCodec

/-- Lowercase hex encoding. -/
def hexByte (b : UInt8) : String :=
  let digits := "0123456789abcdef".toList
  String.mk [digits.getD (b.toNat / 16) '0', digits.getD (b.toNat % 16) '0']

def hex (bs : Bytes) : String := String.join (bs.map hexByte)

def quoted (s : String) : String := "\"" ++ s ++ "\""

def joinWith (sep : String) : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ sep ++ joinWith sep xs

/-- A valid vector: `hex` must decode to the value and re-encode
byte-for-byte. `digest`, when present, is the SHA3-256 of `hex`
(Python reference) for identifier/root/sighash preimages. -/
structure ValidVec where
  name : String
  kind : String
  value : Option Nat
  digest : Option String
  bytes : Bytes

/-- An invalid vector: decoding `hex` must fail with `error`. -/
structure InvalidVec where
  name : String
  kind : String
  error : String
  bytes : Bytes

def validJson (v : ValidVec) : String :=
  "{\"name\":" ++ quoted v.name ++
  ",\"kind\":" ++ quoted v.kind ++
  (match v.value with
   | some n => ",\"value\":" ++ toString n
   | none => "") ++
  (match v.digest with
   | some d => ",\"digest\":" ++ quoted d
   | none => "") ++
  ",\"hex\":" ++ quoted (hex v.bytes) ++ "}"

def invalidJson (v : InvalidVec) : String :=
  "{\"name\":" ++ quoted v.name ++
  ",\"kind\":" ++ quoted v.kind ++
  ",\"error\":" ++ quoted v.error ++
  ",\"hex\":" ++ quoted (hex v.bytes) ++ "}"

/-! ## Sample values -/

def h32 (b : UInt8) : Hash32 := ⟨List.replicate 32 b, by simp⟩

def h32Of (bs : Bytes) (h : bs.length = 32) : Hash32 := ⟨bs, h⟩

def nBitsMin : CanonicalNBits := ⟨⟨0x01010000, by decide⟩, by decide⟩

def nBitsMax : CanonicalNBits := ⟨⟨0x20100000, by decide⟩, by decide⟩

def nBitsGenesis : CanonicalNBits :=
  canonicalNBitsOfNormalized 0x1d00ffff (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

def nBitsExp2 : CanonicalNBits := ⟨⟨0x02008000, by decide⟩, by decide⟩

def nBitsExp3 : CanonicalNBits := ⟨⟨0x03008000, by decide⟩, by decide⟩

def nBitsExp1 : CanonicalNBits := ⟨⟨0x017f0000, by decide⟩, by decide⟩

def version1 : VersionOne := ⟨⟨1, by decide⟩, rfl⟩

def sampleHeader : BlockHeader where
  nonce := h32 0x11
  prevHash := h32 0x22
  txMerkleRoot := h32 0x33
  witnessCommitmentRoot := h32 0x44
  timestamp := ⟨⟨1700000000, by decide⟩, by decide⟩
  nBits := nBitsGenesis
  version := version1

/-- The `G-2` header (spec §8 roots computed in Python). -/
def g2Header : BlockHeader where
  nonce := ⟨List.replicate 32 0, by simp⟩
  prevHash := ⟨List.replicate 32 0, by simp⟩
  txMerkleRoot := h32Of [0x0e, 0xaf, 0xd6, 0xa9, 0x45, 0xc3, 0xca, 0x10, 0x75, 0x86, 0xdf, 0x86, 0x1f, 0xfd, 0x34, 0x23, 0xd6, 0x96, 0x3e, 0x27, 0xa3, 0x9a, 0xf2, 0x6c, 0xd7, 0x0f, 0x00, 0xc3, 0x40, 0x9e, 0x74, 0x49] (by decide)
  witnessCommitmentRoot := h32Of [0x1e, 0xcb, 0xd7, 0xb2, 0x26, 0xf6, 0x13, 0x16, 0x06, 0x0f, 0x9c, 0xf2, 0x74, 0x8f, 0x44, 0x1e, 0xe7, 0x6f, 0xc3, 0x25, 0x97, 0x0f, 0xba, 0x3c, 0x76, 0x37, 0x43, 0xe3, 0x66, 0xb9, 0xbf, 0x64] (by decide)
  timestamp := ⟨⟨0, by decide⟩, by decide⟩
  nBits := nBitsMax
  version := version1

def sampleWitness (scheme : SchemeId) (pk sig : UInt8) : InputWitness :=
  .singleSig scheme (h32 pk) ⟨List.replicate 7856 sig, by rw [List.length_replicate]⟩

def spendable (amount : Nat) (h1 : 1 ≤ amount)
    (h2 : amount ≤ maxSupplyAtoms) (d : Hash32) : TxOut :=
  .spendable ⟨⟨amount, by have hm : maxSupplyAtoms = 2100000000000000 := rfl; omega⟩, ⟨h1, h2⟩⟩ d

def sampleSpendable : TxOut := spendable 9000 (by decide) (by decide) (h32 0xCC)

def maxSpendable : TxOut :=
  spendable 2100000000000000 (by decide) (by decide) (h32 0xDD)

def sampleBurn : TxOut :=
  .burnData ⟨⟨1000, by decide⟩, by decide⟩ ⟨[0x70, 0x71, 0x72], by decide⟩

def emptyBurn : TxOut :=
  .burnData ⟨⟨0, by decide⟩, by decide⟩ ⟨[], by decide⟩

def sampleTxIn : TxIn :=
  ⟨h32 0xAA, ⟨3, by decide⟩, ⟨7, by decide⟩⟩

def coinbaseOuts (xs : List TxOut) (h : xs.length ≤ 1024) :
    { xs : List TxOut // xs.length ≤ 1024 } := ⟨xs, h⟩

def g2Coinbase : BaseTx :=
  .coinbase ⟨0, by decide⟩
    ⟨[80, 81, 82, 45, 77, 65, 73, 78, 78, 69, 84, 45, 86, 49, 58] ++
      (List.range 32).map (fun i => UInt8.ofNat i) ++
      (List.range 32).map (fun i => UInt8.ofNat (160 + i)), by decide⟩
    ⟨coinbaseOuts [] (by decide), rfl⟩

def coinbaseH1Empty : BaseTx :=
  .coinbase ⟨1, by decide⟩ ⟨[], by decide⟩
    ⟨coinbaseOuts [] (by decide), rfl⟩

def coinbaseH100 : BaseTx :=
  .coinbase ⟨100, by decide⟩ ⟨[0x74, 0x65, 0x73, 0x74], by decide⟩
    ⟨coinbaseOuts [sampleSpendable, maxSpendable] (by decide), by decide⟩

def s1Spend : BaseTx :=
  .spend version1 ⟨0, by decide⟩ ⟨s1Inputs, by decide⟩
    ⟨s1Outputs, by decide⟩

def oneByOneSpend : BaseTx :=
  .spend version1 ⟨42, by decide⟩ ⟨[sampleTxIn], by decide⟩
    ⟨[sampleSpendable], by decide⟩

def emptyWitness : TxWitness := ⟨[], by decide⟩

def wit1 : TxWitness := ⟨[sampleWitness .sha2 0xBB 0xCC], by decide⟩

def wit2 : TxWitness :=
  ⟨[sampleWitness .sha2 0xBB 0xCC, sampleWitness .shake 0x02 0x03],
    by decide⟩

def s1Tx : Transaction := ⟨(s1Spend, wit2), rfl⟩

def oneByOneTx : Transaction := ⟨(oneByOneSpend, wit1), rfl⟩

def coinbaseTx100 : Transaction := ⟨(coinbaseH100, emptyWitness), rfl⟩

def g0Block : Block := ⟨g0Header, ⟨[genesisCoinbaseTx], by decide⟩⟩

def sampleBlock : Block :=
  ⟨sampleHeader, ⟨[coinbaseTx100, oneByOneTx], by decide⟩⟩

def s1Sighash : SighashPreimage where
  genesisId := h32Of [0x1c, 0xe1, 0xc3, 0x56, 0x93, 0x31, 0xb2, 0xe1, 0x8d, 0xc0, 0x2c, 0x15, 0xbc, 0x65, 0x16, 0x3e, 0xdb, 0xa6, 0x04, 0x8f, 0x3d, 0x09, 0x5e, 0x78, 0x94, 0xcf, 0x93, 0x8d, 0x50, 0x56, 0x0a, 0xd3] (by decide)
  txVersion := version1
  minSpendHeight := ⟨0, by decide⟩
  prevoutsDigest := h32Of [0xbf, 0x69, 0x64, 0x94, 0xea, 0x2d, 0xa8, 0xb6, 0x67, 0x05, 0x38, 0x0c, 0x73, 0xe6, 0x84, 0xae, 0xcb, 0x2b, 0xa7, 0x44, 0xa2, 0x86, 0x8e, 0x7a, 0xdd, 0xc6, 0x14, 0xf1, 0x63, 0x67, 0xd5, 0x3c] (by decide)
  amountsDigest := h32Of [0x17, 0x32, 0xe9, 0x8c, 0x02, 0x7c, 0x1a, 0xb3, 0xbb, 0xc4, 0x06, 0x5a, 0x31, 0x9c, 0xd7, 0xc3, 0x09, 0xc3, 0x39, 0x16, 0xaa, 0x9f, 0x48, 0xee, 0xfa, 0xe1, 0xd1, 0x50, 0x3c, 0x9f, 0x2b, 0x9c] (by decide)
  lockingDigestsDigest := h32Of [0x8f, 0xaa, 0x63, 0x42, 0xbb, 0x8b, 0x59, 0x62, 0xbc, 0xac, 0x62, 0xbf, 0x1b, 0x8d, 0x89, 0xdf, 0x95, 0xa7, 0xfa, 0x14, 0xbe, 0x50, 0x37, 0x55, 0x13, 0x55, 0xed, 0x4e, 0x6c, 0x6e, 0xbc, 0x6a] (by decide)
  inputAgesDigest := h32Of [0x07, 0x01, 0xf2, 0x17, 0x3b, 0xe5, 0x94, 0x8b, 0x20, 0x17, 0x98, 0xc3, 0xf2, 0xc0, 0xcb, 0x3e, 0xd7, 0xea, 0x2f, 0x0a, 0x50, 0x27, 0xb9, 0x26, 0x07, 0xf5, 0x61, 0xd6, 0xc1, 0x91, 0xee, 0xc8] (by decide)
  outputsDigest := h32Of [0xaa, 0xd7, 0x6d, 0xd4, 0x22, 0x81, 0xc5, 0xf9, 0x35, 0x2a, 0x12, 0xb0, 0xe4, 0xd0, 0xbc, 0x0d, 0x1d, 0xb9, 0x3c, 0xae, 0xa7, 0x0d, 0xd5, 0x27, 0xd4, 0x68, 0x07, 0x8a, 0x00, 0xb6, 0x2c, 0xe8] (by decide)
  totalInputAtoms := ⟨12000, by decide⟩
  feeAtoms := ⟨2000, by decide⟩
  inputIndex := ⟨1, by decide⟩
  scheme := .sha2
  spendBranchTag := ⟨0x00, rfl⟩

def sampleSighash : SighashPreimage where
  genesisId := h32 0xEE
  txVersion := version1
  minSpendHeight := ⟨42, by decide⟩
  prevoutsDigest := h32 0x11
  amountsDigest := h32 0x22
  lockingDigestsDigest := h32 0x33
  inputAgesDigest := h32 0x44
  outputsDigest := h32 0x55
  totalInputAtoms := ⟨50000, by decide⟩
  feeAtoms := ⟨100, by decide⟩
  inputIndex := ⟨0, by decide⟩
  scheme := .shake
  spendBranchTag := ⟨0x00, rfl⟩

/-! ## Vector lists -/

def u32v (n : Nat) (h : n < 4294967296) : ValidVec :=
  { name := "u32le-" ++ toString n, kind := "u32le", value := some n,
    digest := none, bytes := u32leCodec.encode ⟨n, h⟩ }

def u64v (n : Nat) (h : n < 18446744073709551616) : ValidVec :=
  { name := "u64le-" ++ toString n, kind := "u64le", value := some n,
    digest := none, bytes := u64leCodec.encode ⟨n, h⟩ }

def csv (n : Nat) (h : n < 18446744073709551616) : ValidVec :=
  { name := "compact-size-" ++ toString n, kind := "compact_size",
    value := some n, digest := none, bytes := compactSizeEncode ⟨n, h⟩ }

def vv (name kind : String) (bytes : Bytes) : ValidVec :=
  { name := name, kind := kind, value := none, digest := none,
    bytes := bytes }

def vd (name kind digest : String) (bytes : Bytes) : ValidVec :=
  { name := name, kind := kind, value := none, digest := some digest,
    bytes := bytes }

def validVecs : List ValidVec :=
  [ { name := "u8-0", kind := "u8", value := some 0, digest := none,
      bytes := u8Codec.encode 0 },
    { name := "u8-42", kind := "u8", value := some 42, digest := none,
      bytes := u8Codec.encode 42 },
    { name := "u8-255", kind := "u8", value := some 255, digest := none,
      bytes := u8Codec.encode 255 },
    u32v 0 (by decide),
    u32v 1 (by decide),
    u32v 3735928559 (by decide),
    u32v 4294967295 (by decide),
    u64v 0 (by decide),
    u64v 1700000000 (by decide),
    u64v 18446744073709551615 (by decide),
    csv 0 (by decide),
    csv 252 (by decide),
    csv 253 (by decide),
    csv 65535 (by decide),
    csv 65536 (by decide),
    csv 4294967295 (by decide),
    csv 4294967296 (by decide),
    csv 18446744073709551615 (by decide),
    { name := "mersenne31-0", kind := "mersenne31", value := some 0,
      digest := none,
      bytes := mersenne31Codec.encode ⟨⟨0, by decide⟩, by decide⟩ },
    { name := "mersenne31-1", kind := "mersenne31", value := some 1,
      digest := none,
      bytes := mersenne31Codec.encode ⟨⟨1, by decide⟩, by decide⟩ },
    { name := "mersenne31-p-minus-1", kind := "mersenne31",
      value := some 2147483646, digest := none,
      bytes := mersenne31Codec.encode ⟨⟨2147483646, by decide⟩, by decide⟩ },
    { name := "n-bits-min", kind := "n_bits", value := some 0x01010000,
      digest := none, bytes := nBitsCodec.encode nBitsMin },
    { name := "n-bits-max", kind := "n_bits", value := some 0x20100000,
      digest := none, bytes := nBitsCodec.encode nBitsMax },
    { name := "n-bits-genesis", kind := "n_bits", value := some 0x1d00ffff,
      digest := none, bytes := nBitsCodec.encode nBitsGenesis },
    { name := "n-bits-exp1", kind := "n_bits", value := some 0x017f0000,
      digest := none, bytes := nBitsCodec.encode nBitsExp1 },
    { name := "n-bits-exp2", kind := "n_bits", value := some 0x02008000,
      digest := none, bytes := nBitsCodec.encode nBitsExp2 },
    { name := "n-bits-exp3", kind := "n_bits", value := some 0x03008000,
      digest := none, bytes := nBitsCodec.encode nBitsExp3 },
    { name := "scheme-sha2", kind := "scheme_id", value := some 1,
      digest := none, bytes := schemeIdCodec.encode .sha2 },
    { name := "scheme-shake", kind := "scheme_id", value := some 2,
      digest := none, bytes := schemeIdCodec.encode .shake },
    vv "header-g0" "header" (blockHeaderCodec.encode g0Header),
    vv "header-g2" "header" (blockHeaderCodec.encode g2Header),
    vv "header-sample" "header" (blockHeaderCodec.encode sampleHeader),
    vv "tx-out-spendable-s1" "tx_out" (txOutCodec.encode sampleSpendable),
    vv "tx-out-spendable-max" "tx_out" (txOutCodec.encode maxSpendable),
    vv "tx-out-burndata-s1" "tx_out" (txOutCodec.encode sampleBurn),
    vv "tx-out-burndata-empty" "tx_out" (txOutCodec.encode emptyBurn),
    vv "tx-in-sample" "tx_in" (txInCodec.encode sampleTxIn),
    vv "tx-in-s1-0" "tx_in" (txInCodec.encode (s1Inputs.get ⟨0, by decide⟩)),
    vv "tx-in-s1-1" "tx_in" (txInCodec.encode (s1Inputs.get ⟨1, by decide⟩)),
    vv "base-tx-g0-coinbase" "base_tx"
      (baseTxCodec.encode genesisCoinbaseTx.base),
    vv "base-tx-g2-coinbase" "base_tx" (baseTxCodec.encode g2Coinbase),
    vv "base-tx-coinbase-h1-empty" "base_tx"
      (baseTxCodec.encode coinbaseH1Empty),
    vv "base-tx-coinbase-h100" "base_tx" (baseTxCodec.encode coinbaseH100),
    vv "base-tx-s1-spend" "base_tx" (baseTxCodec.encode s1Spend),
    vv "base-tx-spend-1x1" "base_tx" (baseTxCodec.encode oneByOneSpend),
    vv "input-witness-sha2" "input_witness"
      (inputWitnessCodec.encode (sampleWitness .sha2 0xBB 0xCC)),
    vv "input-witness-shake" "input_witness"
      (inputWitnessCodec.encode (sampleWitness .shake 0x02 0x03)),
    vv "tx-witness-empty" "tx_witness" (txWitnessCodec.encode emptyWitness),
    vv "tx-witness-1" "tx_witness" (txWitnessCodec.encode wit1),
    vv "tx-witness-2" "tx_witness" (txWitnessCodec.encode wit2),
    vv "tx-g0" "transaction" (transactionCodec.encode genesisCoinbaseTx),
    vv "tx-s1" "transaction" (transactionCodec.encode s1Tx),
    vv "tx-spend-1x1" "transaction" (transactionCodec.encode oneByOneTx),
    vv "tx-coinbase-h100" "transaction"
      (transactionCodec.encode coinbaseTx100),
    vv "block-g0" "block" (blockCodec.encode g0Block),
    vv "block-sample" "block" (blockCodec.encode sampleBlock),
    vd "txid-preimage-g0" "txid_preimage"
      "04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c"
      (txidPreimage genesisCoinbaseTx.base),
    vd "txid-preimage-g2" "txid_preimage"
      "886d01e6051c83db1d26a95d126a72d7b315b862aaefb725991aa5bcf83a91c4"
      (txidPreimage g2Coinbase),
    vd "txid-preimage-s1-spend" "txid_preimage"
      "1fd293a64331cc44d87d2527f0db546b8be66179bbfd83d2972741eae78e8112"
      (txidPreimage s1Spend),
    vd "witness-hash-preimage-empty" "witness_hash_preimage"
      "fc7db002e53e3950727d62e261d9b6ad0eb6c39071b82f43c94b699f29b91b81"
      (witnessHashPreimage emptyWitness),
    vv "witness-hash-preimage-1" "witness_hash_preimage"
      (witnessHashPreimage wit1),
    vd "wtxid-preimage-g0" "wtxid_preimage"
      "4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db"
      (wtxidPreimage (h32Of [0x04, 0xc2, 0x01, 0xf8, 0x51, 0x50, 0xb3, 0xb9, 0xc1, 0x57, 0xfb, 0x4c, 0xc4, 0x77, 0x38, 0xbe, 0xe9, 0xc8, 0x70, 0x3c, 0xbe, 0x14, 0x46, 0xbb, 0x46, 0x40, 0x34, 0x4a, 0xb0, 0xc8, 0x4d, 0x9c] (by decide))
        (h32Of [0xfc, 0x7d, 0xb0, 0x02, 0xe5, 0x3e, 0x39, 0x50, 0x72, 0x7d, 0x62, 0xe2, 0x61, 0xd9, 0xb6, 0xad, 0x0e, 0xb6, 0xc3, 0x90, 0x71, 0xb8, 0x2f, 0x43, 0xc9, 0x4b, 0x69, 0x9f, 0x29, 0xb9, 0x1b, 0x81] (by decide))),
    vd "wtxid-preimage-g2" "wtxid_preimage"
      "e1a09d5adc9f3b8623b137550a583e19edc6b28a0fc949abd4549d12e74c0dd6"
      (wtxidPreimage (h32Of [0x88, 0x6d, 0x01, 0xe6, 0x05, 0x1c, 0x83, 0xdb, 0x1d, 0x26, 0xa9, 0x5d, 0x12, 0x6a, 0x72, 0xd7, 0xb3, 0x15, 0xb8, 0x62, 0xaa, 0xef, 0xb7, 0x25, 0x99, 0x1a, 0xa5, 0xbc, 0xf8, 0x3a, 0x91, 0xc4] (by decide))
        (h32Of [0xfc, 0x7d, 0xb0, 0x02, 0xe5, 0x3e, 0x39, 0x50, 0x72, 0x7d, 0x62, 0xe2, 0x61, 0xd9, 0xb6, 0xad, 0x0e, 0xb6, 0xc3, 0x90, 0x71, 0xb8, 0x2f, 0x43, 0xc9, 0x4b, 0x69, 0x9f, 0x29, 0xb9, 0x1b, 0x81] (by decide))),
    vd "block-id-preimage-g0" "block_id_preimage"
      "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3"
      (blockIdPreimage g0Header),
    vd "block-id-preimage-g2" "block_id_preimage"
      "93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200"
      (blockIdPreimage g2Header),
    vd "block-id-preimage-byte-order-fwd" "block_id_preimage"
      "7c3c2c6b64701c0e5fa6d5a7459be29140543a7b61e3793b9ad13eee7abf81fe"
      (blockIdPreimage
        { g2Header with
          txMerkleRoot := h32Of [0x4c, 0x39, 0x2f, 0x07, 0x58, 0x12, 0xfc, 0xce, 0xc6, 0x88, 0x1b, 0xb2, 0x77, 0xff, 0x48, 0xe4, 0x1e, 0xb7, 0x76, 0xb7, 0xc8, 0x54, 0xe3, 0x3c, 0x5e, 0x0a, 0xbe, 0xed, 0x58, 0xd7, 0xc4, 0xdc] (by decide)
          witnessCommitmentRoot := h32Of [0x9e, 0xf2, 0x48, 0x3e, 0x3c, 0xb3, 0xd3, 0x53, 0x82, 0xc6, 0xdd, 0x61, 0xbc, 0xa6, 0x18, 0x6c, 0xa0, 0x8f, 0xf1, 0x6d, 0xd1, 0x2c, 0x1c, 0x8c, 0xe9, 0xe4, 0xff, 0xfa, 0xb2, 0x62, 0xa9, 0xfc] (by decide) }),
    vd "block-id-preimage-byte-order-rev" "block_id_preimage"
      "45689badaeafacedd7071ce788283e37d2986d77fd557521b4ad04f4d1475cc4"
      (blockIdPreimage
        { g2Header with
          txMerkleRoot := h32Of [0xe3, 0x6d, 0x59, 0x34, 0x52, 0xf9, 0x2e, 0x5d, 0xf3, 0xce, 0x43, 0x88, 0x9b, 0xd9, 0xdb, 0x98, 0xee, 0xfb, 0x2b, 0x14, 0x0b, 0x53, 0xe3, 0x8c, 0x6a, 0xef, 0x66, 0x3b, 0x54, 0xa6, 0x28, 0xfb] (by decide)
          witnessCommitmentRoot := h32Of [0x67, 0xd5, 0x9e, 0x54, 0xbc, 0x36, 0xf2, 0xf8, 0x4c, 0x72, 0x59, 0xe0, 0x45, 0x82, 0x43, 0x1c, 0x2e, 0x42, 0xbb, 0x1e, 0x96, 0xc8, 0xbb, 0x4b, 0xf1, 0xc3, 0xfa, 0x8c, 0x04, 0xc2, 0x9d, 0xde] (by decide) }),
    vd "tx-merkle-root-preimage-g0" "tx_merkle_root_preimage"
      "5854c79a558c3516893988f6c6a68c445184a09bdf8645b7860bb416196a4400"
      (txMerkleRootPreimage 1 (h32Of [0x40, 0xfb, 0xe2, 0x44, 0xac, 0x79, 0x2e, 0x43, 0x15, 0x78, 0x1b, 0xe1, 0x1e, 0xf0, 0x28, 0x38, 0x47, 0xf8, 0xe3, 0x25, 0x6e, 0x8a, 0xab, 0x07, 0x14, 0xee, 0x21, 0xd3, 0xbb, 0xd0, 0xfb, 0x1d] (by decide))),
    vd "tx-merkle-root-preimage-g2" "tx_merkle_root_preimage"
      "0eafd6a945c3ca107586df861ffd3423d6963e27a39af26cd70f00c3409e7449"
      (txMerkleRootPreimage 1 (h32Of [0xd6, 0x05, 0x40, 0xeb, 0xfe, 0x89, 0xff, 0x20, 0x9e, 0x8e, 0xef, 0x33, 0xd7, 0xcd, 0x10, 0x10, 0xc6, 0x4e, 0x29, 0xd1, 0x5e, 0x88, 0x66, 0xa3, 0x22, 0x58, 0x47, 0x3a, 0x27, 0x48, 0xa6, 0xb3] (by decide))),
    vd "witness-commitment-root-preimage-g0"
      "witness_commitment_root_preimage"
      "0a74c2057bb362d0d88055eb596d9d6fd5741b8c962a5ecf87ce1f0eea3e609c"
      (witnessCommitmentRootPreimage 1 (h32Of [0x68, 0x32, 0x45, 0x83, 0x06, 0x82, 0x2d, 0x78, 0xe5, 0x54, 0x9c, 0x96, 0x8e, 0xa6, 0xca, 0x1a, 0xe3, 0xaf, 0xa1, 0x54, 0xa4, 0x4b, 0xc5, 0x06, 0xec, 0x02, 0xca, 0x61, 0x0e, 0xd5, 0x3c, 0x5a] (by decide))),
    vd "witness-commitment-root-preimage-g2"
      "witness_commitment_root_preimage"
      "1ecbd7b226f61316060f9cf2748f441ee76fc325970fba3c763743e366b9bf64"
      (witnessCommitmentRootPreimage 1 (h32Of [0x79, 0x68, 0x39, 0x88, 0xec, 0x21, 0xc5, 0xbe, 0x00, 0xf5, 0x97, 0x01, 0xfc, 0xf7, 0x91, 0x6c, 0x42, 0x2e, 0x6b, 0xbb, 0xc7, 0x39, 0x86, 0xb9, 0x15, 0xcd, 0x9b, 0x06, 0xd1, 0xe3, 0x92, 0x6a] (by decide))),
    vd "locking-digest-preimage-sha2" "locking_digest_preimage"
      "f5c8f013948156765332ad9107ca08b8783e3c10df36888ad446b726226bee51"
      (singleSigLockingPreimage .sha2 (h32 0x42)),
    vd "prevouts-digest-preimage-s1" "prevouts_digest_preimage"
      "bf696494ea2da8b66705380c73e684aecb2ba744a2868e7addc614f16367d53c"
      (prevoutsDigestPreimage s1Inputs),
    vd "amounts-digest-preimage-s1" "amounts_digest_preimage"
      "1732e98c027c1ab3bbc4065a319cd7c309c33916aa9f48eefae1d1503c9f2b9c"
      (amountsDigestPreimage [⟨5000, by decide⟩, ⟨7000, by decide⟩]),
    vd "locking-digests-preimage-s1" "locking_digests_preimage"
      "8faa6342bb8b5962bcac62bf1b8d89df95a7fa14be5037551355ed4e6c6ebc6a"
      (lockingDigestsPreimage [h32 0xAA, h32 0xBB]),
    vd "input-ages-digest-preimage-s1" "input_ages_digest_preimage"
      "0701f2173be5948b201798c3f2c0cb3ed7ea2f0a5027b92607f561d6c191eec8"
      (inputAgesDigestPreimage s1Inputs),
    vd "outputs-digest-preimage-s1" "outputs_digest_preimage"
      "aad76dd42281c5f9352a12b0e4d0bc0d1db93caea70dd527d468078a00b62ce8"
      (outputsDigestPreimage s1Outputs),
    vd "sighash-s1" "sighash_preimage"
      "381e9c52663f7459979e2ebf52f0690cdc267375a5b364bd2e8a61e67015e02f"
      (sighashPreimageCodec.encode s1Sighash),
    vv "sighash-sample" "sighash_preimage"
      (sighashPreimageCodec.encode sampleSighash) ]

def headerBytes : Bytes := blockHeaderCodec.encode g0Header
def sampleHeaderBytes : Bytes := blockHeaderCodec.encode sampleHeader
def spendableBytes : Bytes := txOutCodec.encode sampleSpendable
def txInBytes : Bytes := txInCodec.encode sampleTxIn
def s1SpendBytes : Bytes := baseTxCodec.encode s1Spend
def coinbaseH100Bytes : Bytes := baseTxCodec.encode coinbaseH100
def wit1Bytes : Bytes := txWitnessCodec.encode wit1
def wit2Bytes : Bytes := txWitnessCodec.encode wit2
def s1TxBytes : Bytes := transactionCodec.encode s1Tx
def blockBytes : Bytes := blockCodec.encode sampleBlock
def sighashBytes : Bytes := sighashPreimageCodec.encode s1Sighash
def txidPreimageBytes : Bytes := txidPreimage s1Spend
def wtxidPreimageBytes : Bytes :=
  wtxidPreimage (h32Of [0x04, 0xc2, 0x01, 0xf8, 0x51, 0x50, 0xb3, 0xb9, 0xc1, 0x57, 0xfb, 0x4c, 0xc4, 0x77, 0x38, 0xbe, 0xe9, 0xc8, 0x70, 0x3c, 0xbe, 0x14, 0x46, 0xbb, 0x46, 0x40, 0x34, 0x4a, 0xb0, 0xc8, 0x4d, 0x9c] (by decide)) (h32Of [0xfc, 0x7d, 0xb0, 0x02, 0xe5, 0x3e, 0x39, 0x50, 0x72, 0x7d, 0x62, 0xe2, 0x61, 0xd9, 0xb6, 0xad, 0x0e, 0xb6, 0xc3, 0x90, 0x71, 0xb8, 0x2f, 0x43, 0xc9, 0x4b, 0x69, 0x9f, 0x29, 0xb9, 0x1b, 0x81] (by decide))

/-- Replace the 4 `n_bits` bytes of the G-0 header encoding. -/
def headerWithNBits (x : Nat) : Bytes :=
  headerBytes.take 136 ++ natLEBytes 4 x ++ headerBytes.drop 140

/-- A spends witness whose single entry carries an unknown scheme
byte: count 1 ‖ template_tag `0x00` ‖ scheme `0x03` ‖ pk ‖
signature. -/
def witnessUnknownSchemeBytes : Bytes :=
  [0x01, 0x00, 0x03] ++ List.replicate 32 0xBB ++ List.replicate 7856 0xCC

set_option maxHeartbeats 1600000 in
def invalidVecs : List InvalidVec :=
  [ { name := "u8-empty", kind := "u8", error := "truncated", bytes := [] },
    { name := "u32le-truncated", kind := "u32le", error := "truncated",
      bytes := [0x01, 0x02, 0x03] },
    { name := "u32le-trailing", kind := "u32le", error := "trailing_bytes",
      bytes := [0x01, 0x02, 0x03, 0x04, 0x05] },
    { name := "u64le-truncated", kind := "u64le", error := "truncated",
      bytes := [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07] },
    { name := "compact-size-fd-nonminimal-1", kind := "compact_size",
      error := "non_minimal_compact_size", bytes := [0xFD, 0x01, 0x00] },
    { name := "compact-size-fd-nonminimal-252", kind := "compact_size",
      error := "non_minimal_compact_size", bytes := [0xFD, 0xFC, 0x00] },
    { name := "compact-size-fe-nonminimal", kind := "compact_size",
      error := "non_minimal_compact_size",
      bytes := [0xFE, 0xFF, 0xFF, 0x00, 0x00] },
    { name := "compact-size-ff-nonminimal", kind := "compact_size",
      error := "non_minimal_compact_size",
      bytes := [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00] },
    { name := "compact-size-fd-truncated", kind := "compact_size",
      error := "truncated", bytes := [0xFD, 0x01] },
    { name := "compact-size-ff-truncated", kind := "compact_size",
      error := "truncated", bytes := [0xFF, 0x01, 0x02] },
    { name := "compact-size-empty", kind := "compact_size",
      error := "truncated", bytes := [] },
    { name := "mersenne31-p", kind := "mersenne31",
      error := "mersenne31_out_of_range", bytes := [0xFF, 0xFF, 0xFF, 0x7F] },
    { name := "mersenne31-max-u32", kind := "mersenne31",
      error := "mersenne31_out_of_range", bytes := [0xFF, 0xFF, 0xFF, 0xFF] },
    { name := "mersenne31-truncated", kind := "mersenne31",
      error := "truncated", bytes := [0x01, 0x02] },
    { name := "n-bits-above-cap-1", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0x01, 0x00, 0x10, 0x20] },
    { name := "n-bits-above-cap-2", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0xFF, 0xFF, 0x7F, 0x20] },
    { name := "n-bits-roundtrip-failure", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0x45, 0x23, 0x01, 0x01] },
    { name := "n-bits-zero-mantissa", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0x00, 0x00, 0x00, 0x20] },
    { name := "n-bits-sign-bit", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0x00, 0x00, 0x80, 0x20] },
    { name := "n-bits-exp-zero", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0x00, 0x00, 0x10, 0x00] },
    { name := "n-bits-exp-33", kind := "n_bits",
      error := "non_canonical_n_bits", bytes := [0x00, 0x00, 0x01, 0x21] },
    { name := "scheme-0x00", kind := "scheme_id",
      error := "unknown_scheme_id", bytes := [0x00] },
    { name := "scheme-0x03", kind := "scheme_id",
      error := "unknown_scheme_id", bytes := [0x03] },
    { name := "scheme-0xff", kind := "scheme_id",
      error := "unknown_scheme_id", bytes := [0xFF] },
    { name := "header-truncated-143", kind := "header",
      error := "truncated", bytes := headerBytes.take 143 },
    { name := "header-truncated-100", kind := "header",
      error := "truncated", bytes := headerBytes.take 100 },
    { name := "header-trailing", kind := "header",
      error := "trailing_bytes", bytes := headerBytes ++ [0x00] },
    { name := "header-non-canonical-n-bits", kind := "header",
      error := "non_canonical_n_bits", bytes := headerWithNBits 0x20100001 },
    { name := "header-version-2", kind := "header",
      error := "invalid_header_version",
      bytes := headerBytes.take 140 ++ [0x02, 0x00, 0x00, 0x00] },
    { name := "header-timestamp-too-large", kind := "header",
      error := "timestamp_out_of_range",
      bytes := headerBytes.take 128 ++ natLEBytes 8 1099511627777 ++
        headerBytes.drop 136 },
    { name := "tx-out-truncated", kind := "tx_out", error := "truncated",
      bytes := spendableBytes.take 40 },
    { name := "tx-out-trailing", kind := "tx_out",
      error := "trailing_bytes", bytes := spendableBytes ++ [0x00] },
    { name := "tx-out-invalid-tag", kind := "tx_out", error := "invalid_tag",
      bytes := [0x02] },
    { name := "tx-out-spendable-amount-zero", kind := "tx_out",
      error := "amount_out_of_range",
      bytes := [0x00] ++ List.replicate 8 0 ++ List.replicate 32 0 },
    { name := "tx-out-spendable-amount-above-max", kind := "tx_out",
      error := "amount_out_of_range",
      bytes := [0x00] ++ natLEBytes 8 2100000000000001 ++
        List.replicate 32 0 },
    { name := "tx-out-burn-amount-above-max", kind := "tx_out",
      error := "amount_out_of_range",
      bytes := [0x01] ++ natLEBytes 8 2100000000000001 ++ [0x00] },
    { name := "tx-out-burn-payload-over-bound", kind := "tx_out",
      error := "vec_too_long",
      bytes := [0x01] ++ natLEBytes 8 5 ++ [0x51] ++
        List.replicate 81 0x61 },
    { name := "tx-in-truncated", kind := "tx_in", error := "truncated",
      bytes := txInBytes.take 39 },
    { name := "base-tx-truncated", kind := "base_tx", error := "truncated",
      bytes := s1SpendBytes.take (s1SpendBytes.length - 1) },
    { name := "base-tx-trailing", kind := "base_tx",
      error := "trailing_bytes", bytes := s1SpendBytes ++ [0x00] },
    { name := "base-tx-invalid-tag", kind := "base_tx", error := "invalid_tag",
      bytes := [0x02] },
    { name := "base-tx-coinbase-height0-outputs", kind := "base_tx",
      error := "coinbase_height0_outputs", bytes := [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] },
    { name := "base-tx-coinbase-burn-output", kind := "base_tx",
      error := "coinbase_burn_output", bytes := [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x78] },
    { name := "base-tx-coinbase-truncated-height", kind := "base_tx",
      error := "truncated",
      bytes := coinbaseH100Bytes.take 5 },
    { name := "base-tx-coinbase-tag-over-bound", kind := "base_tx",
      error := "vec_too_long",
      bytes := [0x00] ++ natLEBytes 8 1 ++ [0x65] ++
        List.replicate 101 0x61 ++ [0x00] },
    { name := "base-tx-coinbase-tag-nonminimal-count", kind := "base_tx",
      error := "non_minimal_compact_size",
      bytes := [0x00] ++ natLEBytes 8 1 ++ [0xFD, 0x01, 0x00] },
    { name := "base-tx-spend-version-2", kind := "base_tx",
      error := "invalid_tx_version",
      bytes := [0x01, 0x02, 0x00, 0x00, 0x00] ++
        s1SpendBytes.drop 5 },
    { name := "base-tx-spend-empty-inputs", kind := "base_tx",
      error := "empty_vector",
      bytes := [0x01, 0x01, 0x00, 0x00, 0x00] ++ natLEBytes 8 0 ++
        [0x00, 0x01] ++ spendableBytes },
    { name := "base-tx-spend-empty-outputs", kind := "base_tx",
      error := "empty_vector",
      bytes := [0x01, 0x01, 0x00, 0x00, 0x00] ++ natLEBytes 8 0 ++
        [0x01] ++ txInBytes ++ [0x00] },
    { name := "base-tx-spend-inputs-over-bound", kind := "base_tx",
      error := "vec_too_long",
      bytes := [0x01, 0x01, 0x00, 0x00, 0x00] ++ natLEBytes 8 0 ++
        [0xFD, 0x01, 0x04] },
    { name := "input-witness-invalid-template-tag", kind := "input_witness",
      error := "invalid_tag", bytes := [0x01] },
    { name := "input-witness-unknown-scheme", kind := "input_witness",
      error := "unknown_scheme_id",
      bytes := [0x00, 0x03] ++ List.replicate 32 0xBB ++
        List.replicate 7856 0xCC },
    { name := "input-witness-truncated-signature", kind := "input_witness",
      error := "truncated",
      bytes := (inputWitnessCodec.encode (sampleWitness .sha2 0xBB 0xCC)).take 4000 },
    { name := "tx-witness-invalid-template-tag", kind := "tx_witness",
      error := "invalid_tag", bytes := [0x01, 0x01] },
    { name := "tx-witness-unknown-scheme", kind := "tx_witness",
      error := "unknown_scheme_id", bytes := witnessUnknownSchemeBytes },
    { name := "tx-witness-over-bound", kind := "tx_witness",
      error := "vec_too_long", bytes := [0xFD, 0x01, 0x04] },
    { name := "tx-witness-trailing", kind := "tx_witness",
      error := "trailing_bytes", bytes := [0x00, 0x00] },
    { name := "tx-truncated", kind := "transaction", error := "truncated",
      bytes := s1TxBytes.take (s1TxBytes.length - 1) },
    { name := "tx-trailing", kind := "transaction",
      error := "trailing_bytes", bytes := s1TxBytes ++ [0x00] },
    { name := "tx-witness-mismatch-empty-on-spend", kind := "transaction",
      error := "witness_length_mismatch",
      bytes := s1SpendBytes ++ [0x00] },
    { name := "tx-witness-mismatch-count", kind := "transaction",
      error := "witness_length_mismatch", bytes := s1SpendBytes ++ wit1Bytes },
    { name := "tx-witness-mismatch-coinbase-with-witness",
      kind := "transaction", error := "witness_length_mismatch",
      bytes := coinbaseH100Bytes ++ wit1Bytes },
    { name := "block-truncated", kind := "block", error := "truncated",
      bytes := blockBytes.take (blockBytes.length - 1) },
    { name := "block-trailing", kind := "block", error := "trailing_bytes",
      bytes := blockBytes ++ [0x00] },
    { name := "block-empty-txs", kind := "block", error := "empty_vector",
      bytes := sampleHeaderBytes ++ [0x00] },
    { name := "block-txs-over-bound", kind := "block",
      error := "vec_too_long",
      bytes := sampleHeaderBytes ++ [0xFD, 0x01, 0x10] },
    { name := "block-nonminimal-count", kind := "block",
      error := "non_minimal_compact_size",
      bytes := sampleHeaderBytes ++ [0xFD, 0x01, 0x00] },
    { name := "txid-preimage-bad-domain", kind := "txid_preimage",
      error := "invalid_domain_byte", bytes := 0x11 :: s1SpendBytes },
    { name := "txid-preimage-truncated-base", kind := "txid_preimage",
      error := "truncated",
      bytes := txidPreimageBytes.take (txidPreimageBytes.length - 1) },
    { name := "witness-hash-preimage-bad-domain",
      kind := "witness_hash_preimage", error := "invalid_domain_byte",
      bytes := 0x10 :: wit1Bytes },
    { name := "wtxid-preimage-bad-domain", kind := "wtxid_preimage",
      error := "invalid_domain_byte",
      bytes := 0x13 :: List.replicate 64 0 },
    { name := "wtxid-preimage-truncated", kind := "wtxid_preimage",
      error := "truncated", bytes := wtxidPreimageBytes.take 64 },
    { name := "block-id-preimage-bad-domain", kind := "block_id_preimage",
      error := "invalid_domain_byte", bytes := 0x07 :: headerBytes },
    { name := "block-id-preimage-truncated", kind := "block_id_preimage",
      error := "truncated", bytes := (0x06 :: headerBytes).take 144 },
    { name := "tx-merkle-root-preimage-bad-domain",
      kind := "tx_merkle_root_preimage", error := "invalid_domain_byte",
      bytes := 0x04 :: natLEBytes 8 1 ++ List.replicate 32 0 },
    { name := "locking-digest-preimage-bad-domain",
      kind := "locking_digest_preimage", error := "invalid_domain_byte",
      bytes := [0x31, 0x00, 0x01] ++ List.replicate 32 0 },
    { name := "prevouts-digest-preimage-bad-domain",
      kind := "prevouts_digest_preimage", error := "invalid_domain_byte",
      bytes := 0x26 :: (prevoutsDigestPreimage s1Inputs).drop 1 },
    { name := "sighash-bad-domain", kind := "sighash_preimage",
      error := "invalid_domain_byte",
      bytes := 0x21 :: sighashBytes.drop 1 },
    { name := "sighash-truncated", kind := "sighash_preimage",
      error := "truncated", bytes := sighashBytes.take 226 },
    { name := "sighash-trailing", kind := "sighash_preimage",
      error := "trailing_bytes", bytes := sighashBytes ++ [0x00] },
    { name := "sighash-unknown-scheme", kind := "sighash_preimage",
      error := "unknown_scheme_id",
      bytes := sighashBytes.take 225 ++ [0x03, 0x00] },
    { name := "sighash-bad-spend-branch-tag", kind := "sighash_preimage",
      error := "invalid_spend_branch_tag",
      bytes := sighashBytes.take 226 ++ [0x01] },
    { name := "sighash-bad-tx-version", kind := "sighash_preimage",
      error := "invalid_tx_version",
      bytes := sighashBytes.take 33 ++ [0x02, 0x00, 0x00, 0x00] ++
        sighashBytes.drop 37 } ]

def vectorsJson : String :=
  "{\"codec\":\"RFC-006 bijective wire codecs (#87), Wave 2 Tier-1 " ++
  "spec v5.2 (merged #115): Lean wire-codec export; valid " ++
  "vectors re-encode byte-for-byte (digest = SHA3-256 of hex where " ++
  "present), invalid vectors must be rejected with the named " ++
  "error class\"," ++
  "\"valid\":[" ++ joinWith "," (validVecs.map validJson) ++ "]," ++
  "\"invalid\":[" ++ joinWith "," (invalidVecs.map invalidJson) ++ "]}"

def main : IO Unit := do
  IO.println vectorsJson

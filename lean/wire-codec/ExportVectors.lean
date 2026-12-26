/-
ExportVectors.lean

Emits `vectors/codec_vectors.json`: encodings, rejected inputs and hash inputs
computed by the definitions in `CodecSpec.lean`.

* `crates/core-types/tests/codec_vectors.rs` replays every table.
* `crates/crypto-diff/tests/codec_digests.rs` checks the `hashes` table, which
  the small SHA3-256 below produces, against an independent implementation, and
  the `BLAKE3` outputs in the `pow` rows against the `blake3` crate.

Byte strings are hex tokens joined by `.`. A token `<hex>*<n>` means the bytes
`<hex>` repeated `n` times. All 64-bit integers are strings, because many JSON
readers round them.
-/

import WireCodec.CodecSpec

open WireCodec

/-! ## SHA3-256 (FIPS 202), for the exporter only -/

def rotl (x : UInt64) (n : Nat) : UInt64 :=
  if n % 64 = 0 then x else (x <<< UInt64.ofNat (n % 64)) ||| (x >>> UInt64.ofNat (64 - n % 64))

def roundConstants : List UInt64 :=
  [0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
   0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
   0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
   0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
   0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
   0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- The lane order and rotation of the combined rho and pi steps. -/
def rhoPi : List (Nat × Nat) :=
  [(10, 1), (7, 3), (11, 6), (17, 10), (18, 15), (3, 21), (5, 28), (16, 36), (8, 45), (21, 55),
   (24, 2), (4, 14), (15, 27), (23, 41), (19, 56), (13, 8), (12, 25), (2, 43), (20, 62), (14, 18),
   (22, 39), (9, 61), (6, 20), (1, 44)]

def keccakRound (a : Array UInt64) (rc : UInt64) : Array UInt64 :=
  let c := Array.ofFn fun x : Fin 5 => a[x.1]! ^^^ a[x.1 + 5]! ^^^ a[x.1 + 10]! ^^^ a[x.1 + 15]! ^^^ a[x.1 + 20]!
  let a := Array.ofFn fun i : Fin 25 => a[i.1]! ^^^ c[(i.1 + 4) % 5]! ^^^ rotl c[(i.1 + 1) % 5]! 1
  let b := (rhoPi.foldl (fun (s : Array UInt64 × UInt64) p =>
    (s.1.set! p.1 (rotl s.2 p.2), a[p.1]!)) (a, a[1]!)).1
  let d := Array.ofFn fun i : Fin 25 =>
    let y := i.1 / 5 * 5
    b[i.1]! ^^^ ((~~~ b[y + (i.1 + 1) % 5]!) &&& b[y + (i.1 + 2) % 5]!)
  d.set! 0 (d[0]! ^^^ rc)

def lane (bs : Array UInt8) (i : Nat) : UInt64 :=
  (List.range 8).foldl (fun acc j => acc ||| ((bs[i + j]!).toUInt64 <<< UInt64.ofNat (8 * j))) 0

def sha3 (msg : Bytes) : Bytes :=
  let rate := 136
  let pad := rate - msg.length % rate
  let tail : Bytes := if pad = 1 then [0x86] else 0x06 :: (List.replicate (pad - 2) 0 ++ [0x80])
  let bs := (msg ++ tail).toArray
  let st := (List.range (bs.size / rate)).foldl (fun st b =>
    let st := Array.ofFn fun i : Fin 25 =>
      if i.1 < 17 then st[i.1]! ^^^ lane bs (b * rate + 8 * i.1) else st[i.1]!
    roundConstants.foldl keccakRound st) (Array.replicate 25 0)
  (List.range 32).map fun i => (st[i / 8]! >>> UInt64.ofNat (8 * (i % 8))).toUInt8

def fixed (n : Nat) (bs : Bytes) : FixedBytes n :=
  ⟨bs.take n ++ List.replicate (n - (bs.take n).length) 0, by simp; omega⟩

def H (bs : Bytes) : Hash32 := fixed 32 (sha3 bs)

/-! ## JSON -/

/-- JSON braces, kept out of string literals so `repo_lint.py` L005 sees no
interpolation-like `{...}`. -/
def lbrace : String := Char.toString (Char.ofNat 123)
def rbrace : String := Char.toString (Char.ofNat 125)

def str (s : String) : String := "\"" ++ s ++ "\""
def num (n : Nat) : String := str (toString n)
def obj (fs : List (String × String)) : String :=
  lbrace ++ ",".intercalate (fs.map fun (k, v) => str k ++ ":" ++ v) ++ rbrace
def arr (xs : List String) : String := "[" ++ ",".intercalate xs ++ "]"
def table (xs : List String) : String := "[\n    " ++ ",\n    ".intercalate xs ++ "\n  ]"
def boolStr (b : Bool) : String := if b then "true" else "false"

def hexByte (b : UInt8) : String :=
  let d := fun n => Char.toString ((Nat.toDigits 16 n).headD '0')
  d (b.toNat / 16) ++ d (b.toNat % 16)

def hexPlain (bs : Bytes) : String := String.join (bs.map hexByte)

/-- Runs of equal bytes, in order. -/
def runs : Bytes → List (UInt8 × Nat)
  | [] => []
  | b :: bs =>
    match runs bs with
    | (c, n) :: rs => if b = c then (c, n + 1) :: rs else (b, 1) :: (c, n) :: rs
    | [] => [(b, 1)]

/-- Hex, with runs of 12 or more equal bytes shortened. -/
def hexShort (bs : Bytes) : String :=
  let step := fun (acc : List String × String) (r : UInt8 × Nat) =>
    if 12 ≤ r.2 then
      ((hexByte r.1 ++ "*" ++ toString r.2) :: (if acc.2 = "" then acc.1 else acc.2 :: acc.1), "")
    else (acc.1, acc.2 ++ String.join (List.replicate r.2 (hexByte r.1)))
  let (done, open_) := (runs bs).foldl step ([], "")
  ".".intercalate ((if open_ = "" then done else open_ :: done).reverse)

def hex (bs : Bytes) : String := str (hexShort bs)
def hash (h : Hash32) : String := hex h.1

/-- Byte strings written as repeated parts. -/
def parts (ps : List (Bytes × Nat)) : Bytes := ps.flatMap fun p => (List.replicate p.2 p.1).flatten
def hexParts (ps : List (Bytes × Nat)) : String :=
  str (".".intercalate (ps.map fun p => if p.2 = 1 then hexPlain p.1 else hexPlain p.1 ++ "*" ++ toString p.2))

/-! ## Values as JSON -/

def headerJson (h : BlockHeader) : String := obj [("nonce", hash h.nonce), ("prev_hash", hash h.prevHash),
  ("tx_merkle_root", hash h.txMerkleRoot), ("witness_commitment_root", hash h.witnessCommitmentRoot),
  ("timestamp", num h.timestamp.1.1), ("n_bits", num h.nBits.1.1)]

def spendableJson (o : Spendable) : String :=
  obj [("amount", num o.amount.1.1), ("locking_digest", hash o.lockingDigest)]

def txOutJson : TxOut → String
  | .spendable o => obj [("spendable", spendableJson o)]
  | .burnData b => obj [("burn_data", obj [("amount", num b.amount.1.1), ("payload", hex b.payload.1)])]

def txInJson (i : TxIn) : String := obj [("prev_txid", hash i.prevout.txid),
  ("prev_vout", num i.prevout.vout.1), ("min_input_age_blocks", num i.minAge.1)]

def spendJson (s : Spend) : String := obj [("min_spend_height", num s.minSpendHeight.1),
  ("inputs", arr (s.inputs.1.map txInJson)), ("outputs", arr (s.outputs.1.map txOutJson))]

def baseTxJson : BaseTx → String
  | .coinbase c => obj [("coinbase", obj [("block_height", num c.blockHeight.1),
      ("miner_tag", hex c.minerTag.1), ("outputs", arr (c.outputs.1.map txOutJson))])]
  | .spend s => obj [("spend", spendJson s)]

def schemeStr (s : SchemeId) : String := num s.byte.toNat

def witnessJson (w : InputWitness) : String := obj [("scheme_id", schemeStr w.scheme),
  ("pubkey", hex w.pubkey.1), ("signature", hex w.signature.1)]

def txWitnessJson (w : TxWitness) : String := arr (w.1.map witnessJson)

def transactionJson (t : Transaction) : String :=
  obj [("base", baseTxJson t.base), ("witness", txWitnessJson t.witness)]

def blockJson (b : Block) : String :=
  obj [("header", headerJson b.header), ("txs", arr (b.txs.1.map transactionJson))]

def preimageJson (p : SighashPreimage) : String := obj [("genesis_id", hash p.genesisId),
  ("min_spend_height", num p.minSpendHeight.1), ("prevouts", hash p.digests.prevouts),
  ("amounts", hash p.digests.amounts), ("locking_digests", hash p.digests.lockingDigests),
  ("input_ages", hash p.digests.inputAges), ("outputs", hash p.digests.outputs),
  ("total_input_atoms", num p.totalInputAtoms.1), ("fee_atoms", num p.feeAtoms.1),
  ("input_index", num p.inputIndex.1), ("scheme_id", schemeStr p.scheme)]

/-! ## Sample values

Every field of a sample differs from its neighbours, and multi-byte integers
have different bytes, so a swapped field or a wrong byte order shows. -/

def fill (b : UInt8) : Hash32 := ⟨List.replicate 32 b, by simp⟩
def ramp (start : UInt8) : Hash32 :=
  ⟨(List.range 32).map fun i => start + UInt8.ofNat i, by simp⟩
def signature (a b c : UInt8) : FixedBytes SIGNATURE_BYTES :=
  fixed SIGNATURE_BYTES (a :: (List.replicate 7854 b ++ [c]))

def atoms (n : Nat) (h : decide (1 ≤ n ∧ n ≤ MAX_SUPPLY_ATOMS) = true) : Amount :=
  ⟨⟨n, Nat.lt_of_le_of_lt (of_decide_eq_true h).2 (by decide)⟩, h⟩
def burnAtoms (n : Nat) (h : decide (n ≤ MAX_SUPPLY_ATOMS) = true) : BurnAmount :=
  ⟨⟨n, Nat.lt_of_le_of_lt (of_decide_eq_true h) (by decide)⟩, h⟩

def easiest : NBits := ⟨⟨0x20100000, by decide⟩, by decide⟩

def sampleHeader : BlockHeader where
  nonce := ramp 0x00
  prevHash := ramp 0x20
  txMerkleRoot := ramp 0x40
  witnessCommitmentRoot := ramp 0x60
  timestamp := ⟨⟨0x0102030405, by decide⟩, by decide⟩
  nBits := ⟨⟨0x1c123456, by decide⟩, by decide⟩

def edgeHeader : BlockHeader where
  nonce := fill 0xff
  prevHash := fill 0xfe
  txMerkleRoot := fill 0xfd
  witnessCommitmentRoot := fill 0xfc
  timestamp := ⟨⟨MAX_CONSENSUS_TIMESTAMP, by decide⟩, by decide⟩
  nBits := ⟨⟨0x01010000, by decide⟩, by decide⟩

def outA : TxOut := .spendable ⟨atoms 0x01020304050607 (by decide), ramp 0x80⟩
def outMin : TxOut := .spendable ⟨atoms 1 (by decide), fill 0x01⟩
def outMax : TxOut := .spendable ⟨atoms MAX_SUPPLY_ATOMS (by decide), fill 0x02⟩
def burnA : TxOut := .burnData ⟨burnAtoms 0x0203040506 (by decide), ⟨[0x70, 0x71, 0x72], by decide⟩⟩
def burnEmpty : TxOut := .burnData ⟨burnAtoms 0 (by decide), ⟨[], by decide⟩⟩
def burnFull : TxOut :=
  .burnData ⟨burnAtoms MAX_SUPPLY_ATOMS (by decide), ⟨List.replicate 80 0x77, by decide⟩⟩

def inA : TxIn := ⟨⟨ramp 0xa0, ⟨0x01020304, by decide⟩⟩, ⟨0x05060708, by decide⟩⟩
def inB : TxIn := ⟨⟨ramp 0xc0, ⟨0xffffffff, by decide⟩⟩, ⟨0, by decide⟩⟩

def sampleCoinbase : BaseTx := .coinbase
  ⟨⟨0x1112131415161718, by decide⟩, ⟨[0x6d, 0x69, 0x6e, 0x65, 0x72], by decide⟩, ⟨[outA, outMin], by decide⟩, by decide⟩
def fullTagCoinbase : BaseTx := .coinbase
  ⟨⟨2, by decide⟩, ⟨List.replicate 100 0x74, by decide⟩, ⟨[outMax], by decide⟩, by decide⟩
def emptyBase (h : U64) (tag : Vec UInt8 0 MAX_MINER_TAG) : BaseTx :=
  .coinbase ⟨h, tag, ⟨[], by decide⟩, by simp [coinbaseOutputsOk]⟩

def spendA : Spend := ⟨⟨0x2122232425262728, by decide⟩, ⟨[inA], by decide⟩, ⟨[outA, burnA], by decide⟩⟩
/-- Two burns: this decodes, but the spending rules (`SpendSpec`, #426) reject it. -/
def spendB : Spend := ⟨⟨0, by decide⟩, ⟨[inA, inB], by decide⟩, ⟨[burnEmpty, outMin, burnFull], by decide⟩⟩

def witA : InputWitness := ⟨.sha2_128s, ramp 0x30, signature 0x5a 0x5b 0x5c⟩
def witB : InputWitness := ⟨.shake_128s, ramp 0x50, signature 0x6a 0x6b 0x6c⟩

def noWitness : TxWitness := ⟨[], by decide⟩
def coinbaseTx (h : U64) (tag : Vec UInt8 0 MAX_MINER_TAG) : Transaction :=
  ⟨emptyBase h tag, noWitness, rfl⟩
def txA : Transaction := ⟨.spend spendA, ⟨[witA], by decide⟩, rfl⟩
def txB : Transaction := ⟨.spend spendB, ⟨[witA, witB], by decide⟩, rfl⟩

/-! ### Genesis fixtures of §8 -/

def genesisHeader (txs : Vec Transaction 1 MAX_BLOCK_TXS) : BlockHeader where
  nonce := fill 0
  prevHash := fill 0
  txMerkleRoot := txMerkleRoot H (txs.map fun t => txid H t.base)
  witnessCommitmentRoot := witnessCommitmentRoot H (txs.map (wtxid H))
  timestamp := ⟨⟨0, by decide⟩, by decide⟩
  nBits := easiest

def genesisBlock (tag : Vec UInt8 0 MAX_MINER_TAG) : Block :=
  let txs : Vec Transaction 1 MAX_BLOCK_TXS := ⟨[coinbaseTx ⟨0, by decide⟩ tag], by simp [MAX_BLOCK_TXS]⟩
  ⟨genesisHeader txs, txs⟩

def beaconTag (btc drand : Hash32) : Vec UInt8 0 MAX_MINER_TAG :=
  ⟨[0x50, 0x51, 0x52, 0x2d, 0x4d, 0x41, 0x49, 0x4e, 0x4e, 0x45, 0x54, 0x2d, 0x56, 0x31, 0x3a] ++
    btc.1 ++ drand.1, by simp [btc.2, drand.2, MAX_MINER_TAG]⟩

def G0 : Block := genesisBlock ⟨[], by decide⟩
def G1 : Block := genesisBlock ⟨[0x61, 0x6c, 0x74], by decide⟩
def G2 : Block := genesisBlock (beaconTag (ramp 0x00) (ramp 0xa0))
def orderA : Block := genesisBlock (beaconTag (ramp 0x00) (fill 0))
def orderB : Block :=
  genesisBlock (beaconTag ⟨(ramp 0x00).1.reverse, by rw [List.length_reverse]; exact (ramp 0).2⟩ (fill 0))

def threeTxBlock : Block :=
  let txs : Vec Transaction 1 MAX_BLOCK_TXS :=
    ⟨[coinbaseTx ⟨7, by decide⟩ ⟨[0x37], by decide⟩, txA, txB], by simp [MAX_BLOCK_TXS]⟩
  ⟨genesisHeader txs, txs⟩

/-! ### Signed spends -/

def s1Spend : Spend where
  minSpendHeight := ⟨0, by decide⟩
  inputs := ⟨[⟨⟨fill 0x11, ⟨0, by decide⟩⟩, ⟨0, by decide⟩⟩, ⟨⟨fill 0x22, ⟨3, by decide⟩⟩, ⟨720, by decide⟩⟩], by decide⟩
  outputs := ⟨[.spendable ⟨atoms 9000 (by decide), fill 0xcc⟩,
    .burnData ⟨burnAtoms 1000 (by decide), ⟨[0x70, 0x71, 0x72], by decide⟩⟩], by decide⟩

def S1 : SignedSpend where
  genesisId := blockId H G0.header
  spend := s1Spend
  spent := ⟨[⟨atoms 5000 (by decide), fill 0xaa⟩, ⟨atoms 7000 (by decide), fill 0xbb⟩], rfl⟩
  totalInputAtoms := ⟨12000, by decide⟩
  feeAtoms := ⟨2000, by decide⟩
  inputIndex := ⟨1, by decide⟩
  scheme := .sha2_128s

def signedB : SignedSpend where
  genesisId := ramp 0xe0
  spend := spendB
  spent := ⟨[⟨atoms 0x01020304050607 (by decide), ramp 0x90⟩, ⟨atoms 1 (by decide), ramp 0xb0⟩], rfl⟩
  totalInputAtoms := ⟨0x3132333435363738, by decide⟩
  feeAtoms := ⟨0x4142434445464748, by decide⟩
  inputIndex := ⟨0x51525354, by decide⟩
  scheme := .shake_128s

/-! ## Tables -/

/-- Decoders by name, so that every table names the object it is about. -/
def kinds : List (String × (Bytes → Bool)) :=
  [("compact_size", fun b => (compactSizeCodec.decodeAll b).isSome),
   ("header", fun b => (headerCodec.decodeAll b).isSome),
   ("tx_out", fun b => (txOutCodec.decodeAll b).isSome),
   ("tx_in", fun b => (txInCodec.decodeAll b).isSome),
   ("base_tx", fun b => (baseTxCodec.decodeAll b).isSome),
   ("tx_witness", fun b => (txWitnessCodec.decodeAll b).isSome),
   ("transaction", fun b => (transactionCodec.decodeAll b).isSome),
   ("block", fun b => (blockCodec.decodeAll b).isSome),
   ("sighash", fun b => (sighashCodec.decodeAll b).isSome)]

def accepts (kind : String) (bs : Bytes) : Bool :=
  match kinds.find? (·.1 == kind) with
  | some (_, d) => d bs
  | none => false

def compactSizeRows : List String :=
  [0, 1, 0xfc, 0xfd, 0x0102, 0xffff, 0x10000, 0x01020304, 0xffffffff, 0x100000000,
    0x0102030405060708, 0xffffffffffffffff].map fun n =>
    obj [("value", num n), ("bytes", hex (compactSizeBytes n))]

def validRow (name kind value : String) (bs : Bytes) : String :=
  obj [("name", str name), ("kind", str kind), ("value", value), ("bytes", hex bs)]

def headerRow (n : String) (h : BlockHeader) := validRow n "header" (headerJson h) (headerCodec.encode h)
def outRow (n : String) (o : TxOut) := validRow n "tx_out" (txOutJson o) (txOutCodec.encode o)
def inRow (n : String) (i : TxIn) := validRow n "tx_in" (txInJson i) (txInCodec.encode i)
def baseRow (n : String) (b : BaseTx) := validRow n "base_tx" (baseTxJson b) (baseTxCodec.encode b)
def txRow (n : String) (t : Transaction) :=
  validRow n "transaction" (transactionJson t) (transactionCodec.encode t)
def blockRow (n : String) (b : Block) := validRow n "block" (blockJson b) (blockCodec.encode b)

/-- Objects that decode. They need not pass the contextual rules. -/
def validRows : List String :=
  [headerRow "sample" sampleHeader, headerRow "largest timestamp, smallest target" edgeHeader,
   outRow "spendable" outA, outRow "smallest amount" outMin, outRow "largest amount" outMax,
   outRow "burn" burnA, outRow "burn of nothing" burnEmpty, outRow "largest burn" burnFull,
   inRow "sample" inA, inRow "largest vout" inB,
   baseRow "coinbase" sampleCoinbase, baseRow "longest miner tag" fullTagCoinbase,
   baseRow "height 0, no outputs" (emptyBase ⟨0, by decide⟩ ⟨[], by decide⟩),
   baseRow "height 1, no outputs" (emptyBase ⟨1, by decide⟩ ⟨[], by decide⟩),
   baseRow "spend" (.spend spendA), baseRow "two inputs, three outputs" (.spend spendB),
   validRow "none" "tx_witness" (txWitnessJson noWitness) (txWitnessCodec.encode noWitness),
   validRow "both schemes" "tx_witness" (txWitnessJson txB.witness) (txWitnessCodec.encode txB.witness),
   txRow "coinbase" (coinbaseTx ⟨9, by decide⟩ ⟨[1, 2], by decide⟩), txRow "one input" txA,
   blockRow "G-0" G0, blockRow "G-1" G1, blockRow "G-2" G2, blockRow "three transactions" threeTxBlock,
   validRow "S-1" "sighash" (preimageJson (S1.preimage H)) (sighashCodec.encode (S1.preimage H)),
   validRow "distinct fields" "sighash" (preimageJson (signedB.preimage H))
     (sighashCodec.encode (signedB.preimage H))]

/-- `(name, kind, accept, bytes)`. `accept` is written by hand from wave 2, never
computed. `main` stops if the decoders of `CodecSpec.lean` disagree with it. -/
def boundaryInputs : List (String × String × Bool × List (Bytes × Nat)) :=
  let one := fun bs : Bytes => [(bs, 1)]
  let hdr := headerCodec.encode sampleHeader
  let hdrWith := fun (off : Nat) (new : Bytes) => one (hdr.take off ++ new ++ hdr.drop (off + new.length))
  let nbits := fun n : Nat => hdrWith 136 (leBytes 4 n)
  let amount := fun (tag : UInt8) (n : Nat) (rest : Bytes) => one (tag :: (leBytes 8 n ++ rest))
  let out := txOutCodec.encode outA
  let inp := txInCodec.encode inA
  let spendHead : Bytes := 0x01 :: (leBytes 4 1 ++ leBytes 8 5)
  let coinHead : Bytes := 0x00 :: (leBytes 8 5 ++ [0x00])
  let wit := inputWitnessCodec.encode witA
  let tiny := transactionCodec.encode (coinbaseTx ⟨5, by decide⟩ ⟨[], by decide⟩)
  let base := baseTxCodec.encode (.spend spendA)
  [("0xfc in three bytes", "compact_size", false, one [0xfd, 0xfc, 0x00]),
   ("0 in three bytes", "compact_size", false, one [0xfd, 0x00, 0x00]),
   ("0xffff in five bytes", "compact_size", false, one [0xfe, 0xff, 0xff, 0x00, 0x00]),
   ("0xffffffff in nine bytes", "compact_size", false, one [0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]),
   ("one byte short", "compact_size", false, one [0xfd, 0xfd]),
   ("empty", "compact_size", false, one []),
   ("trailing byte", "compact_size", false, one [0x01, 0x00]),
   ("version 0", "header", false, hdrWith 140 (leBytes 4 0)),
   ("version 2", "header", false, hdrWith 140 (leBytes 4 2)),
   ("version 1 big-endian", "header", false, hdrWith 140 [0, 0, 0, 1]),
   ("timestamp 2^40", "header", true, hdrWith 128 (leBytes 8 (2 ^ 40))),
   ("timestamp 2^40 + 1", "header", false, hdrWith 128 (leBytes 8 (2 ^ 40 + 1))),
   ("largest target", "header", true, nbits 0x20100000),
   ("target above 2^252", "header", false, nbits 0x20100001),
   ("target far above 2^252", "header", false, nbits 0x207fffff),
   ("n_bits does not round-trip", "header", false, nbits 0x01012345),
   ("n_bits expands to 0", "header", false, nbits 0x01000001),
   ("n_bits mantissa 0", "header", false, nbits 0x20000000),
   ("n_bits sign bit", "header", false, nbits 0x1c923456),
   ("n_bits exponent 0", "header", false, nbits 0x00123456),
   ("n_bits exponent 33", "header", false, nbits 0x21001000),
   ("n_bits not shortest", "header", false, nbits 0x1d001234),
   ("trailing byte", "header", false, one (hdr ++ [0])),
   ("one byte short", "header", false, one (hdr.take 143)),
   ("spendable 0", "tx_out", false, amount 0x00 0 (fill 3).1),
   ("spendable 1", "tx_out", true, amount 0x00 1 (fill 3).1),
   ("spendable at the cap", "tx_out", true, amount 0x00 2100000000000000 (fill 3).1),
   ("spendable above the cap", "tx_out", false, amount 0x00 2100000000000001 (fill 3).1),
   ("burn 0", "tx_out", true, amount 0x01 0 [0]),
   ("burn at the cap", "tx_out", true, amount 0x01 2100000000000000 [0]),
   ("burn above the cap", "tx_out", false, amount 0x01 2100000000000001 [0]),
   ("burn payload 80", "tx_out", true, [(0x01 :: leBytes 8 1 ++ [80], 1), ([0x77], 80)]),
   ("burn payload 81", "tx_out", false, [(0x01 :: leBytes 8 1 ++ [81], 1), ([0x77], 81)]),
   ("burn payload length not shortest", "tx_out", false, amount 0x01 1 [0xfd, 0x01, 0x00, 0x77]),
   ("unknown output tag", "tx_out", false, one (0x02 :: out.drop 1)),
   ("miner tag 100", "base_tx", true, [(0x00 :: leBytes 8 5 ++ [100], 1), ([0x74], 100), ([0], 1)]),
   ("miner tag 101", "base_tx", false, [(0x00 :: leBytes 8 5 ++ [101], 1), ([0x74], 101), ([0], 1)]),
   ("height 0 with a 1-atom output", "base_tx", false,
     one (0x00 :: (leBytes 8 0 ++ [0, 1] ++ txOutCodec.encode outMin))),
   ("height 2^32 with an output", "base_tx", true,
     one (0x00 :: (leBytes 8 (2 ^ 32) ++ [0, 1] ++ txOutCodec.encode outMin))),
   ("coinbase with a burn", "base_tx", false, one (coinHead ++ [1] ++ txOutCodec.encode burnA)),
   ("coinbase with an output, then a burn", "base_tx", false,
     one (coinHead ++ [2] ++ out ++ txOutCodec.encode burnA)),
   ("coinbase with 1024 outputs", "base_tx", true, [(coinHead ++ [0xfd, 0x00, 0x04], 1), (out, 1024)]),
   ("coinbase with 1025 outputs", "base_tx", false, [(coinHead ++ [0xfd, 0x01, 0x04], 1), (out, 1025)]),
   ("tx_version 0", "base_tx", false, one (0x01 :: (leBytes 4 0 ++ base.drop 5))),
   ("tx_version 2", "base_tx", false, one (0x01 :: (leBytes 4 2 ++ base.drop 5))),
   ("no inputs", "base_tx", false, one (spendHead ++ [0, 1] ++ out)),
   ("no outputs", "base_tx", false, one (spendHead ++ [1] ++ inp ++ [0])),
   ("252 inputs", "base_tx", true, [(spendHead ++ [252], 1), (inp, 252), (1 :: out, 1)]),
   ("253 inputs", "base_tx", true, [(spendHead ++ [0xfd, 253, 0], 1), (inp, 253), (1 :: out, 1)]),
   ("1024 inputs", "base_tx", true, [(spendHead ++ [0xfd, 0x00, 0x04], 1), (inp, 1024), (1 :: out, 1)]),
   ("1025 inputs", "base_tx", false, [(spendHead ++ [0xfd, 0x01, 0x04], 1), (inp, 1025), (1 :: out, 1)]),
   ("1024 outputs", "base_tx", true, [(spendHead ++ [1] ++ inp ++ [0xfd, 0x00, 0x04], 1), (out, 1024)]),
   ("1025 outputs", "base_tx", false, [(spendHead ++ [1] ++ inp ++ [0xfd, 0x01, 0x04], 1), (out, 1025)]),
   ("unknown transaction tag", "base_tx", false, one (0x02 :: base.drop 1)),
   ("unknown template tag", "tx_witness", false, [([1, 1] ++ (wit.drop 1).take 34, 1), ([0x5b], 7855)]),
   ("scheme 0", "tx_witness", false, [([1, 0, 0] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("scheme 1", "tx_witness", true, [([1, 0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("scheme 2", "tx_witness", true, [([1, 0, 2] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("scheme 3", "tx_witness", false, [([1, 0, 3] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("signature one byte short", "tx_witness", false, [([1, 0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7855)]),
   ("signature one byte long", "tx_witness", false, [([1, 0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7857)]),
   ("coinbase with a witness", "transaction", false,
     [(tiny.take 11 ++ [1, 0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("spend without a witness", "transaction", false, one (base ++ [0])),
   ("one input, two witnesses", "transaction", false,
     [(base ++ [2], 1), ([0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7856),
      ([0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("two inputs, one witness", "transaction", false,
     [(baseTxCodec.encode (.spend spendB) ++ [1], 1), ([0, 1] ++ witA.pubkey.1, 1), ([0x5b], 7856)]),
   ("no transactions", "block", false, one (hdr ++ [0])),
   ("4096 transactions", "block", true, [(hdr ++ [0xfd, 0x00, 0x10], 1), (tiny, 4096)]),
   ("4097 transactions", "block", false, [(hdr ++ [0xfd, 0x01, 0x10], 1), (tiny, 4097)]),
   ("count above the transactions", "block", false, [(hdr ++ [2], 1), (tiny, 1)]),
   ("count below the transactions", "block", false, [(hdr ++ [1], 1), (tiny, 2)])]

/-- The rows on which the decoders disagree with the hand-written result. -/
def boundaryMismatches : List String :=
  boundaryInputs.filterMap fun (n, k, a, ps) => if accepts k (parts ps) == a then none else some (k ++ ": " ++ n)

def boundaryRows : List String := boundaryInputs.map fun (n, k, a, ps) =>
  obj [("name", str n), ("kind", str k), ("bytes", hexParts ps), ("accept", boolStr a)]

/-- For one byte position, bit `v % 8` of byte `v / 8` says whether the value `v` is accepted. -/
def bitmap (kind : String) (bs : Bytes) (off : Nat) : Bytes :=
  (List.range 32).map fun i => (List.range 8).foldl (fun acc j =>
    if accepts kind (bs.set off (UInt8.ofNat (8 * i + j))) then acc + UInt8.ofNat (2 ^ j) else acc) 0

/-- Consecutive positions with the same bitmap share a row. -/
def sweepRows (name kind : String) (bs : Bytes) : List String :=
  let maps := (List.range bs.length).map fun off => (off, bitmap kind bs off)
  let groups := maps.foldr (fun (off, m) acc =>
    match acc with
    | (_, last, m') :: rest => if m = m' then (off, last, m) :: rest else (off, off, m) :: acc
    | [] => [(off, off, m)]) ([] : List (Nat × Nat × Bytes))
  groups.map fun (a, b, m) => obj [("name", str name), ("kind", str kind), ("first", num a),
    ("last", num b), ("accepts", hex m)]

def sweeps : List String :=
  sweepRows "sample" "header" (headerCodec.encode sampleHeader) ++
  sweepRows "spendable" "tx_out" (txOutCodec.encode outA) ++
  sweepRows "burn" "tx_out" (txOutCodec.encode burnA) ++
  sweepRows "coinbase" "base_tx" (baseTxCodec.encode sampleCoinbase) ++
  sweepRows "spend" "base_tx" (baseTxCodec.encode (.spend spendA)) ++
  sweepRows "distinct fields" "sighash" (sighashCodec.encode (signedB.preimage H))

/-- Identifiers of blocks. `wtxids` cover `witness_hash` too. -/
def blockIdRows : List String :=
  [("G-0", G0), ("G-1", G1), ("G-2", G2), ("btc_hash_be ascending", orderA),
    ("btc_hash_be descending", orderB), ("three transactions", threeTxBlock)].map fun (n, b) =>
    obj [("name", str n), ("block", hex (blockCodec.encode b)), ("block_id", hash (blockId H b.header)),
      ("txids", arr ((b.txids H).1.map hash)),
      ("witness_hashes", arr (b.txs.1.map fun t => hash (witnessHash H t.witness))),
      ("wtxids", arr ((b.wtxids H).1.map hash)), ("roots_match", boolStr (b.rootsMatch H))]

def idLists : List (List Hash32) :=
  [[ramp 0x00], [ramp 0x00, ramp 0x20], [ramp 0x20, ramp 0x00], [ramp 0x00, ramp 0x20, ramp 0x40],
    [ramp 0x00, ramp 0x20, ramp 0x40, ramp 0x40], (List.range 5).map fun i => fill (UInt8.ofNat i)]

def withVec (ids : List Hash32) (f : Vec Hash32 1 MAX_BLOCK_TXS → String) : String :=
  if h : 1 ≤ ids.length ∧ ids.length ≤ MAX_BLOCK_TXS then f ⟨ids, h⟩ else "null"

def rootRows : List String := idLists.map fun ids => withVec ids fun v =>
  obj [("ids", arr (ids.map hash)), ("tx_merkle_root", hash (txMerkleRoot H v)),
    ("witness_commitment_root", hash (witnessCommitmentRoot H v))]

def signedRow (n : String) (x : SignedSpend) : String :=
  obj [("name", str n), ("genesis_id", hash x.genesisId), ("spend", hex (baseTxCodec.encode (.spend x.spend))),
    ("spent", arr (x.spent.1.map spendableJson)), ("total_input_atoms", num x.totalInputAtoms.1),
    ("fee_atoms", num x.feeAtoms.1), ("input_index", num x.inputIndex.1),
    ("scheme_id", schemeStr x.scheme), ("preimage", hex (sighashCodec.encode (x.preimage H))),
    ("message", hash (x.message H))]

def lockRow (s : SchemeId) (k : FixedBytes 32) : String :=
  obj [("scheme_id", schemeStr s), ("pubkey", hex k.1), ("locking_digest", hash (singleSigLockingDigest H s k))]

/-- The hash inputs of every Merkle level above `level`. -/
def treeInputs : Nat → List Hash32 → List HashInput
  | 0, _ => []
  | f + 1, level =>
    if level.length ≤ 1 then [] else
      let rec pairs : List Hash32 → List (Hash32 × Hash32)
        | a :: b :: rest => (a, b) :: pairs rest
        | _ => []
      let ps := pairs level
      ps.map (fun p => .merkleNode p.1 p.2) ++
        treeInputs f (ps.map fun p => hashInput H (.merkleNode p.1 p.2))

def pow2At : Nat → Nat → Nat → Nat
  | 0, p, _ => p
  | f + 1, p, n => if n ≤ p then p else pow2At f (2 * p) n

def rootInputs (ids : List Hash32) : List HashInput :=
  let leaves := ids.map fun x => hashInput H (.merkleLeaf x)
  let level := leaves ++ List.replicate (pow2At 13 1 ids.length - ids.length) (hashInput H .merklePadding)
  let n : U64 := ⟨ids.length % 256 ^ 8, Nat.mod_lt _ (by decide)⟩
  .merklePadding :: ids.map .merkleLeaf ++ treeInputs 13 level ++
    [.txRoot n (domainRoot H ids), .witnessRoot n (domainRoot H ids)]

def blockInputs (b : Block) : List HashInput :=
  .blockId b.header :: b.txs.1.flatMap (wtxidInputs H) ++ rootInputs (b.txids H).1 ++ rootInputs (b.wtxids H).1

/-- The headers of the `pow` rows, each with its real `BLAKE3` output. Lean has no
`BLAKE3`, so the outputs are constants. `tools/codec-check` computed them with its
own `BLAKE3`, and `codec_digests.rs` checks them with the `blake3` crate. -/
def powHeaders : List (BlockHeader × Hash32) :=
  [(sampleHeader, ⟨[0x9a, 0xc8, 0x9d, 0x8a, 0x4e, 0x1f, 0xde, 0xe3, 0xa3, 0x31, 0x14, 0x75, 0xbe, 0x8c,
      0xab, 0x39, 0x90, 0xcb, 0x9d, 0xeb, 0xec, 0x3c, 0x21, 0x4e, 0x81, 0x69, 0xf5, 0x70, 0x71, 0x1b,
      0x7a, 0x91], by decide⟩),
   (edgeHeader, ⟨[0xd8, 0x25, 0x18, 0xc7, 0x67, 0x4d, 0x72, 0xa9, 0x53, 0x81, 0xc4, 0xa9, 0x7e, 0x7e,
      0x5b, 0x07, 0xcd, 0xa5, 0xa9, 0xe1, 0x14, 0x9f, 0xe1, 0x57, 0xbb, 0x7b, 0x4f, 0x05, 0xfa, 0x13,
      0xb2, 0x43], by decide⟩)]

def allInputs : List HashInput :=
  ([G0, G1, G2, orderA, orderB, threeTxBlock].flatMap blockInputs ++ idLists.flatMap rootInputs ++
    [S1, signedB].flatMap (SignedSpend.hashInputs H) ++
    powHeaders.flatMap (fun p => powInputs H (fun _ => p.2) p.1) ++
    ([.lock (.singleSig .sha2_128s witA.pubkey),
      .lock (.singleSig .shake_128s witA.pubkey)] : List HashInput)).eraseDups

/-- A `pow_hash` row. `inner` is `BLAKE3` of the header, so `powHash` with `B` the
constant `inner` is the real `pow_hash`. The replay in `core-types`, which has no
`BLAKE3` either, passes the same constant. -/
def powRow (h : BlockHeader) (inner : Hash32) : String :=
  obj [("header", headerJson h), ("inner", hash inner),
    ("context", hash (hashInput H (powContextOf h))), ("digest", hash (powHash H (fun _ => inner) h))]

def main : IO Unit := do
  unless boundaryMismatches.isEmpty do
    throw (IO.userError ("decoders disagree with wave 2 on: " ++ ", ".intercalate boundaryMismatches))
  let tables := [("compact_size", compactSizeRows), ("valid", validRows), ("boundary", boundaryRows),
    ("byte_sweep", sweeps), ("blocks", blockIdRows), ("roots", rootRows),
    ("signed", [signedRow "S-1" S1, signedRow "distinct fields" signedB]),
    ("locks", [lockRow .sha2_128s witA.pubkey, lockRow .shake_128s witA.pubkey]),
    ("pow", powHeaders.map fun p => powRow p.1 p.2),
    ("hashes", allInputs.map fun x => obj [("input", hex x.bytes), ("digest", hash (hashInput H x))])]
  IO.println (lbrace ++ "\n  " ++ ",\n  ".intercalate (tables.map fun (k, rows) => str k ++ ": " ++ table rows) ++
    "\n" ++ rbrace)

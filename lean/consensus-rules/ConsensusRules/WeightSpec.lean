/-
WeightSpec.lean

Spec-locked statements for the one-dimensional block weight in
`rfcs/specs/wave2-tier1-consensus.md` (`v5.5`) §4.5 (#114, #65):

* `tx_weight(tx) = wire_bytes(tx) + Σ extra_sig_weight(in.scheme_id)
  + 471 × count_spendable(tx)`;
* `block_weight(block) = 144 + wire_bytes(compactSize(tx_count))
  + Σ tx_weight(txs[i]) ≤ 2,097,152`, coinbase included;
* the block limits that follow from it and from the framing rules of §4.1 and
  §4.2, and the boundary vectors `W-1` to `W-3`.

Scope:

* The rule is stated over a `TxMeasure`: the serialized length of a transaction
  in bytes, its input `scheme_id`s, and its number of `Spendable` outputs. It
  takes all three as given. A caller must supply the length of the canonical
  encoding, and the inputs and outputs of the same transaction.
* `TxShape.wireBytes` gives the lengths of the §4.1 and §4.2 layouts, counted
  from the field widths. The block limits and the boundary vectors use it. That
  these numbers are the lengths the wire codec produces is NOT stated here. It
  needs `CodecSpec.lean` (#87).
* The limits of 264 inputs and 4,049 outputs also assume `framedBlock`, the §4.2
  framing. That an accepted block is framed is NOT stated here either. The limits
  on inputs, outputs, tags and `tx_count` need `CodecSpec.lean`. One coinbase,
  in first place, needs the block rules in `SpendSpec.lean` (#114). The 4,049
  limit depends on that coinbase rule: without it, four coinbases with 4,095
  outputs pass the weight check.
* Signature bytes carry no discount: `BlockWeightExactFor` counts every wire
  byte once, whatever it holds. Most bytes of an SLH-DSA signature can be chosen
  by the signer (#65), so a discount on them would also be a discount on
  storing arbitrary data.
* `extra_sig_weight` is a parameter. The limits hold for every choice of it, and
  are attained under the Testnet v0 profile `(0, 0)`. Mainnet values stay open
  until the #65 / #85 benchmark.
* All arithmetic is unbounded `Nat`.
* Verification time is not modelled. `SigInputsBoundFor` bounds the number of
  signatures, not the cost of checking them.

Each locked statement is a predicate applied to the real definition, so that
`WeightProofs.lean` can show that a wrong definition fails it.

Nothing in this file is a proof. Proofs live in `WeightProofs.lean`.
-/

namespace ConsensusRules.Weight

/-! ## Constants (spec §1, §4.1, §4.2, §4.5) -/

/-- `W_MAX = B_MAX = 2,097,152` (2 MiB). -/
def W_MAX : Nat := 2097152

/-- Surcharge for each new `Spendable` output, so `41 + 471 = 512` in total. -/
def S_OUT_WEIGHT : Nat := 471

/-- Block header length. -/
def HEADER_BYTES : Nat := 144

/-- `Spendable`: tag 1, amount 8, locking digest 32. -/
def SPENDABLE_BYTES : Nat := 41

/-- `BurnData` before its payload: tag 1, amount 8, payload length 1. -/
def BURN_FIXED_BYTES : Nat := 10

/-- One input in both lists. `TxIn` is 40: `prev_txid` 32, `prev_vout` 4,
`min_input_age_blocks` 4. Its `SingleSig` `InputWitness` is 7,890: template tag 1,
`scheme_id` 1, public key 32, signature 7,856. -/
def INPUT_BYTES : Nat := 7930

/-- Largest `BurnData` payload. -/
def MAX_BURN_PAYLOAD : Nat := 80

/-- Largest `miner_tag`. -/
def MAX_MINER_TAG : Nat := 100

/-- Largest number of inputs, and of outputs, in one transaction. -/
def MAX_TX_ITEMS : Nat := 1024

/-- Largest `tx_count`. -/
def MAX_BLOCK_TXS : Nat := 4096

/-- The signature schemes that wire decode accepts. -/
inductive SchemeId where
  /-- `0x01`, `SLH-DSA-SHA2-128s`. -/
  | slhDsaSha2_128s
  /-- `0x02`, `SLH-DSA-SHAKE-128s`. -/
  | slhDsaShake_128s
deriving DecidableEq, Repr

/-- `extra_sig_weight` of the Testnet v0 profile: `(0, 0)`. -/
def testnetV0ExtraSigWeight : SchemeId → Nat
  | .slhDsaSha2_128s => 0
  | .slhDsaShake_128s => 0

/-- Length of the canonical `compactSize(n)`. -/
def compactSizeBytes (n : Nat) : Nat :=
  if n < 253 then 1 else if n < 2 ^ 16 then 3 else if n < 2 ^ 32 then 5 else 9

/-! ## The weight rule (§4.5) -/

/-- What the weight rule reads from one transaction. -/
structure TxMeasure where
  /-- Length of the serialized transaction, witness included. -/
  wireBytes : Nat
  /-- One `scheme_id` for each signature check, so empty for a coinbase. In
  Testnet v0 every input has exactly one check. A template with several
  signatures in one input would need one entry for each of them. -/
  schemes : List SchemeId
  /-- Number of `Spendable` outputs. `BurnData` outputs do not count. -/
  spendables : Nat

/-- `tx_weight(tx)`. -/
def txWeight (extra : SchemeId → Nat) (tx : TxMeasure) : Nat :=
  tx.wireBytes + (tx.schemes.map extra).sum + S_OUT_WEIGHT * tx.spendables

/-- `wire_bytes(block)`: header, `compactSize(tx_count)`, every transaction. -/
def blockWireBytes (txs : List TxMeasure) : Nat :=
  HEADER_BYTES + compactSizeBytes txs.length + (txs.map TxMeasure.wireBytes).sum

/-- `block_weight(block)`, over every transaction including `txs[0]`. -/
def blockWeight (extra : SchemeId → Nat) (txs : List TxMeasure) : Nat :=
  HEADER_BYTES + compactSizeBytes txs.length + (txs.map (txWeight extra)).sum

/-- The consensus check `block_weight(block) ≤ W_MAX`. -/
def weightValid (extra : SchemeId → Nat) (txs : List TxMeasure) : Bool :=
  decide (blockWeight extra txs ≤ W_MAX)

/-- `scheme_id` of every signature check in the block: one for each input in
Testnet v0. -/
def blockSchemes (txs : List TxMeasure) : List SchemeId := txs.flatMap TxMeasure.schemes

/-- New `Spendable` outputs in the block. -/
def blockSpendables (txs : List TxMeasure) : Nat := (txs.map TxMeasure.spendables).sum

/-! ## Transaction lengths from the §4.1 and §4.2 layouts -/

/-- An output, reduced to what decides its length. -/
inductive OutShape where
  | spendable
  | burnData (payloadLen : Nat)
deriving DecidableEq, Repr

/-- A transaction, reduced to what decides its length and weight. Every coinbase
output is `Spendable`. A `Spend` has one witness for each input. -/
inductive TxShape where
  | coinbase (minerTagLen outputs : Nat)
  | spend (inputs : List SchemeId) (outputs : List OutShape)
deriving DecidableEq, Repr

/-- Length of an encoded output. -/
def OutShape.wireBytes : OutShape → Nat
  | .spendable => SPENDABLE_BYTES
  | .burnData n => BURN_FIXED_BYTES + n

/-- Is this output `Spendable`? -/
def OutShape.isSpendable : OutShape → Bool
  | .spendable => true
  | .burnData _ => false

/-- Length of an encoded transaction.

* Coinbase: tag 1, `block_height` 8, `miner_tag`, outputs, and the empty witness
  list `[0x00]`.
* Spend: tag 1, `tx_version` 4, `min_spend_height` 8, inputs, outputs, and the
  witness list. The input list and the witness list have the same length, so
  their two counts and their entries are added together. -/
def TxShape.wireBytes : TxShape → Nat
  | .coinbase tagLen outs =>
    1 + 8 + (compactSizeBytes tagLen + tagLen) +
      (compactSizeBytes outs + SPENDABLE_BYTES * outs) + 1
  | .spend ins outs =>
    1 + 4 + 8 + (compactSizeBytes ins.length + compactSizeBytes ins.length) +
      INPUT_BYTES * ins.length +
      (compactSizeBytes outs.length + (outs.map OutShape.wireBytes).sum)

/-- The measure of a transaction shape. -/
def TxShape.measure (tx : TxShape) : TxMeasure where
  wireBytes := tx.wireBytes
  schemes := match tx with
    | .coinbase _ _ => []
    | .spend ins _ => ins
  spendables := match tx with
    | .coinbase _ outs => outs
    | .spend _ outs => outs.countP OutShape.isSpendable

/-- §4.1 payload limit. -/
def OutShape.framed : OutShape → Bool
  | .spendable => true
  | .burnData n => decide (n ≤ MAX_BURN_PAYLOAD)

/-- §4.2 framing of a coinbase. -/
def TxShape.framedCoinbase : TxShape → Bool
  | .coinbase tagLen outs => decide (tagLen ≤ MAX_MINER_TAG) && decide (outs ≤ MAX_TX_ITEMS)
  | .spend _ _ => false

/-- §4.2 framing of a `Spend`: 1 to 1,024 inputs and 1 to 1,024 outputs. -/
def TxShape.framedSpend : TxShape → Bool
  | .coinbase _ _ => false
  | .spend ins outs =>
    decide (1 ≤ ins.length) && decide (ins.length ≤ MAX_TX_ITEMS) &&
      decide (1 ≤ outs.length) && decide (outs.length ≤ MAX_TX_ITEMS) && outs.all OutShape.framed

/-- §4.2 framing of a block body: a coinbase, then only `Spend`s, with
`1 ≤ tx_count ≤ 4,096`. -/
def framedBlock : List TxShape → Bool
  | [] => false
  | cb :: spends =>
    cb.framedCoinbase && spends.all TxShape.framedSpend &&
      decide (spends.length + 1 ≤ MAX_BLOCK_TXS)

/-- The measures of a block body. -/
def measures (txs : List TxShape) : List TxMeasure := txs.map TxShape.measure

/-! ## Boundary blocks (§4.5) -/

/-- One input, one `Spendable` output. -/
def oneInOneOut : TxShape := .spend [.slhDsaSha2_128s] [.spendable]

/-- `W-1`: one-output empty-tag coinbase and 247 one-in/one-out spends. -/
def blockW1 : List TxShape := .coinbase 0 1 :: List.replicate 247 oneInOneOut

/-- `W-2`: the same with 248 spends. -/
def blockW2 : List TxShape := .coinbase 0 1 :: List.replicate 248 oneInOneOut

/-- `W-3`: 4,049 `Spendable` outputs in four transactions. -/
def blockW3 : List TxShape :=
  [.coinbase 0 1024,
   .spend [.slhDsaSha2_128s] (List.replicate 1024 .spendable),
   .spend [.slhDsaSha2_128s] (List.replicate 1024 .spendable),
   .spend [.slhDsaSha2_128s] (List.replicate 977 .spendable)]

/-- `W-1`, `W-2` and `W-3`. -/
def boundaryBlocks : List (List TxShape) := [blockW1, blockW2, blockW3]

/-! ## Locked statements -/

/-! ### The definitions the rule is built from

These pin every length and limit to the numbers in the spec, so that a slip in a
definition above cannot pass unnoticed. -/

/-- The Testnet v0 profile adds nothing for either scheme. -/
def TestnetProfileFor (extra : SchemeId → Nat) : Prop :=
  extra .slhDsaSha2_128s = 0 ∧ extra .slhDsaShake_128s = 0

def TestnetProfileStmt : Prop := TestnetProfileFor testnetV0ExtraSigWeight

/-- `compactSize` takes 1, 3, 5 or 9 bytes, with the steps after 252, 65,535 and
4,294,967,295. -/
def CompactSizeFor (len : Nat → Nat) : Prop :=
  ∀ n, (n ≤ 252 → len n = 1) ∧ (253 ≤ n → n ≤ 65535 → len n = 3) ∧
    (65536 ≤ n → n ≤ 4294967295 → len n = 5) ∧ (4294967296 ≤ n → len n = 9)

def CompactSizeStmt : Prop := CompactSizeFor compactSizeBytes

/-- Transaction lengths. A coinbase has 10 fixed bytes. A `Spend` has 13, and
`40 + 7,890` for each input. A `Spendable` output takes 41 bytes and a
`BurnData` output 10 and its payload. -/
def TxLengthFor (len : TxShape → Nat) : Prop :=
  (∀ tag outs, len (.coinbase tag outs) =
    10 + compactSizeBytes tag + tag + compactSizeBytes outs + 41 * outs) ∧
  ∀ ins outs, len (.spend ins outs) =
    13 + 2 * compactSizeBytes ins.length + 7930 * ins.length + compactSizeBytes outs.length +
      (outs.map fun | .spendable => 41 | .burnData n => 10 + n).sum

def TxLengthStmt : Prop := TxLengthFor TxShape.wireBytes

/-- A measure keeps the length, has one signature check for each input of a
`Spend` under that input's scheme and none for a coinbase, and counts the
`Spendable` outputs only. -/
def TxMeasureFor (measure : TxShape → TxMeasure) : Prop :=
  (∀ tag outs, measure (.coinbase tag outs) =
    ⟨(TxShape.coinbase tag outs).wireBytes, [], outs⟩) ∧
  ∀ ins outs, measure (.spend ins outs) =
    ⟨(TxShape.spend ins outs).wireBytes, ins,
      (outs.map fun | .spendable => 1 | .burnData _ => 0).sum⟩

def TxMeasureStmt : Prop := TxMeasureFor TxShape.measure

/-- The measures of a block body are the measures of its transactions, in order. -/
def MeasuresFor (f : List TxShape → List TxMeasure) : Prop :=
  ∀ txs, f txs = txs.map TxShape.measure

def MeasuresStmt : Prop := MeasuresFor measures

/-- Block length: 144 header bytes, `tx_count`, and every transaction. -/
def BlockLengthFor (len : List TxMeasure → Nat) : Prop :=
  ∀ txs, len txs =
    144 + compactSizeBytes txs.length + (txs.map fun tx => tx.wireBytes).sum

def BlockLengthStmt : Prop := BlockLengthFor blockWireBytes

/-- A block body is framed exactly when it is one coinbase (`miner_tag` up to 100
bytes, up to 1,024 outputs) and then up to 4,095 `Spend`s, each with 1 to 1,024
inputs, 1 to 1,024 outputs and burn payloads up to 80 bytes. -/
def FramedBlockFor (framed : List TxShape → Bool) : Prop :=
  ∀ txs, framed txs = true ↔
    ∃ tag cbOuts spends, txs = .coinbase tag cbOuts :: spends ∧
      tag ≤ 100 ∧ cbOuts ≤ 1024 ∧ spends.length ≤ 4095 ∧
      ∀ tx ∈ spends, ∃ ins outs, tx = .spend ins outs ∧
        1 ≤ ins.length ∧ ins.length ≤ 1024 ∧ 1 ≤ outs.length ∧ outs.length ≤ 1024 ∧
        ∀ n, .burnData n ∈ outs → n ≤ 80

def FramedBlockStmt : Prop := FramedBlockFor framedBlock

/-! ### The weight rule and the limits that follow from it -/

/-- A block-weight function counts every wire byte exactly once, adds the
signature surcharge of every input, and adds 471 for every `Spendable` output.
Nothing is discounted and nothing is left out. The second equation writes out
the §4.5 sum without `blockSchemes` or `blockSpendables`, so that a mistake in
those cannot hide the same mistake in the weight. -/
def BlockWeightExactFor (weight : (SchemeId → Nat) → List TxMeasure → Nat) : Prop :=
  ∀ extra txs, weight extra txs =
    blockWireBytes txs + ((blockSchemes txs).map extra).sum + S_OUT_WEIGHT * blockSpendables txs ∧
    weight extra txs = 144 + compactSizeBytes txs.length +
      (txs.map fun tx => tx.wireBytes + (tx.schemes.map extra).sum + 471 * tx.spendables).sum

def BlockWeightExactStmt : Prop := BlockWeightExactFor blockWeight

/-- A check accepts exactly the blocks of weight at most `2,097,152`. -/
def WeightValidIffFor (valid : (SchemeId → Nat) → List TxMeasure → Bool) : Prop :=
  ∀ extra txs, valid extra txs = true ↔ blockWeight extra txs ≤ 2097152

def WeightValidIffStmt : Prop := WeightValidIffFor weightValid

/-- An accepted block is at most 2 MiB long, for every `extra_sig_weight`. -/
def WireBoundFor (valid : (SchemeId → Nat) → List TxMeasure → Bool) : Prop :=
  ∀ extra txs, valid extra txs = true → blockWireBytes txs ≤ 2097152

def WireBoundStmt : Prop := WireBoundFor weightValid

/-- A framed block that passes the check has at most 264 inputs, so at most 264
signature checks, for every `extra_sig_weight` and every mix of schemes. Under
the Testnet v0 profile 264 is attained. -/
def SigInputsBoundFor (valid : (SchemeId → Nat) → List TxMeasure → Bool) : Prop :=
  (∀ extra txs, framedBlock txs = true → valid extra (measures txs) = true →
    (blockSchemes (measures txs)).length ≤ 264) ∧
  ∃ txs, framedBlock txs = true ∧ valid testnetV0ExtraSigWeight (measures txs) = true ∧
    (blockSchemes (measures txs)).length = 264

def SigInputsBoundStmt : Prop := SigInputsBoundFor weightValid

/-- The loose output bound, for every `extra_sig_weight`. It holds for any list
of transactions and does not assume `framedBlock`. -/
def LooseSpendableBoundFor (valid : (SchemeId → Nat) → List TxMeasure → Bool) : Prop :=
  ∀ extra txs, valid extra (measures txs) = true → blockSpendables (measures txs) ≤ 4095

def LooseSpendableBoundStmt : Prop := LooseSpendableBoundFor weightValid

/-- A framed block that passes the check creates at most 4,049 `Spendable`
outputs, for every `extra_sig_weight`. Under the Testnet v0 profile 4,049 is
attained. -/
def SpendableBoundFor (valid : (SchemeId → Nat) → List TxMeasure → Bool) : Prop :=
  (∀ extra txs, framedBlock txs = true → valid extra (measures txs) = true →
    blockSpendables (measures txs) ≤ 4049) ∧
  ∃ txs, framedBlock txs = true ∧ valid testnetV0ExtraSigWeight (measures txs) = true ∧
    blockSpendables (measures txs) = 4049

def SpendableBoundStmt : Prop := SpendableBoundFor weightValid

/-- The lightest framed block with 4,050 or more `Spendable` outputs weighs
`2,097,603`, which is 451 over the limit. -/
def SpendableOverflowFor (weight : (SchemeId → Nat) → List TxMeasure → Nat) : Prop :=
  (∀ extra txs, framedBlock txs = true → 4050 ≤ blockSpendables (measures txs) →
    2097603 ≤ weight extra (measures txs)) ∧
  ∃ txs, framedBlock txs = true ∧ blockSpendables (measures txs) = 4050 ∧
    weight testnetV0ExtraSigWeight (measures txs) = 2097603

def SpendableOverflowStmt : Prop := SpendableOverflowFor blockWeight

/-- The transactions of `W-1`, `W-2` and `W-3`, as §4.5 describes them. -/
def BoundaryShapesFor (blocks : List (List TxShape)) : Prop :=
  blocks =
    [.coinbase 0 1 :: List.replicate 247 (.spend [.slhDsaSha2_128s] [.spendable]),
     .coinbase 0 1 :: List.replicate 248 (.spend [.slhDsaSha2_128s] [.spendable]),
     .coinbase 0 1024 :: [1024, 1024, 977].map fun n =>
       .spend [.slhDsaSha2_128s] (List.replicate n .spendable)]

def BoundaryShapesStmt : Prop := BoundaryShapesFor boundaryBlocks

/-- Lengths, weights and results of `W-1`, `W-2` and `W-3` under the Testnet v0
profile. All three are framed, and `W-2` is under 2 MiB on the wire, so weight
alone rejects it. -/
def BoundaryBlocksFor (weight : (SchemeId → Nat) → List TxMeasure → Nat) : Prop :=
  (framedBlock blockW1 = true ∧ blockWireBytes (measures blockW1) = 1972987 ∧
    weight testnetV0ExtraSigWeight (measures blockW1) = 2089795 ∧
    weightValid testnetV0ExtraSigWeight (measures blockW1) = true) ∧
  (framedBlock blockW2 = true ∧ blockWireBytes (measures blockW2) = 1980974 ∧
    weight testnetV0ExtraSigWeight (measures blockW2) = 2098253 ∧
    weightValid testnetV0ExtraSigWeight (measures blockW2) = false) ∧
  (framedBlock blockW3 = true ∧ blockWireBytes (measures blockW3) = 190012 ∧
    weight testnetV0ExtraSigWeight (measures blockW3) = 2097091 ∧
    weightValid testnetV0ExtraSigWeight (measures blockW3) = true)

def BoundaryBlocksStmt : Prop := BoundaryBlocksFor blockWeight

end ConsensusRules.Weight

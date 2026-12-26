import ConsensusRules.SpendSpec

/-!
Test blocks for the `SpendSpec.lean` rules, shared by `SpendProofs.lean`
(kernel-checked expected results) and `ExportSpendVectors.lean`.

`SHA3-256` and `SLH-DSA` are replaced by the toy functions below. They are not
cryptographic. `vectors/spend_vectors.json` is therefore a rule harness and must
never be registered as a consensus vector file (`wave2` §6.1(e)).
-/

namespace ConsensusRules.Spend.Vectors

open WireCodec

/-! ## Toy primitives -/

/-- One 64-bit lane: `x ← (x + b + 1) × 0x100000001b3 mod 2⁶⁴` per byte. -/
def toyLane (seed : Nat) (bs : Bytes) : Nat :=
  bs.foldl (fun x b => (x + b.toNat + 1) * 0x100000001b3 % 2 ^ 64) seed

theorem leBytes_length (k n : Nat) : (leBytes k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [leBytes, ih]

/-- Four lanes with seeds 1 to 4, each written as `u64le`. -/
def toyHash (bs : Bytes) : Hash32 :=
  ⟨leBytes 8 (toyLane 1 bs) ++ leBytes 8 (toyLane 2 bs) ++ leBytes 8 (toyLane 3 bs) ++
    leBytes 8 (toyLane 4 bs), by simp [leBytes_length]⟩

/-- The toy tag `toyHash(0xff ‖ scheme_id ‖ pubkey ‖ message)`. -/
def toyTag (scheme : SchemeId) (pk : FixedBytes 32) (m : Hash32) : Hash32 :=
  toyHash (0xff :: scheme.byte :: (pk.1 ++ m.1))

/-- A toy signature is the tag, then zero bytes. -/
def toySign (scheme : SchemeId) (pk : FixedBytes 32) (m : Hash32) : FixedBytes SIGNATURE_BYTES :=
  ⟨(toyTag scheme pk m).1 ++ List.replicate 7824 0, by
    rw [List.length_append, List.length_replicate, (toyTag scheme pk m).2]; rfl⟩

def toyVerify (scheme : SchemeId) (pk : FixedBytes 32) (m : Hash32)
    (sig : FixedBytes SIGNATURE_BYTES) : Bool :=
  sig.1.take 32 == (toyTag scheme pk m).1

def fill32 (b : UInt8) : FixedBytes 32 := ⟨List.replicate 32 b, List.length_replicate⟩

def toyEnv : Env := ⟨toyHash, toyVerify, fill32 0x99⟩

/-! ## Builders -/

/-- `n` coins of one atom, `1..=MAX_SUPPLY_ATOMS`. -/
def amt (n : Nat) (h : decide (1 ≤ (toU64 n).1 ∧ (toU64 n).1 ≤ MAX_SUPPLY_ATOMS) = true := by decide) :
    Amount := ⟨toU64 n, h⟩

structure Key where
  scheme : SchemeId
  pubkey : FixedBytes 32

def keyA : Key := ⟨.sha2_128s, fill32 0xaa⟩
def keyB : Key := ⟨.shake_128s, fill32 0xbb⟩
/-- `keyA`'s bytes under the other scheme. -/
def keyAShake : Key := ⟨.shake_128s, fill32 0xaa⟩

def payTo (k : Key) (a : Amount) : Spendable :=
  ⟨a, singleSigLockingDigest toyHash k.scheme k.pubkey⟩

def pay (k : Key) (a : Amount) : TxOut := .spendable (payTo k a)

def burn (n : Nat) (h : decide ((toU64 n).1 ≤ MAX_SUPPLY_ATOMS) = true := by decide) : TxOut :=
  .burnData ⟨⟨toU64 n, h⟩, ⟨[0x70, 0x71, 0x72], by decide⟩⟩

def coin (b : UInt8) (v : Nat) : OutPoint := ⟨fill32 b, toU32 v⟩

def input (op : OutPoint) (minAge : Nat := 0) : TxIn := ⟨op, toU32 minAge⟩

def coinbaseTx (height : Nat) (outs : Vec TxOut 0 MAX_TX_OUTPUTS)
    (ok : coinbaseOutputsOk (toU64 height) outs.1 = true) : Transaction :=
  ⟨.coinbase ⟨toU64 height, ⟨[], by decide⟩, outs, ok⟩, ⟨[], by decide⟩, rfl⟩

/-- The witness of input `i`: key `k` signs the message for `prev`. -/
def sign (s : Spend) (prev : List Spendable) (i : Nat) (k : Key) : InputWitness :=
  ⟨k.scheme, k.pubkey, toySign k.scheme k.pubkey
    (if h : prev.length = s.inputs.1.length then inputMessage toyEnv s ⟨prev, h⟩ i k.scheme
     else fill32 0)⟩

/-- A spend whose input `i` is signed by `keys[i]` over the spent outputs `prev`. -/
def spendTx (s : Spend) (prev : List Spendable) (keys : List Key)
    (hk : keys.length = s.inputs.1.length := by rfl) : Transaction :=
  ⟨.spend s, ⟨(keys.zipIdx).map fun (k, i) => sign s prev i k, by
      rw [List.length_map, List.length_zipIdx, hk]; exact ⟨Nat.zero_le _, s.inputs.2.2⟩⟩, by
    simp only [witnessCountOk, List.length_map, List.length_zipIdx, hk, beq_self_eq_true]⟩

/-! ## The set before each block, and the spends -/

/-- The candidate height of the test blocks, and its subsidy. -/
def H0 : Nat := 1000
def SUBSIDY : Nat := 797933162

/-- The largest `u64` height. Its subsidy is 0. -/
def HMAX : Nat := 18446744073709551615

def coinA : Spendable := payTo keyA (amt 5000)
def coinB : Spendable := payTo keyB (amt 7000)
def coinMax : Spendable := payTo keyA (amt 2100000000000000)

/-- `0x01:0` pays `keyA`, 100 blocks deep. `0x02:3` is a coinbase output to
`keyB`, exactly 720 deep. `0x03:0` is one block younger. `0x04` and `0x05`
hold the maximum amount each. `0x06:0` (a coinbase output) and `0x07:0` are
created 99 blocks below the largest `u64` height. -/
def utxo0 : Utxo := [
  (coin 0x01 0, ⟨coinA, 900, false⟩),
  (coin 0x02 3, ⟨coinB, 280, true⟩),
  (coin 0x03 0, ⟨coinB, 281, true⟩),
  (coin 0x04 0, ⟨coinMax, 10, false⟩),
  (coin 0x05 0, ⟨coinMax, 10, false⟩),
  (coin 0x06 0, ⟨coinB, HMAX - 99, true⟩),
  (coin 0x07 0, ⟨coinB, HMAX - 99, false⟩)]

def mkSpend (inputs : Vec TxIn 1 MAX_TX_INPUTS) (outputs : Vec TxOut 1 MAX_TX_OUTPUTS)
    (minHeight : Nat := 0) : Spend := ⟨toU64 minHeight, inputs, outputs⟩

/-- 5,000 + 7,000 in; 9,000 out, 1,000 burned, fee 2,000. -/
def sBoth : Spend := mkSpend ⟨[input (coin 0x01 0), input (coin 0x02 3)], by decide⟩
  ⟨[pay keyB (amt 9000), burn 1000], by decide⟩
def txBoth : Transaction := spendTx sBoth [coinA, coinB] [keyA, keyB]

/-- Spends `0x01:0` alone, with the given locks and amount. Fee 1,000. -/
def sA (minHeight : Nat := 0) (minAge : Nat := 0) (out : TxOut := pay keyA (amt 4000)) : Spend :=
  mkSpend ⟨[input (coin 0x01 0) minAge], by simp [MAX_TX_INPUTS]⟩
    ⟨[out], by simp [MAX_TX_OUTPUTS]⟩ minHeight
def txA (minHeight : Nat := 0) (minAge : Nat := 0) (out : TxOut := pay keyA (amt 4000)) :
    Transaction := spendTx (sA minHeight minAge out) [coinA] [keyA]

/-- Spends output 0 of `txA`, whose output is 4,000. Fee 1,000. -/
def sChild (minAge : Nat := 0) : Spend :=
  mkSpend ⟨[input ⟨txid toyHash (txA).base, toU32 0⟩ minAge], by simp [MAX_TX_INPUTS]⟩
    ⟨[pay keyB (amt 3000)], by decide⟩
def txChild (minAge : Nat := 0) : Transaction :=
  spendTx (sChild minAge) [payTo keyA (amt 4000)] [keyA]

/-- Spends output 0 of `txA` into the given outputs, signed by `k`. -/
def txChildOuts (outs : Vec TxOut 1 MAX_TX_OUTPUTS) (minHeight : Nat := 0) (k : Key := keyA) :
    Transaction :=
  spendTx (mkSpend ⟨[input ⟨txid toyHash (txA).base, toU32 0⟩], by simp [MAX_TX_INPUTS]⟩ outs minHeight)
    [payTo keyA (amt 4000)] [k]

/-- `txChild` carrying a signature for a spend with another output. -/
def txChildAltered : Transaction :=
  ⟨.spend sChild, ⟨(txChildOuts ⟨[pay keyB (amt 2000)], by decide⟩).witness.1, by
    simp [txChildOuts, spendTx, MAX_TX_INPUTS]⟩, rfl⟩

/-- Names output 0 of `txA` twice. -/
def txChildTwice : Transaction :=
  let op : OutPoint := ⟨txid toyHash (txA).base, toU32 0⟩
  spendTx (mkSpend ⟨[input op, input op], by simp [MAX_TX_INPUTS]⟩ ⟨[pay keyB (amt 7000)], by decide⟩)
    [payTo keyA (amt 4000), payTo keyA (amt 4000)] [keyA, keyA]

/-- Spends output 0 of `txA` together with `0x02:3`. -/
def txChildAndB : Transaction :=
  spendTx (mkSpend ⟨[input ⟨txid toyHash (txA).base, toU32 0⟩, input (coin 0x02 3)], by simp [MAX_TX_INPUTS]⟩
      ⟨[pay keyA (amt 11000)], by decide⟩)
    [payTo keyA (amt 4000), coinB] [keyA, keyB]

def sOne (op : OutPoint) (out : TxOut) : Spend :=
  mkSpend ⟨[input op], by simp [MAX_TX_INPUTS]⟩ ⟨[out], by simp [MAX_TX_OUTPUTS]⟩

/-- Spends one 7,000-atom output of `keyB` with a relative lock. -/
def sAged (op : OutPoint) (minAge : Nat) : Spend :=
  mkSpend ⟨[input op minAge], by simp [MAX_TX_INPUTS]⟩ ⟨[pay keyA (amt 7000)], by decide⟩
def txAged (op : OutPoint) (minAge : Nat) : Transaction := spendTx (sAged op minAge) [coinB] [keyB]

/-- Spends `0x01:0` into the given outputs. -/
def txOuts (outs : Vec TxOut 1 MAX_TX_OUTPUTS) : Transaction :=
  spendTx (mkSpend ⟨[input (coin 0x01 0)], by decide⟩ outs) [coinA] [keyA]

/-- Two burns and a payment. -/
def txTwoBurns : Transaction :=
  txOuts ⟨[burn 1000, burn 1000, pay keyA (amt 2000)], by decide⟩

/-- Burns 1,000 in output 0 and pays 3,000 in output 1. Fee 1,000. -/
def txBurnFirst : Transaction :=
  spendTx (mkSpend ⟨[input (coin 0x01 0)], by decide⟩
    ⟨[burn 1000, pay keyA (amt 3000)], by decide⟩) [coinA] [keyA]

/-- Spends output `vout` of `txBurnFirst`. -/
def txAfterBurn (vout : Nat) : Transaction :=
  spendTx (sOne ⟨txid toyHash txBurnFirst.base, toU32 vout⟩ (pay keyB (amt 3000)))
    [payTo keyA (amt 3000)] [keyA]

/-- `txBoth` whose input 0 carries `keyA`'s signature for input 1. -/
def txWrongIndex : Transaction :=
  ⟨.spend sBoth, ⟨[{ sign sBoth [coinA, coinB] 0 keyA with
      signature := (sign sBoth [coinA, coinB] 1 keyA).signature },
    sign sBoth [coinA, coinB] 1 keyB], by decide⟩, rfl⟩

/-- Spends `a` (5,000 to `keyA`) and `b` (7,000 to `keyB`), or the other way round. -/
def txPair (a b : TxIn) (swap : Bool := false) : Transaction :=
  spendTx (mkSpend ⟨[a, b], by simp [MAX_TX_INPUTS]⟩ ⟨[pay keyA (amt 12000)], by decide⟩)
    (if swap then [coinB, coinA] else [coinA, coinB]) (if swap then [keyB, keyA] else [keyA, keyB])
    (by cases swap <;> rfl)

/-- `txBoth` with other witnesses. -/
def txBothWith (w₀ : InputWitness := sign sBoth [coinA, coinB] 0 keyA)
    (w₁ : InputWitness := sign sBoth [coinA, coinB] 1 keyB) : Transaction :=
  ⟨.spend sBoth, ⟨[w₀, w₁], by simp [MAX_TX_INPUTS]⟩, rfl⟩

/-- Spends `op`, a 7,000-atom output of `keyB`, signed by `k`. -/
def txB (op : OutPoint) (outs : Vec TxOut 1 MAX_TX_OUTPUTS := ⟨[pay keyA (amt 7000)], by decide⟩)
    (minHeight : Nat := 0) (k : Key := keyB) : Transaction :=
  spendTx (mkSpend ⟨[input op], by simp [MAX_TX_INPUTS]⟩ outs minHeight) [coinB] [k]

/-- Three payments from `0x01:0`, and a spend of the last one. -/
def txThree : Transaction :=
  txOuts ⟨[pay keyA (amt 1000), pay keyA (amt 1000), pay keyA (amt 3000)], by decide⟩
def txAfterThree : Transaction :=
  spendTx (sOne ⟨txid toyHash txThree.base, toU32 2⟩ (pay keyB (amt 3000))) [payTo keyA (amt 3000)] [keyA]

/-- Spends outputs 0 and 2 of `txThree`. -/
def txTwoOfThree : Transaction :=
  spendTx (mkSpend ⟨[input ⟨txid toyHash txThree.base, toU32 0⟩, input ⟨txid toyHash txThree.base, toU32 2⟩],
      by simp [MAX_TX_INPUTS]⟩ ⟨[pay keyB (amt 4000)], by decide⟩)
    [payTo keyA (amt 1000), payTo keyA (amt 3000)] [keyA, keyA]

/-- A coinbase with two outputs. -/
def cbTwo : Transaction :=
  coinbaseTx H0 ⟨[pay keyA (amt 1), pay keyB (amt 2)], by decide⟩ rfl

/-- `txA` carrying a signature for a spend with another output. -/
def txAltered : Transaction :=
  ⟨.spend sA, ⟨[sign (sA 0 0 (pay keyB (amt 4000))) [coinA] 0 keyA], by decide⟩, rfl⟩

/-- `txB` of `0x02:3` carrying `keyB`'s signature for a spend with another output. -/
def txBAltered : Transaction :=
  ⟨.spend (sOne (coin 0x02 3) (pay keyA (amt 7000))),
    ⟨[sign (sOne (coin 0x02 3) (pay keyA (amt 6000))) [coinB] 0 keyB], by simp [MAX_TX_INPUTS]⟩, rfl⟩

/-- `txA` signed as if the spent output held 6,000: a host that lies about an
input amount. -/
def txLiedAmount : Transaction :=
  ⟨.spend sA, ⟨[sign sA [payTo keyA (amt 6000)] 0 keyA], by decide⟩, rfl⟩

def cb (n : Nat) (h : decide (1 ≤ (toU64 n).1 ∧ (toU64 n).1 ≤ MAX_SUPPLY_ATOMS) = true := by decide) :
    Transaction := coinbaseTx H0 ⟨[pay keyA (amt n h)], by simp [MAX_TX_OUTPUTS]⟩ rfl
def cbEmpty (height : Nat := H0) : Transaction :=
  coinbaseTx height ⟨[], by decide⟩ (by simp [coinbaseOutputsOk])

structure Row where
  name : String
  height : Nat := H0
  txs : BlockTxs
  /-- Written by hand from the wave 2 text, not computed. -/
  valid : Bool

/-- Every case starts from `utxo0`. -/
def rows : List Row := [
  -- §4.3 coinbase bound
  { name := "claim subsidy and fee", txs := [cb (SUBSIDY + 2000), txBoth], valid := true },
  { name := "claim one atom too many", txs := [cb (SUBSIDY + 2001), txBoth], valid := false },
  { name := "claim nothing", txs := [cbEmpty, txBoth], valid := true },
  { name := "claim subsidy without spends", txs := [cb SUBSIDY], valid := true },
  { name := "claim above subsidy without spends", txs := [cb (SUBSIDY + 1)], valid := false },
  { name := "claim the fees of two spends", txs := [cb (SUBSIDY + 2000), txA, txChild],
    valid := true },
  { name := "claim one atom above two fees", txs := [cb (SUBSIDY + 2001), txA, txChild],
    valid := false },
  -- §4.2 block structure
  { name := "coinbase height too low", txs := [cbEmpty 999], valid := false },
  { name := "coinbase height too high", txs := [cbEmpty 1001], valid := false },
  { name := "height zero", height := 0, txs := [cbEmpty 0], valid := false },
  { name := "no transactions", txs := [], valid := false },
  { name := "no coinbase", txs := [txBoth], valid := false },
  { name := "coinbase after a spend", txs := [txBoth, cbEmpty], valid := false },
  { name := "two coinbases", txs := [cbEmpty, cbEmpty], valid := false },
  -- §4.2 OutPoint uniqueness and order
  { name := "same input twice in one spend",
    txs := [cbEmpty, spendTx (mkSpend ⟨[input (coin 0x01 0), input (coin 0x01 0)], by decide⟩
      ⟨[pay keyA (amt 9000)], by decide⟩) [coinA, coinA] [keyA, keyA]], valid := false },
  { name := "same input in two spends", txs := [cbEmpty, txA, txBoth], valid := false },
  { name := "missing input", txs := [cbEmpty, spendTx (sOne (coin 0x01 1) (pay keyA (amt 4000)))
      [coinA] [keyA]], valid := false },
  { name := "spend an output of the same block", txs := [cbEmpty, txA, txChild], valid := true },
  { name := "spend it before it is created", txs := [cbEmpty, txChild, txA], valid := false },
  { name := "spend it with a one-block relative lock", txs := [cbEmpty, txA, txChild 1],
    valid := false },
  { name := "spend the coinbase of the same block",
    txs := [cb 5000, spendTx (sOne ⟨txid toyHash (cb 5000).base, toU32 0⟩ (pay keyA (amt 4000)))
      [coinA] [keyA]], valid := false },
  { name := "spend output 1 after a burn in output 0", txs := [cbEmpty, txBurnFirst, txAfterBurn 1],
    valid := true },
  { name := "spend the burn in output 0", txs := [cbEmpty, txBurnFirst, txAfterBurn 0],
    valid := false },
  -- §4.2 at most one `BurnData` output per transaction
  { name := "one burn and a payment",
    txs := [cbEmpty, txOuts ⟨[burn 2000, pay keyA (amt 2000)], by decide⟩], valid := true },
  { name := "two burns and a payment", txs := [cbEmpty, txTwoBurns], valid := false },
  { name := "two burns of zero atoms",
    txs := [cbEmpty, txOuts ⟨[burn 0, pay keyA (amt 4000), burn 0], by decide⟩], valid := false },
  { name := "one burn in each of two spends",
    txs := [cbEmpty, txA 0 0 (burn 5000), spendTx (sOne (coin 0x02 3) (burn 7000)) [coinB] [keyB]],
    valid := true },
  -- §4.3 value
  { name := "outputs equal inputs", txs := [cbEmpty, txA 0 0 (pay keyA (amt 5000))], valid := true },
  { name := "outputs exceed inputs by one", txs := [cbEmpty, txA 0 0 (pay keyA (amt 5001))],
    valid := false },
  { name := "burn everything", txs := [cbEmpty, txA 0 0 (burn 5000)], valid := true },
  { name := "burn one atom too many", txs := [cbEmpty, txA 0 0 (burn 5001)], valid := false },
  { name := "inputs above the supply cap",
    txs := [cbEmpty, spendTx (mkSpend ⟨[input (coin 0x04 0), input (coin 0x05 0)], by decide⟩
      ⟨[pay keyA (amt 1)], by decide⟩) [coinMax, coinMax] [keyA, keyA]], valid := false },
  { name := "inputs and outputs at the supply cap",
    txs := [cbEmpty, spendTx (sOne (coin 0x04 0) (pay keyA (amt 2100000000000000))) [coinMax] [keyA]],
    valid := true },
  { name := "outputs above the supply cap",
    txs := [cbEmpty, spendTx (mkSpend ⟨[input (coin 0x04 0)], by decide⟩
      ⟨[pay keyA (amt 2100000000000000), pay keyA (amt 1)], by decide⟩) [coinMax] [keyA]],
    valid := false },
  -- §4.3 height locks
  { name := "min_spend_height reached", txs := [cbEmpty, txA 1000], valid := true },
  { name := "min_spend_height one above", txs := [cbEmpty, txA 1001], valid := false },
  { name := "min_spend_height u64 max", txs := [cbEmpty, txA 18446744073709551615], valid := false },
  { name := "min_input_age_blocks reached", txs := [cbEmpty, txA 0 100], valid := true },
  { name := "min_input_age_blocks one above", txs := [cbEmpty, txA 0 101], valid := false },
  { name := "min_input_age_blocks u32 max", txs := [cbEmpty, txA 0 4294967295], valid := false },
  { name := "coinbase output at 720 blocks",
    txs := [cbEmpty, spendTx (sOne (coin 0x02 3) (pay keyA (amt 7000))) [coinB] [keyB]],
    valid := true },
  { name := "coinbase output at 719 blocks",
    txs := [cbEmpty, spendTx (sOne (coin 0x03 0) (pay keyA (amt 7000))) [coinB] [keyB]],
    valid := false },
  { name := "coinbase output with a met relative lock", txs := [cbEmpty, txAged (coin 0x02 3) 720],
    valid := true },
  { name := "coinbase output with an unmet relative lock",
    txs := [cbEmpty, txAged (coin 0x02 3) 721], valid := false },
  -- §4.3 the same sums at the largest height, where `u64` addition would wrap
  { name := "min_input_age_blocks reached at u64 max", height := HMAX,
    txs := [cbEmpty HMAX, txAged (coin 0x07 0) 99], valid := true },
  { name := "min_input_age_blocks one above at u64 max", height := HMAX,
    txs := [cbEmpty HMAX, txAged (coin 0x07 0) 100], valid := false },
  { name := "immature coinbase output at u64 max", height := HMAX,
    txs := [cbEmpty HMAX, txAged (coin 0x06 0) 0], valid := false },
  { name := "output from a later height", txs := [cbEmpty, txAged (coin 0x07 0) 0],
    valid := false },
  -- §4.4 authorization
  { name := "negative vector: valid signature by another key",
    txs := [cbEmpty, spendTx sA [coinA] [⟨.sha2_128s, fill32 0xbb⟩]], valid := false },
  { name := "negative vector: scheme 0x02 over a 0x01 commitment",
    txs := [cbEmpty, spendTx sA [coinA] [keyAShake]], valid := false },
  { name := "signature for another input index", txs := [cbEmpty, txWrongIndex], valid := false },
  { name := "signature for other outputs", txs := [cbEmpty, txAltered], valid := false },
  { name := "signature for another input amount", txs := [cbEmpty, txLiedAmount], valid := false },
  -- Every input is checked, not only the first or the last
  { name := "input 0 of two signed by another key",
    txs := [cbEmpty, txBothWith (w₀ := sign sBoth [coinA, coinB] 0 keyB)], valid := false },
  { name := "input 1 of two signed by another key",
    txs := [cbEmpty, txBothWith (w₁ := sign sBoth [coinA, coinB] 1 keyA)], valid := false },
  { name := "input 1 with the signature for input 0",
    txs := [cbEmpty, txBothWith (w₁ := { sign sBoth [coinA, coinB] 1 keyB with
      signature := (sign sBoth [coinA, coinB] 0 keyB).signature })], valid := false },
  { name := "both relative locks met",
    txs := [cbEmpty, txPair (input (coin 0x01 0) 100) (input (coin 0x02 3) 720)], valid := true },
  { name := "relative lock of input 0 unmet",
    txs := [cbEmpty, txPair (input (coin 0x01 0) 101) (input (coin 0x02 3))], valid := false },
  { name := "relative lock of input 1 unmet",
    txs := [cbEmpty, txPair (input (coin 0x01 0)) (input (coin 0x02 3) 721)], valid := false },
  { name := "immature coinbase output at input 0",
    txs := [cbEmpty, txPair (input (coin 0x03 0)) (input (coin 0x01 0)) true], valid := false },
  { name := "immature coinbase output at input 1",
    txs := [cbEmpty, txPair (input (coin 0x01 0)) (input (coin 0x03 0))], valid := false },
  { name := "input 0 missing",
    txs := [cbEmpty, txPair (input (coin 0x01 1)) (input (coin 0x02 3))], valid := false },
  { name := "input 1 missing",
    txs := [cbEmpty, txPair (input (coin 0x01 0)) (input (coin 0x02 2))], valid := false },
  -- Every `Spend` is checked, not only the first
  { name := "two spends", txs := [cbEmpty, txA, txB (coin 0x02 3)], valid := true },
  { name := "second spend signed by another key",
    txs := [cbEmpty, txA, txB (coin 0x02 3) (k := keyA)], valid := false },
  { name := "second spend below its min_spend_height",
    txs := [cbEmpty, txA, txB (coin 0x02 3) (minHeight := 1001)], valid := false },
  { name := "second spend with an unmet relative lock",
    txs := [cbEmpty, txA, txAged (coin 0x02 3) 721], valid := false },
  { name := "second spend of an immature coinbase output",
    txs := [cbEmpty, txA, txB (coin 0x03 0)], valid := false },
  { name := "second spend with two burns",
    txs := [cbEmpty, txA, txB (coin 0x02 3) ⟨[burn 1, burn 1], by decide⟩], valid := false },
  { name := "second spend pays more than its input",
    txs := [cbEmpty, txA, txB (coin 0x02 3) ⟨[pay keyA (amt 7001)], by decide⟩], valid := false },
  { name := "second spend with a signature for other outputs", txs := [cbEmpty, txA, txBAltered],
    valid := false },
  { name := "coinbase after a valid spend", txs := [cbEmpty, txA, cbEmpty], valid := false },
  -- An invalid `Spend` is not excused by a valid one after it
  { name := "first of two spends signed by another key",
    txs := [cbEmpty, spendTx sA [coinA] [⟨.sha2_128s, fill32 0xbb⟩], txB (coin 0x02 3)], valid := false },
  { name := "first of two spends with a signature for other outputs",
    txs := [cbEmpty, txAltered, txB (coin 0x02 3)], valid := false },
  { name := "first of two spends below its min_spend_height",
    txs := [cbEmpty, txA 1001, txB (coin 0x02 3)], valid := false },
  { name := "first of two spends with an unmet relative lock",
    txs := [cbEmpty, txA 0 101, txB (coin 0x02 3)], valid := false },
  { name := "first of two spends of an immature coinbase output",
    txs := [cbEmpty, txB (coin 0x03 0), txA], valid := false },
  { name := "first of two spends with two burns",
    txs := [cbEmpty, txTwoBurns, txB (coin 0x02 3)], valid := false },
  { name := "first of two spends pays more than its input",
    txs := [cbEmpty, txA 0 0 (pay keyA (amt 5001)), txB (coin 0x02 3)], valid := false },
  { name := "coinbase before a valid spend", txs := [cbEmpty, cbEmpty, txA], valid := false },
  -- An output of the same block is spent under the same rules
  { name := "output of the same block signed by another key",
    txs := [cbEmpty, txA, txChildOuts ⟨[pay keyB (amt 3000)], by decide⟩ (k := keyB)], valid := false },
  { name := "output of the same block with a signature for other outputs",
    txs := [cbEmpty, txA, txChildAltered], valid := false },
  { name := "output of the same block below min_spend_height",
    txs := [cbEmpty, txA, txChildOuts ⟨[pay keyB (amt 3000)], by decide⟩ 1001], valid := false },
  { name := "output of the same block into two burns",
    txs := [cbEmpty, txA, txChildOuts ⟨[burn 1, burn 1], by decide⟩], valid := false },
  { name := "output of the same block pays more than it holds",
    txs := [cbEmpty, txA, txChildOuts ⟨[pay keyB (amt 4001)], by decide⟩], valid := false },
  { name := "output of the same block in two spends",
    txs := [cbEmpty, txA, txChild, txChildOuts ⟨[pay keyB (amt 2000)], by decide⟩], valid := false },
  { name := "output of the same block twice in one spend", txs := [cbEmpty, txA, txChildTwice],
    valid := false },
  { name := "spend an output of the same block with an older one", txs := [cbEmpty, txA, txChildAndB],
    valid := true },
  { name := "spend two outputs of one transaction", txs := [cbEmpty, txThree, txTwoOfThree],
    valid := true },
  -- Every output is created
  { name := "spend output 2", txs := [cbEmpty, txThree, txAfterThree], valid := true },
  { name := "coinbase with two outputs", txs := [cbTwo], valid := true }]

end ConsensusRules.Spend.Vectors

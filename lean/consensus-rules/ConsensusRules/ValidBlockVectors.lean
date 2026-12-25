import ConsensusRules.ValidBlockSpec
import ConsensusRules.SpendVectors

/-!
Test blocks for `ValidBlockSpec.lean`, shared by `ValidBlockFaults.lean`,
`ValidBlockGenesisFaults.lean` and `ValidBlockNonvacuity.lean`
(kernel-checked expected results) and `ExportValidBlockVectors.lean`.

`SHA3-256`, `BLAKE3` and `SLH-DSA` are replaced by toy functions. They are not
cryptographic. `vectors/valid_block_vectors.json` is therefore a rule harness
and must never be registered as a consensus vector file (`wave2` §6.1(e)).

Every invalid row, except the last of `rows`, breaks one rule and meets all
others: the header is mined again after each change, and the roots are computed
from the changed body.
-/

namespace ConsensusRules.ValidBlock.Vectors

open WireCodec
open ConsensusRules.Spend (Env Utxo toU32 toU64 inputMessage)
open ConsensusRules.Spend.Vectors (toyVerify toySign fill32 amt burn pay payTo coin input Key
  keyA keyB mkSpend coinbaseTx)

/-! ## Toy network -/

/-- `k n`, with `n` evaluated first. -/
def force {α : Type} (n : Nat) (k : Nat → α) : α :=
  match n with
  | 0 => k 0
  | m + 1 => k (m + 1)

theorem force_eq {α : Type} (n : Nat) (k : Nat → α) : force n k = k n := by cases n <;> rfl

/-- `List.foldl` that evaluates each step first. -/
def strictFold (f : Nat → UInt8 → Nat) (bs : Bytes) : Nat → Nat :=
  bs.foldr (fun b k x => force (f x b) k) fun x => x

theorem strictFold_eq (f : Nat → UInt8 → Nat) (bs : Bytes) (x : Nat) :
    strictFold f bs x = bs.foldl f x := by
  induction bs generalizing x with
  | nil => rfl
  | cons b bs ih => exact (force_eq _ _).trans (ih _)

/-- One byte of `toyLane`. -/
def laneStep (x : Nat) (b : UInt8) : Nat := (x + b.toNat + 1) * 0x100000001b3 % 2 ^ 64

theorem laneStep_lt (x : Nat) (b : UInt8) : laneStep x b < 2 ^ 64 :=
  Nat.mod_lt _ (Nat.two_pow_pos 64)

/-- Four lanes in one number, 128 bits each, so that the kernel goes through the
bytes once instead of four times. -/
def pack (a b c d : Nat) : Nat := a + 2 ^ 128 * (b + 2 ^ 128 * (c + 2 ^ 128 * d))

/-- One byte of all four lanes. -/
def packedStep (x : Nat) (b : UInt8) : Nat :=
  ((x + (b.toNat + 1) * pack 1 1 1 1) * 0x100000001b3) &&&
    pack (2 ^ 64 - 1) (2 ^ 64 - 1) (2 ^ 64 - 1) (2 ^ 64 - 1)

theorem land_split {a m : Nat} (r s : Nat) (ha : a < 2 ^ 128) (hm : m < 2 ^ 128) :
    (a + 2 ^ 128 * r) &&& (m + 2 ^ 128 * s) = (a &&& m) + 2 ^ 128 * (r &&& s) := by
  have h1 := Nat.and_mod_two_pow (a := a + 2 ^ 128 * r) (b := m + 2 ^ 128 * s) (n := 128)
  have h2 := Nat.and_div_two_pow (a := a + 2 ^ 128 * r) (b := m + 2 ^ 128 * s) (n := 128)
  rw [Nat.add_mul_mod_self_left, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt ha,
    Nat.mod_eq_of_lt hm] at h1
  rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos 128), Nat.add_mul_div_left _ _ (Nat.two_pow_pos 128),
    Nat.div_eq_of_lt ha, Nat.div_eq_of_lt hm, Nat.zero_add, Nat.zero_add] at h2
  rw [← h1, ← h2]
  exact (Nat.mod_add_div _ _).symm

theorem packedStep_eq {a b c d : Nat} (v : UInt8) (ha : a < 2 ^ 64) (hb : b < 2 ^ 64)
    (hc : c < 2 ^ 64) :
    packedStep (pack a b c d) v = pack (laneStep a v) (laneStep b v) (laneStep c v) (laneStep d v) := by
  have hv : v.toNat < 256 := v.toNat_lt
  have low {x : Nat} (hx : x < 2 ^ 64) : (x + v.toNat + 1) * 0x100000001b3 < 2 ^ 128 := by omega
  have e : (pack a b c d + (v.toNat + 1) * pack 1 1 1 1) * 0x100000001b3 =
      pack ((a + v.toNat + 1) * 0x100000001b3) ((b + v.toNat + 1) * 0x100000001b3)
        ((c + v.toNat + 1) * 0x100000001b3) ((d + v.toNat + 1) * 0x100000001b3) := by
    simp only [pack]; omega
  have hm : 2 ^ 64 - 1 < 2 ^ 128 := by decide
  rw [packedStep, e]
  simp only [pack]
  rw [land_split _ _ (low ha) hm, land_split _ _ (low hb) hm, land_split _ _ (low hc) hm]
  simp only [Nat.and_two_pow_sub_one_eq_mod, laneStep]

/-- The induction over the bytes, without any number in it. With `2 ^ 64` in the
goal, one of the external checkers gives up. -/
theorem foldl_pack {pk : Nat → Nat → Nat → Nat → Nat} {step lane : Nat → UInt8 → Nat}
    {ok : Nat → Prop} (hok : ∀ x v, ok (lane x v))
    (h : ∀ a b c d v, ok a → ok b → ok c →
      step (pk a b c d) v = pk (lane a v) (lane b v) (lane c v) (lane d v)) (bs : Bytes) :
    ∀ a b c d, ok a → ok b → ok c →
      bs.foldl step (pk a b c d) =
          pk (bs.foldl lane a) (bs.foldl lane b) (bs.foldl lane c) (bs.foldl lane d) ∧
        ok (bs.foldl lane a) ∧ ok (bs.foldl lane b) ∧ ok (bs.foldl lane c) := by
  induction bs with
  | nil => exact fun a b c d ha hb hc => ⟨rfl, ha, hb, hc⟩
  | cons v bs ih =>
    intro a b c d ha hb hc
    simp only [List.foldl_cons]
    rw [h a b c d v ha hb hc]
    exact ih _ _ _ _ (hok a v) (hok b v) (hok c v)

def strictBytes (bs : Bytes) : Bytes :=
  force (strictFold packedStep bs (pack 1 2 3 4)) fun x =>
    leBytes 8 (x % 2 ^ 128) ++ leBytes 8 (x / 2 ^ 128 % 2 ^ 128) ++
      leBytes 8 (x / 2 ^ 256 % 2 ^ 128) ++ leBytes 8 (x / 2 ^ 384)

theorem strictBytes_eq (bs : Bytes) : strictBytes bs = (Spend.Vectors.toyHash bs).1 := by
  have unpack {a b c d : Nat} (ha : a < 2 ^ 64) (hb : b < 2 ^ 64) (hc : c < 2 ^ 64) :
      pack a b c d % 2 ^ 128 = a ∧ pack a b c d / 2 ^ 128 % 2 ^ 128 = b ∧
        pack a b c d / 2 ^ 256 % 2 ^ 128 = c ∧ pack a b c d / 2 ^ 384 = d := by
    simp only [pack]; omega
  obtain ⟨h, ha, hb, hc⟩ := foldl_pack (pk := pack) (step := packedStep) (lane := laneStep)
    (ok := fun x => x < 2 ^ 64) laneStep_lt (fun _ _ _ _ v => packedStep_eq v) bs 1 2 3 4
    (by decide) (by decide) (by decide)
  obtain ⟨h1, h2, h3, h4⟩ := unpack (d := bs.foldl laneStep 4) ha hb hc
  rw [strictBytes, force_eq, strictFold_eq, h, h1, h2, h3, h4]
  rfl

/-- The toy hash of `SpendVectors.lean`, evaluated byte by byte. The kernel
takes far too long on the original when it hashes a whole signature. -/
def toyHash (bs : Bytes) : Hash32 :=
  ⟨strictBytes bs, (congrArg List.length (strictBytes_eq bs)).trans (Spend.Vectors.toyHash bs).2⟩

theorem toyHash_eq : toyHash = Spend.Vectors.toyHash :=
  funext fun bs => Subtype.ext (strictBytes_eq bs)

/-- The toy hash under another first byte, so that it is not `SHA3-256`'s stand-in. -/
def toyBlake3 (bs : Bytes) : Hash32 := toyHash (0xb3 :: bs)

/-- A timestamp. Every use below is at most `2⁴⁰`. -/
def ts (t : Nat) : Timestamp :=
  if h : decide ((toU64 t).1 ≤ WireCodec.MAX_CONSENSUS_TIMESTAMP) = true then ⟨toU64 t, h⟩
  else ⟨toU64 0, rfl⟩

/-- A canonical `n_bits`. Every use below is canonical. -/
def bits (n : Nat) : NBits :=
  if h : WireCodec.canonicalNBits (toU32 n).1 = true then ⟨toU32 n, h⟩
  else ⟨toU32 0x01010000, by decide +kernel⟩

def nonce (n : Nat) : Hash32 := ⟨leBytes 32 n, by simp [Spend.Vectors.leBytes_length]⟩

def txRootOf (txs : Vec Transaction 1 MAX_BLOCK_TXS) : Hash32 :=
  txMerkleRoot toyHash (txs.map fun t => txid toyHash t.base)

def witnessRootOf (txs : Vec Transaction 1 MAX_BLOCK_TXS) : Hash32 :=
  witnessCommitmentRoot toyHash (txs.map (wtxid toyHash))

/-- A block whose roots match its body. -/
def blockOf (prev : Hash32) (time nBits : Nat) (txs : Vec Transaction 1 MAX_BLOCK_TXS) : Block :=
  ⟨⟨zeroHash, prev, txRootOf txs, witnessRootOf txs, ts time, bits nBits⟩, txs⟩

/-! ## Genesis -/

/-- The genesis target is `2²⁵¹`, so about one nonce in 32 is a proof of work. -/
def GENESIS_NBITS : Nat := 0x20080000
def GENESIS_TIME : Nat := 1000000

def one (t : Transaction) : Vec Transaction 1 MAX_BLOCK_TXS := ⟨[t], by simp [MAX_BLOCK_TXS]⟩

/-- A coinbase that claims nothing. -/
def cbNone (height : Nat) : Transaction :=
  coinbaseTx height ⟨[], by decide⟩ (by simp [coinbaseOutputsOk])

def genesis : Block := blockOf zeroHash GENESIS_TIME GENESIS_NBITS (one (cbNone 0))

/-- The network that pins `id`, with the surcharges `s1` and `s2` for the schemes. -/
def netFor (id : Hash32) (s1 : Nat := 0) (s2 : Nat := 0) : Network where
  env := ⟨toyHash, toyVerify, id⟩
  blake3 := toyBlake3
  extraSigWeight
    | .slhDsaSha2_128s => s1
    | .slhDsaShake_128s => s2

def genesisId : Hash32 := blockId toyHash genesis.header
def net : Network := netFor genesisId

/-! ## Mining -/

def meets (h : BlockHeader) : Bool := powValid (powHash net.env.hash net.blake3 h).1 (nBitsOf h)

/-- The nonces below were found by counting up from 0 with `meets`. They are
written down so that the kernel does not repeat the search. `rows_mined` checks
them. -/
def mine (n : Nat) (b : Block) : Block := { b with header := { b.header with nonce := nonce n } }

def tipId (st : ChainState) : Hash32 :=
  match st.headers.getLast? with
  | some h => blockId toyHash h
  | none => zeroHash

def tipTime (st : ChainState) : Nat :=
  match st.headers.getLast? with
  | some h => timestampOf h
  | none => 0

/-- The `n_bits` that the next block needs. -/
def nextBits (st : ChainState) : Nat :=
  compress (expectedTarget GENESIS_NBITS GENESIS_TIME (tipTime st) st.headers.length)

/-- A block after `st` that is not mined yet. -/
def template (st : ChainState) (time : Nat) (txs : Vec Transaction 1 MAX_BLOCK_TXS) : Block :=
  blockOf (tipId st) time (nextBits st) txs

/-! ## Two chains of 12 blocks -/

def genesisState : ChainState := ⟨[genesis.header], []⟩

/-- Heights 1 and up, each with an empty coinbase, at the given times and with
the given nonces. -/
def buildChain (blocks : List (Nat × Nat)) : ChainState × List Block :=
  blocks.foldl (fun (st, bs) (t, n) =>
      let b := mine n (template st t (one (cbNone st.headers.length)))
      (⟨st.headers ++ [b.header], []⟩, bs ++ [b]))
    (genesisState, [genesis])

/-- Blocks come every 100 s, faster than the schedule, so the target falls. The
last one is 50 s after its parent. -/
def steadyBlocks : List (Nat × Nat) :=
  [(1000100, 34), (1000200, 23), (1000300, 9), (1000400, 19), (1000500, 39), (1000600, 11),
    (1000700, 18), (1000800, 1), (1000900, 17), (1001000, 29), (1001050, 11)]

/-- Heights 6 to 11 share one second. That is the limit (§3.2). -/
def equalBlocks : List (Nat × Nat) :=
  [(1000100, 34), (1000200, 23), (1000300, 9), (1000400, 19), (1000500, 39), (1000600, 11),
    (1000600, 13), (1000600, 51), (1000600, 4), (1000600, 34), (1000600, 18)]

def steady : ChainState × List Block := buildChain steadyBlocks
def equalChain : ChainState × List Block := buildChain equalBlocks

/-- `0x01:0` pays 5,000 to `keyA` and `0x02:0` pays 7,000 to `keyB`, both from
height 5. Real coins this young would be immature coinbase outputs. The rows
start from this set so that they need no chain of 720 blocks. -/
def coins : Utxo := [
  (coin 0x01 0, ⟨payTo keyA (amt 5000), 5, false⟩),
  (coin 0x02 0, ⟨payTo keyB (amt 7000), 5, false⟩)]

def start : ChainState := { steady.1 with utxo := coins }
def equalStart : ChainState := equalChain.1

/-! ## Transactions at height 12 -/

/-- `subsidyAtHeight 12`, from the formula with exact integers. -/
def SUBSIDY12 : Nat := 798532829

def cb12 (atoms : Nat)
    (h : decide (1 ≤ (toU64 atoms).1 ∧ (toU64 atoms).1 ≤ MAX_SUPPLY_ATOMS) = true := by decide) :
    Transaction := coinbaseTx 12 ⟨[pay keyA (amt atoms h)], by simp [MAX_TX_OUTPUTS]⟩ rfl

/-- Spends `op`, which holds `prev`, into `outs`. Signed by `k` for the network
that pins `id`. -/
def spendOne (op : OutPoint) (prev : Spendable) (k : Key) (outs : Vec TxOut 1 MAX_TX_OUTPUTS)
    (id : Hash32 := genesisId) : Transaction :=
  let s := mkSpend ⟨[input op], by simp [MAX_TX_INPUTS]⟩ outs
  ⟨.spend s, ⟨[⟨k.scheme, k.pubkey, toySign k.scheme k.pubkey
    (inputMessage ⟨toyHash, toyVerify, id⟩ s ⟨[prev], rfl⟩ 0 k.scheme)⟩], by simp [MAX_TX_INPUTS]⟩, rfl⟩

/-- 5,000 in, 4,000 out, fee 1,000, scheme `0x01`. -/
def payA : Transaction :=
  spendOne (coin 0x01 0) (payTo keyA (amt 5000)) keyA ⟨[pay keyB (amt 4000)], by decide⟩
/-- 7,000 in, 6,000 out and 500 burned, fee 500, scheme `0x02`. -/
def payB : Transaction :=
  spendOne (coin 0x02 0) (payTo keyB (amt 7000)) keyB ⟨[burn 500, pay keyA (amt 6000)], by decide⟩
/-- `payA` signed for another network. -/
def payOtherNet : Transaction :=
  spendOne (coin 0x01 0) (payTo keyA (amt 5000)) keyA ⟨[pay keyB (amt 4000)], by decide⟩ (fill32 0x99)
/-- Spends an `OutPoint` that does not exist. -/
def payMissing : Transaction :=
  spendOne (coin 0x01 1) (payTo keyA (amt 5000)) keyA ⟨[pay keyB (amt 4000)], by decide⟩

/-- `payA` and `payB` as one spend: 12,000 in, 10,000 out, fee 2,000, one
signature of each scheme. -/
def payTogether : Transaction :=
  let s := mkSpend ⟨[input (coin 0x01 0), input (coin 0x02 0)], by decide⟩
    ⟨[pay keyA (amt 10000)], by decide⟩
  let sig (i : Nat) (k : Key) : InputWitness := ⟨k.scheme, k.pubkey, toySign k.scheme k.pubkey
    (inputMessage net.env s ⟨[payTo keyA (amt 5000), payTo keyB (amt 7000)], rfl⟩ i k.scheme)⟩
  ⟨.spend s, ⟨[sig 0 keyA, sig 1 keyB], by simp [MAX_TX_INPUTS]⟩, rfl⟩

/-- The coinbase, then `rest`. -/
def body (cb : Transaction) (rest : List Transaction)
    (h : (cb :: rest).length ≤ MAX_BLOCK_TXS := by decide) : Vec Transaction 1 MAX_BLOCK_TXS :=
  ⟨cb :: rest, by simp, h⟩

/-! ## Rows -/

structure Row where
  name : String
  net : Network := net
  st : ChainState := start
  block : Block
  /-- The bytes, where they are not the encoding of `block`. -/
  raw : Option Bytes := none
  /-- Written by hand from the wave 2 text, not computed. -/
  valid : Bool

def Row.bytes (r : Row) : Bytes := r.raw.getD (blockCodec.encode r.block)

def TIME : Nat := 1001150

/-- A block at height 12 of `start` with the nonce `n`. `edit` changes the header
before mining. -/
def cand (n : Nat) (txs : Vec Transaction 1 MAX_BLOCK_TXS := one (cb12 SUBSIDY12))
    (time : Nat := TIME) (edit : BlockHeader → BlockHeader := id) : Block :=
  let b := template start time txs
  mine n { b with header := edit b.header }

def candEqual (n time : Nat) : Block := mine n (template equalStart time (one (cbNone 12)))

/-- The ID of the grandparent. -/
def grandparentId : Hash32 :=
  match start.headers[10]? with
  | some h => blockId toyHash h
  | none => zeroHash

/-- Both spends of the set: 144 + 1 header and count bytes, 53 for the coinbase,
7,987 for `payA`, 8,000 for `payB`, and 471 for each of three `Spendable`
outputs. The `BurnData` output adds no surcharge. -/
def bothTxs : Vec Transaction 1 MAX_BLOCK_TXS := body (cb12 (SUBSIDY12 + 1500)) [payA, payB]
def BOTH_WEIGHT : Nat := 144 + 1 + 53 + 7987 + 8000 + 3 * 471
/-- The surcharge that brings that block to exactly `W_MAX`. -/
def FILL : Nat := 2097152 - BOTH_WEIGHT

/-- The same for `payTogether`: 144 + 1 header and count bytes, 12 for the
coinbase, 15,917 for `payTogether` and 471 for its output. -/
def TOGETHER_FILL : Nat := 2097152 - (144 + 1 + 12 + 15917 + 471)

def rows : List Row := [
  { name := "coinbase only", block := cand 14, valid := true },
  { name := "two spends and all fees", block := cand 81 bothTxs, valid := true },
  -- §2.1, §4.2 encoding
  { name := "empty", block := cand 14, raw := some [], valid := false },
  { name := "trailing byte", block := cand 14,
    raw := some (blockCodec.encode (cand 14) ++ [0x00]), valid := false },
  { name := "last byte missing", block := cand 14,
    raw := some (blockCodec.encode (cand 14)).dropLast, valid := false },
  -- §3.1 linkage
  { name := "prev_hash of the grandparent",
    block := cand 25 (edit := fun h => { h with prevHash := grandparentId }), valid := false },
  -- §3.2 timestamps. The parent has 1001050 and the median is 1000600.
  { name := "timestamp of the parent", block := cand 82 (time := 1001050), valid := true },
  { name := "timestamp one second before the parent", block := cand 1 (time := 1001049), valid := false },
  { name := "seventh block in one second", st := equalStart, block := candEqual 7 1000600, valid := false },
  { name := "one second after six equal timestamps", st := equalStart, block := candEqual 47 1000601,
    valid := true },
  { name := "timestamp 2^40", block := cand 1 (time := 2 ^ 40), valid := true },
  { name := "timestamp 2^40 + 1", block := cand 1 (time := 2 ^ 40),
    raw := some (let b := blockCodec.encode (cand 1 (time := 2 ^ 40))
      b.take 128 ++ [0x01] ++ b.drop 129), valid := false },
  -- §3.3 difficulty and proof of work
  { name := "n_bits of genesis",
    block := cand 9 (edit := fun h => { h with nBits := bits GENESIS_NBITS }), valid := false },
  { name := "n_bits one step harder than required",
    block := cand 71 (edit := fun h => { h with nBits := bits (nextBits start - 1) }), valid := false },
  -- Above its own target, but not above the parent's or any other earlier one.
  { name := "proof of work above the target",
    block := cand 330010, valid := false },
  -- §2.1 commitments
  { name := "tx_merkle_root of another body", block := cand 28 (edit := fun h =>
      { h with txMerkleRoot := txRootOf (one (cbNone 12)) }), valid := false },
  { name := "witness_commitment_root of another body", block := cand 4 (edit := fun h =>
      { h with witnessCommitmentRoot := witnessRootOf (one (cbNone 12)) }), valid := false },
  -- §4.5 weight
  { name := "scheme 0x01 surcharge up to the limit", net := netFor genesisId FILL 0,
    block := cand 81 bothTxs, valid := true },
  { name := "scheme 0x01 surcharge one above the limit", net := netFor genesisId (FILL + 1) 0,
    block := cand 81 bothTxs, valid := false },
  { name := "scheme 0x02 surcharge up to the limit", net := netFor genesisId 0 FILL,
    block := cand 81 bothTxs, valid := true },
  { name := "scheme 0x02 surcharge one above the limit", net := netFor genesisId 0 (FILL + 1),
    block := cand 81 bothTxs, valid := false },
  { name := "surcharge of a second signature up to the limit",
    net := netFor genesisId 0 TOGETHER_FILL,
    block := cand 9 (body (cbNone 12) [payTogether]), valid := true },
  { name := "surcharge of a second signature one above the limit",
    net := netFor genesisId 0 (TOGETHER_FILL + 1),
    block := cand 9 (body (cbNone 12) [payTogether]), valid := false },
  { name := "surcharge of a scheme that is not used", net := netFor genesisId 0 2097152,
    block := cand 11 (body (cbNone 12) [payA]), valid := true },
  -- §4.2 to §4.4, at the height after the tip
  { name := "coinbase of height 11", block := cand 5 (one (cbNone 11)), valid := false },
  { name := "coinbase of height 13", block := cand 5 (one (cbNone 13)), valid := false },
  { name := "claim one atom above the subsidy", block := cand 18 (one (cb12 (SUBSIDY12 + 1))),
    valid := false },
  { name := "claim one atom above the subsidy and the fees",
    block := cand 3 (body (cb12 (SUBSIDY12 + 1501)) [payA, payB]), valid := false },
  { name := "missing input", block := cand 62 (body (cbNone 12) [payMissing]), valid := false },
  { name := "signature for another network", block := cand 276 (body (cbNone 12) [payOtherNet]),
    valid := false },
  { name := "invalid spend before a valid one",
    block := cand 0 (body (cbNone 12) [payOtherNet, payB]), valid := false },
  { name := "no coinbase", block := cand 16 (one payA), valid := false },
  -- A block needs a chain before it
  { name := "no chain", st := ⟨[], []⟩, block := cand 14, valid := false },
  { name := "genesis after genesis", st := genesisState, block := genesis, valid := false }]

/-- A genesis block and the network that pins its ID, so its ID is never why it
fails. -/
structure GenesisRow where
  name : String
  /-- The pinned ID. Without one it is the ID of the block itself. -/
  pinned : Option Hash32 := none
  block : Block
  /-- Bytes after the block. -/
  tail : Bytes := []
  valid : Bool

def GenesisRow.net (r : GenesisRow) : Network :=
  netFor (r.pinned.getD (blockId toyHash r.block.header))

def GenesisRow.bytes (r : GenesisRow) : Bytes := blockCodec.encode r.block ++ r.tail

def genesisWith (txs : Vec Transaction 1 MAX_BLOCK_TXS) : Block :=
  blockOf zeroHash GENESIS_TIME GENESIS_NBITS txs

def genesisEdit (edit : BlockHeader → BlockHeader) : Block :=
  { genesis with header := edit genesis.header }

/-- §3.1. The digest of `genesis` is above its target, so a row that needed
proof of work would reject it (`genesis_without_pow`). -/
def genesisRows : List GenesisRow := [
  { name := "genesis", block := genesis, valid := true },
  { name := "another expected_genesis_id", pinned := some (fill32 0x99), block := genesis,
    valid := false },
  { name := "nonce of 1", block := genesisEdit fun h => { h with nonce := nonce 1 }, valid := false },
  { name := "prev_hash not zero", block := genesisEdit fun h => { h with prevHash := fill32 1 },
    valid := false },
  { name := "tx_merkle_root of another body",
    block := genesisEdit fun h => { h with txMerkleRoot := txRootOf (one (cbNone 1)) },
    valid := false },
  { name := "witness_commitment_root of another body",
    block := genesisEdit fun h => { h with witnessCommitmentRoot := witnessRootOf (one (cbNone 1)) },
    valid := false },
  { name := "coinbase of height 1", block := genesisWith (one (cbNone 1)), valid := false },
  { name := "two coinbases", block := genesisWith (body (cbNone 0) [cbNone 0]), valid := false },
  { name := "a spend after the coinbase", block := genesisWith (body (cbNone 0) [payA]),
    valid := false },
  { name := "a spend alone", block := genesisWith (one payA), valid := false },
  { name := "trailing byte", block := genesis, tail := [0x00], valid := false }]

structure ChainRow where
  name : String
  blocks : List Bytes
  valid : Bool

def steadyBytes : List Bytes := steady.2.map blockCodec.encode

/-- Every row is checked under `net`, which pins `genesis`. -/
def chainRows : List ChainRow := [
  { name := "no blocks", blocks := [], valid := false },
  { name := "genesis alone", blocks := [blockCodec.encode genesis], valid := true },
  { name := "12 blocks", blocks := steadyBytes, valid := true },
  { name := "12 blocks, six in one second", blocks := equalChain.2.map blockCodec.encode,
    valid := true },
  { name := "without genesis", blocks := steadyBytes.tail, valid := false },
  { name := "without block 5", blocks := steadyBytes.eraseIdx 5, valid := false },
  { name := "the last block twice", blocks := steadyBytes ++ steadyBytes.drop 11, valid := false },
  { name := "genesis twice", blocks := blockCodec.encode genesis :: steadyBytes, valid := false }]

end ConsensusRules.ValidBlock.Vectors

/-
RandomBlocks.lean

Makes random blocks and block trees and says what the consensus rules of this
package answer to each (#618). Rust replays them:

* `random-blocks spend SEED COUNT`: single blocks on random sets of coins, with
  the toy hash and toy signature of `SpendVectors.lean`. Replayed by
  `crates/core-types/tests/spend_vectors.rs`.
* `random-blocks chain SEED CHAINS STEPS`: block trees with real `SHA3-256`,
  `BLAKE3` and proof of work, and toy signatures. Replayed by
  `crates/node/tests/random_chain.rs`.

The same arguments always give the same output. It is test data and never a
consensus vector file (`wave2` §6.1(e)).

Every answer comes from the rules in `CodecSpec`, `AsertSpec`, `ChainSpec`,
`WeightSpec` and `SpendSpec`. `judge` joins them for a whole block, and is not a
locked definition itself. It should give way to the whole-block specification of
#528. The generator aims for valid blocks and blocks with one known fault, but
it never says what the answer should be: the fault is only a name for the log.
-/
import ConsensusRules.SpendVectors
import ConsensusRules.ChainSpec
import ConsensusRules.WeightSpec

open ConsensusRules.Spend ConsensusRules.Spend.Vectors WireCodec

namespace RandomBlocks

/-! ## Real hash functions

Written from FIPS 202 and the BLAKE3 paper. The Rust test compares every block
ID with its own `SHA3-256`, and no block would pass its proof of work if either
one were wrong. -/

def rotl64 (x n : UInt64) : UInt64 := (x <<< n) ||| (x >>> (64 - n))

/-- Round constants, from the FIPS 202 bit LFSR `x⁸ + x⁶ + x⁵ + x⁴ + 1`. -/
def keccakConstants : List UInt64 := Id.run do
  let mut lfsr : Nat := 1
  let mut out := []
  for _ in [0:24] do
    let mut c : UInt64 := 0
    for j in [0:7] do
      if lfsr % 2 = 1 then c := c ||| ((1 : UInt64) <<< (2 ^ j - 1).toUInt64)
      lfsr := lfsr * 2
      if lfsr ≥ 256 then lfsr := lfsr ^^^ 0x171
    out := out ++ [c]
  return out

/-- The rounds of `KECCAK-f[1600]`. Lane `x + 5y` is `a(x + 5y)`. One argument for
each lane keeps them unboxed, which is ten times faster than an array. -/
def keccakRounds : List UInt64 →
    (a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 : UInt64) →
    (a13 a14 a15 a16 a17 a18 a19 a20 a21 a22 a23 a24 : UInt64) → Array UInt64
  | [], a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12,
      a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24 =>
    #[a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12,
      a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24]
  | rc :: rest, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12,
      a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24 =>
    let c0 := a0 ^^^ a5 ^^^ a10 ^^^ a15 ^^^ a20
    let c1 := a1 ^^^ a6 ^^^ a11 ^^^ a16 ^^^ a21
    let c2 := a2 ^^^ a7 ^^^ a12 ^^^ a17 ^^^ a22
    let c3 := a3 ^^^ a8 ^^^ a13 ^^^ a18 ^^^ a23
    let c4 := a4 ^^^ a9 ^^^ a14 ^^^ a19 ^^^ a24
    let d0 := c4 ^^^ rotl64 c1 1
    let d1 := c0 ^^^ rotl64 c2 1
    let d2 := c1 ^^^ rotl64 c3 1
    let d3 := c2 ^^^ rotl64 c4 1
    let d4 := c3 ^^^ rotl64 c0 1
    let b0 := a0 ^^^ d0
    let b1 := rotl64 (a6 ^^^ d1) 44
    let b2 := rotl64 (a12 ^^^ d2) 43
    let b3 := rotl64 (a18 ^^^ d3) 21
    let b4 := rotl64 (a24 ^^^ d4) 14
    let b5 := rotl64 (a3 ^^^ d3) 28
    let b6 := rotl64 (a9 ^^^ d4) 20
    let b7 := rotl64 (a10 ^^^ d0) 3
    let b8 := rotl64 (a16 ^^^ d1) 45
    let b9 := rotl64 (a22 ^^^ d2) 61
    let b10 := rotl64 (a1 ^^^ d1) 1
    let b11 := rotl64 (a7 ^^^ d2) 6
    let b12 := rotl64 (a13 ^^^ d3) 25
    let b13 := rotl64 (a19 ^^^ d4) 8
    let b14 := rotl64 (a20 ^^^ d0) 18
    let b15 := rotl64 (a4 ^^^ d4) 27
    let b16 := rotl64 (a5 ^^^ d0) 36
    let b17 := rotl64 (a11 ^^^ d1) 10
    let b18 := rotl64 (a17 ^^^ d2) 15
    let b19 := rotl64 (a23 ^^^ d3) 56
    let b20 := rotl64 (a2 ^^^ d2) 62
    let b21 := rotl64 (a8 ^^^ d3) 55
    let b22 := rotl64 (a14 ^^^ d4) 39
    let b23 := rotl64 (a15 ^^^ d0) 41
    let b24 := rotl64 (a21 ^^^ d1) 2
    keccakRounds rest
      (b0 ^^^ (~~~ b1 &&& b2) ^^^ rc)
      (b1 ^^^ (~~~ b2 &&& b3))
      (b2 ^^^ (~~~ b3 &&& b4))
      (b3 ^^^ (~~~ b4 &&& b0))
      (b4 ^^^ (~~~ b0 &&& b1))
      (b5 ^^^ (~~~ b6 &&& b7))
      (b6 ^^^ (~~~ b7 &&& b8))
      (b7 ^^^ (~~~ b8 &&& b9))
      (b8 ^^^ (~~~ b9 &&& b5))
      (b9 ^^^ (~~~ b5 &&& b6))
      (b10 ^^^ (~~~ b11 &&& b12))
      (b11 ^^^ (~~~ b12 &&& b13))
      (b12 ^^^ (~~~ b13 &&& b14))
      (b13 ^^^ (~~~ b14 &&& b10))
      (b14 ^^^ (~~~ b10 &&& b11))
      (b15 ^^^ (~~~ b16 &&& b17))
      (b16 ^^^ (~~~ b17 &&& b18))
      (b17 ^^^ (~~~ b18 &&& b19))
      (b18 ^^^ (~~~ b19 &&& b15))
      (b19 ^^^ (~~~ b15 &&& b16))
      (b20 ^^^ (~~~ b21 &&& b22))
      (b21 ^^^ (~~~ b22 &&& b23))
      (b22 ^^^ (~~~ b23 &&& b24))
      (b23 ^^^ (~~~ b24 &&& b20))
      (b24 ^^^ (~~~ b20 &&& b21))

def keccakF (a : Array UInt64) : Array UInt64 :=
  let l (i : Nat) := a.getD i 0
  keccakRounds keccakConstants (l 0) (l 1) (l 2) (l 3) (l 4) (l 5) (l 6) (l 7) (l 8) (l 9) (l 10)
    (l 11) (l 12) (l 13) (l 14) (l 15) (l 16) (l 17) (l 18) (l 19) (l 20) (l 21) (l 22) (l 23) (l 24)

/-- Little-endian bytes of an integer below `2^64`. -/
def word64 (x : UInt64) : Bytes := (List.range 8).map fun i => (x >>> (8 * i).toUInt64).toUInt8

def toHash32 (bs : Bytes) : Hash32 :=
  if h : bs.length = 32 then ⟨bs, h⟩ else fill32 0

def sha3Rate : Nat := 136

def sha3 (msg : Bytes) : Hash32 := Id.run do
  let mut st : Array UInt64 := (List.replicate 25 0).toArray
  let mut lane : UInt64 := 0
  let mut at_ := 0
  for b in msg do
    lane := lane ||| (b.toUInt64 <<< (8 * (at_ % 8)).toUInt64)
    at_ := at_ + 1
    if at_ % 8 = 0 then
      st := st.modify (at_ / 8 - 1) (· ^^^ lane)
      lane := 0
      if at_ = sha3Rate then
        st := keccakF st
        at_ := 0
  lane := lane ||| ((0x06 : UInt64) <<< (8 * (at_ % 8)).toUInt64)
  st := st.modify (at_ / 8) (· ^^^ lane)
  st := st.modify (sha3Rate / 8 - 1) (· ^^^ ((0x80 : UInt64) <<< 56))
  st := keccakF st
  return toHash32 (word64 st[0]! ++ word64 st[1]! ++ word64 st[2]! ++ word64 st[3]!)

def blake3Iv : Array UInt32 := #[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

def blake3Permutation : Array Nat := #[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

def rotr32 (x : UInt32) (n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

def blake3G (s : Array UInt32) (a b c d : Nat) (mx my : UInt32) : Array UInt32 := Id.run do
  let mut (va, vb, vc, vd) := (s[a]!, s[b]!, s[c]!, s[d]!)
  va := va + vb + mx
  vd := rotr32 (vd ^^^ va) 16
  vc := vc + vd
  vb := rotr32 (vb ^^^ vc) 12
  va := va + vb + my
  vd := rotr32 (vd ^^^ va) 8
  vc := vc + vd
  vb := rotr32 (vb ^^^ vc) 7
  return (((s.set! a va).set! b vb).set! c vc).set! d vd

/-- The first 8 output words of one compression in chunk 0. -/
def blake3Compress (cv block : Array UInt32) (len flags : UInt32) : Array UInt32 := Id.run do
  let mut s := cv ++ #[blake3Iv[0]!, blake3Iv[1]!, blake3Iv[2]!, blake3Iv[3]!, 0, 0, len, flags]
  let mut m := block
  for _ in [0:7] do
    s := blake3G s 0 4 8 12 m[0]! m[1]!
    s := blake3G s 1 5 9 13 m[2]! m[3]!
    s := blake3G s 2 6 10 14 m[4]! m[5]!
    s := blake3G s 3 7 11 15 m[6]! m[7]!
    s := blake3G s 0 5 10 15 m[8]! m[9]!
    s := blake3G s 1 6 11 12 m[10]! m[11]!
    s := blake3G s 2 7 8 13 m[12]! m[13]!
    s := blake3G s 3 4 9 14 m[14]! m[15]!
    m := blake3Permutation.map (m[·]!)
  return ((List.range 8).map fun i => s[i]! ^^^ s[i + 8]!).toArray

/-- `BLAKE3` of one chunk: 1 to 1,024 bytes. A header has 144. -/
def blake3 (msg : Bytes) : Hash32 := Id.run do
  let bytes := msg.toArray
  let blocks := (bytes.size + 63) / 64
  let mut cv := blake3Iv
  for i in [0:blocks] do
    let word (j : Nat) : UInt32 := (List.range 4).foldl (init := 0) fun w k =>
      w ||| ((bytes.getD (64 * i + 4 * j + k) 0).toUInt32 <<< (8 * k).toUInt32)
    let first : UInt32 := if i = 0 then 1 else 0
    let last : UInt32 := if i + 1 = blocks then 2 + 8 else 0
    let len := min 64 (bytes.size - 64 * i)
    cv := blake3Compress cv ((List.range 16).map word).toArray len.toUInt32 (first ||| last)
  return toHash32 (cv.toList.flatMap fun w =>
    (List.range 4).map fun k => (w >>> (8 * k).toUInt32).toUInt8)

/-! ## Toy functions of `SpendVectors.lean` on machine integers

The originals compute with unbounded numbers, which is a hundred times slower.
`main` compares the two on a sample, and Rust has its own. -/

def fastHash (bs : Bytes) : Hash32 :=
  let lane (seed : UInt64) : Bytes :=
    word64 (bs.foldl (fun x b => (x + b.toUInt64 + 1) * 0x100000001b3) seed)
  toHash32 (lane 1 ++ lane 2 ++ lane 3 ++ lane 4)

def fastTag (scheme : SchemeId) (pk : FixedBytes 32) (m : Hash32) : Hash32 :=
  fastHash (0xff :: scheme.byte :: (pk.1 ++ m.1))

/-- `toyEnv`, with the given hash for everything but signatures. -/
def testEnv (hash : Bytes → Hash32) : Env := {
  hash
  verify := fun scheme pk m sig => sig.1.take 32 == (fastTag scheme pk m).1
  genesisId := toyEnv.genesisId }

def fastIsToy : Bool :=
  let sample := randomSample
  decide (fastHash sample = toyHash sample) && decide (fastHash [] = toyHash []) &&
    decide (fastTag .shake_128s (fill32 5) (toyHash sample) =
      toyTag .shake_128s (fill32 5) (toyHash sample))
where randomSample : Bytes := (List.range 300).map fun i => UInt8.ofNat (i * i + 7)

/-! ## Random choices -/

/-- The state is that of `SplitMix64`. An error is a mistake in this file. -/
abbrev Gen := StateT UInt64 (Except String)

def nextState (s : UInt64) : UInt64 := s + 0x9e3779b97f4a7c15

def mix (s : UInt64) : UInt64 :=
  let z := (s ^^^ (s >>> 30)) * 0xbf58476d1ce4e5b9
  let z := (z ^^^ (z >>> 27)) * 0x94d049bb133111eb
  z ^^^ (z >>> 31)

def random64 : Gen UInt64 := do
  let s := nextState (← get)
  set s
  return mix s

/-- Below `n`, or 0 if `n = 0`. -/
def below (n : Nat) : Gen Nat := do return (← random64).toNat % (max n 1)

/-- From `lo` to `hi`. -/
def between (lo hi : Nat) : Gen Nat := do return lo + (← below (hi + 1 - lo))

def chance (percent : Nat) : Gen Bool := do return (← below 100) < percent

def pick {α : Type} (xs : List α) : Gen α := do
  match xs[← below xs.length]? with
  | some x => return x
  | none => throw "pick from an empty list"

def randomHash : Gen Hash32 := do
  return toHash32 (word64 (← random64) ++ word64 (← random64) ++ word64 (← random64) ++
    word64 (← random64))

def need {α : Type} (what : String) : Option α → Gen α
  | some a => return a
  | none => throw s!"cannot build {what}"

/-! ## Values that decode -/

def amount (n : Nat) : Gen Amount :=
  if h : decide (1 ≤ (toU64 n).1 ∧ (toU64 n).1 ≤ MAX_SUPPLY_ATOMS) = true
  then return ⟨toU64 n, h⟩ else throw s!"cannot build an amount of {n}"

def burnAmount (n : Nat) : Gen BurnAmount :=
  if h : decide ((toU64 n).1 ≤ MAX_SUPPLY_ATOMS) = true
  then return ⟨toU64 n, h⟩ else throw s!"cannot build a burn of {n}"

def vec {α : Type} {lo hi : Nat} (xs : List α) : Gen (Vec α lo hi) :=
  if h : lo ≤ xs.length ∧ xs.length ≤ hi then return ⟨xs, h⟩
  else throw s!"cannot build a list of {xs.length}"

def randomBytes (n : Nat) : Gen Bytes :=
  (List.range n).mapM fun _ => return (← random64).toUInt8

def burnOut (n payload : Nat) : Gen TxOut :=
  return .burnData ⟨← burnAmount n, ← vec (← randomBytes payload)⟩

/-! ## Keys, coins and signatures -/

/-- Pairs that share the scheme or the public key. -/
def keys : List Key := [keyA, keyB, keyAShake, ⟨.sha2_128s, fill32 0xbb⟩, ⟨.sha2_128s, fill32 0x07⟩]

def lockOf (env : Env) (k : Key) : Hash32 := singleSigLockingDigest env.hash k.scheme k.pubkey

def payOut (env : Env) (k : Key) (n : Nat) : Gen TxOut :=
  return .spendable ⟨← amount n, lockOf env k⟩

/-- The key that can spend `e`. -/
def keyOf (env : Env) (e : UtxoEntry) : Key :=
  (keys.find? fun k => decide (lockOf env k = e.output.lockingDigest)).getD keyA

abbrev Coin := OutPoint × UtxoEntry

/-- What a signer gets wrong. -/
inductive Slip where
  | none | index | order | amount | genesis | height | output | age | scheme | flip | head

def flipAt (n : Nat) (bs : Bytes) : Bytes := bs.modify n (· ^^^ 1)

/-- The witness of input `i` of a spend of `prev`, by key `k`. -/
def witnessFor (env : Env) (s : Spend) (prev : List Spendable) (i : Nat) (k : Key)
    (slip : Slip) : Gen InputWitness := do
  let mut (env', s', prev', i', scheme) := (env, s, prev, i, k.scheme)
  match slip with
  | .index => i' := i + 1
  | .order => prev' := prev.reverse
  | .amount =>
    let more (o : Spendable) : Gen Spendable := do
      return { o with amount := ← amount (if o.amount.1.1 = 1 then 2 else o.amount.1.1 - 1) }
    prev' ← prev.zipIdx.mapM fun (o, j) => if j = i then more o else return o
  | .genesis => env' := { env with genesisId := fill32 0x98 }
  | .height => s' := { s with minSpendHeight := toU64 (s.minSpendHeight.1 + 1) }
  | .age => s' := { s with inputs := s.inputs.map fun x => { x with minAge := toU32 (x.minAge.1 + 1) } }
  | .output => s' := { s with outputs := ← vec (s.outputs.1 ++ [← payOut env keyB 1]) }
  | .scheme => scheme := match k.scheme with
    | .sha2_128s => .shake_128s
    | .shake_128s => .sha2_128s
  | _ => pure ()
  let message ← if h : prev'.length = s'.inputs.1.length
    then pure (inputMessage env' s' ⟨prev', h⟩ i' scheme)
    else throw "one spent output for each input"
  let tag := (fastTag k.scheme k.pubkey message).1
  let at_ ← below 32
  let tag := match slip with
    | .flip => flipAt at_ tag
    | .head => List.replicate 32 0
    | _ => tag
  let signature := tag ++ List.replicate (SIGNATURE_BYTES - 32) 0
  if h : signature.length = SIGNATURE_BYTES then return ⟨k.scheme, k.pubkey, ⟨signature, h⟩⟩
  else throw "a signature of the wrong length"

/-! ## One spend -/

/-- One thing that is wrong with a spend. -/
inductive Fault where
  | twiceInSpend | spentInBlock | newSpentInBlock | unknownCoin | unknownIndex | overspend | overspendFar | twoBurns
  | heightLock | ageLock | immature | later | otherKey | slip | aboveCap
deriving BEq

def Fault.name : Fault → String
  | .twiceInSpend => "same-input-twice" | .spentInBlock => "spent-in-block"
  | .newSpentInBlock => "new-coin-spent-in-block"
  | .unknownCoin => "unknown-coin" | .unknownIndex => "unknown-index"
  | .overspend => "pays-one-too-much" | .overspendFar => "pays-far-too-much"
  | .twoBurns => "two-burns" | .heightLock => "height-lock" | .ageLock => "age-lock"
  | .immature => "immature" | .later => "coin-from-later" | .otherKey => "other-key"
  | .slip => "bad-signature" | .aboveCap => "above-cap"

def Fault.all : List Fault := [.twiceInSpend, .spentInBlock, .newSpentInBlock, .unknownCoin, .unknownIndex,
  .overspend, .overspendFar, .twoBurns, .heightLock, .ageLock, .immature, .later, .otherKey,
  .slip, .aboveCap]

def spendableAt (h : Nat) (e : UtxoEntry) : Bool :=
  decide (e.createHeight ≤ h) && (!e.isCoinbase || decide (e.createHeight + COINBASE_MATURITY ≤ h))

/-- What a block under construction knows of the coins. -/
structure Coins where
  left : List Coin
  spent : List Coin := []
  /-- Sum of the fees so far. -/
  fees : Nat := 0

/-- Splits `total` into `n` parts of at least 1. -/
def split (total n : Nat) : Gen (List Nat) := do
  let mut left := total
  let mut parts := []
  for i in [0:n] do
    let part ← if i + 1 = n then pure left else between 1 (left - (n - i - 1))
    parts := part :: parts
    left := left - part
  return parts

/-- A spend at height `h` and what is left of the coins, or `none` if they have
no coin for it. With a fault, one input or output breaks one rule. One of `must`
is an input, unless it is empty. -/
def randomSpend (env : Env) (h : Nat) (coins : Coins) (fault : Option Fault)
    (must : List Coin := []) : Gen (Option (Transaction × Coins)) := do
  let has (f : Fault) : Bool := fault == some f
  let mut good := coins.left.filter fun c => spendableAt h c.2 && c.2.atoms ≤ MAX_SUPPLY_ATOMS / 16
  let mut chosen : List Coin := []
  let wanted ← if ← chance 8 then between 4 9 else between 1 3
  for _ in [0:wanted] do
    if !good.isEmpty then
      -- The newest coins are at the end: outputs of this block, when there are any.
      let i ← if ← chance 35 then pure (good.length - 1) else below good.length
      if let some c := good[i]? then
        chosen := c :: chosen
        good := good.eraseIdx i
  let at_ ← below (chosen.length + 1)
  let insert (c : Coin) (cs : List Coin) : List Coin := cs.take at_ ++ c :: cs.drop at_
  let mut special : List Coin := match fault with
    | some .twiceInSpend => chosen
    | some .spentInBlock => coins.spent
    | some .newSpentInBlock => coins.spent.filter fun c => decide (c.2.createHeight = h)
    | none => must.filter fun c => !chosen.any (·.1 == c.1)
    | some .immature => coins.left.filter fun c =>
        decide (c.2.createHeight ≤ h) && c.2.isCoinbase && !spendableAt h c.2
    | some .later => coins.left.filter fun c => decide (h < c.2.createHeight)
    | some .aboveCap => coins.left.filter fun c =>
        spendableAt h c.2 && decide (MAX_SUPPLY_ATOMS / 2 < c.2.atoms)
    | _ => []
  if has .aboveCap then
    -- One atom too much, where the coins allow it.
    let one := coins.left.filter fun c => spendableAt h c.2 && c.2.atoms = 1
    if let some c := special.find? (·.2.atoms = MAX_SUPPLY_ATOMS) then
      if !one.isEmpty && (← chance 60) then special := [c] ++ one.take 1
    if special.length < 2 then return none
    chosen := special.take 2
    if ← chance 30 then chosen := chosen.reverse
  else if !special.isEmpty then chosen := insert (← pick special) chosen
  else if [Fault.twiceInSpend, .spentInBlock, .newSpentInBlock, .immature, .later].any has then return none
  if has .unknownCoin then
    -- As an owner would sign it, or as code sees it that reads an unknown coin as an empty one.
    let output ← if ← chance 50 then pure ⟨← amount 1000, lockOf env keyA⟩
      else pure ⟨← amount 1, fill32 0⟩
    chosen := insert (⟨← randomHash, toU32 0⟩, ⟨output, 0, false⟩) chosen
  -- A spend of exactly the most atoms that there can be.
  if fault.isNone && must.isEmpty && (← chance 10) then
    if let some c := coins.left.find? fun c =>
        spendableAt h c.2 && c.2.atoms = MAX_SUPPLY_ATOMS then chosen := [c]
  if chosen.isEmpty then return none
  let broken ← below chosen.length
  let total := (chosen.map fun c => c.2.atoms).sum
  -- Outputs: a random fee, sometimes none, and at most one burn.
  let n := min total (← if ← chance 5 then between 5 20 else between 1 4)
  let fee ← if ← chance 30 then pure 0 else below (total - n + 1)
  let paid := min (total - fee) MAX_SUPPLY_ATOMS
  let mut parts ← split paid n
  let extra ← if has .overspend then pure (fee + 1) else if has .overspendFar
    then pure (fee + 1 + (← below (3 * total))) else pure 0
  let grown ← below parts.length
  parts := parts.zipIdx.map fun (v, i) => if i = grown then min (v + extra) MAX_SUPPLY_ATOMS else v
  let burnAt ← if has .twoBurns then pure 0 else if ← chance 30 then below n else pure n
  let mut outs ← parts.zipIdx.mapM fun (v, i) => do
    if i = burnAt then burnOut v (← pick [0, 1, 5, 80]) else payOut env (← pick keys) v
  if has .twoBurns then outs := outs ++ [← burnOut 0 0]
  if burnAt = n && (← chance 5) then outs := outs ++ [← burnOut 0 0]
  if ← chance 20 then outs := outs.reverse
  -- Inputs, with locks at and below their limits.
  let limit := 256 ^ 4 - 1
  let ins ← chosen.zipIdx.mapM fun ((op, e), i) => do
    let age := h - e.createHeight
    let lock ← match ← below 8 with
      | 0 => pure age
      | 1 => below (age + 1)
      | _ => pure 0
    let lock := if has .ageLock && i = broken then age + 1 else lock
    let lock := if has .ageLock && i = broken && fee % 4 = 0 then limit else lock
    let op := if has .unknownIndex && i = broken then ⟨op.txid, toU32 (op.vout.1 + 1000)⟩ else op
    return (⟨op, toU32 (min lock limit)⟩ : TxIn)
  let minHeight ← match ← below 8 with
    | 0 => pure h
    | 1 => below h
    | _ => pure 0
  let minHeight ← if has .heightLock then pick [min (h + 1) (256 ^ 8 - 1), 256 ^ 8 - 1] else pure minHeight
  let s : Spend := ⟨toU64 minHeight, ← vec ins, ← vec outs⟩
  let prev : List Spendable := chosen.map (·.2.output)
  let slip ← pick (if chosen.length > 1 && decide (prev ≠ prev.reverse)
    then [Slip.order, .index, .flip, .amount] else
      [.index, .amount, .genesis, .height, .output, .age, .scheme, .flip, .head])
  let wits ← chosen.zipIdx.mapM fun ((_, e), i) => do
    let k := keyOf env e
    if has .otherKey && i = broken then
      witnessFor env s prev i (← pick (keys.filter fun o => decide (lockOf env o ≠ lockOf env k))) .none
    else witnessFor env s prev i k (if has .slip && i = broken then slip else .none)
  let wits : TxWitness ← vec wits
  if ok : witnessCountOk (.spend s) wits = true then
    let t : Transaction := ⟨.spend s, wits, ok⟩
    let left := coins.left.filter fun c => !chosen.any (·.1 == c.1)
    return some (t, {
      left := left ++ created env h t.base
      spent := coins.spent ++ chosen
      fees := coins.fees + (total - (parts.sum)) })
  else throw "one witness for each input"

/-! ## One block body -/

def coinbase (env : Env) (h claim outputs : Nat) (tag : Bytes := []) : Gen Transaction := do
  let outs ← (← split claim (min claim outputs)).mapM fun v => do
    payOut env (← pick keys) (min v MAX_SUPPLY_ATOMS)
  let outs : Vec TxOut 0 MAX_TX_OUTPUTS ← vec outs
  if ok : coinbaseOutputsOk (toU64 h) outs.1 = true then
    return ⟨.coinbase ⟨toU64 h, ← vec tag, outs, ok⟩, ⟨[], by decide⟩, rfl⟩
  else throw "a coinbase at height 0 has no outputs"

/-- One thing that is wrong with a block, apart from its spends. -/
inductive BodyFault where
  | claimOne | claimFar | claimNoFees | heightAbove | heightBelow | noCoinbase | twoCoinbases
  | coinbaseLast | swapped | spendsCoinbase | repeatedSpend
deriving BEq

def BodyFault.name : BodyFault → String
  | .claimOne => "claims-one-too-much" | .claimFar => "claims-far-too-much"
  | .claimNoFees => "claims-every-input" | .heightAbove => "coinbase-height-above"
  | .heightBelow => "coinbase-height-below" | .noCoinbase => "no-coinbase"
  | .twoCoinbases => "two-coinbases" | .coinbaseLast => "coinbase-not-first"
  | .swapped => "reversed-spends" | .spendsCoinbase => "spends-own-coinbase"
  | .repeatedSpend => "repeated-spend"

def BodyFault.all : List BodyFault := [.claimOne, .claimFar, .claimNoFees, .heightAbove,
  .heightBelow, .noCoinbase, .twoCoinbases, .coinbaseLast, .swapped, .spendsCoinbase,
  .repeatedSpend]

inductive Aim where
  | valid
  | spend (f : Fault)
  | body (f : BodyFault)

def Aim.name : Aim → String
  | .valid => "valid"
  | .spend f => f.name
  | .body f => f.name

def Aim.all : List Aim := .valid :: Fault.all.map .spend ++ BodyFault.all.map .body

/-- The transactions of a block at height `h` on `coins`. A fault that does not
fit the coins is left out, and the name says so. -/
def randomBody (env : Env) (h : Nat) (u : Utxo) (aim : Aim) : Gen (String × BlockTxs) := do
  let subsidy := MonetaryInvariants.subsidyAtHeight h
  let count ← if ← chance 8 then between 5 12 else match aim with
    | .body .swapped => between 2 4
    | .spend .spentInBlock => between 1 4
    | _ => below 4
  let own ← coinbase env h (subsidy / 2) 2
  let mut coins : Coins := { left := u }
  let mut spends : List Transaction := []
  let mut name := aim.name
  let at_ ← below (count + 1)
  for i in [0:count + 1] do
    let mut fault := none
    if i = at_ then
      match aim with
      | .spend f => fault := some f
      | .body .spendsCoinbase => coins := { coins with left := coins.left ++ created env h own.base }
      | _ => pure ()
    -- A fault that needs earlier spends comes after them, and not always at once.
    let new (cs : List Coin) := cs.filter fun c =>
      decide (c.2.createHeight = h) && spendableAt h c.2
    let before ← match fault with
      | some .spentInBlock => pure (if spends.isEmpty then 1 else 0)
      | some .newSpentInBlock => between 2 4
      | _ => pure 0
    for _ in [0:before] do
      let must := if (new coins.spent).isEmpty then new coins.left else []
      if let some (t, rest) ← randomSpend env h coins none must then
        spends := spends ++ [t]
        coins := rest
    match ← randomSpend env h coins (if let .body .spendsCoinbase := aim then
        (if i = at_ then some .immature else none) else fault) with
    | some (t, rest) =>
      spends := spends ++ [t]
      coins := rest
    | none => if i = at_ && aim matches .spend _ then name := "valid"
  if let .body .repeatedSpend := aim then
    if !spends.isEmpty then spends := spends ++ [← pick spends]
  if let .body .swapped := aim then spends := spends.reverse
  let bound := subsidy + coins.fees
  let claim ← match aim with
    | .body .claimOne => pure (bound + 1)
    | .body .claimFar => pure (bound + 1 + (← below (bound + 1)))
    | .body .claimNoFees => pure (bound + (coins.spent.map fun c => c.2.atoms).sum)
    | _ => if ← chance 50 then pure bound else below (bound + 1)
  let outputs ← if ← chance 5 then between 5 30 else below 4
  let outputs := if claim > bound then outputs + 1 else outputs
  let stated ← match aim with
    | .body .heightAbove => pure ((h + 1) % 256 ^ 8)
    | .body .heightBelow => pure (h - 1)
    | _ => pure h
  let outputs := if stated = 0 then 0 else outputs
  let first ← match aim with
    | .body .spendsCoinbase => pure own
    | _ => coinbase env stated claim outputs (← randomBytes (← pick [0, 0, 3, 100]))
  let txs ← match aim with
    | .body .noCoinbase => pure spends
    | .body .twoCoinbases => do
      let n ← below (spends.length + 1)
      let second ← if ← chance 50 then pure first else coinbase env h 0 0 [1]
      pure (first :: spends.take n ++ second :: spends.drop n)
    | .body .coinbaseLast => do
      let n ← between 1 spends.length
      pure (spends.take n ++ first :: spends.drop n)
    | _ => pure (first :: spends)
  return (name, txs)

/-! ## Output -/

/-- One line of hex. A run of zero bytes is `.00*N.`, so that signatures stay
short. -/
def hex (bs : Bytes) : String := Id.run do
  let digit (n : UInt8) : Char := Nat.digitChar n.toNat
  let mut out := ""
  let mut zeros := 0
  let flush (out : String) (zeros : Nat) : String :=
    if zeros < 8 then zeros.fold (fun _ _ s => (s.push '0').push '0') out
    else out ++ ".00*" ++ toString zeros ++ "."
  for b in bs do
    if b = 0 then zeros := zeros + 1 else
      out := flush out zeros
      zeros := 0
      out := (out.push (digit (b >>> 4))).push (digit (b &&& 15))
  return flush out zeros

/-- `txid ‖ u32le(vout) ‖ u64le(amount) ‖ locking_digest ‖ u64le(height) ‖
coinbase`. Not a protocol encoding. -/
def coinBytes (c : Coin) : Bytes :=
  c.1.txid.1 ++ leBytes 4 c.1.vout.1 ++ leBytes 8 c.2.atoms ++ c.2.output.lockingDigest.1 ++
    leBytes 8 c.2.createHeight ++ [if c.2.isCoinbase then 1 else 0]

/-- `-` for no items. -/
def list (xs : List String) : String := if xs.isEmpty then "-" else ",".intercalate xs

def coinsHex (u : Utxo) : String := list (u.map fun c => hex (coinBytes c))

/-! ## Single blocks -/

/-- Only four values, so `txid`s and locking digests often collide. -/
def weakHash (bs : Bytes) : Hash32 := fill32 (((fastHash bs).1.getD 4 0) &&& 3)

/-- Coins of every age around the limits. -/
def randomCoins (env : Env) (h : Nat) : Gen Utxo := do
  let mut u : Utxo := []
  for i in [0:← between 3 14] do
    let atoms ← match ← below 12 with
      | 0 => pure 1
      | 1 => pure MAX_SUPPLY_ATOMS
      | 2 => between (MAX_SUPPLY_ATOMS / 2) MAX_SUPPLY_ATOMS
      | _ => between 1 10000
    let coinbase ← chance 40
    let age ← match ← below 8 with
      | 0 => pure 719
      | 1 => pure 720
      | 2 => pure 721
      | 3 => pure 0
      | 4 => pure 1
      | _ => if coinbase then between 600 1000 else below 1000
    let made ← if ← chance 8 then between (h + 1) (h + 3) else pure (h - age)
    let made := min made (256 ^ 8 - 1)
    let op : OutPoint := ⟨fill32 (UInt8.ofNat (i / 2)), toU32 ((← below 3) + 3 * (i % 2))⟩
    let e : UtxoEntry := ⟨⟨← amount atoms, lockOf env (← pick keys)⟩, made, coinbase⟩
    u := u ++ [(op, e)]
  return u

def randomHeight : Gen Nat := do
  match ← below 12 with
  | 0 => return 256 ^ 8 - 1 - (← below 3)
  | 1 => between 1 3
  | 2 => between 715 725
  | _ => between 1000 100000

/-- `spend NAME HASH HEIGHT VALID COINS TXS NEXT` -/
def spendRow (i : Nat) : Gen String := do
  let weak := decide (i % 12 = 11)
  let env := testEnv (if weak then weakHash else fastHash)
  let aim ← if ← chance 35 then pure .valid else need "an aim" (Aim.all[i % Aim.all.length]?)
  let h ← randomHeight
  let mut u ← randomCoins env h
  let (n, txs) ← randomBody env h u aim
  let mut (name, txs, height) := (n, txs, h)
  match ← below 60 with
  | 0 => (name, txs) := ("empty", [])
  | 1 => (name, height) := ("genesis-height", 0)
  | 2 | 3 | 4 =>
    -- A coin of the parent already has the `OutPoint` of a new output.
    let new := txs.flatMap fun t => created env h t.base
    if !new.isEmpty then
      let c ← pick new
      if !u.any (·.1 == c.1) then 
        let k ← below (u.length + 1)
        (name, u) := ("outpoint-exists", u.take k ++ c :: u.drop k)
  | _ => pure ()
  let next := connectBlock env height u txs
  return " ".intercalate ["spend", name, if weak then "weak" else "toy", toString height,
    if next.isSome then "valid" else "invalid", coinsHex u,
    list (txs.map fun t => hex (transactionCodec.encode t)), coinsHex (next.getD [])]

/-! ## Block trees -/

/-- `pow_hash` (§2.2). -/
def powHash (header : BlockHeader) : Hash32 := WireCodec.powHash sha3 blake3 header

/-- What the weight rule reads from a transaction. -/
def measure (t : Transaction) : ConsensusRules.Weight.TxMeasure where
  wireBytes := (transactionCodec.encode t).length
  schemes := t.witness.1.map fun w => match w.scheme with
    | .sha2_128s => .slhDsaSha2_128s
    | .shake_128s => .slhDsaShake_128s
  spendables := (outputsOf t.base).countP TxOut.isSpendable

def weightOf (txs : List Transaction) : Nat :=
  ConsensusRules.Weight.blockWeight ConsensusRules.Weight.testnetV0ExtraSigWeight (txs.map measure)

structure Net where
  env : Env
  genesisNBits : Nat
  genesisTs : Nat

/-- A block that passed the header rules. -/
structure Node where
  id : Hash32
  parent : Option Nat
  height : Nat
  /-- Timestamps of the last blocks up to this one, at most 11, oldest first. -/
  tail : List Nat
  nBits : Nat
  work : Nat
  /-- `none` if the block or an earlier one is invalid. -/
  coins : Option Utxo

/-- Why a block is refused before its transactions count, or what they give. -/
inductive Verdict where
  /-- Not a block, or its roots are of another body. -/
  | unlinked
  | unknownParent
  /-- The header breaks a rule. -/
  | header
  | judged (node : Node)

/-- Bytes to offer, and the block that they are. -/
structure Offer where
  bytes : Bytes
  block : Option Block

def Offer.ofBytes (bytes : Bytes) : Offer := ⟨bytes, blockCodec.decodeAll bytes⟩

/-- `CodecSpec` proves that a block's encoding decodes to the block. Its decoder
takes quadratic time, so only short blocks go through it here. -/
def Offer.ofBlock (b : Block) : Offer :=
  let bytes := blockCodec.encode b
  if bytes.length < 20000 then .ofBytes bytes else ⟨bytes, some b⟩

/-- The parent and timestamps are right and `n_bits` is the expected one. -/
def headerOk (net : Net) (p : Node) (header : BlockHeader) : Bool :=
  ConsensusRules.timestampValid p.tail header.timestamp.1.1 &&
    ConsensusRules.nBitsValid net.genesisNBits net.genesisTs
      (ConsensusRules.parentTimestamp p.tail) (p.height + 1) header.nBits.1.1

/-- The coins after a block at height `h` on `coins`. -/
def bodyResult (net : Net) (h : Nat) (coins : Option Utxo) (txs : List Transaction) : Option Utxo :=
  if ConsensusRules.Weight.weightValid ConsensusRules.Weight.testnetV0ExtraSigWeight
      (txs.map measure)
  then coins.bind fun u => connectBlock net.env h u txs
  else none

/-- Every rule for a block after genesis. The second result says
whether it is valid apart from its proof of work. -/
def judge (net : Net) (nodes : Array Node) (o : Offer) : Verdict × Bool :=
  match o.block with
  | none => (.unlinked, false)
  | some b =>
    if !b.rootsMatch net.env.hash then (.unlinked, false) else
    match nodes.findIdx? fun n => decide (n.id = b.header.prevHash) with
    | none => (.unknownParent, false)
    | some i =>
      match nodes[i]? with
      | none => (.unknownParent, false)
      | some p =>
        if !headerOk net p b.header then (.header, false) else
        let coins := bodyResult net (p.height + 1) p.coins b.txs.1
        if !ConsensusRules.powValid (powHash b.header).1 b.header.nBits.1.1
        then (.header, coins.isSome) else
        let ts := p.tail ++ [b.header.timestamp.1.1]
        (.judged {
          id := blockId net.env.hash b.header
          parent := some i
          height := p.height + 1
          tail := ts.drop (ts.length - 11)
          nBits := b.header.nBits.1.1
          work := p.work + ConsensusRules.blockWork (ConsensusRules.expand b.header.nBits.1.1)
          coins }, coins.isSome)

structure Tree where
  net : Net
  nodes : Array Node
  /-- The first valid block with the most work. -/
  tip : Nat := 0

def Tree.node (t : Tree) (i : Nat) : Gen Node := need "a known block" t.nodes[i]?

def Tree.add (t : Tree) (n : Node) : Tree :=
  let better := n.coins.isSome && (t.nodes[t.tip]?.any fun tip => decide (tip.work < n.work))
  { t with nodes := t.nodes.push n, tip := if better then t.nodes.size else t.tip }

/-- Whether block `i` is in the chain that ends at the tip. -/
def Tree.active (t : Tree) (i : Nat) : Bool := Id.run do
  let mut at_ := t.tip
  for _ in [0:t.nodes.size] do
    if at_ ≤ i then break
    at_ := (t.nodes[at_]?.bind (·.parent)).getD 0
  return at_ = i

/-- Count, total value and a 64-bit sum of `FNV-1a` over the coins, in no order. -/
def digest (u : Utxo) : String :=
  let fnv (bs : Bytes) : UInt64 :=
    bs.foldl (fun x b => (x ^^^ b.toUInt64) * 0x100000001b3) 0xcbf29ce484222325
  s!"{u.length}:{utxoValue u}:{(u.map fun c => fnv (coinBytes c)).foldl (· + ·) 0}"

structure Fields where
  prev : Hash32
  timestamp : Nat
  nBits : Nat

def roots (net : Net) (txs : List Transaction) : Gen (Hash32 × Hash32) := do
  let txs : Vec Transaction 1 MAX_BLOCK_TXS ← vec txs
  return (txMerkleRoot net.env.hash (txs.map fun t => txid net.env.hash t.base),
    witnessCommitmentRoot net.env.hash (txs.map (wtxid net.env.hash)))

/-- A header whose proof of work is valid, or just is not. -/
def mine (f : Fields) (roots : Hash32 × Hash32) (good : Bool := true) : Gen BlockHeader := do
  if ht : decide ((toU64 f.timestamp).1 ≤ MAX_CONSENSUS_TIMESTAMP) = true then
    if hn : canonicalNBits (toU32 f.nBits).1 = true then
      for _ in [0:100000] do
        let header : BlockHeader :=
          ⟨← randomHash, f.prev, roots.1, roots.2, ⟨toU64 f.timestamp, ht⟩, ⟨toU32 f.nBits, hn⟩⟩
        if ConsensusRules.powValid (powHash header).1 f.nBits == good then return header
      throw "no proof of work found"
    else throw s!"n_bits {f.nBits} is not canonical"
  else throw s!"timestamp {f.timestamp} is too high"

def newBlock (header : BlockHeader) (txs : List Transaction) : Gen Block :=
  return ⟨header, ← vec txs⟩

def nextNBits (net : Net) (p : Node) : Nat :=
  ConsensusRules.compress (ConsensusRules.expectedTarget net.genesisNBits net.genesisTs
    (ConsensusRules.parentTimestamp p.tail) (p.height + 1))

/-- A valid timestamp after `p`, unless the ceiling is reached. -/
def nextTimestamp (p : Node) : Gen Nat := do
  let least := max (ConsensusRules.parentTimestamp p.tail) (ConsensusRules.mtp11 p.tail + 1)
  let wait ← if ← chance 4 then pick [20000, 100000, 200000]
    else pick [0, 0, 0, 1, 60, 60, 120, 300, 300, 900]
  return min (least + wait) MAX_CONSENSUS_TIMESTAMP

def honest (net : Net) (p : Node) : Gen Fields :=
  return ⟨p.id, ← nextTimestamp p, nextNBits net p⟩

/-- A header that breaks one rule, with the proof of work that it asks for. -/
def wrongHeader (t : Tree) (p : Node) : Gen (String × Fields × Bool) := do
  let f ← honest t.net p
  let parentTs := ConsensusRules.parentTimestamp p.tail
  let (name, g, good) ← match ← below 9 with
    | 0 => pure ("before-parent", { f with timestamp := parentTs - 1 }, true)
    | 1 => pure ("at-median", { f with timestamp := ConsensusRules.mtp11 p.tail }, true)
    | 2 => pure ("n-bits-of-parent", { f with nBits := p.nBits }, true)
    | 3 => pure ("n-bits-of-genesis", { f with nBits := t.net.genesisNBits }, true)
    | 4 => pure ("n-bits-beside", { f with nBits := if ← chance 50 then f.nBits + 1 else f.nBits - 1 }, true)
    | 5 => pure ("n-bits-of-next", { f with nBits := nextNBits t.net { p with height := p.height + 1 } }, true)
    | 6 => pure ("n-bits-of-own-time",
        { f with nBits := nextNBits t.net { p with tail := [f.timestamp + 100000] } }, true)
    | 7 =>
      let other ← pick t.nodes.toList
      let unknown ← randomHash
      pure ("other-parent", { f with prev := if ← chance 30 then unknown else other.id }, true)
    | _ => pure ("no-proof-of-work", f, false)
  return (name, if canonicalNBits g.nBits then g else { g with nBits := f.nBits }, good)

/-- A body that weighs `W_MAX + over`. Most of the weight is new outputs. -/
def heavyBody (net : Net) (h : Nat) (u : Utxo) (target : Nat) : Gen (List Transaction) := do
  let env := net.env
  let rich := u.filter fun c => spendableAt h c.2 && decide (2048 ≤ c.2.atoms)
  let from_ ← below (rich.length - 4)
  let chosen := (rich.drop from_).take 5
  if chosen.length < 5 then throw "too few coins for a heavy block"
  let build (tag : Nat) (outs : List Nat) (burns : List (Option Nat)) : Gen (List Transaction) := do
    let first ← coinbase env h 5000 1024 (← randomBytes tag)
    let spends ← (chosen.zip (outs.zip burns)).mapM fun ((op, e), n, burn) => do
      let k := keyOf env e
      let pay ← (List.range n).mapM fun _ => do payOut env k 1
      let burnt ← match burn with
        | none => pure []
        | some p => pure [← burnOut 0 p]
      let s : Spend := ⟨toU64 0, ⟨[⟨op, toU32 0⟩], by simp [MAX_TX_INPUTS]⟩, ← vec (burnt ++ pay)⟩
      let wits : TxWitness ← vec [← witnessFor env s [e.output] 0 k .none]
      if ok : witnessCountOk (.spend s) wits = true then
        return (⟨.spend s, wits, ok⟩ : Transaction)
      else throw "one witness for each input"
    return first :: spends
  let none5 := List.replicate 5 (none : Option Nat)
  let base := weightOf (← build 0 [300, 300, 300, 300, 300] none5)
  let more := (target - base) / 512
  let rest := (target - base) % 512
  let outs := (List.range 5).map fun i => 300 + more / 5 + if i < more % 5 then 1 else 0
  -- A burn weighs 10 to 90 and a miner tag 0 to 100.
  let burns := min 5 ((rest + 89) / 90)
  let burnt := min rest (90 * burns)
  let burnt := if rest - burnt = 0 && burnt < 100 then 0 else burnt
  let sizes := (List.range 5).map fun i =>
    if i < burns && burnt > 0 then some (burnt / burns + (if i < burnt % burns then 1 else 0) - 10)
    else none
  let txs ← build (rest - burnt) outs sizes
  if weightOf txs = target then return txs
  else throw s!"a heavy block weighs {weightOf txs} and not {target}"

/-- Another body or other bytes for the header of a good block. -/
def damaged (net : Net) (header : BlockHeader) (txs : List Transaction) : Gen (String × Offer) := do
  let good := blockCodec.encode (← newBlock header txs)
  match ← below 6 with
  | 0 => return ("flipped-body-bit", .ofBytes (flipAt (← between 144 (good.length - 1)) good))
  | 1 => return ("trailing-byte", .ofBytes (good ++ [0]))
  | 2 => return ("cut-short", .ofBytes (good.take (← below good.length)))
  | 3 => return ("last-transaction-twice",
      .ofBlock (← newBlock header (txs ++ txs.drop (txs.length - 1))))
  | 4 => return ("other-body", .ofBlock (← newBlock header [← coinbase net.env 1 7 1 [9]]))
  | _ => return ("flipped-header-bit", .ofBytes (flipAt (← below 144) good))

/-- `block NAME VERDICT TEMPLATE ID HEIGHT WORK COINS ACTIVE TIP BLOCK`. `ACTIVE`
is whether the block is in the best chain once it is known, and `TIP` its last
block. `TEMPLATE` is whether the block is valid apart from its proof of work. -/
def offer (t : Tree) (name : String) (o : Offer) : Gen (Tree × String) := do
  let (verdict, template) := judge t.net t.nodes o
  let known (n : Node) := t.nodes.findIdx? fun o => decide (o.id = n.id)
  let (t', answer) := match verdict with
    | .unlinked => (t, ["unlinked", "-", "-", "-", "-", "false"])
    | .unknownParent => (t, ["unknown-parent", "-", "-", "-", "-", "false"])
    | .header => (t, ["header", "-", "-", "-", "-", "false"])
    | .judged n =>
      let t' := if (known n).isSome then t else t.add n
      let i := (known n).getD t.nodes.size
      let work := String.ofList (Nat.toDigits 16 n.work)
      (t', [if n.coins.isSome then "valid" else "invalid", hex n.id.1, toString n.height, work,
        (n.coins.map digest).getD "-", toString (t'.active i)])
  let verdict := answer.headD ""
  let tip ← t'.node t'.tip
  return (t', " ".intercalate (["block", name, verdict, toString template] ++ answer.drop 1 ++
    [hex tip.id.1, hex o.bytes]))

/-- A block on `p` with a good header for the given body. -/
def honestBlock (t : Tree) (p : Node) (txs : List Transaction) : Gen (BlockHeader × Offer) := do
  let header ← mine (← honest t.net p) (← roots t.net txs)
  return (header, .ofBlock (← newBlock header txs))

def someBody (t : Tree) (p : Node) (aim : Aim) : Gen (String × List Transaction) := do
  let (name, txs) ← randomBody t.net.env (p.height + 1) (p.coins.getD []) aim
  if txs.isEmpty then return ("valid", [← coinbase t.net.env (p.height + 1) 0 0]) else return (name, txs)

/-- A branch from up to four blocks below `p` that grows one block longer than
that. Sometimes one of its blocks is invalid. -/
def branch (t : Tree) (p : Node) : Gen (Tree × List String) := do
  let depth ← between 1 4
  let mut at_ := p
  for _ in [0:depth] do
    if let some i := at_.parent then at_ ← t.node i
  let bad ← if ← chance 30 then below (depth + 1) else pure (depth + 1)
  let mut t := t
  let mut lines := []
  for i in [0:depth + 1] do
    let (name, txs) ← someBody t at_ (← if i = bad then pick Aim.all else pure .valid)
    let (_, block) ← honestBlock t at_ txs
    let (t', line) ← offer t name block
    lines := lines ++ [line]
    t := t'
    match (judge t.net t.nodes block).1 with
    | .judged n => at_ := n
    | _ => break
  return (t, lines)

/-- One step of a random history: one to six offers. -/
def step (t : Tree) (heavy : Option Nat) : Gen (Tree × List String) := do
  let near := t.nodes.size - 12
  let tip ← t.node t.tip
  let tip ← if heavy.isSome || (← chance 60) then pure tip
    else t.node (← if ← chance 95 then between near (t.nodes.size - 1) else below t.nodes.size)
  -- Every descendant of an invalid block is invalid, so there are only a few.
  let p ← if tip.coins.isSome || (← chance 25) then pure tip else t.node t.tip
  if let some target := heavy then
    let txs ← heavyBody t.net (p.height + 1) (p.coins.getD []) target
    let name := if target ≤ ConsensusRules.Weight.W_MAX then "heavy" else "too-heavy"
    let (t, line) ← offer t name (← honestBlock t p txs).2
    return (t, [line])
  match ← below 20 with
  | 0 | 1 | 2 | 3 =>
    let (name, f, good) ← wrongHeader t p
    let (_, txs) ← someBody t p .valid
    let (t, line) ← offer t name (.ofBlock (← newBlock (← mine f (← roots t.net txs) good) txs))
    return (t, [line])
  | 4 | 5 =>
    -- Wrong bytes for a header must not count against it.
    let (_, txs) ← someBody t p .valid
    let (header, right) ← honestBlock t p txs
    let (name, wrong) ← damaged t.net header txs
    let (t, a) ← offer t name wrong
    let (t, b) ← offer t "valid" right
    return (t, [a, b])
  | 6 =>
    -- A child before its parent.
    let (_, txs) ← someBody t p .valid
    let (_, block) ← honestBlock t p txs
    match (judge t.net t.nodes block).1 with
    | .judged n =>
      let (_, childTxs) ← someBody t n .valid
      let (_, child) ← honestBlock t n childTxs
      let (t, a) ← offer t "early-child" child
      let (t, b) ← offer t "valid" block
      let (t, c) ← offer t "late-child" child
      return (t, [a, b, c])
    | _ => return (t, [])
  | 7 | 8 => branch t p
  | k =>
    let aim ← if k < 14 then pure .valid else pick Aim.all
    let (name, txs) ← someBody t p aim
    let (_, block) ← honestBlock t p txs
    let (t, line) ← offer t name block
    if ← chance 10 then
      let (t, again) ← offer t "again" block
      return (t, [line, again])
    return (t, [line])

/-- Coinbases only, until some can be spent. -/
def quietBlocks : Nat := 726

def genesis : Gen (Tree × String) := do
  let nBits ← pick [0x20100000, 0x20080000, 0x200c1234]
  let pace ← pick [30, 110, 120, 150]
  let ts ← pick [0, 1800000000, MAX_CONSENSUS_TIMESTAMP - quietBlocks * pace - 1000000]
  let tx ← coinbase (testEnv sha3) 0 0 0 (← randomBytes 8)
  let net : Net := ⟨testEnv sha3, nBits, ts⟩
  let (a, b) ← roots net [tx]
  let mined ← mine ⟨fill32 0, ts, nBits⟩ (a, b)
  let header := { mined with nonce := fill32 0 }
  let id := blockId sha3 header
  let net := { net with env := { net.env with genesisId := id } }
  let root : Node := ⟨id, none, 0, [ts], nBits, 0, some []⟩
  return ({ net, nodes := #[root] }, s!"genesis {hex id.1} {hex (blockCodec.encode (← newBlock header [tx]))} {pace}")

def quietStep (t : Tree) (pace : Nat) : Gen (Tree × String) := do
  let p ← t.node t.tip
  let h := p.height + 1
  let tx ← coinbase t.net.env h (MonetaryInvariants.subsidyAtHeight h) (← between 1 3)
  let f : Fields := ⟨p.id, ConsensusRules.parentTimestamp p.tail + pace, nextNBits t.net p⟩
  offer t "quiet" (.ofBlock (← newBlock (← mine f (← roots t.net [tx])) [tx]))

/-- Blocks at the highest timestamp that there can be, until the median reaches
it and no block can follow. -/
def ceiling (t : Tree) : Gen (Tree × List String) := do
  let mut t := t
  let mut lines := []
  let first ← pick [MAX_CONSENSUS_TIMESTAMP, MAX_CONSENSUS_TIMESTAMP - 1]
  for i in [0:12] do
    let p ← t.node t.tip
    let tx ← coinbase t.net.env (p.height + 1) 0 0
    let time := if i = 0 then first else MAX_CONSENSUS_TIMESTAMP
    let f : Fields := ⟨p.id, time, nextNBits t.net p⟩
    let block := Offer.ofBlock (← newBlock (← mine f (← roots t.net [tx])) [tx])
    let (t', line) ← offer t "ceiling" block
    lines := lines ++ [line]
    if t'.tip = t.tip then break
    t := t'
  return (t, lines)

end RandomBlocks

open RandomBlocks

def runGen {α : Type} (state : IO.Ref UInt64) (g : Gen α) : IO α := do
  match g.run (← state.get) with
  | .ok (a, s) => state.set s; return a
  | .error e => throw (IO.userError e)

def chains (state : IO.Ref UInt64) (count steps : Nat) : IO Unit := do
  for _ in [0:count] do
    let (tree, line) ← runGen state genesis
    IO.println line
    let pace := ((line.splitOn " ").getLastD "").toNat!
    let mut tree := tree
    for _ in [0:quietBlocks] do
      let (t, line) ← runGen state (quietStep tree pace)
      IO.println line
      tree := t
    for i in [0:steps] do
      let W_MAX := ConsensusRules.Weight.W_MAX
      let heavy := if i + 1 = steps then some W_MAX else if i + 2 = steps then some (W_MAX + 1) else none
      let (t, lines) ← runGen state (step tree heavy)
      lines.forM IO.println
      tree := t
    let (_, lines) ← runGen state (ceiling tree)
    lines.forM IO.println

def main (args : List String) : IO UInt32 := do
  if !fastIsToy then throw (IO.userError "fastHash is not toyHash")
  let numbers := args.tail.filterMap String.toNat?
  match args.head?, numbers with
  | some "spend", [seed, count] =>
    let state ← IO.mkRef (mix seed.toUInt64)
    IO.println s!"seed {seed}"
    for i in [0:count] do IO.println (← runGen state (spendRow i))
    return 0
  | some "chain", [seed, count, steps] =>
    let state ← IO.mkRef (mix seed.toUInt64)
    IO.println s!"seed {seed}"
    chains state count steps
    return 0
  | _, _ =>
    IO.eprintln "usage: random-blocks spend SEED COUNT | random-blocks chain SEED CHAINS STEPS"
    return 2

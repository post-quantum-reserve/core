/-!
# FIPS 205 signature verification for the 128s parameter sets

The verification algorithms of FIPS 205 (August 2024), step by step. Each definition names its
algorithm, and the comments give the step numbers. §4 to §10 were checked against the transcription in
`notes/000014-standards` of anthropics/crypto-notes (commit a9d52cd), §11 against the text of the
standard's PDF. No person has compared any of it with the PDF. An address `ADRS` is the 32 bytes of
§4.2, passed by value. `X[i : j]` is `slice X i j`.

The hash functions are an argument (`HashFunctions`), so one text covers `SLH-DSA-SHA2-128s` and
`SLH-DSA-SHAKE-128s`. §11 at the end builds them from SHA-256 and SHAKE256. Nothing here says what
those two compute.
-/

namespace Fips205

abbrev Bytes := List UInt8

/-! ## Table 2: the values both 128s parameter sets share -/

abbrev n := 16
abbrev d := 7
/-- `h'`, the height of one XMSS tree. `h = d * h' = 63`. -/
abbrev h' := 9
abbrev a := 12
abbrev k := 14
abbrev lg_w := 4
/-- `m`, the bytes of a message digest. -/
abbrev m := 30
abbrev w := 2 ^ lg_w
abbrev len₁ := 32
abbrev len₂ := 3
abbrev len := len₁ + len₂

/-! ## §4: functions and addressing -/

def slice (X : Bytes) (i j : Nat) : Bytes := (X.drop i).take (j - i)

/-- Algorithm 2: big-endian bytes to a number. -/
def toInt (X : Bytes) : Nat := X.foldl (fun total b => 256 * total + b.toNat) 0

/-- Algorithm 3: a number to `l` big-endian bytes, dropping what does not fit. -/
def toByte (x : Nat) : (l : Nat) → Bytes
  | 0 => []
  | l + 1 => toByte (x / 256) l ++ [UInt8.ofNat (x % 256)]

/-- Algorithm 4, steps 5 to 8: read bytes until `total` holds at least `b` unused bits. -/
def base_2b.fill (X : Bytes) (b «in» bits total : Nat) : Nat × Nat × Nat :=
  if bits < b then fill X b («in» + 1) (bits + 8) ((total <<< 8) + (X[«in»]!).toNat)
  else («in», bits, total)
termination_by b - bits

/-- Algorithm 4, steps 4 to 11: the next `out_len` values. -/
def base_2b.go (X : Bytes) (b : Nat) : (out_len : Nat) → («in» bits total : Nat) → List Nat
  | 0, _, _, _ => []
  | out_len + 1, «in», bits, total =>
    let (in', bits', total') := fill X b «in» bits total
    (total' >>> (bits' - b)) % 2 ^ b :: go X b out_len in' (bits' - b) total'

/-- Algorithm 4: the first `out_len` values of `b` bits in `X`. -/
def base_2b (X : Bytes) (b out_len : Nat) : List Nat := base_2b.go X b out_len 0 0 0

/-! §4.2, Table 1 and Figure 2: the types of address and the functions that change one. -/

def WOTS_HASH := 0
def WOTS_PK := 1
def TREE := 2
def FORS_TREE := 3
def FORS_ROOTS := 4

def setLayerAddress (ADRS : Bytes) (l : Nat) : Bytes := toByte l 4 ++ slice ADRS 4 32
def setTreeAddress (ADRS : Bytes) (t : Nat) : Bytes := slice ADRS 0 4 ++ toByte t 12 ++ slice ADRS 16 32
def setTypeAndClear (ADRS : Bytes) (Y : Nat) : Bytes := slice ADRS 0 16 ++ toByte Y 4 ++ toByte 0 12
def setKeyPairAddress (ADRS : Bytes) (i : Nat) : Bytes := slice ADRS 0 20 ++ toByte i 4 ++ slice ADRS 24 32
def setChainAddress (ADRS : Bytes) (i : Nat) : Bytes := slice ADRS 0 24 ++ toByte i 4 ++ slice ADRS 28 32
def setTreeHeight (ADRS : Bytes) (i : Nat) : Bytes := setChainAddress ADRS i
def setHashAddress (ADRS : Bytes) (i : Nat) : Bytes := slice ADRS 0 28 ++ toByte i 4
def setTreeIndex (ADRS : Bytes) (i : Nat) : Bytes := setHashAddress ADRS i
def getKeyPairAddress (ADRS : Bytes) : Nat := toInt (slice ADRS 20 24)
def getTreeIndex (ADRS : Bytes) : Nat := toInt (slice ADRS 28 32)

/-- §4.1: the hash functions verification uses. `Tl` is `T_ℓ` for both message lengths, `T_len`
and `T_k`. -/
structure HashFunctions where
  /-- `H_msg(R, PK.seed, PK.root, M)`, `m = 30` bytes -/
  Hmsg : Bytes → Bytes → Bytes → Bytes → Bytes
  /-- `F(PK.seed, ADRS, M₁)` -/
  F : Bytes → Bytes → Bytes → Bytes
  /-- `H(PK.seed, ADRS, M₂)` -/
  H : Bytes → Bytes → Bytes → Bytes
  /-- `T_ℓ(PK.seed, ADRS, M_ℓ)` -/
  Tl : Bytes → Bytes → Bytes → Bytes

section
variable (hash : HashFunctions)

/-! ## §5: WOTS⁺ -/

/-- Algorithm 5: `s` steps of the hash chain from step `i`. -/
def chain (X : Bytes) (i s : Nat) (PK_seed ADRS : Bytes) : Bytes :=
  ((List.range' i s).foldl (fun (ADRS, tmp) j =>
      let ADRS := setHashAddress ADRS j   -- 3
      (ADRS, hash.F PK_seed ADRS tmp))    -- 4
    (ADRS, X)).2

/-- Algorithm 8, steps 1 to 7: the message in base `w`, then its checksum. -/
def wots_msg (M : Bytes) : List Nat :=
  let msg := base_2b M lg_w len₁                                              -- 2
  let csum := msg.foldl (fun csum digit => csum + (w - 1 - digit)) 0          -- 3 to 5
  let csum := csum <<< ((8 - ((len₂ * lg_w) % 8)) % 8)                        -- 6
  msg ++ base_2b (toByte csum ((len₂ * lg_w + 7) / 8)) lg_w len₂              -- 7

/-- Algorithm 8: the WOTS⁺ public key that a signature leads to. -/
def wots_pkFromSig (sig M PK_seed ADRS : Bytes) : Bytes :=
  let msg := wots_msg M
  let (ADRS, tmp) := (List.range len).foldl (fun (ADRS, tmp) i =>             -- 8
      let ADRS := setChainAddress ADRS i                                      -- 9
      (ADRS, tmp ++ chain hash (slice sig (i * n) ((i + 1) * n)) msg[i]!
        (w - 1 - msg[i]!) PK_seed ADRS))                                      -- 10
    (ADRS, [])
  let wotspkADRS := setTypeAndClear ADRS WOTS_PK                              -- 12, 13
  let wotspkADRS := setKeyPairAddress wotspkADRS (getKeyPairAddress ADRS)     -- 14
  hash.Tl PK_seed wotspkADRS tmp                                              -- 15

/-! ## §6: XMSS -/

/-- The loop that Algorithm 11 (steps 8 to 18) and Algorithm 17 (steps 8 to 18) share: from `node`
up `height` levels of a tree. `idx` decides left or right. The tree index is read from `ADRS`. -/
def climb (idx : Nat) (node AUTH : Bytes) (height : Nat) (PK_seed ADRS : Bytes) : Bytes × Bytes :=
  (List.range height).foldl (fun (ADRS, node) j =>
      let ADRS := setTreeHeight ADRS (j + 1)
      let sibling := slice AUTH (j * n) ((j + 1) * n)
      if idx / 2 ^ j % 2 = 0 then
        let ADRS := setTreeIndex ADRS (getTreeIndex ADRS / 2)
        (ADRS, hash.H PK_seed ADRS (node ++ sibling))
      else
        let ADRS := setTreeIndex ADRS ((getTreeIndex ADRS - 1) / 2)
        (ADRS, hash.H PK_seed ADRS (sibling ++ node)))
    (ADRS, node)

/-- Algorithm 11: the XMSS root that a signature leads to. -/
def xmss_pkFromSig (idx : Nat) (SIG_XMSS M PK_seed ADRS : Bytes) : Bytes :=
  let ADRS := setTypeAndClear ADRS WOTS_HASH                                  -- 1
  let ADRS := setKeyPairAddress ADRS idx                                      -- 2
  let sig := slice SIG_XMSS 0 (len * n)                                       -- 3
  let AUTH := slice SIG_XMSS (len * n) ((len + h') * n)                       -- 4
  let node := wots_pkFromSig hash sig M PK_seed ADRS                          -- 5
  let ADRS := setTypeAndClear ADRS TREE                                       -- 6
  let ADRS := setTreeIndex ADRS idx                                           -- 7
  (climb hash idx node AUTH h' PK_seed ADRS).2                                -- 8 to 19

/-! ## §7: the hypertree -/

/-- `SIG_HT.getXMSSSignature(j)` -/
def getXMSSSignature (SIG_HT : Bytes) (j : Nat) : Bytes :=
  slice SIG_HT (j * (h' + len) * n) ((j + 1) * (h' + len) * n)

/-- Algorithm 13. -/
def ht_verify (M SIG_HT PK_seed : Bytes) (idx_tree idx_leaf : Nat) (PK_root : Bytes) : Bool :=
  let ADRS := toByte 0 32                                                     -- 1
  let ADRS := setTreeAddress ADRS idx_tree                                    -- 2
  let node := xmss_pkFromSig hash idx_leaf (getXMSSSignature SIG_HT 0) M PK_seed ADRS  -- 3, 4
  let (_, _, node) := (List.range' 1 (d - 1)).foldl (fun (ADRS, idx_tree, node) j =>   -- 5
      let idx_leaf := idx_tree % 2 ^ h'                                       -- 6
      let idx_tree := idx_tree >>> h'                                         -- 7
      let ADRS := setLayerAddress ADRS j                                      -- 8
      let ADRS := setTreeAddress ADRS idx_tree                                -- 9
      (ADRS, idx_tree,
        xmss_pkFromSig hash idx_leaf (getXMSSSignature SIG_HT j) node PK_seed ADRS))   -- 10, 11
    (ADRS, idx_tree, node)
  node == PK_root                                                             -- 13

/-! ## §8: FORS -/

/-- Algorithm 17: the FORS public key that a signature leads to. -/
def fors_pkFromSig (SIG_FORS md PK_seed ADRS : Bytes) : Bytes :=
  let indices := base_2b md a k                                               -- 1
  let (ADRS, root) := (List.range k).foldl (fun (ADRS, root) i =>             -- 2
      let sk := slice SIG_FORS (i * (a + 1) * n) ((i * (a + 1) + 1) * n)      -- 3
      let ADRS := setTreeHeight ADRS 0                                        -- 4
      let ADRS := setTreeIndex ADRS (i * 2 ^ a + indices[i]!)                 -- 5
      let node := hash.F PK_seed ADRS sk                                      -- 6
      let auth := slice SIG_FORS ((i * (a + 1) + 1) * n) ((i + 1) * (a + 1) * n)       -- 7
      let (ADRS, node) := climb hash indices[i]! node auth a PK_seed ADRS     -- 8 to 18
      (ADRS, root ++ node))                                                   -- 19
    (ADRS, [])
  let forspkADRS := setTypeAndClear ADRS FORS_ROOTS                           -- 21, 22
  let forspkADRS := setKeyPairAddress forspkADRS (getKeyPairAddress ADRS)     -- 23
  hash.Tl PK_seed forspkADRS root                                             -- 24

/-! ## §9 and §10: SLH-DSA -/

/-- Algorithm 20. `PK = PK.seed ∥ PK.root`. -/
def slh_verify_internal (M SIG PK : Bytes) : Bool :=
  let PK_seed := slice PK 0 n
  let PK_root := slice PK n (2 * n)
  if SIG.length ≠ (1 + k * (1 + a) + d * h' + d * len) * n then false         -- 1 to 3
  else
    let ADRS := toByte 0 32                                                   -- 4
    let R := slice SIG 0 n                                                    -- 5
    let SIG_FORS := slice SIG n ((1 + k * (1 + a)) * n)                       -- 6
    let SIG_HT := slice SIG ((1 + k * (1 + a)) * n)
      ((1 + k * (1 + a) + d * h' + d * len) * n)                              -- 7
    let digest := hash.Hmsg R PK_seed PK_root M                               -- 8
    let md := slice digest 0 21                                               -- 9, ⌈k·a/8⌉ = 21
    let tmp_idx_tree := slice digest 21 28                                    -- 10, ⌈(h - h/d)/8⌉ = 7
    let tmp_idx_leaf := slice digest 28 30                                    -- 11, ⌈h/(8d)⌉ = 2
    let idx_tree := toInt tmp_idx_tree % 2 ^ (d * h' - h')                    -- 12
    let idx_leaf := toInt tmp_idx_leaf % 2 ^ h'                               -- 13
    let ADRS := setTreeAddress ADRS idx_tree                                  -- 14
    let ADRS := setTypeAndClear ADRS FORS_TREE                                -- 15
    let ADRS := setKeyPairAddress ADRS idx_leaf                               -- 16
    let PK_FORS := fors_pkFromSig hash SIG_FORS md PK_seed ADRS               -- 17
    ht_verify hash PK_FORS SIG_HT PK_seed idx_tree idx_leaf PK_root           -- 18

/-- Algorithm 24. -/
def slh_verify (M SIG ctx PK : Bytes) : Bool :=
  if 255 < ctx.length then false                                              -- 1 to 3
  else slh_verify_internal hash (toByte 0 1 ++ toByte ctx.length 1 ++ ctx ++ M) SIG PK  -- 4, 5

end

/-! ## §11: the hash functions of the two parameter sets -/

/-- §11.1, `SLH-DSA-SHAKE-128s`. `SHAKE256 X l` is the first `l` bits of the output for `X`. -/
def shake_128s (SHAKE256 : Bytes → Nat → Bytes) : HashFunctions where
  Hmsg R PK_seed PK_root M := SHAKE256 (R ++ PK_seed ++ PK_root ++ M) (8 * m)
  F PK_seed ADRS M₁ := SHAKE256 (PK_seed ++ ADRS ++ M₁) (8 * n)
  H PK_seed ADRS M₂ := SHAKE256 (PK_seed ++ ADRS ++ M₂) (8 * n)
  Tl PK_seed ADRS M := SHAKE256 (PK_seed ++ ADRS ++ M) (8 * n)

/-- §11.2: the compressed address, `ADRS[3] ∥ ADRS[8 : 16] ∥ ADRS[19] ∥ ADRS[20 : 32]`. -/
def compress (ADRS : Bytes) : Bytes :=
  [ADRS[3]!] ++ slice ADRS 8 16 ++ [ADRS[19]!] ++ slice ADRS 20 32

/-- §2.4: the first `l` bytes. -/
def Trunc (l : Nat) (X : Bytes) : Bytes := X.take l

/-- MGF1 (RFC 8017, B.2.1) for a hash of `hLen` bytes. The counter runs from 0 to
`⌈maskLen / hLen⌉ - 1`, each time as 4 big-endian bytes. -/
def MGF1 (Hash : Bytes → Bytes) (hLen : Nat) (mgfSeed : Bytes) (maskLen : Nat) : Bytes :=
  let T := (List.range ((maskLen + hLen - 1) / hLen)).foldl
    (fun T counter => T ++ Hash (mgfSeed ++ toByte counter 4)) []
  T.take maskLen

/-- §11.2.1, `SLH-DSA-SHA2-128s`. -/
def sha2_128s (SHA256 : Bytes → Bytes) : HashFunctions where
  Hmsg R PK_seed PK_root M :=
    MGF1 SHA256 32 (R ++ PK_seed ++ SHA256 (R ++ PK_seed ++ PK_root ++ M)) m
  F PK_seed ADRS M₁ := Trunc n (SHA256 (PK_seed ++ toByte 0 (64 - n) ++ compress ADRS ++ M₁))
  H PK_seed ADRS M₂ := Trunc n (SHA256 (PK_seed ++ toByte 0 (64 - n) ++ compress ADRS ++ M₂))
  Tl PK_seed ADRS M := Trunc n (SHA256 (PK_seed ++ toByte 0 (64 - n) ++ compress ADRS ++ M))

end Fips205

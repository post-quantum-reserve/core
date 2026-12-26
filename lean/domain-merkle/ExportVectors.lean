/-
ExportVectors.lean

Emits `vectors/domain_merkle_vectors.json`: domain-Merkle test vectors
under a deterministic test hash, for the Rust↔Lean cross-check in
`crates/core-types/tests/domain_merkle_vectors.rs`.

Test hash (NOT cryptographic; differential testing only): a 32-byte
mixer mirroring `test_domain_hash32` in the `merkle.rs` unit tests
exactly:

* `state = [tag * 0x9E3779B97F4A7C15 ^ len(data), 0, 0, 0]` (u64 wrapping)
* for each byte `b` at position `i`:
  `state[i % 4] = rotl13(state[i % 4]) * 6364136223846793005 + (b + i)`
  (u64 wrapping)
* output: the four state words, little-endian.

The Rust test implements the identical mixer and recomputes every root,
leaf digest and proof byte-for-byte.
-/

import DomainMerkle.DomainMerkleSpec

open DomainMerkle

/-- 64-bit rotate-left by 13. -/
def rotl13 (x : UInt64) : UInt64 := (x <<< (13 : UInt64)) ||| (x >>> (51 : UInt64))

/-- Little-endian bytes of a 64-bit word. -/
def wordBytes (w : UInt64) : List UInt8 :=
  [(0 : UInt64), 8, 16, 24, 32, 40, 48, 56].map fun k => (w >>> k).toUInt8

/-- Byte-absorption loop of the test hash over the four state lanes. -/
def testHashGo : Nat → List UInt8 → UInt64 → UInt64 → UInt64 → UInt64 → List UInt8
  | _, [], a, b, c, d => wordBytes a ++ wordBytes b ++ wordBytes c ++ wordBytes d
  | i, x :: xs, a, b, c, d =>
      let upd (w : UInt64) : UInt64 :=
        rotl13 w * 6364136223846793005 + (x.toUInt64 + i.toUInt64)
      match i % 4 with
      | 0 => testHashGo (i + 1) xs (upd a) b c d
      | 1 => testHashGo (i + 1) xs a (upd b) c d
      | 2 => testHashGo (i + 1) xs a b (upd c) d
      | _ => testHashGo (i + 1) xs a b c (upd d)

/-- The deterministic test hash, mirroring Rust `test_domain_hash32`. -/
def testHash (tag : UInt8) (data : List UInt8) : Digest :=
  testHashGo 0 data (tag.toUInt64 * 0x9E3779B97F4A7C15 ^^^ data.length.toUInt64) 0 0 0

theorem wordBytes_length (w : UInt64) : (wordBytes w).length = 8 := rfl

theorem testHashGo_length : ∀ (i : Nat) (xs : List UInt8) (a b c d : UInt64),
    (testHashGo i xs a b c d).length = 32
  | _, [], a, b, c, d => by
      simp only [testHashGo, List.length_append, wordBytes_length]
  | i, x :: xs, a, b, c, d => by
      unfold testHashGo
      split <;> exact testHashGo_length _ _ _ _ _ _

/-- The test hash satisfies the 32-byte output contract. -/
theorem testHash_length (t : UInt8) (data : List UInt8) :
    (testHash t data).length = 32 :=
  testHashGo_length 0 data _ 0 0 0

/-- UTF-8 bytes of a string literal leaf. -/
def strBytes (s : String) : List UInt8 := s.toUTF8.data.toList

/-- Lowercase hex encoding. -/
def hexByte (b : UInt8) : String :=
  let digits := "0123456789abcdef".toList
  String.mk [digits.getD (b.toNat / 16) '0', digits.getD (b.toNat % 16) '0']

def hex (bs : List UInt8) : String := String.join (bs.map hexByte)

def quoted (s : String) : String := "\"" ++ s ++ "\""

def joinWith (sep : String) : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ sep ++ joinWith sep xs

def hexArr (items : List (List UInt8)) : String :=
  "[" ++ joinWith "," (items.map (fun bs => quoted (hex bs))) ++ "]"

def hexArrArr (items : List (List (List UInt8))) : String :=
  "[" ++ joinWith "," (items.map hexArr) ++ "]"

/-- A rejection vector: `verify` must return `false` for these inputs
against the case root. -/
structure RejectVec where
  name : String
  leaf : List UInt8
  index : Nat
  count : Nat
  proof : List Digest

structure CaseVec where
  name : String
  leaves : List (List UInt8)
  rejects : List RejectVec

def txLeaves (n : Nat) : List (List UInt8) :=
  (List.range n).map fun i => strBytes ("tx" ++ toString i)

/-- Flip the first byte of the first proof sibling. -/
def tamperProof (π : List Digest) : List Digest :=
  match π with
  | (b :: bs) :: rest => ((b ^^^ 1) :: bs) :: rest
  | _ => π

def dupToWidth (leaves : List (List UInt8)) : List (List UInt8) :=
  leaves ++ List.replicate (2 ^ depth leaves.length - leaves.length)
    (leaves.getLast?.getD [])

def cases : List CaseVec :=
  let l3 := txLeaves 3
  let l4 := txLeaves 4
  let l5 := txLeaves 5
  let l9 := txLeaves 9
  let d0 := leafDigest testHash (strBytes "tx0")
  let d1 := leafDigest testHash (strBytes "tx1")
  let d2 := leafDigest testHash (strBytes "tx2")
  let d3 := leafDigest testHash (strBytes "tx3")
  let n23 := nodeDigest testHash d2 d3
  [ { name := "n1", leaves := txLeaves 1, rejects := [] },
    { name := "n1-empty-leaf", leaves := [[]], rejects := [] },
    { name := "n2", leaves := txLeaves 2, rejects := [] },
    { name := "n3", leaves := l3, rejects :=
      [ { name := "padding-position", leaf := strBytes "tx2", index := 3,
          count := 4, proof := proof testHash (dupToWidth l3) 3 },
        { name := "tampered-sibling", leaf := strBytes "tx0", index := 0,
          count := 3, proof := tamperProof (proof testHash l3 0) },
        { name := "wrong-index", leaf := strBytes "tx0", index := 1,
          count := 3, proof := proof testHash l3 0 },
        { name := "truncated-proof", leaf := strBytes "tx0", index := 0,
          count := 3, proof := (proof testHash l3 0).dropLast },
        { name := "index-out-of-range", leaf := strBytes "tx0", index := 3,
          count := 3, proof := proof testHash l3 0 } ] },
    { name := "n4", leaves := l4, rejects :=
      [ { name := "second-preimage", leaf := d0 ++ d1, index := 0,
          count := 2, proof := [n23] },
        { name := "second-preimage-true-count", leaf := d0 ++ d1, index := 0,
          count := 4, proof := [d1, n23] },
        { name := "empty-proof-multi-leaf", leaf := root testHash l4, index := 0,
          count := 4, proof := [] } ] },
    { name := "n5", leaves := l5, rejects :=
      [ { name := "padding-position", leaf := strBytes "tx4", index := 5,
          count := 8, proof := proof testHash (dupToWidth l5) 5 },
        { name := "padding-position-count6", leaf := strBytes "tx4", index := 5,
          count := 6, proof := proof testHash (dupToWidth l5) 5 },
        { name := "padding-position-count7", leaf := strBytes "tx4", index := 5,
          count := 7, proof := proof testHash (dupToWidth l5) 5 },
        { name := "tampered-sibling", leaf := strBytes "tx4", index := 4,
          count := 5, proof := tamperProof (proof testHash l5 4) } ] },
    { name := "n8", leaves := txLeaves 8, rejects :=
      [ { name := "wrong-index", leaf := strBytes "tx7", index := 0,
          count := 8, proof := proof testHash (txLeaves 8) 7 } ] },
    { name := "n9", leaves := l9, rejects :=
      [ { name := "padding-position-count10", leaf := strBytes "tx8", index := 9,
          count := 10, proof := proof testHash (dupToWidth l9) 9 } ] } ]

def rejectJson (r : RejectVec) : String :=
  "{\"name\":" ++ quoted r.name ++
  ",\"leaf\":" ++ quoted (hex r.leaf) ++
  ",\"index\":" ++ toString r.index ++
  ",\"count\":" ++ toString r.count ++
  ",\"proof\":" ++ hexArr r.proof ++ "}"

def caseJson (c : CaseVec) : String :=
  let n := c.leaves.length
  "{\"name\":" ++ quoted c.name ++
  ",\"leaves\":" ++ hexArr c.leaves ++
  ",\"root\":" ++ quoted (hex (root testHash c.leaves)) ++
  ",\"leaf_digests\":" ++ hexArr (c.leaves.map (leafDigest testHash)) ++
  ",\"proofs\":" ++ hexArrArr ((List.range n).map (proof testHash c.leaves)) ++
  ",\"rejects\":[" ++ joinWith "," (c.rejects.map rejectJson) ++ "]}"

def vectorsJson : String :=
  "{\"hash\":\"test_domain_hash32: state[0]=tag*0x9E3779B97F4A7C15^len; " ++
  "per byte i: state[i%4]=rotl13(state[i%4])*6364136223846793005+(b+i); " ++
  "output 4 u64 LE words (u64 wrapping; not cryptographic). " ++
  "Note: this test hash is weak by design (H(0x00, []) is all zeros and " ++
  "short inputs leave lanes 1-3 nearly zero); the rejection vectors " ++
  "exercise verifier logic and Rust/Lean parity only and do not " ++
  "exercise collision resistance.\"," ++
  "\"cases\":[" ++ joinWith "," (cases.map caseJson) ++ "]}"

def main : IO Unit := do
  -- Refuse to emit a fixture unless Lean agrees with every expected verdict.
  for c in cases do
    let expected := root testHash c.leaves
    for i in List.range c.leaves.length do
      unless verify testHash (nthOr [] i c.leaves) i c.leaves.length
          (proof testHash c.leaves i) expected do
        throw (IO.userError s!"{c.name} rejected honest opening {i}")
    for r in c.rejects do
      if verify testHash r.leaf r.index r.count r.proof expected then
        throw (IO.userError s!"{c.name} accepted reject case {r.name}")
  IO.println vectorsJson

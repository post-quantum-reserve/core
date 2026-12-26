import MonetaryInvariants.MonetarySpec
import MonetaryInvariants.MerkleSpec

open MonetaryInvariants

/-- Simple deterministic 64-bit mixing compression function used purely for cross-language Lean <-> Rust Merkle test vectors. -/
def testMixHash (a b : Nat) : Nat :=
  ((a * 6364136223846793005 + b * 1442695040888963407 + 1) % 18446744073709551616)

def dirToJson : Direction → String
  | Direction.left => "\"left\""
  | Direction.right => "\"right\""

def proofStepToJson (step : Direction × Nat) : String :=
  s!"\{\"dir\": {dirToJson step.1}, \"sibling\": {step.2}}"

def sampleTree : MerkleTree :=
  MerkleTree.node
    (MerkleTree.node (MerkleTree.leaf 101) (MerkleTree.leaf 202))
    (MerkleTree.node (MerkleTree.leaf 303) (MerkleTree.leaf 404))

def samplePaths : List (String × List Direction) := [
  ("leaf_0", [Direction.left, Direction.left]),
  ("leaf_1", [Direction.left, Direction.right]),
  ("leaf_2", [Direction.right, Direction.left]),
  ("leaf_3", [Direction.right, Direction.right])
]

def merkleVectorToJson (label : String) (path : List Direction) : String :=
  let root := merkleRoot testMixHash sampleTree
  match extractProof testMixHash sampleTree path with
  | some (val, proof) =>
    let steps := String.intercalate ", " (proof.map proofStepToJson)
    let ok := verifyMerkleProof testMixHash val proof root
    s!"    \{\"label\": \"{label}\", \"leaf\": {val}, \"root\": {root}, \"valid\": {ok}, \"proof\": [{steps}]}"
  | none =>
    s!"    \{\"label\": \"{label}\", \"error\": \"invalid_path\"}"

def main : IO Unit := do
  let merkleLines := String.intercalate ",\n" (samplePaths.map (fun (lbl, p) => merkleVectorToJson lbl p))
  let json := String.intercalate "\n" [
    "{",
    "  \"schema_version\": \"2.0.0\",",
    "  \"generated_by\": \"lean/monetary-invariants (lake exe export-vectors)\",",
    "  \"merkle_vectors\": [",
    merkleLines,
    "  ]",
    "}"
  ]
  IO.println json

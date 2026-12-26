import MonetaryInvariants

namespace OpenChallenges

/--
Challenge 04 (Tier T1 — Est. ~30k tokens):
Prove that any Merkle inclusion proof extracted by `MonetaryInvariants.extractProof` has length equal to the root-to-leaf path length.
Do NOT modify the theorem signature; replace `sorry` with a complete proof using only standard axioms.
-/
theorem extract_proof_length_eq_path
    (H : Nat → Nat → Nat)
    (tree : MonetaryInvariants.MerkleTree)
    (path : List MonetaryInvariants.Direction)
    (val : Nat)
    (proof : MonetaryInvariants.MerkleProof)
    (hExt : MonetaryInvariants.extractProof H tree path = some (val, proof)) :
    proof.length = path.length := by
  induction tree generalizing path val proof with
  | leaf v =>
    cases path with
    | nil =>
      simp only [MonetaryInvariants.extractProof, Option.some.injEq, Prod.mk.injEq] at hExt
      rcases hExt with ⟨rfl, rfl⟩
      rfl
    | cons d ds =>
      simp [MonetaryInvariants.extractProof] at hExt
  | node l r ihl ihr =>
    cases path with
    | nil =>
      simp [MonetaryInvariants.extractProof] at hExt
    | cons d ds =>
      cases d with
      | left =>
        simp only [MonetaryInvariants.extractProof] at hExt
        cases hSub : MonetaryInvariants.extractProof H l ds with
        | none => simp [hSub] at hExt
        | some vp =>
          rcases vp with ⟨v', p'⟩
          simp [hSub] at hExt
          rcases hExt with ⟨rfl, rfl⟩
          have ih := ihl ds v' p' hSub
          simp [List.length_append]
          omega
      | right =>
        simp only [MonetaryInvariants.extractProof] at hExt
        cases hSub : MonetaryInvariants.extractProof H r ds with
        | none => simp [hSub] at hExt
        | some vp =>
          rcases vp with ⟨v', p'⟩
          simp [hSub] at hExt
          rcases hExt with ⟨rfl, rfl⟩
          have ih := ihr ds v' p' hSub
          simp [List.length_append]
          omega

end OpenChallenges

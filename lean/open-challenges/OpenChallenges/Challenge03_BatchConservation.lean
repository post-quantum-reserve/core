import CoreLemmas
import MonetaryInvariants

namespace OpenChallenges

/--
Challenge 03 (Tier T1 — Est. ~20k tokens):
Prove that combining two valid value transitions preserves exact value conservation across concatenated inputs and outputs.
Do NOT modify the theorem signature; replace `sorry` with a complete proof using only standard axioms.
-/
theorem valid_batch_conservation_append
    (t1 t2 : MonetaryInvariants.ValueTransition)
    (h1 : MonetaryInvariants.ValidValueTransition t1)
    (h2 : MonetaryInvariants.ValidValueTransition t2) :
    CoreLemmas.sumAmounts (t1.outputs ++ t2.outputs) =
    CoreLemmas.sumAmounts (t1.inputs ++ t2.inputs) + (t1.subsidy + t2.subsidy) := by
  unfold MonetaryInvariants.ValidValueTransition at h1 h2
  rw [CoreLemmas.sumAmounts_append, CoreLemmas.sumAmounts_append, h1, h2]
  omega

end OpenChallenges

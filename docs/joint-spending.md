# What could both agents still spend?

Pre-launch: no coin exists yet. This [#183](https://github.com/post-quantum-reserve/core/issues/183) research model tests fixed offers on one history. No node or wallet uses the result.

An owner with 1,000 synthetic units wants to spend at most 50 across two agents. Copies released to the previous agent may still settle. An offer consumes specific original outputs. A price includes all value leaving the owner except its separately counted fee. All change belongs exclusively to the owner.

| Still available | Already paid | Maximum further debit | Combined | Minimum left |
| --- | ---: | ---: | ---: | ---: |
| Old A (17 + 1), replacement A (16 + 2), B (31 + 1) | 0 | 50 | 50 | 950 |
| Give the replacement a fresh C instead of A | 0 | 68 | 68 | 932 |
| Original A settled, both A offers excluded | 18 | 32 | 50 | 950 |
| Same remaining B, but 19 already paid including fees | 19 | 32 | 51 | 949 |

A, B and C denote independent funding outputs. The first two offers in row one cannot both consume A. In row two each agent's catalogue passes the 50 limit alone. The union fails. If a different history restores A, reconstruct both the settled amount and used outputs on that history before recomputing. The examples fix those inputs by hand.

## What Lean checks

The [specification](../lean/monetary-invariants/MonetaryInvariants/JointSpendSpec.lean) defines a possible selection as a sublist with no duplicate input across the selected offers and the previously spent identifiers. Every subset has a representative in catalogue order. The [proof](../lean/monetary-invariants/MonetaryInvariants/JointSpendProofs.lean) considers skipping or taking each offer.

- **maximum_exact** proves that every possible selection costs at most the calculated maximum and some selection reaches it. Greedy selection can fail. One offer costing 40 may use both inputs for two compatible offers costing 25 each.
- **budget_iff** proves that adding the paid amount to this maximum and comparing with the limit is equivalent to checking every possible selection across the combined catalogue.
- **retained_floor** proves the tight remaining balance for a funded reserve. It uses a sum inequality and equality to avoid hiding overspend behind natural-number subtraction.

### Where the result stops

The bound assumes correct amounts, fees and spent identifiers, all live offers, no unrestricted agent keys, no payments funded by change, no refill and no other path to the reserve. Each authorized offer must be individually valid. If other rules prevent joint settlement, the maximum may only be an upper bound. Missing records or uncertain control mean **unknown**. For instance, omitting C can make a debit of 68 look like 50. A wallet would have to establish these premises separately.

Job uniqueness is a different question in [#194](https://github.com/post-quantum-reserve/core/pull/194). A budget can accommodate two charges for the same job. Authorization, record completeness, a reorganization algorithm, actual delivery, availability and transaction validity remain outside the theorem. The exhaustive recurrence is a small reference for comparing future optimizations. It can take exponential time.

## Replay

From the repository root, with the pinned toolchain, run the following commands.

```sh
cd lean/monetary-invariants
lake build && lake exe axioms
```

The five JointSpend declarations include the three results above and two groups of numerical controls. The [inventory](../lean/formalization.yaml) records their separate research scope. There is no corresponding Rust implementation or differential-vector claim. These statements await independent review under [#190](https://github.com/post-quantum-reserve/core/issues/190).

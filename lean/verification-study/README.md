# Verification study for Continuon

A reviewer should be able to tell which rule a proof establishes and reproduce the evidence after changing the prover. This [#190](https://github.com/post-quantum-reserve/core/issues/190) study contains **proposed research specifications awaiting independent review**. No production client imports the study. It leaves the existing monetary package, consensus, wallet policy and Testnet activation unchanged.

## What a reviewer can check

| Question and reference | Claim in this model | Distinguishing cases |
| --- | --- | --- |
| Where did the scheduled value go? [#114](https://github.com/post-quantum-reserve/core/issues/114) | [Accounting](Study/AccountingSpec.lean) proves that live value plus cumulative burns plus unclaimed coinbase allowance equals scheduled issuance on each modeled history. Live value is strictly below the cap. | After an underclaim and 719 empty blocks, two children of the same parent have live totals 50 and 33. A burn accounts for the difference. The stronger live-only equality is false. |
| Is this the exact cumulative amount? [#142](https://github.com/post-quantum-reserve/core/issues/142) | [Quotient](Study/QuotientSpec.lean) accepts precisely the integer quotient at every natural height. For 64-bit heights, widening before addition and checking the candidate cap before increment keep the indicated intermediates within 128 bits. | [21 reference rows](../../rfcs/specs/wave2-tier1-consensus.md) and neighboring values, the one-atom offset at height 6,253, and a second formula using the ceiling of the remaining fraction. |
| Can old and new offers both charge the same job? [#183](https://github.com/post-quantum-reserve/core/issues/183#issuecomment-7705752957) | [Choice](Study/ChoiceSpec.lean) proves the finite check equivalent to at-most-once settlement for every feasible selection. When each catalogue passes, checking all pairs across the two catalogues suffices and is necessary. | The ten-offer projection passes. A separately acceptable offer can break the union. Inputs AB, BC and AC for one job suffice without any one shared input. Adding C alone permits both AB and C. |
| Can a paid receipt certify the best price? [#189](https://github.com/post-quantum-reserve/core/issues/189) | [Receipt](Study/ReceiptSpec.lean) proves any reader that gives only correct decisive answers must return unknown on this view. | The same 10,100 payment is optimal if two bidders declined and suboptimal if their eligible bids allowed 9,900. Additional evidence could distinguish the cases. |

### Assumptions and limits

- Accounting uses [Wave 2 §5](../../rfcs/specs/wave2-tier1-consensus.md) constants and natural numbers. Each modeled spend removes an available multiset of amounts and balances outputs, fees and burns. The coinbase appears after the batch. Live includes immature outputs. Shortfall includes unclaimed fees. The examples establish reachability in this model only. Output identity, maturity enforcement, validation, chain choice, rollback and persistent state remain separate work.
- The checker needs a candidate amount. The Rust probe exercises direct division, the identity `C - ceil(C*K/(h+K))` and the product inequalities. The Lean width bound is about integers. The Rust comparison samples code outside the workspace crates. Connecting the actual source, compiler, executable and caller to the model remains open.
- Offers are already authorized against fixed original inputs on one history. Assume a complete catalogue, canonical job IDs, one charge per job within an offer and no other obstacle to co-settlement. Extra timing constraints could change necessity. Omitted offers, child outputs, payment amounts, authorization, service delivery and price optimality are outside that theorem. The receipt example assumes independent offers for two services and a fixed 100 fee.
- These are author-supplied statements and controls. Before accepting a claim, compare against a separately approved reference, including the definitions and input domain. Record any proposed amendment, rationale and changed examples for review. The PR follows the repository's Spec-Lock and independent review process.

## Reproduce at the PR revision

Use the pinned Lean version in this directory. From the repository root run the following commands with Python 3 and Rust available.

```bash
set -euo pipefail
(
  cd lean/verification-study
  lake build
  lake exe axioms
  lake exe export-vectors | diff -u ../../vectors/verification_study.json -
)
python3 tools/research/check_issuance.py
```

[The inventory](../formalization.yaml) links the declarations to their scope. [AxiomCheck](AxiomCheck.lean) binds seven principal claims to the proposed specifications and requests 28 axiom reports, including helpers and controls. Lake builds the type checks. Following [#193](https://github.com/post-quantum-reserve/core/pull/193), the audit reads dependencies for each named declaration directly from the built Lean environment and permits only the standard three axioms. The independent Rust expression is tested at 21 heights from the specification plus 300,000 generated checks in each of two build profiles. Generated heights can repeat. The JSON uses decimal strings to retain precision.

The [toolchain proposal](https://github.com/post-quantum-reserve/core/pull/188) and [held-out reference comparison](https://github.com/post-quantum-reserve/core/issues/83) are separate. A successful local audit alone establishes neither a sandboxed comparison against an approved reference nor the behavior of a replacement binary.

# Who can still spend after a handover?

[Continuon Aegis](README.md) · Threat model for independent review · December 2026

> **On hold.** This is the threat model for the archived treasury continuity draft (#199). The active product is the [phone verifier](phone-verifier.md), whose threat model and claims are in [phone-verifier.md §8](phone-verifier.md#8-threat-model-and-claims).

A departing agent leaves a balance sheet and says every unused order was cancelled. The owner wants to replace the agent today. **What can the successor safely conclude if one valid order is missing from the handover?**

The [trial](trial.md) answers the question for a complete list. The 2027 experiment must also give a useful answer when that list is unavailable. This document sets requirements for the experiment. It makes no claim about deployed custody.

## Three questions, three kinds of evidence

| Question | Evidence required | Limit of the answer |
| --- | --- | --- |
| Does this payment match my instruction? | Independently obtained instruction, exact proposal, verified funding and policy | Describes one transaction. An external wallet can still sign something else. |
| What is the **exact** maximum debit from these orders? | Complete finite inventory, valid inputs, known dependencies and a fixed horizon | Covers only the modeled orders and history. |
| How much of the opening balance could these agents spend **at most**, including undisclosed orders? | Independent evidence that every route available to those agents is confined to identified funding | A possibly loose ceiling. It cannot identify the winner, recipient or exact amount. |

Keep the answers separate. A correct fee calculation cannot resolve missing authority evidence. A ceiling below a budget cannot establish that a particular recipient is authorized.

## What the reader must trust

- **Owner.** The reader obtains policy, intended recipient, scope, authority assignments and revision independently of the party proposing payment. A second copy from the same coordinator supplies no independence. An incorrect instruction can be followed exactly.
- **History.** A separately operated, validating regtest node supplies the selected block and funding facts. The reader checks that the evidence belongs to one snapshot. One view cannot establish future finality. A disconnected reader can state a historical result only.
- **Reader and display.** The holder needs an authentic reader and a display independent of the proposal source. Two interfaces sharing one decoder can share its mistake. A compromised display can misrepresent even a checked result.
- **Authority.** State which parties may cooperate, which keys are assumed uncompromised, what signatures may already exist and who can authorize future transactions. Bitcoin validates spending conditions. Aegis cannot discover private copies of authorizations by reading the chain.
- **Availability.** The original provider, phone, model and online account may all disappear. An eligible recovery path still depends on the right people, material, inclusion and affordable fees. A reader can explain these dependencies without promising recovery.

Assume a coordinator can omit records, submit concurrent proposals, mislabel change and reuse an old report. Assume current and former agents can coordinate and retain everything they previously received. Treat a provider's cancellation notice as a statement to reconcile. It cannot by itself retire an order. Evaluate owner compromise, loss of all recovery material and failure of Bitcoin's underlying cryptography separately. The proposed bounds do not cover those events.

## The missing-order test

Give two readers exactly the same public inputs from case C. Privately assign the world from A to one and B to the other. The exact maxima are 71,000 and 40,000 satoshis. A deterministic reader sees identical evidence and must give the same answer in both worlds. No extra computation on those bytes can select the correct number in both.

For the current profile, return **UNKNOWN** for the exact maximum. If independently established feasible orders already exceed a required limit, report **REJECT** and retain the missing upper bound. A known feasible subset proves a lower bound on possible debit. Missing orders cannot make that witness disappear under the trial assumptions.

## The 2027 target — confine authority at funding time

Run a **separate** experiment with a 1,000,000 satoshi opening balance. Place 940,000 in an owner reserve and 60,000 in an operating output. Start with fresh, separately controlled funding on an isolated chain. Keep all reserve approvals outside the agent workflow. Give the old and new agents access only to the same operating funds. Include fees in the loss calculation.

The question is how much **original value can leave the owner's control** on any single permitted history. Count each original satoshi at most once. Exclude incoming value, top-ups, borrowing and transfers back into the operating pool. This is not a gross turnover limit, a daily allowance or a promise that 60,000 remains available to the successor.

| World | Independently established facts | Required report |
| --- | --- | --- |
| Isolated | Reserve cannot be spent by either agent or their coalition during the horizon. Earlier operating orders are withheld. | Exact debit UNKNOWN. Opening value exposed at most 60,000. At least 940,000 stays in reserve. |
| Shared | An earlier independently confirmed authorization can also move 20,000 from separate funding, alongside a feasible full 60,000 operating debit. | REJECT the 60,000 budget with an 80,000 witness. Exact maximum can remain UNKNOWN. |
| Unresolved | Same balances as Isolated, but a reserve approval or future recovery path cannot be ruled out. | UNKNOWN for both the exact maximum and the proposed isolation guarantee. |
| Refilled | The owner adds 60,000 after the first allocation is spent. | Retire the original report for the new decision. Two allocations could expose 120,000 cumulatively. |

The first row depends on a strong assumption. **A public script establishes required credentials but cannot prove who holds them or what has already been signed.** A new output alone is insufficient. For the controlled experiment, independent observers record initial funding, all reserve signing activity, permitted paths and changes in authority. Withhold operating orders only. Require a separate observer to reconstruct the reserve boundary. Disclose any reliance on procedural controls or honest parties. A user-supplied completeness flag cannot satisfy this requirement.

If the reserve boundary holds through every allowed transition, the coalition cannot consume the 940,000 reserve. Even unrestricted use of the operating output cannot take more opening value than its 60,000. Prove this conditional statement and test whether the necessary premises can actually be established. Compare against an ordinary separate wallet with identical funding.

The ceiling is a separate report field. It must never upgrade a v0.1 UNKNOWN to MATCH. A later policy could explicitly ask only for a reserve guarantee. Such a policy needs its own version and independent review.

### Reserve recovery pair

Anchor the 940,000 reserve at height 100,000. Its recovery delay of 12,960 blocks allows inclusion from 112,960. At the outage endpoint (tip 125,920) the delay has elapsed. Evaluate all paths over the whole horizon, including those still immature at handover.

- **Isolated** requires independently observed owner-only control of both normal and cold recovery keys, separate from both agents and the vanished provider, with no outstanding reserve authorization available to their coalition. Maturity alone leaves the conditional 60,000 ceiling intact.
- **Unresolved** keeps the same scripts and timing but withholds evidence of exclusive recovery-key control. Report UNKNOWN for isolation over the horizon even before maturity. Withheld operating orders keep the exact debit unknown in both runs.

## Changes that invalidate a result

| Event | Required response |
| --- | --- |
| Proposal, fee, recipient, change, policy or active signer set changes | Invalidate the prior decision and recompute from the new inputs. |
| Records conflict, a previous approval is missing or an agent is replaced | Retain outstanding authority until independently resolved. Identify the missing evidence. |
| Two readers evaluate different proposals from the same snapshot | Report both as observations. Neither reserves any budget. Reconcile jointly. |
| History changes or a recovery path matures inside the horizon | Re-evaluate every affected route and its earliest eligibility. Invalidate any unsupported bound. |
| Application stops, output is incomplete or the replacement reader disagrees | Hold the decision. Preserve evidence for reconciliation. Never display a prior MATCH as current. |
| A record would disclose unrelated holdings | Limit disclosure by role. If that removes evidence needed for a claim, withdraw the claim. |

Use disposable fixtures and publish only synthetic evidence. No seed, signing key or private household record belongs in a report. A future hash-based signature could authenticate a handover record. It could neither establish its completeness nor change Bitcoin's spending rules.

## Decision for reviewers

Would an independent successor actually be able to establish the reserve boundary after the provider disappears? Name the smallest assumption that requires continuing trust. If ordinary separation and records give the same answers, retain the [comparison](implementation-plan.md) and drop the extra mechanism.

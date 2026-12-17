# Aegis in 2027 — replace the wallet, the agent and the provider

[Continuon Aegis](README.md) · Proposed engineering plan · December 2026

> **On hold.** The 2027 treasury demonstration below belongs to the archived continuity draft (#199). The active work plan is the [phone verifier plan](phone-verifier.md#11-work-plan): a checker library first, then an Android app that checks PSBTs by QR before the owner signs on their existing hardware wallet. The regtest harness and Trezor emulator recordings serve that plan as the reference builder and test bed. The proof track (V5 on the decision kernel) stays active and is updated in [verification.md §3](verification.md#3-active-payment-verification-plan). Only the 2027 treasury demonstration is on hold.

**Year-end demonstration.** A new operator takes over a synthetic Bitcoin treasury after 180 simulated days offline. The original app, provider and agent are gone. The former agent still holds valid orders. A replacement team reconstructs the spending limits, verifies an exact payment, checks a proof about the executable it rebuilt and completes a recovery on a private chain without the original software. No permission from Continuon is needed.

Run the demonstration with the history complete, with operating orders withheld, and with evidence about reserve authority missing. The reader must tell the difference. A correct refusal is part of the demonstration.

This is a stretch target for a controlled experiment. It depends on successful independent trials, proof engineering and available hardware. The first deliverable stays read-only. No customer funds, production release, new currency or Core dependency is proposed.

## The demonstration

1. **Establish a baseline.** An independent operator creates two equivalent synthetic histories on Bitcoin Core [regtest](https://developer.bitcoin.org/examples/testing.html). Give one team ordinary wallet records and another the same facts with Aegis. Keep the answers separate. Rotate teams on fresh cases.
2. **Authorize in isolation.** Use the [paper cases](trial.md) to test exact accounting, then a separate 940,000 reserve and 60,000 operating allocation to test unknown orders. Freeze the permitted routes, parties and horizon before the run. Keep the evaluator's full ledger separate from evidence available to each reader.
3. **Remove the provider.** Freeze the old operator's export. Remove its software and accounts from the replacement environment. Advance the private history by 25,920 blocks as a nominal 180-day scenario. Evaluate actual block heights. Freeze the [reserve recovery pair](threat-model.md#reserve-recovery-pair) in Q1 and replay both variants in Q3 at tips 112,958, 112,959 and 125,920. Test immature paths separately with younger deposits outside the fixed allocation. Include outstanding orders.
4. **Reconstruct.** A second team, using a separately authored reader, obtains an independent chain snapshot, verifies the instructions and reports known payments, joint exposure, recovery eligibility and gaps. Replay the proof from the published bundle without calling the original prover. Compare the two readers before revealing the answer key.
5. **Settle and recover.** An independent test harness handles disposable regtest keys outside Verify. On separate histories settle each conflicting order first. Include a history where both disjoint orders settle. Reconcile actual input consumption, destination, fee, change and residual authority against the reports. Demonstrate owner recovery with ordinary Bitcoin tooling after the original provider is removed. The harness must identify what failed if a path is unavailable.
6. **Replace again.** Give another operator the public instructions, role-appropriate records and independently obtainable tools. Require a clean rebuild, a new decision from fresh inputs and an explanation of every remaining trust assumption. Record assistance, elapsed time and additional information needed.

A history replay demonstrates particular outcomes. The [proof obligations](verification.md) cover universal statements under stated assumptions. Report both.

## Work sequence

| Window | Deliverable | Decision before expanding |
| --- | --- | --- |
| Q1 | Blind paper comparison, frozen fixtures and first offline reader | Reproduce all expected outcomes and one useful improvement over the baseline, with no false MATCH. If ordinary tools suffice, publish the cases and stop expanding. |
| Q2 | Second independent reader, Bitcoin reconciliation and formal accounting model | Require agreement on amounts, transaction bytes, required findings and decisions. Resolve every disagreement against independent evidence. Attempt V1 and V2. |
| Q3 | Provider-loss exercise, reserve isolation proof and binary pilot | Test V4 under withheld orders. Attempt V5 on the accounting executable. Identify all remaining assumptions and publish replay cost before expanding the proof. |
| Q4 | Independent recovery, reproducible build and end-to-end verification attempt | Aim for V1–V5 including original input bytes. Report the highest boundary actually checked. Repeat the demonstration with a new team. |

These windows are planning estimates. Start feasibility work on proof tooling and test-device availability in Q1. Keep the paper trial small enough to abandon a redundant product early. The project may still publish useful negative results.

## First executable

Build a standalone offline command-line reader under `aegis/`, isolated from the node and consensus workspace. Start with a small Rust implementation and an independently written reference in a different language. Prefer existing, license-compatible libraries. Avoid shared application decoders or a shared decision routine between readers. Document any shared dependencies.

| Component | Responsibility |
| --- | --- |
| Input reader | Take an explicit local evidence directory. Validate sizes, fields, file identities and version before evaluation. No wallet credentials or network calls. |
| Bitcoin decoder | Apply the [first Bitcoin profile](README.md#first-bitcoin-profile). Reconstruct the transaction and expected digest. Check the independent funding record and owner instruction. |
| Accounting | Reconcile settled, invalidated, live and unresolved records. Accept at most 16 distinct live orders including the candidate. Enumerate up to 65,536 subsets as a transparent baseline. Return maxima and witnesses with checked arithmetic. |
| Decision and report | Emit a versioned deterministic data record and a human summary from the same result. Preserve reasons and unknowns. Sort equivalent witnesses by stable order IDs. |
| Independent harness | Create and verify disposable fixtures, validate chain observations and compare reports. Keep node access, signing, settlement and all answer keys outside the reader. |

### Freeze before coding

Publish a trial manifest with exact field names, encodings, bounds, version, network, snapshot, fixture digests, policy revision, admissible scripts, order identities, recovery conditions and supplied evidence per role. Freeze the meaning of each decision and failure. Require a complete, successfully parsed report before consuming a result. Missing or partial output means UNKNOWN.

Use a separate evaluator manifest for independent expected amounts, transaction bytes, digest, valid maximizing subsets, verdicts and reasons. Replicate A–N and the recovery boundaries from the [trial](trial.md). Add zero existing orders, all 16 orders, one beyond the cap, competing subsets with ties, duplicate records, conflicting evidence, stale history and interrupted output. Publish the answer key after the blind run. Only synthetic data may enter the repository.

## Parallel stretch experiment — enforce a decision

If the reader proves useful, seek separate approval for a **Guard** specification and a regtest-only co-signer experiment during 2027. Target an independent hardware signer plus a policy device, a second device family for interoperability, and a recovery route exercised without either vendor's online services. Require an independently checked final transaction to match the reviewed intent. Keep the signing devices and their evidence outside the read-only reader.

Before the experiment, name the party responsible for durable budget reservations, concurrent approvals, interruptions, stale backups, trusted time and replacement. Require the device experiment to withhold approval when state cannot be reconciled. Test two proposals that fit separately but exceed the shared limit together. Demonstrate that all permitted outcomes respect the limit or record the unmet assumption. State which recovery paths bypass enforcement and when. Do not claim device support from an emulator run.

If the signing boundary cannot be justified, complete the independent recovery and settlement exercise using the separate harness. Report Guard as unachieved. An optional post-quantum handover attestation may be evaluated separately for record integrity. It gives no additional spending protection on Bitcoin.

## Publish a scorecard

Report counts and denominators separately for supported, unsupported and incomplete cases. Record false matches, unnecessary holds, incorrect amounts, missing warnings, time to a correct decision, operator interventions, private fields disclosed, build reproducibility and proof replay resources.

For the year-end comparison, target two independently developed readers, two replacement teams and at least 100 held-out cases spanning complete, incomplete and conflicting evidence. Require every decision and known amount to match the independently adjudicated result, including reachable matches, and zero false matches. Record every failed attempt. A corrected run gets a fresh held-out set. These are proposed acceptance criteria, never a population-level safety estimate.

Distinguish four results in the public report. Did the reader improve a decision? Did a successor recover without the provider? Which exact executable properties were independently checked? Did a separate signer actually enforce the policy? Publish partial results under their own names. None alone establishes production readiness.

# RFC proposal — 100-year holder and inheritance exercise

- **Target open RFC** — RFC-003
- **Author** — @richardmentormatch
- **Assisted-by** — OpenAI Codex
- **Status** — Draft for [#127](https://github.com/post-quantum-reserve/core/issues/127), pending independent review
- **Recognition mode** — Credit-only, no reward requested

## 1. Summary and core recommendation

Ask what an heir could independently establish if a holder stayed offline for a century and the original wallet vendor disappeared. Evaluate the baseline first. Document what must survive, what requires action and what cannot be recovered. Do not infer a century of reliability from a short rehearsal.

## 2. Constitutional compliance check

This is a proposed off-chain experiment under [RFC-003](../003-pq-cryptography-and-privacy.md). It introduces no recovery authority, expiration, identity requirement, trusted setup, new primitive, code dependency or consensus change. The [Constitution](../../CONSTITUTION.md), capped pure PoW issuance, zero genesis allocation and permanent L1 rules remain intact.

## 3. Technical specification

Run only with isolated synthetic fixtures and valueless test funds. Never request or publish real holder information or recovery material. Separate the public format description from the private test material held by the designated participant.

| Scenario | Inputs retained | Required observation |
|---|---|---|
| Original holder | Documented backup, network identity and public format specification | Independent implementation identifies the intended output, amount and spending conditions |
| Heir | Same materials plus plain-language inventory, no original operator or vendor | Record where interpretation needs expert assistance and where legal authority lies outside protocol validation |
| Incomplete archive | Omit one required descriptor or recovery item from a synthetic fixture | Identify the missing prerequisite and report uncertainty without claiming restoration |
| Dormant service | Archived policy and public history, no original AI service | Identify recurring approvals, external services and monitoring obligations |

For each scenario model 10, 30, 50 and 100 years of absence. Record which dependencies are assumed to survive at each horizon. Advancing a test clock only exercises time-dependent rules. It cannot reproduce media decay, changing mathematics, historical availability or future law.

1. Prepare an inventory with format version, public encoding description, network identifier, units, template, required backup components, expected output and source revision. Keep an independent reference result for comparison.
2. Give a second team the scenario materials without the original wallet, hosted account or AI service. Record all dependencies, equipment, assistance, elapsed time, data downloaded and cost.
3. Ask the team to verify the intended network, history and unspent status. For complete fixtures demonstrate an authorized test transfer on the isolated network and independent validation of its outcome. Record amount, fee and result using public test evidence only.
4. Report **verified only**, **test transfer completed**, **missing prerequisite**, **ambiguous** or **unavailable**. State whether periodic action would have been necessary. Distinguish an unavailable implementation from a failed exercise.

Start with SingleSig under [Wave 2 §§4 and 7](../specs/wave2-tier1-consensus.md). Threshold and delayed-vault candidates need separate admission and independent evidence. For each, list who must remain available, whether a monitoring interval exists, and what happens when it is missed. No candidate receives credit from another template’s result.

## 4. Scenarios and trade-offs

A holder may want both long absence and fast intervention. If an option requires a watcher, document that dependency prominently. Distinguish wallet independence, protocol validity, evidence of ownership, inheritance rights and affordable access. Two signature options alone do not ensure each output survives a change in mathematical assumptions.

Wave 2 W-1 models 247 one-input, one-output spends per block. At 720 blocks per nominal day, 100 million such movements take about 562 days using all capacity. At 25% availability the same workload takes about 2,249 days. These are illustrative workload calculations. Compare actual mixes, batching, fees and variable spacing before estimating access. Do not assume synchronized action by dormant holders.

## 5. Verification artifacts and decision request

Proposed report, currently unrun: publish fixture identifier, software revisions, test horizon, retained materials by category, independent result, costs, missing inputs, redacted public evidence and reviewer disagreement. Repeat with an independently maintained reader. Distinguish legal conclusions and mathematical assumptions from observed test results.

Before calling any option suitable for long dormancy, identify the minimum backup, the longest required interval without intervention, and the consequence of each missing component. Which of those requirements must affect Mainnet template selection, and which can remain wallet guidance?

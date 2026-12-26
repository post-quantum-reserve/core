# Continuon Aegis

## Current direction · 22 December 2026

Aegis is a **phone verifier** for people who keep their bitcoin on existing single-key addresses with a hardware wallet. Their own wallet (Sparrow, Electrum, Nunchuk, Bitcoin Core, Trezor Suite or Ledger Live) builds the transaction. The Aegis phone app checks it against a payee book and rules the computer cannot change. The phone can also create the payment itself. Version 1 works in Relay mode with QR signers and with a Trezor connected to an Android phone by USB: the phone is the only path from the wallet to the signer, and it releases a transaction only when it passes, after a 24-hour hold, which the owner can cancel, for a new payee or an amount over a cap. A Trezor that is also used with a computer is outside that protection. Two-screen comparison for signers plugged into a computer and a broadcast check for Trezor Suite and Ledger Live are later, advisory extras with no security claim against a malicious computer. No coins move to a new vault, multisig or script. The full specification is in [phone-verifier.md](phone-verifier.md). Remaining work and its order are in [roadmap.md](roadmap.md).

What it must always do, whatever goes wrong, is written down in the [Aegis promises](promises.md).

This replaces the earlier plan in which an Aegis desktop app replaced Trezor Suite as the host. The desktop harness under [payments/experiments/regtest](payments/experiments/regtest/README.md) is now the optional reference builder and test bed. The proof obligations in [verification.md](verification.md) still apply, placed as in [phone-verifier.md §9](phone-verifier.md#9-verification).

The rest of this page is the earlier treasury continuity draft (issue #199), on hold since 15 December 2026. Its threat model, trial and implementation plan are kept for reference.

## Archived treasury continuity draft (v0.1)

**Draft product specification · v0.1 · 15 December 2026**

Before an owner approves a Bitcoin payment, can an independent reader explain **what would leave, what would remain and who could still spend it**?

Consider a payment of 30,000 satoshis with a 1,000 satoshi fee. The owner has set a 60,000 satoshi limit. A former agent still holds a valid order for another 40,000 including fees. If both orders can settle, the owner could spend 71,000. If they compete for the same input, only one can settle. The payment screen alone cannot tell the owner which situation applies.

[Try the three cases on paper](trial.md) · [Read the decision rules](#decision-rules) · [Review the proof target](#verification-plan)

> **Research only.** This draft defines an experiment with synthetic data. It ships no software, custody service, hardware support or checked proof. The Aegis phone app described at the top of this page is separate, and its code is in [android](android/README.md). Continuon is pre-launch. No coin exists yet. Aegis requires no new asset, account, hosted service, protocol change or Testnet dependency.

## 2027 target

A successor should be able to replace the wallet, agent and provider, determine how much of a Bitcoin reserve remains protected even when some old orders are missing, independently replay a proof about the decision program and demonstrate recovery on a private chain. Where the evidence cannot support a bound, the reader must explain why.

| Review document | Decision |
| --- | --- |
| [Threat model](threat-model.md) | Can we bound possible loss without knowing every outstanding order? |
| [Verification plan](verification.md) | Which properties can a second team check against the exact executable? |
| [Implementation plan](implementation-plan.md) | Can a successor reproduce the decision and recover after 180 simulated days offline? |

The v0.1 reader below is the first experiment. The broader demonstration has separate acceptance criteria. A ceiling on possible loss never substitutes for an unknown exact debit.

## Product boundary

| Capability | User question | Decision in this draft |
| --- | --- | --- |
| **Verify** | Does this exact proposal respect my instructions and leave the required reserve? | First deliverable. Read-only, offline and keyless. |
| **Continuity** | Can another reader reconstruct that answer after the original wallet and provider disappear? | Test alongside Verify using ordinary records first. |
| **Guard** | Can a second signer enforce these limits even when the coordinator fails? | Separate research decision after the trial. No signing interface in v0.1. |

The first users are a holder reviewing a payment and a replacement operator reconciling inherited obligations. Delegation is optional. With no delegation, the holder can still check amounts, recipients, fees and change. A claim about outstanding authority always needs independent evidence of its scope.

Verify must never request a seed, private key or device unlock, return a signature, modify the proposal, broadcast, or send records to a network service. A report cannot grant authority or stop a different wallet from spending.

## Inputs and trust

The coordinator can supply a misleading summary, omit history or present an old snapshot. Treat every field supplied with the proposal as a claim. The experiment assumes an independent reader and display, a separately obtained owner instruction and an independently selected, consistent history. Identify who supplied each fact.

| Input | Required evidence |
| --- | --- |
| Owner instruction | Policy revision, network, exact recipient script and amount, expected change script, maximum fee, budget, reserve floor, permitted funding and recovery conditions. Obtain separately from the proposal. |
| Proposal | Original bytes of one unsigned partially signed Bitcoin transaction (PSBT). Retain the exact bytes reviewed. |
| Funding snapshot | Regtest block hash and height, unspent outpoints, values, scripts and confirmation heights. Reconcile against a separately validated local chain snapshot for the Bitcoin trial. |
| Authority inventory | Prior and current orders, original PSBT bytes and per-order instructions, verified prevouts, independent change and control evidence, anchored settlement history, parties, relevant time horizon, and evidence that the inventory covers all routes in scope. |
| Recovery record | Approved wallet descriptors or equivalent public script information, derivation positions, path conditions, and which parties are assumed available. |

For the paper trial, a fixed scenario supplies these facts. The trial operator stipulates completeness only for the named finite model. A wallet export, a signature on that export, or an empty on-chain history alone cannot establish that no off-chain orders exist. With no independent basis for completeness, report **UNKNOWN** for combined exposure. Never infer zero from an empty list.

The trial assumes no new authorizations, incoming funds, re-spending of change or chain reorganization within the scenario. Evaluate all listed pending orders until resolved. If a real decision requires additional routes, future signing discretion, chain forks or linked descendants, the finite model cannot establish its bound.

## First Bitcoin profile

This intentionally small profile gives two implementers a common starting point. The [paper cases](trial.md) specify the accounting independently of any PSBT encoding.

1. Accept only isolated Bitcoin regtest fixtures. Use a PSBT version 2 with transaction version 2, one confirmed native pay-to-witness-script-hash (P2WSH) input, one exact recipient and optional positive change. Require distinct recipient and change scripts, each paid at most once. Output order is significant for the reviewed transaction.
2. For the first fixture set, require an explicit zero fallback locktime, final sequence, zero transaction-modifiable flags and explicit `SIGHASH_ALL`. Require the witness UTXO and witness script. Exclude required input locktimes, partial signatures, finalized fields, unknown or proprietary fields and other extensions. Limit each PSBT to 64 KiB. These are local trial restrictions.
3. Decode the complete maps under [BIP 174](https://bips.dev/174/) and [BIP 370](https://bips.dev/370/). Reconstruct the unsigned transaction from the actual fields. Reject duplicate keys, invalid lengths, trailing data and inconsistent counts. Stop on ambiguous framing. Never use a host-supplied summary or digest in place of the transaction.
4. Match the previous transaction ID and output index to the independent snapshot. Verify amount, script and the witness script commitment under [BIP 141](https://bips.dev/141/). Compare the funding and change scripts to the owner's independently expanded policy at the specified positions. A wallet's change label carries no authority.
5. Compute the expected signature digest under [BIP 143](https://bips.dev/143/) for the agreed input and signing path. Limit the trial to a pre-agreed witness script without `OP_CODESEPARATOR` and a normal branch compatible with final sequence. Check recovery eligibility separately. A recovery transaction is outside this profile.
6. Compare the exact destination, amount, funding, fee and change against the instruction. Account in integer satoshis. Check every sum and difference for range and underflow before using it. Show every output, including unexpected ones where safely decodable.

Require exactly these PSBT fields in their respective maps, once each. Names omit the common PSBT and map prefixes.

| Map | Fields |
| --- | --- |
| Global | `VERSION`, `TX_VERSION`, `FALLBACK_LOCKTIME`, `INPUT_COUNT`, `OUTPUT_COUNT`, `TX_MODIFIABLE` |
| Input | `PREVIOUS_TXID`, `OUTPUT_INDEX`, `SEQUENCE`, `WITNESS_UTXO`, `WITNESS_SCRIPT`, `SIGHASH_TYPE` |
| Each output | `AMOUNT`, `SCRIPT` |

Require minimal CompactSize encodings for key types, lengths (including nested script lengths) and counts. Nonminimal framing is **REJECT**. Read `PREVIOUS_TXID` in wire order, reversing displayed RPC hex once when importing it. Fixture writers must explicitly serialize even zero `FALLBACK_LOCKTIME`, zero `TX_MODIFIABLE` and final `SEQUENCE`. Omission of a default puts the proposal outside this profile (**UNKNOWN** absent another violation). Never rewrite submitted bytes.

Missing independent prevout evidence leaves the affected check **UNKNOWN**. With the outpoint established, **REJECT** a contradictory `WITNESS_UTXO` amount or scriptPubKey, or a `WITNESS_SCRIPT` whose `0x0020 || SHA256(WITNESS_SCRIPT)` differs from the verified P2WSH scriptPubKey.

Before generating fixtures, freeze the witness script and independent expected bytes in the trial manifest. A valid Bitcoin proposal outside this profile receives **UNKNOWN** unless a definite policy violation can still be established. Support for Taproot, MuSig2, other networks and real signing devices remains open. The choice of P2WSH gives the trial one script to compare. It carries no post-quantum guarantee.

## Decision rules

### 1. Check the proposed payment

Compute the fee as the verified input amount less all output amounts. For the candidate and every prior order, debit equals verified input value minus independently matched owner-only change. This counts fees and every other output once. An off-policy script or known former-agent control earns no change credit. Missing evidence for claimed owner-only control leaves the exact debit unknown. Reconstruct prior orders from their original bytes against their own instructions and funding records. A supplied debit alone is insufficient. If the change condition differs from the instruction, report the difference even when the amount is correct.

### 2. Bound what can leave

Reconcile unique orders against validated history at the snapshot anchor for the entire policy period, including across operator changes. Count each confirmed transaction once, even if several records refer to it.

- **Settled** orders match a confirmed transaction. Reconstruct their debit from historical evidence and add it to `paid`.
- **Invalidated** orders conflict with a different confirmed spend. They contribute zero pending debit. Account separately for the winning spend.
- **Live** orders draw entirely from verified unspent snapshot outputs. Only these enter the search with the fresh candidate.
- **Unresolved** history, missing inputs without proven disposition or unconfirmed dependencies leave the affected totals **UNKNOWN**. Absence from a UTXO export proves no settlement.

Use at most 16 distinct live orders including the proposal, all drawing directly from the same snapshot. Each order consumes a nonempty set of known outpoints once. In this model any subset with pairwise disjoint inputs can settle in any order. The empty subset is allowed. Exclude unsupported dependencies from the model by returning **UNKNOWN** for the bound.

For each feasible subset, sum the debits once per order. Require a unique identifier per order and discard only byte-identical copies of that order. Conflicting records for one identifier make the bound unknown. Compute the largest total for each of three scenarios.

| Scenario | Orders included in the search | What the result means |
| --- | --- | --- |
| Before | Existing orders only | Paid plus maximum outstanding debit |
| If authorized | Existing orders plus the candidate, which may never settle | Paid plus maximum joint pending debit |
| If confirmed | Require the candidate in the subset | Subtract paid and candidate debit from this conditional total to obtain further possible debit |

Add `paid` to each subset maximum and report a maximizing subset. Compare **if authorized** with the full period budget. Flag an existing breach separately from any increase over **before**. Subtract only the maximum pending debit (including the candidate as an option) from the current snapshot balance to obtain the minimum retained in the model. Compare it with the reserve floor. Also check any separately protected outpoints for unauthorized use. A retained balance alone cannot establish who controls it or whether obligations are funded.

The budget covers settled and outstanding orders over one fixed scenario. There is no daily reset. Read-only evaluations reserve nothing and cannot be composed as independent approvals. Reconcile concurrent proposals together or return **UNKNOWN**.

### 3. Check who can spend and when

List the normal and recovery paths per affected output, the parties each requires, and whether the policy still applies on each path. For a block-based relative lock of D blocks on an output confirmed at H, the earliest eligible inclusion height under [BIP 68](https://bips.dev/68/) is H + D, assuming the other spending conditions hold. Compare to the **next candidate block**. Each new change output starts its own clock on confirmation.

Distinguish a path becoming eligible from the owner actually having the material and cooperation to use it. Show any path that can bypass an intended restriction. If it invalidates a required control, reject the proposal. If its reach is unresolved, the affected bound is unknown. Never describe a delay as starting when the user asks for recovery.

### 4. Return one scoped decision

| Result | Condition | Reader action |
| --- | --- | --- |
| **REJECT** | A definite violation of a required rule, or a conclusively malformed proposal | Stop and identify the rule and evidence. |
| **UNKNOWN** | No established violation, but evidence, coverage, decoding or resources are insufficient | Hold. State exactly what remains unresolved. |
| **MATCH** | Every required check succeeds under the stated assumptions | Show the matching instruction and limits for independent review. |

A definite violation takes precedence over missing evidence. Preserve all unresolved checks alongside it. Never turn a crash, timeout, truncated report or unsupported input into a match. If the reader fails to produce a complete report, the consuming interface must treat that outcome as **UNKNOWN**.

## Report and handover

Show the decision, scope and reason first. Then show the payment, fee, change, three exposure results, minimum retained, recovery paths, assumptions and missing facts. Mark amounts that depend on hypothetical confirmation. Keep the arithmetic visible. An omitted result must have a reason.

Bind the report to the exact proposal bytes, reconstructed transaction, expected signing digest, network, block anchor, policy revision and content, inventory, recovery record, profile and reader build. For the trial, retain the input files and a manifest of their lengths and SHA-256 hashes. A hash identifies bytes. It supplies no independent evidence of origin or freshness. Invalidate the report immediately on signing, release or any authority change, even at an unchanged tip, and whenever a bound input or reference tip changes. Recheck the exact proposal and evidence at the point of any later human decision. This leaves verification of a later signed transaction outside the trial.

The replacement reader receives the minimum public records needed for its role through a private offline handover. It must recompute from the original inputs without the Aegis application, an account, an AI model or the first report. Keep public keys, descriptors, balances and transaction histories private even when no secret keys are present. Publish synthetic cases only. Start with ordinary wallet exports and plain instructions. Propose a new format only if the trial identifies a specific missing fact.

## Verification plan

The first target covers the finite model. For every in-profile input on which the accounting function returns MATCH, every feasible subset drawn from the union of live orders and the candidate avoids every protected outpoint, has debit plus settled spending within the budget and preserves the reserve floor from the current balance. This includes subsets that omit the candidate. The [trial](trial.md) includes both a reachable match and a case an implementation must distinguish.

1. Freeze the reference definitions, assumptions, test cases and expected outcomes with human reviewers. Define feasibility independently of the implementation's search algorithm. Require a concrete maximizing subset and a separate upper-bound argument.
2. Prove the finite accounting result in Lean 4. Separately check that the parser and report refer to the same transaction, policy and evidence. A theorem about decoded amounts leaves that boundary open.
3. Attempt a proof for one reproducible, digest-pinned AArch64 executable against the approved definitions. Record the operating model, input limits, trusted contracts, error behavior, compiler and proof tool versions, cost and replay instructions. Require independent replay before attributing a property to shipped bytes.
4. Report a checked proof, a checked disproof or an inconclusive attempt for each specific claim. A failed build or proof search is inconclusive. Record test observations separately. Use the evidence rules in [Architecture §8](../ARCHITECTURE.md) and the methodology under review in [#190](https://github.com/post-quantum-reserve/core/issues/190).

Even a successful accounting proof would leave inventory completeness, device integrity, display fidelity, key availability and chain selection as separate questions.

## Conditions for expanding scope

Guard needs its own reviewed specification. Before any signing experiment, document the trusted execution boundary, signing protocol, independent display, exact transaction binding, durable reservation of authority across crashes and concurrent devices, recovery exceptions and device replacement. Demonstrate which component enforces each rule. A phone keystore alone is insufficient evidence for those properties.

Any future post-quantum signature on a policy or handover could authenticate that record under its own assumptions. It would give Bitcoin no new spending rule. In particular, a hidden recovery leaf leaves the [Taproot key path](https://bips.dev/341/) available. No quantum-safe Bitcoin custody claim follows from this work.

The next decision is whether the [independent comparison](trial.md) justifies a read-only prototype. Guard, a new credential format and any change to [Core](../CONSTITUTION.md) require separate decisions.

# How should Relay check a payment instruction?

Draft for #217 and #218 • 20 December 2026

An owner wants to send Alice 100,000 sats. A wallet proposes Bob for the same amount. Both are enrolled and within limits. The phone can catch that substitution only if it knows which payment the owner wanted.

**Recommendation.** Pilot a phone-first Send flow. Let the owner send the wallet a Bitcoin payment request from the phone to avoid entering the payment twice. Compare it with mandatory entry before import and with the existing optional flow. Leave [§5.2](phone-verifier.md#52-policy-checks), the [roadmap](roadmap.md) release gates and the default unchanged until the tests and trial below pass.

## What the owner sees

Choose the network and sending account on the phone. Select one enrolled destination, show its full address and enter an exact positive amount in sats, or import a BIP 21 request and confirm both fields. Supply a missing amount on the phone. Never prefill either field from the wallet proposal. Keep §4.2 enrollment and cooling periods.

Show how the instruction was obtained next to any comparison result.

- **Entered on this phone** describes manual entry. Ask where the owner obtained the address.
- **Matches scanned request · source unverified** describes equality with a QR. A camera cannot establish origin. A computer can supply both the request and the wallet transaction. Display **Same computer · verify separately** for a reported shared source. Unknown or shared sources cannot earn an independent-match claim. Require separate confirmation against a trusted source before proceeding in the independent flow. Otherwise allow inspection only.
- **Enrolled address** describes a saved script. It establishes neither recipient identity nor ownership of an exchange account.

In the phone-first arm, export the confirmed destination and amount as a BIP 21 QR for the wallet to scan. Exclude private labels and account IDs. Verify the returned proposal afresh. Show the §6 summary, full destination, fee and total debit. Keep checking the hardware display. Direct use of the signer bypasses Relay.

## Proposed decision contract

The current [Lean rules](../lean/aegis-checker/AegisChecker/RulesSpec.lean) and [Rust rules](../crates/aegis-check/src/rules.rs) allow absent intent and an optional script. Absence adds no intent finding. It cannot express an owner-only instruction. Introduce an explicit `IntentMode` in both models before enabling this flow.

| Mode | Additional requirement |
| --- | --- |
| InspectOnly | HOLD even on an otherwise valid proposal. No Confirm, timer, reservation or signing QR. Missing or incomplete instructions land here. |
| SelfTransfer | Owner explicitly chooses this action. Require §5.3 ownership of every output (`ownerOnly`). REJECT even one enrolled payee output. |
| Pay | Bind an enrolled payee, mandatory exact script and positive integer sats. Require exactly one payee output matching both script and value. Allow only independently derived valid change alongside it. REJECT any mismatch. |

Run ordinary checks in every mode. Combine findings in order REJECT, HOLD, WAIT, MATCH. Preserve §7 warnings even during inspection. Extend §7 to substituted scripts, unexpected payee outputs and payees in SelfTransfer. Missing evidence alone triggers no tampering warning. Bind network and account from local configuration and validate input ownership and derivations. A PSBT need not encode a network. Never infer one from an output script.

**Sweep / Max experiment.** Test a separate explicit action within Pay, disabled outside the trial. Freeze the exact locally selected input set and verified total, one enrolled script and an owner-approved fee ceiling. Require exactly those inputs, one positive output equal to total minus fee, zero change and both fee limits met. Show the exact result before Confirm. HOLD if the input set or value is unverified. REJECT substitutions. No automatic conversion of exact payments to Max or arbitrary fee subtraction. Defer batches.

## One instruction, one approval

Freeze a local ID, mode, terms, source information, account and network before comparing. Never switch modes from wallet data.

1. **Before Confirm.** HOLD or REJECT creates no reservation and consumes no ID. Retry unchanged terms with fresh evidence. Discarding or editing retires the ID. Follow §7 on suspected tampering.
2. **Confirm.** Recheck, then atomically consume the ID and persist the frozen instruction, exact approved unsigned bytes, funding, fee limit, transaction ID, reservations, approval and any hold evidence. WAIT creates a held record. MATCH commits an exposed record before the first signing QR. A failed or ambiguous commit permits no QR. Recover from durable state before retrying.
3. **Held.** One-tap Cancel before exposure atomically retires the approval and releases its reservations. Keep a consumed-ID record. Serialize Cancel and release so only one wins. After restart and unlock, load the authenticated binding and repeat §5.6 on the same bytes, including both clocks, fresh chain evidence and current rules. Commit exposure before display only on MATCH. Missing, inconsistent or rolled-back state means HOLD, preserve accounting and require recovery. Never reconstruct intent from the transaction.
4. **Exposed.** Cancellation cannot recall a QR. Retain accounting under §5. Redisplay only the identical still-eligible approval, without charging twice. Check the signed return against that approval under §5.4 before handoff. Retain exposure on failure.

**Fee bumps.** RBF signaling follows existing policy. A replacement is a separate approval linked by `replaces_txid`. Until the following accounting is modeled and tested, HOLD proposed replacements and leave the original intact. A fresh instruction cannot bypass a live input reservation.

For the first replacement experiment require an unconfirmed exposed exact payment, identical inputs, unchanged payee script and amount, and a higher fee funded solely by reducing the same change output. Require RBF permission, fresh checks, a new ID and explicit confirmation. No Max, added inputs, unrelated change reuse or branching replacement chains. Reserve change once for the linked group. Every version conflicts on the same inputs. For each rolling window charge the maximum live debit once, adding only the positive excess over the already counted group debit. Retain the original history and timestamps, count the payee once and test window expiry across versions. A pending bump reserves any increment. Cancel releases only that increment. Keep all exposed versions until chain evidence resolves the group under §5. A mined original must invalidate its pending bump.

## Acceptance cases

Run both BIP 84 and BIP 86 on test networks. Start with independent instruction and wallet fixtures, mature enrolled scripts A and B, valid change, sufficient evidence and limits, and exact Pay to A for 100,000 sats. Record decision, §7 warning, signing QR exposure and durable reservations separately. Unless stated otherwise, HOLD and REJECT create no exposure or reservation. These are proposed tests.

| Case | Variation | Expected result |
| --- | --- | --- |
| I01 | A receives 100,000 | MATCH, one reservation and QR only after Confirm commits |
| I02 | B under the same payee name | REJECT, §7 |
| I03 | A receives one sat more or less within caps | REJECT, §7 |
| I04 | A plus a payment to B | REJECT, §7 |
| I05 | Absent intent, amount alone or name and amount without script | HOLD, inspection only, no §7 |
| I06a | Owned input with conflicting coin type in derivation | REJECT, InputDerivationMismatch, no §7 for this finding alone |
| I06b | Input outside the selected account with no ownership evidence | HOLD, InputNotOwned, no §7 |
| I07 | New payee or over cap | WAIT, Confirm reserves once, release only after §5.6 MATCH |
| I08 | Restart I07 with missing or stale instruction record | HOLD, retain reservation, no QR or automatic §7 accusation |
| I09 | Redisplay eligible I01 after restart | MATCH, same bytes and one reservation |
| I10 | Signed return differs from approval | REJECT handoff, §7, preserve exposure |
| I11 | Explicit SelfTransfer with valid self output only | MATCH under ordinary self rules |
| I12 | SelfTransfer pays mature enrolled A | REJECT, §7 |
| I13 | Exact payment with excessive fee | REJECT, ID remains unconsumed |
| I14 | Wrong destination and over cap | REJECT, §7, no timed release |
| I15 | Same desktop supplies matching invoice and proposal, no independent check | HOLD in independent flow, source warning |
| I16 | Valid Max, then vary inputs or add change | MATCH for valid fixture, REJECT mutations |
| I17 | Cancel I07, reboot and attempt release | HOLD on retired ID, zero reservations |
| I18 | Crash on either side of exposure commit | No QR before durable commit, at most one reservation after recovery |
| I19 | Linked fee bump with same change | HOLD until supported, then test incremental debit, cancellation, expiry and either version mining |
| I20 | Restart I07 intact and reach both deadlines | MATCH after successful rechecks, one reservation, original instruction |
| I21 | Cancel races release | Either I17 or committed exposure with intact accounting, never both |

## Pilot and decision rule

Extend §11 with 12 participants using simulated funds. Assign six to each physical QR signer model. Within each signer use the four orders ABCD, BDAC, CADB and DCBA once each. For the two remaining slots on each model use ABCD and CADB on the first, BDAC and DCBA on the second. This balances position and immediate carryover overall, with partial balance per model. Use fresh equivalent tasks and rotate the first staged error. Report first encounters separately to expose learning effects.

- **A** — ordinary Sparrow signing.
- **B** — Relay with current optional intent.
- **C** — mandatory exact instruction before wallet import.
- **D** — phone-first export or, on direct import, blind selection of destination and amount before showing wallet values when multiple scripts, a debit above a preregistered threshold or WAIT applies. Use 100,000 sats as the simulated quick-confirm threshold and include tasks on both sides. This is a trial parameter only. Other direct imports use the optional comparator with an explicit policy-only label. Record these separately. This pilot-only path runs the existing optional checker outside the proposed three modes. Never claim an independent match for skipped checks.

Include routine payment, wrong enrolled recipient, wrong amount, fresh address, desktop invoice, shared-source substitution, a signer-silent field violation and Send Max. For unsupported tasks record the refusal and any workaround. Time enrollment, active work and waiting separately. Record no real addresses. Ask what enrollment and QR equality establish.

For each candidate arm require **zero** incorrect signing QR releases or incorrect signatures, including silent fields. Stop that arm on the first such event. Require desktop-screen scans on fewer than 25% of desktop invoice tasks, direct bypass or abandonment on at most 10% of assigned tasks combined, first-attempt false blocks on at most 15% of valid tasks and median paired active time on completed valid tasks at most twice A. Count each task once per metric. Include abandoned assignments in task denominators. Report counts by signer, cancellations, unsupported tasks and missing time pairs. Incomplete safety trials or missing comparisons cannot pass. These are proposed screening thresholds. Passing permits a larger trial only. Evaluate C and D separately. If neither arm passes, revise and repeat.

## Implementation order

1. Add paired Lean and Rust cases first. Preserve existing optional fixtures as the comparator. Prioritize a proposed `StateSpec.lean` for #257 and #263. Prove that every signing QR requires a prior durable, uncancelled approval with the same instruction and bytes. Model failures, cancellation races, replay, rollback and replacement accounting. Test storage and recovery on device, including unavailable freshness evidence (#261) and an offline build. Document the trusted storage and clock assumptions.
2. Exercise reconstruction (#260), Android restart and signed return. At #263 revision `45b0007`, release supplies `None` for intent. The merged [signed checker](../crates/aegis-check/src/signed.rs) binds transaction, funding and fee cap. Persist the instruction alongside that record and authenticate the association through release. Demonstrate rollback detection or keep release disabled when continuity cannot be established.
3. Keep the binary proof in #268. Proving comparison alone leaves storage, rendering and handoff outside the claim. After the two-signer trial, prioritize phone-hosted Trezor if the phone can control the complete handoff.
4. Defer custom exchange credentials. Any later experiment must independently enroll the issuer and intended customer account, test a genuine ticket for someone else's account, expiry, replay and unavailable revocation evidence, keep identifiers private and preserve fresh-address delays.

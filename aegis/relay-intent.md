# How should Relay check a payment instruction?

Draft for #217 and #218 • 20 December 2026

An owner wants to send Alice 100,000 sats. A wallet proposes Bob for the same amount. Both are enrolled and within limits. The phone can catch that substitution only if it knows which payment the owner wanted.

**Immediate v1 work (#257/#263).** Preserve optional `Intended` across WAIT and restart, make exposure atomic (I18), serialize Cancel and Release (I21) and classify §7 findings with `Finding::is_tampering` (I06a, I13). These fixes apply regardless of the pilot outcome.

**Pilot recommendation.** Let the owner send the wallet a Bitcoin payment request from the phone to avoid entering the payment twice. Compare phone-first Send with mandatory entry before import and the existing optional flow. Keep [§5.2](phone-verifier.md#52-policy-checks), the [roadmap](roadmap.md) release gates and the default unchanged. Sweep, linked fee bumps and exchange credentials are separate experiments outside the v1 requirements.

## What the owner sees

For an exact payment, choose the network and sending account on the phone. Select one enrolled destination, show its full address and enter an exact positive amount in sats, or import a BIP 21 request and confirm both fields. Supply a missing amount on the phone. Never prefill either field from the wallet proposal. Keep §4.2 enrollment and cooling periods.

Show how the instruction was obtained next to any comparison result.

- **Entered on this phone** describes manual entry. Ask where the owner obtained the address.
- **Matches scanned request · source unverified** describes equality with a QR. A camera cannot establish origin. A computer can supply both the request and the wallet transaction. Display **Same computer · verify separately** for a reported shared source. Unknown or shared sources cannot earn an independent-match claim. Require separate confirmation against a trusted source before proceeding in the independent flow. Otherwise allow inspection only.
- **Enrolled address** describes a saved script. It establishes neither recipient identity nor ownership of an exchange account.

In the phone-first arm, export the confirmed destination and exact amount as a BIP 21 QR for the wallet to scan. For Sweep, export only the destination and choose Send Max in the wallet. Exclude private labels and account IDs. Verify the returned proposal afresh. Show the §6 summary, full destination, fee and total debit. Keep checking the hardware display. Direct use of the signer bypasses Relay.

## Proposed decision contract

**Arm B keeps §5.2.** In the current [Lean rules](../lean/aegis-checker/AegisChecker/RulesSpec.lean) and [Rust rules](../crates/aegis-check/src/rules.rs), absent intent adds no finding. An amount entered without a script is still checked. Keep `p01_00` and `r_intended_amount_match` as MATCH and an intended amount mismatch as REJECT. Absence cannot express an owner-only instruction.

Introduce `IntentMode` in both models for Arm C and the phone-first path of Arm D. I05 applies where these flows require a complete instruction. Arm D's direct-import checks are defined [below](#pilot-and-decision-rule).

| Mode | Additional requirement |
| --- | --- |
| InspectOnly | HOLD on an otherwise valid proposal with a missing or incomplete required instruction. No Confirm, timer, reservation or signing QR. |
| SelfTransfer | Owner explicitly chooses this action. Require §5.3 ownership of every output (`ownerOnly`). REJECT even one enrolled payee output. |
| Pay | For exact payments bind an enrolled payee, mandatory exact script and positive integer sats. Require exactly one payee output matching both script and value. Allow only independently derived valid change alongside it. REJECT any mismatch. |

Run ordinary checks in every mode. Combine findings in order REJECT, HOLD, WAIT, MATCH. Bind network and account from local configuration and validate input ownership and derivations. A PSBT need not encode a network. Never infer one from an output script.

For v1, expose `Finding::is_tampering` in `aegis-check`. Android starts the [§7 response](phone-verifier.md#7-mismatch-response) if any finding qualifies, even during inspection. Neither `InputDerivationMismatch` (I06a) nor `FeeOverCap` (I13) alone qualifies. Missing evidence alone triggers no warning. In the pilot, extend the classifier to substituted scripts, unexpected payee outputs and payees in SelfTransfer.

### Sweep / Max experiment

Only in phone-first Arm D, the owner can explicitly choose `Sweep { script, fee_ceiling }` within Pay. Freeze the enrolled script and owner-approved fee ceiling before import. The wallet chooses the inputs. Max refers to those inputs, with no claim that the wallet selected every coin.

1. On import, verify funding and ownership for **every** input under [§5.1, steps 2–3](phone-verifier.md#51-structural-checks). Sum the verified values as `total`. HOLD on missing evidence and REJECT contradictory funding.
2. Require `outputs == [Payee(script)]` with a positive payout, zero change and `fee <= min(feeLimit, fee_ceiling)`. REJECT a different script, an extra output or a fee above either limit. Ordinary caps and cooling periods still apply.
3. Show the selected total, fee and derived payout `total - fee` on the §6 summary. Require explicit owner confirmation of that payout before enabling Confirm. A changed proposal requires a fresh check and payout confirmation. Never convert an exact payment to Max or subtract fees from it. Defer batches.

## One instruction, one approval

For v1, authenticate the optional `Intended` value with its approval, including an explicit record of absence. In the pilot, freeze the local ID, mode, terms, source, account and network before comparison. Never infer a missing instruction or switch modes from wallet data.

| Transition | Durable state and permitted action |
| --- | --- |
| Frozen → retry or retire | Before Confirm, HOLD or REJECT consumes no ID and reserves nothing. Retry unchanged terms with fresh evidence. Editing or discarding retires the ID. |
| Frozen → Held or Exposed | Confirm rechecks the proposal and atomically consumes the ID. Store the instruction, exact unsigned bytes, funding, fee limit, txid, approval and reservations together. WAIT also stores hold evidence. Only MATCH permits exposure. |
| Held → Cancelled | One-tap Cancel needs no unlock. Atomically retire the approval, release its reservations and retain the consumed ID. |
| Held → Exposed | After unlock, including after restart, reload the authenticated approval and repeat §5.6 on the same bytes and intent with both clocks, fresh chain evidence and current rules. Only MATCH permits exposure. |
| Exposed → redisplay or signed return | Redisplay only the identical, still-eligible approval without charging twice. Check the signed return against it under §5.4 before handoff. Retain exposure and accounting even on failure. |

**Exposure (I18).** When Confirm or Release yields MATCH, save `Status::Released`, the bound `Approved` record, rebuilt Relay bytes and reservations in **one durable commit** before displaying any signing QR. A failed or ambiguous commit permits no QR. Recover from durable state before retrying.

**Cancel vs. Release (I21).** Serialize both actions against the same durable record. Recheck that it is still Held after asynchronous unlock. If Cancel won, refuse Release and never fall through to Confirm. If Release committed first, retain the accounting. A late Cancel, even from a notification, must warn that the QR was already exposed.

**Recovery.** If a record is verifiably Held and unexposed but its expected instruction is missing or inconsistent (I08), HOLD that release and keep the reservations until explicit Cancel or recovery. An authenticated absence in Arm B is valid. A monotonic counter mismatch signals possible rollback of the entire ledger. Older state may omit exposed approvals. **HOLD all signing QR releases**, including redisplay, until chain sync and authenticated recovery restore continuity.

## Fee bumps

Follow [§5.2](phone-verifier.md#52-policy-checks) for RBF signaling. **Never reserve input outpoints.** A §7 emergency `SelfTransfer` can spend the same inputs under the ordinary self rules, including the fee limit. Until linked accounting is modeled and tested, HOLD requests for `replaces_txid` treatment and leave the original intact. A fresh Pay approval for a different txid incurs full rolling charges and requires a fresh script for any change.

### Linked RBF experiment

Link each bump to the latest unconfirmed, exposed exact payment. Require RBF permission, identical inputs, unchanged payee script and amount, and a higher fee funded solely by reducing the same change output. Recheck each version with a new ID and explicit Confirm. Reserve change once for the group. Exclude Max, added inputs, unrelated change reuse and branching chains.

Each time the owner confirms version `V_j` at `t_j`, record a **marginal slice** for the 24 h and 30 d windows. Let `d_j` be its full debit and `p` the unchanged payee amount.

| Version | Timestamp | Rolling debit | Payee history |
| --- | --- | --- | --- |
| Original `V_0` | `t_0` | `d_0` | `paid = [(payee, p)]` |
| Bump `V_j`, j ≥ 1 | `t_j` | `d_j - d_{j-1}` | `paid = []` |

Check `d_j <= paymentCap` and `fee_j <= feeLimit` on the **full version** each time, with the usual WAIT for a cap overrun and REJECT for an excessive fee. Check the full payee amount against its per-payment cap too.

For each rolling window of length `W`, count each unvoided slice once while `min(phone time, chain MTP) < t_j + W`, including while Held. Cancelling a held bump releases only its increment. Release and mining never reset timestamps.

For example, an original debit of 101,000 sats (100,000 to A) rises to 115,000 after 23 h. At hour 25 the 24 h totals are 14,000 for the wallet and zero for A. The 30 d totals are 115,000 and 100,000 respectively.

Resolve conflicts **by group** when a spend of a shared input reaches 6 confirmations. Until then keep the exposed history. If `V_k` wins, settle all slices through `k` and void every later slice. Retire losing txids so none can release or replay. Settlement preserves the original expiry of each retained slice.

| Spend at 6 confirmations | Result for a two-version group |
| --- | --- |
| `V_1` | Retain both slices as settled, including the original payee amount. Mark `V_0`'s txid spent without voiding its slice. |
| `V_0` | Retain the base slice and void the increment whether `V_1` was Held or Exposed. |
| A transaction outside the group | Void all slices and release the group's change reservation. |

## Acceptance cases

Run both BIP 84 and BIP 86 on test networks. Start with independent instruction and wallet fixtures, mature enrolled scripts A and B, valid change, sufficient evidence and limits, and exact Pay to A for 100,000 sats. Record decision, §7 warning, signing QR exposure and durable reservations separately. Unless stated otherwise, HOLD and REJECT create no exposure or reservation. These are proposed tests.

| Case | Variation | Expected result |
| --- | --- | --- |
| I01 | A receives 100,000 | MATCH, one reservation and QR only after Confirm commits |
| I02 | B under the same payee name | REJECT, §7 |
| I03 | A receives one sat more or less within caps | REJECT, §7 |
| I04 | A plus a payment to B | REJECT, §7 |
| I05 | Arm C or phone-first D with absent intent, amount alone or name and amount without script | HOLD, inspection only, no §7. Keep Arm B's optional fixtures unchanged |
| I06a | Owned input with conflicting coin type in derivation | REJECT, InputDerivationMismatch, no §7 for this finding alone |
| I06b | Input outside the selected account with no ownership evidence | HOLD, InputNotOwned, no §7 |
| I07 | New payee or over cap | WAIT, Confirm reserves once, release only after §5.6 MATCH |
| I08 | Restart I07 with a missing or stale instruction but a verified unexposed hold | HOLD release, retain reservation, no QR or automatic §7 warning. Explicit Cancel frees it. On ledger rollback HOLD all signing QRs pending recovery |
| I09 | Redisplay eligible I01 after restart | MATCH, same bytes and one reservation |
| I10 | Signed return differs from approval | REJECT handoff, §7, preserve exposure |
| I11 | Explicit SelfTransfer with valid self output only | MATCH under ordinary self rules |
| I12 | SelfTransfer pays mature enrolled A | REJECT, §7 |
| I13 | Exact payment with excessive fee | REJECT, FeeOverCap, no §7 for this finding alone, ID remains unconsumed |
| I14 | Wrong destination and over cap | REJECT, §7, no timed release |
| I15 | Same desktop supplies matching invoice and proposal, no independent check | HOLD in independent flow, source warning |
| I16 | Freeze A and `fee_ceiling` before import. Wallet selects inputs. Verify owned funding, zero change and `fee <= min(feeLimit, fee_ceiling)` | MATCH, explicitly confirm `total - fee` before Confirm. Recheck changed inputs. HOLD missing evidence. REJECT substitution, extra output, change or excess fee |
| I17 | Cancel I07, reboot and attempt release | HOLD on retired ID, zero reservations |
| I18 | Crash before or after Confirm or Release commits exposure | No QR before a single commit of Released, Approved, Relay bytes and reservations. Recover all or none of that transition, with no double charge |
| I19 | Linked fee bump with same change, plus an independent emergency SelfTransfer | HOLD linked treatment until supported. Allow valid rescue now. Test full caps, slice expiry, Cancel and all three [6-confirmation outcomes](#linked-rbf-experiment) |
| I20 | Restart I07 intact and reach both deadlines | MATCH after successful rechecks, one reservation, original instruction |
| I21 | Notification Cancel races Release during unlock | Cancel wins → I17, no fallback to Confirm. Release wins → already exposed warning, accounting intact |

## Pilot and decision rule

An optional B/D rehearsal can check entry effort before the trial. Keep rehearsal data separate. For the §11 trial, use 12 participants and simulated funds. Assign six to each physical QR signer model. Within each signer use the four orders ABCD, BDAC, CADB and DCBA once each. For the two remaining slots on each model use ABCD and CADB on the first, BDAC and DCBA on the second. This balances position and immediate carryover overall, with partial balance per model. Use fresh equivalent tasks and rotate the first staged error. Report first encounters separately to expose learning effects.

- **A** — ordinary Sparrow signing.
- **B** — Relay with current optional intent.
- **C** — mandatory exact instruction before wallet import.
- **D** — phone-first export or the direct-import comparison below.

**Arm D direct import.** Before showing wallet values, apply two independent triggers to a direct payment import with no prior instruction. Use the phone's own book and computed debit, including the fee.

| Trigger | Blind input required |
| --- | --- |
| At least two enrolled scripts across the **entire payee book**, even if the proposed recipient has only one | One-tap recipient and exact script selection |
| `debit > 100,000` sats or a WAIT decision | Type the intended amount in sats |

Apply both checks when both triggers fire. Run the optional checker plus an exact comparison for each required answer. HOLD on an omitted answer and REJECT a mismatch. Bind the answers to the approval through WAIT and restart. Label which fields were checked and show **Policy only** when neither trigger fires. Record these paths separately. Never claim an independent match for skipped fields. Test 99,999, 100,000 and 100,001 sats with and without WAIT. This threshold applies only to the pilot.

**Tasks.** Include routine payment, wrong enrolled recipient, wrong amount, fresh address, desktop invoice, shared-source substitution, a signer-silent field violation and Send Max. Classify **Send Max in Arm C as unsupported**. Record refusals and workarounds separately and exclude unsupported tasks from the false-block denominator. Time enrollment, active work and waiting separately. Record no real addresses. Ask what enrollment and QR equality establish.

**Stopping rule.** Stop an arm immediately only for a **software contract violation**, including a signing QR released against §5 policy or the active phone-bound instruction, even for a field the signer never displays. Under #218, record operator errors separately across all 12 participants. A mistaken approval within the software contract or a misreported scan source does not stop the arm. Keep those observations in the paired results.

**Decision after the trial.** Score C and D separately. Require zero incorrect signing QR releases or incorrect signatures, including operator-induced errors. Require desktop-screen scans on fewer than 25% of desktop invoice tasks, direct bypass or abandonment on at most 10% of assigned tasks combined, first-attempt false blocks on at most 15% of supported valid tasks and median paired active time on completed valid tasks at most twice A. Count each task once per metric. Include abandoned assignments in task denominators. Report counts by signer, cancellations, unsupported tasks and missing time pairs. Incomplete safety trials or missing comparisons cannot pass. Passing permits a larger trial only. If neither arm passes, revise and repeat.

## Implementation order

1. **Immediate v1 fixes (#257/#263).** Merged [#257](https://github.com/post-quantum-reserve/core/blob/078af034a0caaf0cd9e351301e2ffed08cbb93e5/crates/aegis-check/src/state.rs) freezes `Option<Intended>` in `ApprovalRecord` and reuses it on release. At [#263 revision 45b0007](https://github.com/post-quantum-reserve/core/blob/45b00073d640b1d341347e4a402206a57fcb5ba9/crates/aegis-jni/src/app.rs), the older state path receives `None` at release and saves Relay bytes and `Approved` separately from Released. Carry #257's binding through Android storage, WAIT, restart, release, redisplay and the [signed checker](https://github.com/post-quantum-reserve/core/blob/078af034a0caaf0cd9e351301e2ffed08cbb93e5/crates/aegis-check/src/signed.rs). Implement single-commit exposure (I18), serialized Cancel and Release (I21) and `Finding::is_tampering` (I06a, I13) independently of the pilot.
2. **Verify continuity.** Add executable restart, Cancel, commit failure and race cases (I08, I17–I18, I20–I21). Test reconstruction (#260), signed return, rollback and recovery on device, including unavailable freshness evidence (#261) and an offline build. Document storage and clock assumptions. Keep signing QR release disabled when continuity cannot be established. Prioritize `StateSpec.lean` to prove that every signing QR requires a prior durable, uncancelled approval with the same instruction and bytes. Add paired Lean and Rust pilot cases alongside the unchanged optional fixtures. Model and test linked RBF separately before enabling it.
3. Keep the binary proof in #268. Proving comparison alone leaves storage, rendering and handoff outside the claim. After the two-signer trial, prioritize phone-hosted Trezor if the phone can control the complete handoff.
4. Defer custom exchange credentials. Any later experiment must independently enroll the issuer and intended customer account, test a genuine ticket for someone else's account, expiry, replay and unavailable revocation evidence, keep identifiers private and preserve fresh-address delays.

# Should Relay require an independent payment instruction?

Draft for #217 and #218 • 20 December 2026

[Phone verifier §5.2](phone-verifier.md#52-policy-checks) currently allows the owner to omit intent. This proposal changes the default **Send** flow for external payments. It leaves the current checker contract and [roadmap](roadmap.md) in force pending review.

Suppose Alice and Bob are both enrolled. The owner wants to pay Alice 100,000 sats. A payment to Bob for 100,000 sats can satisfy the same limits. Reading a summary is then the only check on who gets paid. The phone can make that comparison before showing any signing QR.

## Proposed decision for v1

1. On the phone, choose the sending account, an enrolled recipient and **one exact destination**. Enter a positive amount in sats, or scan an independently obtained Bitcoin payment request and confirm its destination and amount. If the request omits the amount, enter it on the phone. Never prefill from the wallet transaction. A QR from the computer that built it is not independent. The app must explain this condition because it cannot establish where a camera image came from.
2. Before importing the transaction, freeze a single-use instruction with a local ID, network, account, destination script and integer amount. Show the selected address even for a familiar name. A name, a shared amount or a second address under that name cannot substitute for the script. Enrollment still follows §4.2.
3. Run all ordinary checks. Require exactly one external output with that script and value. Independently derive change under §5.3. Show the fee and total debit separately. A mismatch blocks release even if a cap would otherwise cause a wait. A match cannot override any refusal, missing evidence, cap or cooling period.
4. Show **Matches your instruction** only after this comparison. Distinguish **Enrolled address** from evidence of recipient identity. If no instruction exists, allow inspection only, with no reservation, countdown or signing QR. Start a fresh Send to proceed. Keep §7 self-transfer available through a distinct action that requires zero external outputs. Never switch modes on the wallet's advice.
5. On confirmation, persist the instruction and exact approved unsigned transaction together with the §5 reservation, before displaying a QR. A held payment keeps this binding across restart. Recheck it alongside all release conditions after unlock. Missing or inconsistent state blocks release. Editing requires a new instruction and confirmation. Preserve existing reservation rules for any QR already exposed. A retry may redisplay the same approved transaction but must never authorize a replacement or double-count a reservation.
6. Check the returned signed transaction under §5.4 before handoff. Cancellation after QR exposure cannot recall a transaction. A signer used directly can bypass Relay entirely. Keep verifying the hardware display.

## Acceptance cases before changing the default

Run with both BIP 84 and BIP 86 on test networks. Use independent fixtures for instruction and wallet proposal. Unless specified, use the same enrolled account and network, mature addresses A and B, valid change, sufficient evidence and limits, and an instruction for A at 100,000 sats. Record the decision, QR exposure and durable reservation count separately.

| Case | Variation | Expected observation |
| --- | --- | --- |
| I01 | A receives 100,000 with valid fee | Only confirmation releases QR, one reservation |
| I02 | B receives 100,000, same payee name as A | Reject, no QR or reservation |
| I03 | A receives 100,001 within caps | Reject, no QR or reservation |
| I04 | A receives 100,000 plus B receives 1,000 | Reject, no QR or reservation |
| I05 | Missing instruction or amount only | Inspection only, no reservation or timer |
| I06 | Different source account or network | Block, no QR or reservation |
| I07 | A is newly enrolled or debit exceeds cap | Confirm starts wait, one reservation, no QR until §5.6 rechecks pass |
| I08 | Restart during I07, instruction unavailable | Block release, preserve accounting, no silent reconstruction |
| I09 | Repeat I01 display after restart | Same approved transaction only, still one reservation |
| I10 | Signed return differs from approved unsigned transaction | Refuse handoff, retain exposure record |
| I11 | Explicit self-transfer, valid self output only | Apply existing self rules, no recipient required |
| I12 | External output in self-transfer | Reject, no QR or reservation |
| I13 | Exact instruction but excessive fee | Reject, no QR or reservation |
| I14 | Wrong destination and over cap | Reject, no timed route to release |

First add paired cases to the Lean decision model and Rust differential tests, then exercise state transitions in #257, reconstruction in #260, signed return in #258 and the Android UI in #263. Keep the existing optional path as the experimental comparator. These are proposed cases, not test results.

## How to decide

Extend the §11 five-person pilot. Compare ordinary Sparrow signing, optional intent and required intent on the same two physical QR signer models. Rotate condition order, use equivalent fresh tasks and include a correct routine payment, a wrong enrolled recipient, a wrong amount and a fresh address. Include enrollment time separately. Use simulated funds and record no real addresses.

Report counts per condition and signer for incorrect QR releases (Relay only), incorrect signatures, valid payments blocked, direct signer bypasses, cancellations, abandonment and median active completion time. Separate waiting time from active time. Count abandoned tasks in the denominator. Ask participants what an enrolled address proves. Any incorrect release in required mode stops rollout. If users routinely bypass Relay or misunderstand identity, revise the flow and repeat. A small pilot can expose friction but cannot establish a population safety benefit.

## Parallel work and later decisions

- **Recipient authentication.** Prototype a mock exchange issuing deposit instructions bound to issuer, customer account, network, script, expiry and request ID. Compare independently enrolled issuer credentials with ordinary address enrollment. Test wrong account, expired or reused requests, key rotation, revocation and unavailable freshness evidence. Do not disclose an account identifier in the public transaction. Keep the existing delay for fresh addresses throughout the study. Decide separately whether authenticated rotation can ever justify a policy change.
- **Offline operation.** Retain a build without network permission for the prototype. Test stale evidence, unavailable time checks, restart and re-enrollment after device loss with #261 and #263. If fresh evidence is required and unavailable, block release. Document what the phone trusts and what a compromised phone can misrepresent. Check reproducibility of the distributed build separately.
- **Verification.** Alongside the prototype, scope one #268 compiled-code milestone for exact destination and amount comparison against a frozen instruction. Publish the artifact, assumptions and replay result or obstruction. This leaves the full proof in phase 5. A comparison proof alone says nothing about enrollment, screen rendering, persistent state or the complete shipped app.
- **Signer coverage.** After the two-signer trial, prioritize phone-hosted Trezor over advisory modes if the phone can control the complete handoff. Require independent evidence of that property before extending the Relay claim.

# Aegis roadmap: v1 phone verifier and later modes

Status as of 2026-12-17, from the open issues and pull requests at `main` `ffc3d37`. This page records state and order; the product is specified in [phone-verifier.md](phone-verifier.md). Aegis is separate from the L1, which has its own [roadmap](../docs/roadmap.md).

Aegis v1 is the phone verifier in Relay mode with QR signers, delivered as a Rust library and an Android debug app ([phone-verifier.md §11](phone-verifier.md#11-work-plan), phases 1 and 2). Twelve of its fifteen build pieces have code in open pull requests. None has merged: the stack waits on #241. Still unbuilt are the command-line P01 acceptance run, the Bitcoin Core differential tests, and the chain source wired into the app.

```mermaid
flowchart LR
    P241["#241 Lean rules<br/>2/2 passes, CI green"]:::ready
    P259["#259 QR codec<br/>CI green"]:::ready
    P250["#250 Rust checker"]
    P257["#257 State and timed hold"]
    P258["#258 Signed check"]
    P260["#260 Relay rebuild, summary"]
    P261["#261 Chain source"]
    P264["#264 APK workflow"]
    P263["#263 Android app"]
    S1["Phase 1 exit:<br/>CLI, P01, Core diff"]:::todo
    S2["Device and<br/>signer tests"]:::todo
    S3["v1 release:<br/>trial, store"]:::todo
    S4["Later phases"]:::todo
    P241 --> P250
    P250 --> P257 & P258 & P260 & P261
    P257 & P258 & P260 & P261 --> P263
    P259 --> P263
    P264 --> P263
    P263 --> S1 --> S2 --> S3 --> S4
    classDef ready stroke:#2e7d32,stroke-width:2px
    classDef todo stroke-dasharray:4 4
```

#241 and #259 can merge now. The four stacked library PRs can then land in any order, and the app follows them.

## 1. v1 build state

Six PRs are stacked on #250's branch, which is stacked on #241, so they get CI and counted passes only once they target `main`. The status on #259 reports "Not a §1.7 multi-pass PR", so Aegis Rust crate PRs need green CI and maintainer review; two counted passes apply where a `*Spec.lean` or a workflow changes (#241, #264).

| # | Piece | PR | Base | State |
| --- | --- | --- | --- | --- |
| 1 | Lean checker rules, 139 vectors including 31 P01 cases | #241 | `main` | 2/2 counted passes at `7328a0d`, CI green, mergeable |
| 7 | QR codec: BC-UR and BBQr | #259 | `main` | CI green, mergeable |
| 2 | Rust checker: PSBT v0/v2 reader, BIP 32/84/86, rules | #250 (draft) | #241 | All 139 Lean vectors pass as PSBT bytes; retarget after #241 |
| 6 | State: approvals, caps, reservations, timed hold | #257 | #250 | 26 tests; retarget after #250 |
| 3 | Signed-transaction check (BIP 143/341, ECDSA, Schnorr) | #258 (draft) | #250 | Retarget after #250 |
| 4, 5 | Relay PSBT rebuild and §6 summary model | #260 (draft) | #250 | Retarget after #250 |
| 10 | Chain source: Electrum client with header and Merkle checks | #261 (draft) | #250 | 51 tests; retarget after #250 |
| 11–13 | Android app: JNI bridge, scanning, enrollment, payee book, rules, summary, timed hold with cancel | #263 (draft) | #250 | JVM smoke tests pass; not yet run on a device or emulator; chain state is an imported file |
| 14 | Mismatch response and evidence export | #263, partial | — | "Not what I intended" exists; evidence export not built |
| 15 | Android CI building a debug APK | #264 | `main` | Workflow change (G1); open finding: no Gradle dependency licence gate |
| 8 | Command-line checker and the 31-case P01 acceptance run | — | — | Not started; phase 1 exit criterion |
| 9 | Differential tests against Bitcoin Core `decodepsbt` / `analyzepsbt` | — | — | Not started; needs a Core binary in CI or committed fixtures |

Filed follow-ups: #262 (G1-lock `RulesSpec.lean` and diff its vectors in CI) and #252 (concrete Lean definitions for HASH160, BIP 143 sighash, ECDSA and BIP 32). Not yet filed: chain source in the app, a Lean model of §5.4 and of state, sealed-file rollback protection, and a Gradle licence check.

## 2. From debug app to v1 release

| Step | Exit criterion (phone-verifier.md §11) | State |
| --- | --- | --- |
| Phase 1 exit | CLI gives the answer-key decision on all 31 P01 cases and the regtest recordings; Core differential agrees on every field the checker reads | Pieces 8 and 9 not started |
| Chain source in the app | App syncs from an owner-named Electrum server instead of an imported file | Not started |
| Device run | Full Relay flow on a real phone on regtest and testnet | Not started |
| Robustness | Timed hold survives reboot, clock change and app kill | Not started |
| Real signers | Sparrow and two QR signers end to end | Not started |
| User trial | At least five people; record whether they read the summary and whether reminders lead to cancels in staged scams | Not started |
| Release | Store developer account, release signing key, privacy policy, store review | Not started |

The sealed-file rollback gap (open point 1 in #263) should close before any build holds real payee books.

## 3. After v1

| Phase | Deliverable | First step |
| --- | --- | --- |
| 3 | Compare (PSBT-exporting desktop wallets) and Gate (Trezor Suite, a Ledger route), labelled advisory | Answer [open questions](phone-verifier.md#13-open-questions) 1 and 2 on current Suite and Live releases |
| 4 | iOS app, same acceptance set as phase 2 | After phase 2 passes |
| 5 | Kernel proof extended to P2TR and the §5.2 policy table | Builds on the proof track (#219, #223, #225; [verification.md](verification.md) §3) and #252; runs alongside phases 1 and 2 |
| 6 | Phone-hosted signers: Trezor over USB OTG, Bluetooth Ledger | Transport and licence review per device family |
| Later | Opt-in vault or policy co-signer; chain watcher with alerts ([§12](phone-verifier.md#12-later-options-out-of-scope-here)) | Needs its own specification |

## 4. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #241 Lean rules | Merge | #250 and the PRs stacked on it |
| 2 | #259 QR codec | Merge | #263's QR layer |
| 3 | #250 Rust checker | Review and merge once it targets `main` with green CI | #257, #258, #260, #261 |
| 4 | #257, #258, #260, #261 | Review and merge as each retargets, in any order | #263 |
| 5 | #264 APK workflow | Maintainer pass on `12c8d1a`, `spec-lock-approved`; decide where the Gradle licence gate belongs | Debug APK from CI |
| 6 | #263 Android app | Review after it retargets; install on a phone | Device testing |
| 7 | Hold scope (#241) | Decide whether a hold also covers a cap tightened during the hold (today: WAIT again) | — |
| 8 | Hardware and trial | Device, signer and five-person tests in §2 | v1 release |

## 5. Earlier Aegis issues and PRs

These predate the phone-verifier direction; the treasury continuity plan is on hold ([README](README.md), [implementation-plan.md](implementation-plan.md)).

| Items | What they are | Suggested handling |
| --- | --- | --- |
| #217 | Umbrella: can Aegis prevent more payment mistakes than Suite and Sparrow? | Keep; the v1 PRs cite it |
| #219, #223, #225 | Compiled recipient-check and AArch64 guard proofs | Keep as the phase 5 proof track |
| #218, #231, #232 | Suite / Sparrow / Aegis comparison | Keep #218 and #231 for the phase 2 trial; rebase or close #232 |
| #222, #226, #227, #228 | Intent and report architecture, Trezor handoff binding | Close or park; Relay with QR signers has no Trezor host handoff in v1 |
| #200–#214 (AEGIS-01 to AEGIS-15) | Earlier multi-chain sprint plan | Close or mark archived; none is in the v1 or later-phase plan |

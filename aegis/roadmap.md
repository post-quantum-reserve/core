# Aegis roadmap: v1 phone verifier and later modes

Status as of 2026-12-19 (`main` at `ffc3d37`), from the open issues and pull requests. This page records state and order; the product is specified in [phone-verifier.md](phone-verifier.md). Aegis is separate from the L1, which has its own [roadmap](../docs/roadmap.md). PR heads move with each review round, so the tables give exit gates rather than commit hashes or test counts.

**Scope change, 22 December 2026.** Version 1 now also covers Trezor devices connected to an Android phone by USB and payments created on the phone ([phone-verifier.md §3.4 and §3.5](phone-verifier.md#34-trezor-connected-to-the-phone)). It also gains receive addresses, a backup check, a view of exposed keys and a shareable report ([§§4.4–4.6](phone-verifier.md#44-receiving) and [§7.1](phone-verifier.md#71-shareable-report)). Their steps are in §2. The status paragraphs below predate this change.

Aegis v1 is the phone verifier in Relay mode with QR signers, delivered as a Rust library and an Android debug app ([phone-verifier.md §11](phone-verifier.md#11-work-plan), phases 1 and 2). Twelve of its fifteen build pieces have code in open pull requests, and a thirteenth (piece 14) is partly built in #263. None has merged; #241, which the stack waits on, is ready to merge. Still unbuilt are the command-line P01 acceptance run, the Bitcoin Core differential tests, account-enrollment QR decoding, and the chain source wired into the app. v1 ships P2WPKH and P2TR key path with the same proof boundary: the §§5.1–5.3, 5.5 and 5.6 rules proved in the Lean model, shipped code tested, binary kernel proof in phase 5 (#268).

```mermaid
flowchart LR
    P241["#241 Lean rules"]
    P259["#259 QR codec<br/>CI green"]:::ready
    P250["#250 Rust checker"]
    P258["#258 Signed check"]
    P260["#260 Relay rebuild, summary"]
    P257["#257 State and timed hold"]
    P261["#261 Chain source"]
    P263["#263 Android app"]
    P264["#264 APK workflow"]
    S1["Phase 1 exit:<br/>CLI, P01, Core diff"]:::todo
    S2["Device and<br/>signer tests"]:::todo
    S3["v1 release:<br/>trial, store"]:::todo
    S4["Later phases"]:::todo
    P241 --> P250 --> P258 --> P260 --> P257 --> P263
    P250 --> P261 --> S2
    P259 --> P263
    P263 --> P264
    P263 --> S2
    P257 --> S1 --> S2 --> S3 --> S4
    classDef ready stroke:#2e7d32,stroke-width:2px
    classDef todo stroke-dasharray:4 4
```

#259 and #241 can merge now (checked 2026-12-19): #259 has green CI at `2196396`, and #241 has two counted passes and green CI at `1aad961`, its newest head, which added three spec fixes (rolling caps for uninvolved payees, the owner-only debit exemption, and BIP 21 intended script binding). #258, #260 and #257 all edit `crates/aegis-check`, so landing them in that order avoids repeated three-way conflicts; #261 is a separate crate and can land in parallel.

## 1. v1 build state

Five PRs (#257, #258, #260, #261, #263) are stacked on #250's branch, which is stacked on #241, so they get CI and counted passes only once they target `main`. The status on #259 reports "Not a §1.7 multi-pass PR", so Aegis Rust crate PRs need green CI and maintainer review; two counted passes apply where a `*Spec.lean` or a workflow changes (#241, #264).

| # | Piece | PR | State | Exit gate |
| --- | --- | --- | --- | --- |
| 1 | Lean checker rules and vectors, including the P01 cases | #241 | Newest head extends the vectors with the three spec fixes; two counted passes and CI green | Merge |
| 7 | QR codec: BC-UR and BBQr PSBT transport | #259 | CI green, mergeable | Merge |
| 2 | Rust checker: PSBT v0/v2 reader, BIP 32/84/86, rules | #250 (draft) | Follows #241's newest vectors | Retarget to `main`, CI green, review |
| 3 | Signed-transaction check (BIP 143/341, ECDSA, Schnorr) | #258 (draft) | Built on an older #250 head | Rebase on #250's head; retarget; review |
| 4, 5 | Relay PSBT rebuild and §6 summary model | #260 (draft) | Built on an older #250 head | Rebase; update the hard-coded vector-count assertion in `tests/relay_summary.rs`; retarget; review |
| 6 | State: approvals, caps, reservations, timed hold | #257 | Built on an older #250 head | Rebase; widen `intended` to the new `Intended` type (optional BIP 21 script); retarget; review |
| 10 | Chain source: Electrum client with header and Merkle checks | #261 (draft) | Plain TCP only; TLS left to the platform to keep `webpki-roots` (CDLA) out | Rebase; retarget; review |
| 11–13 | Android app: JNI bridge, scanning, enrollment, payee book, rules, summary, timed hold with cancel | #263 (draft) | JVM smoke tests pass; not yet run on a device; chain state is an imported file; intended payee and amount are typed, not scanned | Rebase with the `Intended` change; drop the tracked `jni-smoke/.kotlin/` daemon log and ignore `.kotlin/`; retarget; review |
| 14 | Mismatch response and evidence export | #263, partial | "Not what I intended" exists; evidence export not built | Build the export |
| 15 | Android CI building a debug APK | #264 | Workflow change (G1); green-skips while `aegis/android` is absent; a DeepSeek REQUEST CHANGES pass stands on its current head; open finding: no Gradle dependency licence gate | Land with or after #263, or follow it with a second G1 PR that makes a missing app fail closed |
| 8 | Command-line checker and the P01 acceptance run | — | Not started; the P01 scripts and byte fixtures are not in the repo yet (phone-verifier.md §1) | Commit the fixtures; CLI gives the answer-key decision on every case |
| 9 | Differential tests against Bitcoin Core `decodepsbt` / `analyzepsbt` | — | Not started | Core binary in CI (a G1 workflow change) or committed fixtures; cases for both P2WPKH and P2TR key path |

**Filed follow-ups:** #262 (G1-lock `RulesSpec.lean` and diff its vectors in CI; it should also diff `vectors/aegis_checker_inputs.json` from `lake exe export-inputs`, and add the glob to both `ci-gates.yml` and `scripts/check_review_passes.py`, and bind the `*Stmt` statement types in `lean/aegis-checker/Axioms.lean`) and #252 (concrete Lean definitions for HASH160, BIP 143 sighash, ECDSA and BIP 32; part of the phase 5 proof track in §3, not a v1 gate).

**Not yet filed, needed for v1:**

- Account-enrollment QRs (`ur:crypto-account`, `ur:crypto-hdkey`, §4.1) in `aegis-qr`, and BIP 21 QR scanning in the app.
- Base58Check decoding in `aegis-check::address`, so legacy `1…` and `3…` payee addresses can be enrolled (§4.2); #260 only encodes.
- Sealed-file rollback protection (open point 1 in #263).

## 2. From debug app to v1 release

| Step | Exit criterion | State |
| --- | --- | --- |
| Phase 1 exit | CLI gives the answer-key decision on all P01 cases and the regtest recordings, including at least one P2TR key-path regtest recording; Core differential agrees on every field the checker reads, for P2WPKH and P2TR | Pieces 8 and 9 not started |
| Chain source in the app | An Android `SSLSocket` transport for `aegis-chain`, the `INTERNET` permission, a screen for the owner's Electrum server and checkpoint, and snapshot spends fed to `State::observe_spends` | Built (2026-12-22), test networks only ([android/README.md](android/README.md#chain-source-55)); not yet run on a device |
| Broadcast path | The phone can broadcast payments it created, through the owner's chain source ([phone-verifier.md §3.5](phone-verifier.md#35-payments-created-on-the-phone)). Decide whether scanned payments can use the same path or only the QR or hex return to the desktop wallet (§3.1 step 4) | Decided for created payments, open for scanned ones |
| Device run | Full Relay flow on a real phone on regtest and testnet | Not started |
| Robustness | Timed hold survives reboot, clock change and app kill | Not started |
| Real signers | Sparrow and two QR signers end to end, for P2WPKH and P2TR key path; check that each signer accepts the rebuilt P2TR PSBT, which carries `WITNESS_UTXO` and no `NON_WITNESS_UTXO` (§3.1) | Not started |
| Trezor brief | [trezor/BRIEF.md](trezor/BRIEF.md) and its [provenance record](trezor/PROVENANCE.md) merged before any codec code is written; the maintainer determination in the record signed before codec code merges | Brief merged (#375, amended in #394 and #407); determination signed 23 December 2026 |
| Trezor codec and signing exchange | New crate `aegis-trezor` with no USB code: signs P2WPKH and P2TR payments on the Safe 3 emulator and refuses malformed, unexpected or endless replies | [Built](../crates/aegis-trezor/README.md), tested against the recordings and a software device; not yet run on an emulator |
| Trezor on Android | USB transport, enrollment from the device with a mandatory address comparison, signing screen, unplug and wrong-wallet handling; a real Safe 3 completes a test-network payment | Not started |
| Other Trezor models | Safe 5, Model T and Model One (PIN grid), then Safe 7 (encrypted protocol, pairing), each on its emulator; one real device for each model listed as supported | Not started |
| Payments created on the phone | Coin selection, fee choice and change; every built payment passes the unchanged checker as an intended payment | Rust builder done (#399); the screens, broadcasting and the move are not started |
| Address types and nonce comparison | Enrollment refuses types that no payment could use, such as `bc1z` ([§4.2](phone-verifier.md#42-payee-book)); a returned transaction that repeats a nonce is withheld ([§5.4](phone-verifier.md#54-signed-transaction-checks-relay-return-later-gate)). Comparing with the account's earlier signatures needs the app's chain sync (#365) | Address types done (#391); nonce comparison in review (#395) |
| Receive screen | [§4.4](phone-verifier.md#44-receiving) tests in [§11.1](phone-verifier.md#111-acceptance-tests-for-phase-2d); the Trezor comparison needs the Android Trezor row | Address choice and stored record (#401) and the app screen done, not yet run on a device; the Trezor comparison is not started |
| Exposed keys | View and leftover warning ([§4.6](phone-verifier.md#46-exposed-keys)); the move and whole-address coin selection need payments created on the phone | Calculation done (#390); the stored record of public keys, the screens and the move are not started |
| Backup check | Spare signer and recovery card first; the check on the owner's Trezor needs the brief, the codec and the Android Trezor row ([§4.5](phone-verifier.md#45-backup-check)) | Spare signer and recovery card done (#384), with their app screens, not yet run on a device; Coldcard's other export formats are open (#388); the check on the owner's Trezor is not started |
| Shareable report | [§7.1](phone-verifier.md#71-shareable-report); completes piece 14 | Not started |
| User trial | At least five people; record whether they read the summary and whether reminders lead to cancels in staged scams | Not started |
| Backup posture | Settle [open question 5](phone-verifier.md#13-open-questions), even if v1 documents "no cross-phone restore: re-enroll from the signer QR and re-add payees with the 24 h cooling-off" | Open |
| Release build | Gradle dependency checksum and licence verification; remove #264's bootstrap skip; reproducible release APK | Done: licence and checksum gate (#263, #338), skip removed, and CI builds the [unsigned release APK](android/README.md#release-build) twice and compares every byte. Signing is in the store release row |
| Proof disclosure | About or help text in the app states, for both script types, that the §§5.1–5.3, 5.5 and 5.6 rules are proved in the Lean model and the shipped code is tested, not proved, and that §5.4, approval state, byte parsing, hashing and BIP 32 are tested only; the §6 summary screen carries no verification badge | Partial: #263 drafts an "About these checks" screen |
| Store release | Developer account, release signing key, privacy policy, store review; decide whether to publish the APK directly, since one that Google Play builds and signs [cannot be checked against the source](android/README.md#signing-a-release-maintainer) | Not started |

## 3. After v1

| Phase | Deliverable | First step |
| --- | --- | --- |
| 3 | Compare (PSBT-exporting desktop wallets) and Gate (Trezor Suite, a Ledger route), labelled advisory | Answer [open questions](phone-verifier.md#13-open-questions) 1 and 2 on current Suite and Live releases |
| 4 | iOS app, same acceptance set as phase 2 | After phase 2 passes |
| 5 | `PaymentGuaranteesSpec.lean` and the AArch64 kernel proof for P2WPKH and P2TR over the §5.2 policy table (#268) | Builds on the proof track (#219, #223, #225; [verification.md](verification.md) §3) and #252; includes type-checking `PaymentGuaranteesSpec.lean` in CI on Lean 4.36.0; measures the Lean x86-model route of verification.md §3 step 3 beside ProofLib, as an intermediate result that does not cover the AArch64 code |
| 5 | A Lean model of the signed-transaction checks (§5.4) and of approval state | After v1; v1 tests both in Rust only (#258, #257) |
| 6 | Ledger with the phone as host; Bluetooth for the Trezor Safe 7 | Transport and licence review per device family |
| Later | Opt-in vault or policy co-signer; chain watcher with alerts; a dedicated offline verifier device running the same checker ([§12](phone-verifier.md#12-later-options-out-of-scope-here)) | Each needs its own specification |

**Proof boundary.** v1 keeps P2TR key path. [phone-verifier.md §8.4 and §9](phone-verifier.md#84-what-the-proofs-add-and-what-they-do-not) state one boundary for both script types: the §§5.1–5.3, 5.5 and 5.6 decision rules, over a decoded PSBT, proved in the abstract Lean model (#241); §5.4, approval state, byte parsing, hashing and BIP 32 tested in Rust only; the shipped Rust checker tested against its vectors, official BIP vectors and Bitcoin Core, and the binary kernel proof deferred to phase 5 (#268).

## 4. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #259 QR codec | Merge | #263's QR layer |
| 2 | #241 Lean rules | Merge (two counted passes and green CI on the current head) | #250 and the PRs stacked on it |
| 3 | #250, then #258, #260, #257; #261 in parallel | Review and merge as each retargets with green CI | Phase 1 exit (aegis-check); #263 and the chain source in the app |
| 4 | #263 Android app | Review after it retargets; install on a phone | Device testing |
| 5 | #264 APK workflow | Answer the standing DeepSeek REQUEST CHANGES, maintainer pass, `spec-lock-approved`; choose its landing order relative to #263 and where the Gradle licence gate belongs | Debug APK from CI |
| 6 | Backup posture and broadcast path | Decide the two open rows in §2 | v1 release |
| 7 | Hardware and trial | Device, signer and five-person tests in §2 | v1 release |

## 5. Earlier Aegis issues and PRs

These predate the phone-verifier direction; the treasury continuity plan is on hold ([README](README.md), [implementation-plan.md](implementation-plan.md)).

| Items | What they are | Suggested handling |
| --- | --- | --- |
| #217 | Umbrella: can Aegis prevent more payment mistakes than Suite and Sparrow? | Keep; the v1 PRs cite it |
| #219, #223, #225 | Compiled recipient-check and AArch64 guard proofs | Keep as the phase 5 proof track |
| #218, #231, #232 | Suite / Sparrow / Aegis comparison | Keep #218 and #231 for the phase 2 trial; rebase or close #232 |
| #222, #226, #227, #228 | Intent and report architecture, Trezor handoff binding | Close or park; Relay with QR signers has no Trezor host handoff in v1 |
| #200–#214 (AEGIS-01 to AEGIS-15) | Earlier multi-chain sprint plan | Close or mark archived; none is in the v1 or later-phase plan |

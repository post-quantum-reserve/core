# Aegis roadmap: v1 phone verifier and later modes

Status as of 23 December 2026 (`main` at `7e8c731`). This page records state and order and describes only what is on `main`; the product is specified in [phone-verifier.md](phone-verifier.md). Aegis is separate from the L1, which has its own [roadmap](../docs/roadmap.md).

Aegis v1 is the phone verifier in Relay mode with QR signers and with Trezor devices connected to an Android phone by USB, delivered as a Rust library and an Android app ([phone-verifier.md §11](phone-verifier.md#11-work-plan), phases 1 to 2d). The checker, the command-line checker and an Android debug app for QR signers are on `main`. The app can also create payments (#458) and sign with a Safe 3 over USB (#445, #492), tested with software devices only. It works on test networks only and has not run on a real phone. Nothing is released.

## 1. What is on main

| # | Piece | Where | Merged in |
| --- | --- | --- | --- |
| 1 | Lean checker rules and vectors (`RulesSpec.lean` is G1-locked), lifecycle specs, proofs and traces | [lean/aegis-checker](../lean/aegis-checker/README.md) | #241, #280, #356 |
| 2–6 | Rust checker: PSBT reader, BIP 32/84/86, rules, signed-transaction check, Relay rebuild, summary, approvals, caps and timed hold | [aegis-check](../crates/aegis-check/README.md) | #250, #258, #260, #257 |
| 7 | QR codec: BC-UR and BBQr | [aegis-qr](../crates/aegis-qr/README.md) | #259, #269 |
| 8, 9 | Command-line checker, P01 byte fixtures and answer key, differential tests against recorded Bitcoin Core 29.0 and 32.1 output for P2WPKH and P2TR | [aegis-cli](../crates/aegis-cli/README.md) | #286, #446 |
| 10 | Chain source: Electrum client with header and Merkle checks | [aegis-chain](../crates/aegis-chain/README.md) | #261, in the app #365 |
| 11–13 | Android app: enrollment, payee book, rules, scanning, summary, timed hold, Electrum sync, receive addresses, spare-signer backup check, exposed-keys view | [android](android/README.md), [aegis-jni](../crates/aegis-jni) | #263, #365, #412, #425 |
| 14 | Mismatch response | The app warns, keeps the evidence and makes a report to share. The command-line checker exports the evidence too | #263, #286, #499 |
| 15 | Debug APK in CI, with the Gradle licence and checksum gate | [aegis-android.yml](../.github/workflows/aegis-android.yml) | #264, #263, #338 |
| — | Trezor signing library, without USB code | [aegis-trezor](../crates/aegis-trezor/README.md) | #409 |
| — | Coin selection, receive addresses, backup check, exposed-key calculation | `aegis-chain`, `aegis-check` | #399, #401, #384, #390 |

## 2. From debug app to v1 release

| Step | Exit criterion | State |
| --- | --- | --- |
| Phase 1 exit | CLI gives the answer-key decision on all P01 cases and the regtest recordings, including at least one P2TR key-path regtest recording; Core differential agrees on every field the checker reads, for P2WPKH and P2TR | The CLI half and the Core differential run in CI (#286). The differential now compares values and key lists for PSBT v0 and v2 (#446, scope in the [aegis-cli README](../crates/aegis-cli/README.md)); #446 notes that some values Core prints twice for v2 are not yet compared. The phase is not marked complete: the [AGENTS.md §3.6](../AGENTS.md#36-when-to-refactor) checkpoint has not been run |
| Chain source in the app | An Android `SSLSocket` transport for `aegis-chain`, the `INTERNET` permission, a screen for the owner's Electrum server and checkpoint, and snapshot spends fed to `State::observe_spends` | Built (#365), test networks only ([android/README.md](android/README.md#chain-source-55)); not yet run on a device |
| Broadcast path | The phone can broadcast payments it created, through the owner's chain source ([phone-verifier.md §3.5](phone-verifier.md#35-payments-created-on-the-phone)). Decide whether scanned payments can use the same path or only the QR or hex return to the desktop wallet (§3.1 step 4) | Decided for created payments, which the app and the command-line checker (#324) can broadcast. Open for scanned ones: the app hands them back |
| Device run | Full Relay flow on a real phone on regtest and testnet | Not started |
| Robustness | Timed hold survives reboot, clock change and app kill | Process death is covered by the [restart test](android/restart-test/README.md) on an emulator; reboot and clock change are not tested on a device. An attack on the whole app (23 December 2026) found that a phone clock set back to an old sync skipped the hold, the cooling-off and the loosening delay. Fixed in #450: these records need a sync from the last hour of time since boot. A server that withholds blocks together with a clock set back can still give a record a wrong date, but every wait and limit now also runs on the time since the phone started, so none ends early (#631, [§3.1](phone-verifier.md#31-mode-r--relay)). That count is not tested on a real phone yet. Also fixed: no warning about a repeated payment, and a longer cooling-off dropped for a known payee. Change to an address that another approval reserved is accepted while the chain shows it unused; it was refused as tampering (#448) |
| Real signers | Sparrow and two QR signers end to end, for P2WPKH and P2TR key path; check that each signer accepts the rebuilt P2TR PSBT, which carries `WITNESS_UTXO` and no `NON_WITNESS_UTXO` (§3.1) | Done with Sparrow and the simulators of SeedSigner, Krux and Coldcard Q; every one that signs P2TR accepts it ([real-signers.md](real-signers.md)). Not yet run on real devices |
| Trezor brief | [trezor/BRIEF.md](trezor/BRIEF.md) and its [provenance record](trezor/PROVENANCE.md) merged before any codec code is written; the maintainer determination in the record signed before codec code merges | Brief merged (#375, amended in #394 and #407); determination signed 23 December 2026 |
| Trezor codec and signing exchange | New crate `aegis-trezor` with no USB code: signs P2WPKH and P2TR payments on the Safe 3 emulator and refuses malformed, unexpected or endless replies | [Built](../crates/aegis-trezor/README.md) (#409), tested against the recordings and a software device, and on the Safe 3, Safe 5 and Model T emulators (#449) |
| Trezor on Android | USB transport, enrollment from the device with a mandatory address comparison, signing screen, unplug and wrong-wallet handling; a real Safe 3 completes a test-network payment | USB transport, enrollment and signing built for the Safe 3 (#445, [android/README.md](android/README.md#trezor-over-usb-34)), tested with software devices only; a real Safe 3 has not been tried |
| Other Trezor models | Safe 5, Model T and Model One (PIN grid), then Safe 7 (encrypted protocol, pairing), each on its emulator; one real device for each model listed as supported | The library covers Safe 3, Safe 5, Model T and Model One. Safe 3, Safe 5 and Model T pass on their emulators (#449); the Model One and real devices are still open. The Safe 7 has no brief yet |
| Payments created on the phone | Coin selection, fee choice and change; every built payment passes the unchanged checker as an intended payment | The Rust builder is done: coin selection, fee at a given rate, change and the unsigned PSBT (#399, #411, #414, #419, #429). The app screens are done (#458), not yet run on a device. The owner types the fee rate: nothing asks the server for an estimate yet. The app can broadcast the signed payment |
| Address types and nonce comparison | Enrollment refuses types that no payment could use, such as `bc1z` ([§4.2](phone-verifier.md#42-payee-book)); a returned transaction that repeats a nonce is withheld ([§5.4](phone-verifier.md#54-signed-transaction-checks-relay-return-later-gate)). The account's earlier signatures come from the chain sync and the phone's own record | Address types done (#391). Repeated-nonce check done within a returned transaction (#395); comparison with the account's earlier signatures done (#451), not yet run on a device |
| Receive screen | [§4.4](phone-verifier.md#44-receiving) tests in [§11.1](phone-verifier.md#111-acceptance-tests-for-phase-2d); the Trezor comparison needs the Android Trezor row | Address choice, stored record (#401) and the app screen (#412) done, not yet run on a device; the Trezor comparison is not in the app (the library has `Session::check_address`, #409) |
| Exposed keys | View and leftover warning ([§4.6](phone-verifier.md#46-exposed-keys)); the move and whole-address coin selection need payments created on the phone | Calculation (#390), stored record of public keys, view and leftover warning done (#425), not yet run on a device; whole-address coin selection done (#399); the move is done (builder #440, then its screen), not yet run on a device |
| Backup check | Spare signer and recovery card first; the check on the owner's Trezor needs the brief, the codec and the Android Trezor row ([§4.5](phone-verifier.md#45-backup-check)) | Spare signer and recovery card done with their app screens (#384, #412), not yet run on a device; the check reads Coldcard's BBQr and two-line exports (#428); the check on the owner's Trezor is not in the app |
| Shareable report | [§7.1](phone-verifier.md#71-shareable-report); completes piece 14 | The report (#499) and its app screens are done, not yet run on a device. A refused result from a Trezor over USB has no report |
| User trial | At least five people; record whether they read the summary and whether reminders lead to cancels in staged scams | Not started |
| Backup posture | Settle [open question 5](phone-verifier.md#13-open-questions), even if v1 documents "no cross-phone restore: re-enroll from the signer QR and re-add payees with the 24 h cooling-off" | Open |
| Release build | Gradle dependency checksum and licence verification; remove #264's bootstrap skip; reproducible release APK | Done: Gradle dependency checksums and licences are checked (#263, run from `main`'s copy since #338), the bootstrap skip is gone, and CI builds the [unsigned release APK](android/README.md#release-build) twice and compares every byte (#439). Still test networks only; signing is in the store release row |
| Proof disclosure | About or help text in the app states, for both script types, that the §§5.1–5.3, 5.5 and 5.6 rules are proved in the Lean model and the shipped code is tested, not proved, and that §5.4, approval state, byte parsing, hashing and BIP 32 are tested only; the §6 summary screen carries no verification badge | Done in the app's **About these checks** screen (#263) |
| Private place for security fixes | Before the first release for real funds: a private repository, separate from GitHub's temporary private forks (which run no CI), that runs the same CI as `main`, with one practice fix taken through it. [`SECURITY.md`](../SECURITY.md#what-happens-to-a-private-report) promises private fixes the same tests and review | Not started |
| Store release | Developer account, release signing key, privacy policy, store review; decide whether to publish the APK directly, since one that Google Play builds and signs [cannot be checked against the source](android/README.md#signing-a-release-maintainer) | Not started |

**Also needed for version 1, with no row above and not in the app:**

- Proposing caps from history (§5.2). The app starts from fixed defaults.
- The P01 cases run through the app, an exit criterion for phases 2 and 2b ([§11](phone-verifier.md#11-work-plan)).
- Mainnet in the app: enrollment and sync refuse it. (The regtest chain import, which must not ship, is offered only in the debug build.)

## 3. After v1

| Phase | Deliverable | First step |
| --- | --- | --- |
| 3 | Compare (PSBT-exporting desktop wallets) and Gate (Trezor Suite, a Ledger route), labelled advisory | Answer [open questions](phone-verifier.md#13-open-questions) 1 and 2 on current Suite and Live releases |
| 4 | iOS app, same acceptance set as phase 2 | After phase 2 passes |
| 5 | `PaymentGuaranteesSpec.lean` and the AArch64 kernel proof for P2WPKH and P2TR over the §5.2 policy table (#268) | Builds on the proof track (#219, #223, #225; [verification.md](verification.md) §3) and #252; includes type-checking `PaymentGuaranteesSpec.lean` in CI on Lean 4.36.0; measures the Lean x86-model route of verification.md §3 step 3 beside ProofLib, as an intermediate result that does not cover the AArch64 code |
| 5 | A Lean model of the signed-transaction checks (§5.4) | After v1; v1 tests them in Rust only (#258). Approval state already has a Lean model with proofs (#356) |
| 6 | Ledger with the phone as host; Bluetooth for the Trezor Safe 7 | Transport and licence review per device family |
| Later, first candidate | **An AI agent prepares a Bitcoin payment and the phone checks it.** A local MCP server without keys turns a request into an unsigned payment, shown as a QR code. The phone treats it as untrusted, like any scanned payment: same payee book, limits and hold. The owner reads the summary and approves on the signer. The agent cannot add a payee, change a limit, sign or broadcast | The maintainer asked on 2026-12-26 to keep this. It waits until the pause on new Aegis features ends, then needs its own specification. That must cover an agent that is tricked into paying the wrong enrolled payee, which only the owner can notice |
| Later | Opt-in vault or policy co-signer; chain watcher with alerts; a dedicated offline verifier device running the same checker ([§12](phone-verifier.md#12-later-options-out-of-scope-here)) | Each needs its own specification |

**Proof boundary.** v1 keeps P2TR key path. [phone-verifier.md §8.4 and §9](phone-verifier.md#84-what-the-proofs-add-and-what-they-do-not) state one boundary for both script types: the §§5.1–5.3, 5.5 and 5.6 decision rules, over a decoded PSBT, proved in the abstract Lean model (#241); §5.4, approval state, byte parsing, hashing and BIP 32 tested in Rust only (approval state also has its own Lean model, #356, compared with the Rust code on traces); the shipped Rust checker tested against its vectors, official BIP vectors and Bitcoin Core, and the binary kernel proof deferred to phase 5 (#268).

## 4. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | Hardware | Run the app on an Android phone, with two QR signers and the Trezor Safe 3, on a test network | Device run, real signers, Trezor on Android |
| 2 | Backup posture and broadcast path | Decide the two open rows in §2 | v1 release |
| 3 | User trial | Find at least five people | v1 release |
| 4 | Store | Developer account, release signing key, privacy policy | v1 release |

Open follow-ups on GitHub include #400 (mutation tests), #405 (`cargo fmt` for three crates), and #252 and #268 (the phase 5 proof track, not a v1 gate).

## 5. Earlier Aegis issues and PRs

These predate the phone-verifier direction; the treasury continuity plan is on hold ([README](README.md), [implementation-plan.md](implementation-plan.md)).

| Items | What they are | Suggested handling |
| --- | --- | --- |
| #217 | Umbrella: can Aegis prevent more payment mistakes than Suite and Sparrow? | Keep; the v1 PRs cite it |
| #219, #223, #225 | Compiled recipient-check and AArch64 guard proofs | Keep as the phase 5 proof track |
| #218, #231 | Suite / Sparrow / Aegis comparison | Keep for the phase 2 trial. The draft #232 is closed |
| #222, #227 | Intent and report architecture, Trezor handoff binding | Closed on 2026-12-25; the phone verifier and `aegis-trezor` replace this desktop handoff. The drafts #226, #228 and #276 are closed; the ideas of #276 are kept in #218 |
| #200–#214 (AEGIS-01 to AEGIS-15) | Earlier multi-chain sprint plan | Closed on 2026-12-25; none is in the v1 or later-phase plan |

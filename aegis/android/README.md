# Aegis Android debug app

[Continuon Aegis](../README.md) · [Phone verifier specification](../phone-verifier.md) · Debug build, not for real funds

This is the first Android build of the phone verifier: Relay mode with QR signers (§3.1), on regtest, signet or testnet. Every decision comes from the Rust checker ([aegis-check](../../crates/aegis-check)); the app scans, shows, stores and reminds. It is a **debug** app: it has no network, takes its chain state from an imported file, and is signed with a throwaway debug key.

## What it does

| Spec | In the app |
| --- | --- |
| §4.1 Account | Enroll a `wpkh([fp/84'/c'/a']xpub…)` or `tr([fp/86'/c'/a']xpub…)` descriptor by paste or QR. The key must be the account key at that path, on the chosen network. The enrollment screen refuses mainnet in this debug build (the Rust bridge itself accepts it, for its test vectors). |
| §4.2 Payee book | Add a payee by scanning their QR, or by typing with an out-of-band check of the first and last eight characters. Each address starts a cooling-off of at least 24 h. The owner's own addresses are refused. Every change needs the biometric or device credential. |
| §4.3 Rules | Fee rate, fee, per-payment, 24 h and 30-day caps, and RBF. Tightening applies at once, loosening after 24 h. Every change needs authentication. |
| §5, §6 Check and summary | Scan the wallet's unsigned PSBT (BC-UR `crypto-psbt`, BBQr, or bare Base64/hex), or paste or open it. The summary shows the decision and reasons, the network, each payee's name, amount and address in groups of four, change and self outputs, unknown outputs in red, fee and sat/vB, the debit and every input. An optional intended payee and amount turns any difference into REJECT. The summary carries no verification badge; **About these checks** on the home screen states the version 1 boundary for both P2WPKH and P2TR (§8.4): the §§5.1–5.3, 5.5 and 5.6 decision rules over a decoded PSBT are proved in the Lean model; the signed-transaction check, approval state, caps, reservations, holds, byte parsing, hashing and BIP 32 are tested only; the shipped checker is tested against the model's vectors, BIP vectors and (before release) Bitcoin Core, not proved. |
| §3.1 Relay | On MATCH and Confirm, the app shows the PSBT the checker rebuilt (never the wallet's), as animated BC-UR or BBQr. It scans the signer's return and checks it (§5.4) before showing the signed transaction to hand back to the wallet. |
| §5.6 Timed hold | On WAIT and Confirm, the hold starts and nothing reaches the signer. Reminders come at the start, after about an hour and a few hours before release, each with the payee, address and amount and a **Cancel payment** button that needs no unlock. Release needs an unlock, a fresh chain state, and both the phone clock and the chain's median time past to be past the release time. The ledger survives process death. The boot receiver reschedules alarms. |
| §7 Mismatch | A §7 finding triggers a warning and local evidence, including during inspection. A fee-cap or input-derivation rejection alone does neither. "Not what I intended" also keeps evidence. |

Not in this build: a chain source (the "Build Aegis chain source" work replaces the import), broadcasting, iOS, Compare and Gate modes, phone-hosted signers, backup (§13 Q5), and the user trial in §11 phase 2.

## How it is built

```
aegis/android/app        Kotlin, platform APIs only, plus ZXing core
crates/aegis-jni         hand-written JNI (jni crate) over aegis-check and aegis-qr
crates/aegis-check       checker, state, Relay rebuild, summary, signed check
crates/aegis-qr          BC-UR and BBQr
```

* **No AndroidX.** The camera is Camera2 with an `ImageReader`, authentication is the platform `BiometricPrompt` (minSdk 30, where it can unlock a Keystore key with a device credential), reminders use `AlarmManager`. The only third-party Android dependency is ZXing core (Apache-2.0). This keeps the dependency list short and let the Kotlin be type-checked offline against the Android 15 framework classes.
* **JNI, not UniFFI.** UniFFI is MPL-2.0, outside [deny.toml](../../deny.toml). The bridge uses `jni` 0.21 (MIT/Apache-2.0). Results cross as JSON, bytes as `byte[]`. Every export catches panics.
* **The checker owns the ordering.** `aegis-check`'s `State` commits through a `Store` before it changes memory or returns permission to show a QR or start a hold. The bridge's store calls back into Kotlin, which seals and syncs the file before returning. If the write fails, nothing is shown.

### Sealed state (§4.2)

One file, `files/aegis.sealed`, AES-256-GCM under a Keystore key that needs no authentication (StrongBox where present), holds two documents:

* the **config** (account, payee book, rules, pending loosenings), with an ECDSA P-256 signature from a second Keystore key that requires the biometric or device credential for every single signature;
* the **ledger** (approvals with their original optional payment instruction, reservations, timed holds, and the PSBTs needed to release or re-show them).

Confirm stores the payee, amount and any exact script with the approval before a hold starts. An explicit null records the absence of an instruction. Release and redisplay use the saved instruction, including after restart. A verified unexposed hold with missing or inconsistent intent keeps its reservations. Only explicit Cancel can free that hold in the app. An incomplete exposure blocks opening the ledger.

A MATCH records Released status, accounting, the approved transaction and funding, and rebuilt Relay bytes together before any signing QR. Redisplay rechecks the proposal and current chain data against the original approval. A Cancel during unlock invalidates that unlock, even if the same transaction is held again. A later Cancel warns that an exposed QR cannot be recalled.

Each sealed write first records the next generation and ciphertext digest as a pending Keystore marker, then syncs the file and its directory, checks the bytes read back, and only then commits the marker. If the process dies between the two stores, the next open finishes the publication when the file matches the pending marker, and drops the pending marker otherwise (the write never landed, and was never acknowledged). It never accepts a different file as a new baseline. A missing or replayed file freezes all signing QRs including redisplay. Restoring the exact latest file still requires a chain import made after the freeze (an earlier one never counts) and authenticated recovery; the freeze is kept in Keystore, so recovery works without restarting the app, and the app then reloads its state from the restored file. A command that commits (for example, recording a chain spend) and then fails also reloads the state from disk instead of trusting memory. The debug import must parse, have a positive median time past no later than sync, and have synced within the last hour.

**Compatibility.** Pre-checkpoint debug files cannot establish continuity and have no automatic migration. Use separate test data. This build has no backup or way to reconstruct a missing latest snapshot.

The Rust layer flags a write whose config changed. The Kotlin store signs it only with a `Signature` that a `BiometricPrompt` has just unlocked, and refuses otherwise. A ledger-only write (confirm, hold, release, cancel) reuses the stored signature, so cancelling never needs an unlock. A loosening that falls due is applied when read, not written back, so it never needs one either. On load, a config whose signature does not verify stops the app.

`allowBackup` is off and backup and device-transfer rules exclude everything.

### Chain state file (debug only)

Import chain state before adding a payee or changing a rule. The checker uses its median time past alongside the phone clock for enrollment, rule changes, holds and rolling windows.

The checker needs the tip height, the median time past, the time of the sync, the used indices, and confirmations (§5.5). Until a chain source exists, the owner imports this JSON from their own node or the regtest harness. Txids are in display (reversed) order; scripts and transactions are hex.

```json
{
  "tip": 812345,
  "mtp": 1800000000,
  "synced_at": 1800000600,
  "highest_used": {"external": 4, "internal": 2},
  "used": ["0014…", "0014…"],
  "utxos": [{"txid": "…", "vout": 0, "value": 60000, "script": "0014…"}],
  "confirmations": [{"txid": "…", "vout": 0, "n": 12}],
  "txs": ["02000000…"],
  "spends": [{"txid": "…", "vout": 0, "by": "…", "n": 6}]
}
```

`txs` are full previous transactions, used only where they hash to an input's previous txid. A P2WPKH payment needs each input's previous transaction, from the wallet's PSBT or from `txs`, or the app shows no signing QR. The imported file is sealed on the phone under its own Keystore key (`chain.sealed`), so an edit to the stored copy fails to open and every check holds until the owner imports again. Replacing it with an older sealed copy is still possible for anything that can write the app's files. Its spends are recorded in the ledger as soon as a snapshot is imported (for a snapshot imported while the app is frozen, at recovery, before recovery reports success), and the ledger is rollback-protected, so an older copy cannot bring a replaced payment back; it can only make the data older, up to the 24-hour limit below. The file is trusted as imported, which is why this is a debug build: the checker holds a payment when `synced_at` is more than 24 hours old (one hour for locktime checks), but cannot tell whether the file is true.

`spends` (optional) lists spends of the owner's coins: the coin, the spending txid and its confirmations. Before Confirm and Release the app passes them to the checker (§5.2, §5.3): a spend by another transaction with six confirmations voids the approval, so it cannot be shown again and its reservations end; a spend by the approved transaction marks it mined. Until then an approval keeps its debit reserved against the caps, even if it was replaced by fee bumping (RBF) and its change is spent by the replacement.

## Build

The APK builds in GitHub Actions (the development sandbox cannot reach Google's Maven repository or the Android SDK). Locally:

```bash
rustup target add aarch64-linux-android x86_64-linux-android
ANDROID_NDK_HOME=… ANDROID_HOME=… aegis/android/build.sh
adb install aegis/android/app/build/outputs/apk/debug/app-debug.apk
```

### Gradle supply chain (issue #270)

`cargo deny` sees only the Rust graph, so the Gradle side has its own gate. Both builds go through [gradle.sh](gradle.sh), which:

* downloads Gradle 8.14.3 once and checks it against the SHA-256 pinned in the script (the one Gradle publishes);
* runs [scripts/check_gradle_licences.py](../../scripts/check_gradle_licences.py) first: each project's `gradle/verification-metadata.xml` must exist with a SHA-256 for every artifact, and every component in it must have an entry in [gradle-licences.json](gradle-licences.json) that the [deny.toml](../../deny.toml) allowlist satisfies, or a named build-tool exception with a reason;
* runs Gradle with strict dependency verification, so an artifact that is not listed, or whose hash differs, fails the build.

After `assembleDebug`, `build.sh` writes every component on the app's compile and runtime classpaths (`:app:shippedComponents`) and checks them with `--shipped`: those must be allowlisted outright, with no exception. `jni-smoke/run.sh` does the same for the smoke test's classpaths. Today they are ZXing core, the Kotlin standard library and JetBrains annotations (app), and the Kotlin standard library, annotations and Robolectric's `android-all` (smoke test), all Apache-2.0. The check refuses an empty list, metadata with `trusted-artifacts`, `trusted-keys` or `ignored-keys`, and any artifact without its own SHA-256.

The build tools themselves are not all permissive. The Android Gradle plugin and the Kotlin compiler pull in about 20 components under other licences (the Android SDK licence, LGPL-2.1, MPL-1.1, CDDL, EPL-2.0 BOMs, JDOM, and parent POMs with none). Each one is listed in `build_tool_exceptions` with its reason, and none of them can ship. The maintainer accepted this policy on 2026-12-21 ([decision record](https://github.com/post-quantum-reserve/core/pull/263#issuecomment-7907738186)): the shipped APK stays strict (`--shipped` allows no exception), and the build tools are allowed only by name. A new build-only component outside the allowlist needs its own named entry, and so its own review.

To change a Gradle dependency: regenerate the metadata where Google's Maven repository is reachable with an empty Gradle home, so every POM and BOM is fetched and recorded (`GRADLE_USER_HOME=$(mktemp -d) gradle -Dorg.gradle.dependency.verification=lenient --write-verification-metadata sha256 assembleDebug :app:shippedComponents` in `aegis/android`, `… run` in `jni-smoke`), draft licences with `check_gradle_licences.py --from-cache ~/.gradle/caches/modules-2/files-2.1`, review every new entry by hand, and commit all three files. [test_check_gradle_licences.py](../../scripts/test_check_gradle_licences.py) fails if the scripts stop running the gate.

## Tests

| Test | What it checks |
| --- | --- |
| `cargo test -p aegis-jni` ([app_flow.rs](../../crates/aegis-jni/tests/app_flow.rs)) | The bridge's Rust layer with an in-memory store on a BIP 84 "abandon … about" wallet: enrollment and payee writes refused without authentication; a MATCH confirmed without authentication shows the rebuilt PSBT and is read back from the written file; a failed write shows nothing and changes nothing; a new payee waits a day, can be cancelled without unlock, and is released only once the phone clock and the chain's median time past both pass; a cap WAIT likewise; a loosening waits a day and settling it is not an owner write; removing a payee cancels its holds; a due hold whose signing QR cannot be built is not released; a MATCH whose signing PSBT is over the 4 MiB QR transport limit is not confirmed; a payment replaced on chain cannot be shown again, also after a restart; unknown outputs, stale chain data and malformed bytes; strict document decoding; descriptors; addresses (BIP 173 and Bitcoin wiki examples). |
| `cargo test -p aegis-jni` ([backup_check.rs](../../crates/aegis-jni/tests/backup_check.rs)) | The backup check by spare signer (§4.5) in the Rust layer only, which no screen or JNI export uses yet: the BCR-2020-015 account QR, or an account descriptor as text, passes against its own account and fails against another, naming the differences (a descriptor in BBQr is not read yet, #388); an unfinished scan records nothing; words, a SeedQR, seed URs and a private key are refused and not repeated; the last result is stored without an unlock and cleared when another account is enrolled; the recovery card's text. |
| [jni-smoke/run.sh](jni-smoke/run.sh) | The app's own `Native.kt` against the host build of `libaegis_jni.so` on a desktop JVM: every export's name and signature (run.sh fails if Smoke.kt leaves one uncalled), an animated UR and a BBQr round trip through the Rust encoder and scanner, the store callback refusing, throwing and succeeding, and reopening from the written bytes. |
| [Android process restart test](restart-test/README.md) | A separate test APK uses the production Kotlin, Keystore and JNI code. Eight processes exercise persisted intent, Cancel, release, signed return, rollback and recovery with a synthetic fixture. |

This test drives the storage and payment APIs directly. Phase 2 still needs the full UI, Sparrow, two physical QR signers, P01 cases, device reboot and clock-change tests.

## Open points

1. **Rollback boundary.** The generation marker detects file-only rollback while the app’s Keystore survives. It is not a hardware monotonic counter. It cannot protect a whole-device rollback, a compromised process or erasure of both stores.
2. **Debug signing key.** Each CI run signs with a fresh debug key, so installing a newer build over an older one needs an uninstall, which deletes the state.
3. **Chain trust.** The imported chain file is trusted. Release-blocking for anything beyond testing.
4. **Gradle build-tool exceptions.** The Gradle gate (above) records 23 build-only components outside the allowlist. They never ship. The maintainer accepted them by name on 2026-12-21 (strict APK, named build-tool exceptions); replacing any of them with a permissive alternative is still welcome.
5. **Spends are imported, not watched.** Without a `spends` entry the app does not learn that an approved payment was replaced or mined, so caps stay reserved until the file reports it. The chain source work closes this.
6. **Main-thread work.** Checks, Keystore signing and the sealed write run on the main thread. They are fast on the fixtures; a large PSBT may stutter the UI.
7. **Release skips the summary.** §5.6 says the owner sees the summary again at release. Here Release goes from the unlock to the signing QR; the held payment's screen shows the payee, amount, address and debit, but not the fee, change, inputs or the re-run decision. The checks do re-run on the same bytes, so this affects what the owner sees, not what is approved.
8. **Evidence is not exportable.** §7 step 4 lets the owner export the evidence record. The app saves it in its private files but has no export yet.

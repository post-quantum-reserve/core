# Aegis Android app

[Continuon Aegis](../README.md) · [Phone verifier specification](../phone-verifier.md) · Not for real funds

This is the first Android build of the phone verifier: Relay mode with QR signers (§3.1), on regtest, signet or testnet. Every decision comes from the Rust checker ([aegis-check](../../crates/aegis-check)); the app scans, shows, stores and reminds, and carries packets to a Trezor connected by USB. No app has been released. The debug build is signed with a throwaway debug key, and the [release build](#release-build) comes out unsigned. Both work on test networks only. Its only network use is the Electrum server the owner sets.

## What it does

| Spec | In the app |
| --- | --- |
| §4.1 Account | Enroll a `wpkh([fp/84'/c'/a']xpub…)` or `tr([fp/86'/c'/a']xpub…)` descriptor by paste, or scan the account a signer or wallet shows: a UR account export in one or many frames, a descriptor (one line, or separate receive and change lines) in a plain QR or BBQr, or a bare `[fp/84'/c'/a']xpub…` key. If the code holds several accounts, the owner picks one, and the screen names any of a type version 1 does not support (44', 49'). A scan only fills in the descriptor; saving it needs an unlock. The key must be the account key at that path, on the chosen network. The enrollment screen and the bridge both refuse mainnet. |
| §4.2 Payee book | Add a payee by scanning their QR, or by typing with an out-of-band check of the first and last eight characters. Each address starts a cooling-off of at least 24 h. The owner's own addresses and types that Bitcoin has not activated are refused; a stored entry of such a type is marked unusable. Every change needs the biometric or device credential. |
| §4.3 Rules | Fee rate, fee, per-payment, 24 h and 30-day caps, RBF, and both address windows (20 to 1,000, §5.3). Each payee in the payee book can also have caps of its own (§5.2). Tightening applies at once, loosening after 24 h. Every change needs authentication, and the changes that still wait are listed. |
| §3.4, §4.1 Account from a Trezor | For a Safe 3 with a USB cable: the app reads the account key, checks the Trezor's receive address 0 against its own and shows that address first. The Trezor then shows the same one, and nothing can be saved until the owner says that both screens match. Saving needs an unlock. Other models are refused. The app says to use the Trezor only with the phone. **Not yet tried with a real Trezor.** |
| §3.4 Signing with a Trezor | After Confirm or Release, or later from **Payments and holds**, a Safe 3 can sign instead of a QR signer. The checks run again first. The Trezor hears nothing of the payment until it has proved to hold the enrolled account. The phone shows the payee, address and amount to compare with the Trezor's screen. The result goes through the same check as a scanned one (§5.4). If the session ends early after the Trezor was asked to sign, the app says that a signature may exist, and the payment stays reserved. **Not yet tried with a real Trezor.** |
| §4.4 Receiving | Only a tap on **Show a new address** takes one, after a sync if the data is over 10 minutes old. The address is recorded before it is shown, in groups of four and as a QR code of the address alone. Until the owner says that the signer shows the same address, the screen says that it was not checked. It warns when the chain was never synced or the last sync is over a day old, and when it repeats an earlier address. Turning the phone keeps the same address, also while the app is in the background. |
| §4.5 Backup check | The spare-signer method: the app scans the account that a restored second signer shows and compares it with the enrolled one, without an unlock. The last result and its limits stay on the screen, also when the phone could not save it (until the app is restarted), and turning the phone keeps the list of what differed. No screen takes a recovery word. The recovery card can be saved as a text file. |
| §3.5 Payments created on the phone | The owner picks an enrolled payee or scans a BIP 21 request for one, and enters the amount and fee rate. Rust builds an unsigned PSBT, which goes through the same summary, Confirm and hold as a scanned one, always as an intended payment. If an approval in force already pays that payee or that address that amount, the app shows it first, and offers its QR again only if it is the same payment. If coins held back for earlier payments are needed, it names those payments and offers their coins. Any summary names the approved payments that share its coins. Once the signer's result checks out (§5.4), the owner can send it through the Electrum server they set: the app syncs and checks the result again first, and calls the payment sent only when the server returns its txid. That is a receipt; **Payments and holds** shows it as confirmed after a sync once it is 6 blocks deep. A payment from a wallet goes back to that wallet. There is no fee estimate yet. |
| §4.6 Exposed keys | The view shows the coins on addresses whose public key is already public and the coins on the others, or one total for Taproot. The ledger keeps the addresses whose key is proven public (`proven_keys`), so one stays marked after a server drops the spend. An older list, `public_keys`, is ignored, because a server could fill it with false entries; the next sync rebuilds it from the chain. The payment summary shows what a payment would leave on an address it spends from; it never changes the decision. A button under each address whose key is public and that has confirmed coins opens the optional move: the page says what a move reveals, the owner enters the fee rate, and Rust builds one output to the next receive address for the same summary, Confirm and signer. If coins there are held back for an earlier payment, the app names it and asks before moving them too. If the new address is given out, its key becomes public or an unconfirmed payment to it appears before Confirm, the summary says HOLD. If a confirmed payment used it, the summary says REJECT. Either way the move must be built again. |
| §5, §6 Check and summary | Scan the wallet's unsigned PSBT (BC-UR `crypto-psbt`, BBQr, or bare Base64/hex), or paste or open it. The summary shows the decision and reasons, the network, each payee's name, amount and address in groups of four, change and self outputs, unknown outputs in red, fee and sat/vB, the debit and every input. An optional intended payee and amount turns any difference into REJECT. Instead of typing them, the owner can scan the payee's BIP 21 request (or bare address) with the phone, whose address must be in the payee book, or the page says REJECT: the payment must then also go to that exact address. The summary shows that address, the amount the request asks for and any other amount the owner entered. The summary carries no verification badge; **About these checks** on the home screen states the version 1 boundary for both P2WPKH and P2TR (§8.4): the §§5.1–5.3, 5.5 and 5.6 decision rules over a decoded PSBT are proved in the Lean model; the signed-transaction check, approval state, caps, reservations, holds, byte parsing, hashing and BIP 32 are tested only; the shipped checker is tested against the model's vectors, BIP vectors and (before release) Bitcoin Core, not proved. |
| §3.1 Relay | On MATCH and Confirm, the app shows the PSBT the checker rebuilt (never the wallet's), as animated BC-UR or BBQr. It scans the signer's return and checks it (§5.4) before showing the signed transaction to hand back to the wallet. The app syncs first when its chain data is over ten minutes old; the owner can skip that, and the result then says that the history is out of date. It compares the signature nonces with the synced history and with the payments it checked before, whose nonces it keeps in the ledger (`signed_nonces`, optional like `proven_keys`). The result says how many earlier signatures from the history were compared, how many could not be, and when the history is missing or old. |
| §5.6 Timed hold | On WAIT and Confirm, the hold starts and nothing reaches the signer. Reminders come at the start, after about an hour and a few hours before release, each with the payee, address and amount and a **Cancel payment** button that needs no unlock. While notifications are off, the screens of held payments say that no reminder will come. The full summary can be read again at any time during the hold, with every check run again on the stored bytes, and Release is only on that page. Release needs an unlock, a chain synced for it, both the phone clock and the chain's median time past to be past the release time, and the full wait on the time since the phone started, which nobody can set. The ledger survives process death. The boot receiver reschedules alarms. An hourly alarm saves how much of that time has been counted, while something waits or counts for a limit. It wakes the phone only for the waits and limits of about a day. Time while the phone is switched off does not count. |
| §7 Mismatch | A §7 finding triggers a warning and local evidence, including during inspection. A fee-cap or input-derivation rejection alone does neither, and nor does a payment or move built on the phone, because no computer took part (§3.5). "Not what I intended" also keeps evidence. The records are sealed on the phone and listed under **Refused payments**. |
| §7.1 Shareable report | A payment on REJECT or HOLD, a refused result from the signer and a kept record offer **Make a report to share**. The report is made with the refusal, from the same data. The screen shows all of it before the owner can share it or save it as a file. The keys, their paths and the payees' names come in only after a separate choice with a warning. It needs the newest block's hash, which a snapshot synced by an older build lacks; the screen then says so. A payment built on the phone has no report, because no computer took part, and neither has a refused result from a Trezor over USB. **Not yet tried on a phone.** |
| §8.1 Apps that draw over others | On Android 12 and later, the system hides their windows while Aegis is on screen. On Android 11, which cannot hide them, a touch is ignored, with a message, while another app's window covers any part of Aegis ([CoverGuard.kt](app/src/main/java/org/continuon/aegis/CoverGuard.kt)). Picture-in-picture windows are neither hidden nor noticed on Android 12 and later, because the system marks them as trusted. Such a window is small, and the owner can move or close it. On Android 11, text drawn after the last touch is not noticed. The app shows its short messages in its own window, because Android 11 counts a system toast as another app's window. |

Not in this build: broadcasting a wallet's payment, iOS, Compare and Gate modes, checking a later receive address or a backup on a Trezor, moving the payee book and rules to another phone (§13 Q5), and the user trial in §11 phase 2.

## How it is built

```
aegis/android/app        Kotlin, platform APIs only, plus ZXing core
crates/aegis-jni         hand-written JNI (jni crate) over aegis-check, aegis-qr, aegis-chain and aegis-trezor
crates/aegis-check       checker, state, Relay rebuild, summary, signed check
crates/aegis-qr          BC-UR and BBQr
crates/aegis-chain       Electrum client, header, Merkle and transaction checks
crates/aegis-trezor      what is said to a Trezor, and what is accepted from it
```

* **No AndroidX.** The camera is Camera2 with an `ImageReader`, authentication is the platform `BiometricPrompt` (minSdk 30, where it can unlock a Keystore key with a device credential), reminders use `AlarmManager`. The only third-party Android dependency is ZXing core (Apache-2.0). This keeps the dependency list short and let the Kotlin be type-checked offline against the Android 15 framework classes.
* **JNI, not UniFFI.** UniFFI is MPL-2.0, outside [deny.toml](../../deny.toml). The bridge uses `jni` 0.21 (MIT/Apache-2.0). Results cross as JSON, bytes as `byte[]`. Every export catches panics.
* **The checker owns the ordering.** `aegis-check`'s `State` commits through a `Store` before it changes memory or returns permission to show a QR or start a hold. The bridge's store calls back into Kotlin, which seals and syncs the file before returning. If the write fails, nothing is shown.

### Sealed state (§4.2)

One file, `files/aegis.sealed`, AES-256-GCM under a Keystore key that needs no authentication (StrongBox where present), holds two documents:

* the **config** (account, payee book, rules, pending loosenings), with an ECDSA P-256 signature from a second Keystore key that requires the biometric or device credential for every single signature;
* the **ledger** (approvals with their original optional payment instruction, reservations, timed holds, the PSBTs needed to release or re-show them, the receive addresses given out, the addresses whose key is known to be public, `latest_seen`, the latest time a sync has proved, and `timer`: how long the phone has been seen running, and that count at the time each payee address, approval and pending loosening was made, §3.1).

Confirm stores the payee, amount and any exact script with the approval before a hold starts. An explicit null records the absence of an instruction. Release and redisplay use the saved instruction, including after restart. A verified unexposed hold with missing or inconsistent intent keeps its reservations. Only explicit Cancel can free that hold in the app. An incomplete exposure blocks opening the ledger.

A MATCH records Released status, accounting, the approved transaction and funding, and rebuilt Relay bytes together before any signing QR. Redisplay rechecks the proposal and current chain data against the original approval. A Cancel during unlock invalidates that unlock, even if the same transaction is held again. A later Cancel warns that an exposed QR cannot be recalled.

Each sealed write first records the next generation and ciphertext digest as a pending Keystore marker, then syncs the file, checks the bytes read back, syncs the directory, and only then commits the marker. If a step fails or the process dies in between, the next use of the state goes through the same last steps: it finishes the publication, with the directory synced first, when the file matches the pending marker, and drops the pending marker otherwise (the write never landed, and was never acknowledged). It never accepts a different file as a new baseline. A missing or replayed file freezes all signing QRs including redisplay. Restoring the exact latest file still requires a chain sync (or regtest import) made after the freeze (an earlier one never counts) and authenticated recovery; the freeze is kept in Keystore, so recovery works without restarting the app, and the app then reloads its state from the restored file. The freeze is lifted last, after the spends that sync shows are saved. If that save fails, the phone stays frozen and recovery can be tried again.

The app acts on, and saves on top of, only the state that the committed marker names. When a save landed although it was reported as failed, it reads the state from the file again before it shows, checks or saves anything, and holds until it can. An Android Keystore that fails can answer as if it held no keys. Once the app has written its file, it takes such an answer as an error and tries again later, never as records or a freeze that are gone. A signed payment whose record could not be saved is a HOLD: the app does not show, share or send it, and the owner can scan the signer's result again (§5.4). The snapshot that recovery uses must parse, have a positive median time past no later than sync, and have synced within the last hour.

**Compatibility.** Pre-checkpoint debug files cannot establish continuity and have no automatic migration. Use separate test data. This build has no backup or way to reconstruct a missing latest snapshot.

The Rust layer flags a write whose config changed. The Kotlin store signs it only with a `Signature` that a `BiometricPrompt` has just unlocked, and refuses otherwise. A ledger-only write (confirm, hold, release, cancel, giving out a receive address) reuses the stored signature, so cancelling never needs an unlock. A loosening that falls due is applied when read, not written back, so it never needs one either. On load, a config whose signature does not verify stops the app.

`allowBackup` is off and backup and device-transfer rules exclude everything.

### Chain source (§5.5)

The owner names an Electrum server on the **Chain and server** screen. [ElectrumLink.kt](app/src/main/java/org/continuon/aegis/ElectrumLink.kt) opens the connection, and [sync.rs](../../crates/aegis-jni/src/sync.rs) runs [aegis-chain](../../crates/aegis-chain/README.md) over it, which checks headers, proof of work, Merkle proofs and transaction hashes. The result is the snapshot described below, tagged with the account and the window it scanned: the bridge refuses it for another account, refuses an untagged one on signet and testnet, and treats it as never synced if the active window has grown past it or if it has no `unconfirmed` field (an older build synced it).

* **When it syncs.** On the home screen and before a payment check or a repeated signing QR, if the data is over 10 minutes old; before every release, if it is over a minute old; and on **Sync now**. Confirm, adding a payee and loosening a rule need a sync from the last hour that this run of the app made. It is timed from the sync's first request by Android's time since boot, not the phone clock, so setting the clock back to the time of an old snapshot cannot date a record in the past (§3.1). Without one, the app syncs first. If that fails, for example offline, it says why, and nothing is confirmed, added or loosened. A server that withholds new blocks while the clock is set back is caught by the ledger's `latest_seen`: the latest time a sync has proved, before which no record may be dated. A record can still be dated back to the last honest sync, and a new installation has no such time yet (§3.1). The refusal shows that time and says what to do. Tightening a rule never waits for a sync. There is no background sync. If a sync fails, the last snapshot stays and the checker holds the payment once it is too old. A release does not go on after a failed sync, or without a server, except on regtest in the debug build. **Stop** ends a sync at any point, also while it connects.
* **Connection.** `ssl://host:port`, or `tcp://host:port` after a warning. With TLS, the phone's own authorities and the host name decide. If they do not vouch for the server, which is normal only for one the owner runs, the app says that someone may be intercepting the connection, shows the certificate's SHA-256 fingerprint and accepts that one certificate only after the owner compares it. Only TLS 1.2 and 1.3 are used. A server's own error text is shown in quotes, marked as the server's words, without hidden or direction-changing characters; the names in its certificate are never shown. Each request has 15 seconds and a whole sync 10 minutes, enforced by closing the socket. There is no built-in Tor; a VPN-mode Tor app works.
* **Settings.** The server, its accepted certificate, an optional checkpoint and an optional first-use height are bound to the account's network, and signed with the key that needs an unlock for every use, like the payee book. Someone holding the unlocked phone cannot switch the server without the credential.
* **Networks.** Regtest, signet and testnet, where testnet means testnet4. The bridge refuses to sync mainnet in this build.
* **What a server can still do.** Leave out transactions, hold back blocks for up to three hours, and learn the owner's addresses ([details](../../crates/aegis-chain/README.md#what-one-server-can-still-do)). The app uses one server and does not compare several.
* **Storage.** `headers.sealed` keeps the checked headers and transactions between syncs, and Rust checks them again on every load. If it is lost, or belongs to another account or checkpoint, the next sync starts over from the checkpoint. One scan may download, and one account may keep, 4 MiB of transactions, so that a server cannot fill the phone's memory with made-up ones; a wallet with more history cannot sync in this build. If a limit is passed, the sync tries again without the stored transactions, which an earlier server may have padded. The snapshot gives the checker confirmed transactions only; the unconfirmed ones are in `wallet`, which no check reads. Its JSON may not pass 10 MiB. An ordinary wallet reaches that limit first, at about 9,000 payments or 2 MB of transactions. **Start over from the checkpoint** is for an owner whose earlier server may have served false blocks, since a server with less proof of work is otherwise refused. It drops the snapshot at once, so checks hold, and replaces the stored blocks only when the new sync succeeds. If it is interrupted, the next start over begins again from the checkpoint.

### Chain snapshot, and importing one on regtest

In the debug build, a regtest account can also import a snapshot by hand, without a server. The app offers the import only there, because it is trusted as it is. The release build has no screen for it. The checker uses the snapshot's median time past alongside the phone clock for payees, rule changes, holds and rolling windows, so sync before adding a payee or changing a rule.

The checker needs the tip height, the median time past, the time of the sync, the used indices, and confirmations (§5.5). Txids are in display (reversed) order; scripts and transactions are hex.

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
  "spends": [{"txid": "…", "vout": 0, "by": "…", "n": 6}],
  "unconfirmed": ["0014…"],
  "wallet": {"paths": [[0, 4], [1, 2], [0, 5]], "heights": [812334], "pending": ["02000000…"]},
  "block": {"hash": "0000…", "time": 1800000300}
}
```

`unconfirmed` lists the owner's scripts that only unconfirmed transactions pay; only the receive address choice (§4.4) and the check that a move goes to a new address (§4.6) read the list. An import may leave the field out, but a synced snapshot without it reads as never synced, so checks HOLD. `wallet` (optional) is the rest of the wallet's history, for the exposed-keys view and the leftover warning (§4.6): the chain (0 receive, 1 change) and index of each script in `used` and then in `unconfirmed`, the block height of each transaction in `txs`, and the unconfirmed transactions. Two checks read it: that of a signed return compares signature nonces with the earlier payments in it (§5.4 step 6), and that of a move looks for signs that the new address is no longer new (§4.6). Without it there is no view, a move is HOLD, the summary says that leftovers are not known, and a signed return's result says that only the payments this phone checked were compared. `block` (optional) is the hash and time of the block at `tip`. Only the shareable report (§7.1) reads it, and without it there is no report. `txs` are full previous transactions, used only where they hash to an input's previous txid. A P2WPKH payment needs each input's previous transaction, from the wallet's PSBT or from `txs`, or the app shows no signing QR. The snapshot is sealed on the phone (`chain.sealed`, under a one-time key that a separate Keystore key wraps), so an edit to the stored copy fails to open and every check holds until the next sync. Replacing it with an older sealed copy is still possible for anything that can write the app's files. Its spends are recorded in the ledger as soon as a snapshot is stored (for one stored while the app is frozen, at recovery, before recovery reports success), and the ledger is rollback-protected, so an older copy cannot bring a replaced payment back; it can only make the data older, up to the 24-hour limit below. It cannot date a record either: the app keeps the digest of the snapshot it last synced. An imported file is trusted: the checker holds a payment when `synced_at` is more than 24 hours old (one hour for locktime checks), but cannot tell whether the file is true.

`spends` (optional) lists spends of the owner's coins: the coin, the spending txid and its confirmations. Before Confirm and Release the app passes them to the checker (§5.2, §5.3): a spend by another transaction with six confirmations voids the approval, so it cannot be shown again and its reservations end; a spend by the approved transaction marks it mined. Until then an approval keeps its debit reserved against the caps, even if it was replaced by fee bumping (RBF) and its change is spent by the replacement.

### Trezor over USB (§3.4)

* **[TrezorUsb.kt](app/src/main/java/org/continuon/aegis/TrezorUsb.kt)** finds the device, asks for Android's permission, which lasts until the cable is pulled, and moves 64-byte packets.
* **[TrezorRun.kt](app/src/main/java/org/continuon/aegis/TrezorRun.kt)** runs one session on its own thread. [aegis-trezor](../../crates/aegis-trezor/README.md) decides every message; this file carries them and keeps the clock. The device has 10 seconds to say who it is, and 10 to stop after a Cancel. Every other wait lasts until the owner cancels.
* **[TrezorScreen.kt](app/src/main/java/org/continuon/aegis/TrezorScreen.kt)** draws the session. If no Trezor is found it asks the owner to connect one or enter its PIN, and goes on by itself when one appears. The session belongs to the process, so turning the phone does not end it. Back cancels it, and so does closing the app's screen.

The app does not open when a Trezor is plugged in, and it asks for no USB permission before the owner taps an account type.

## Build

The APK builds in GitHub Actions (the development sandbox cannot reach Google's Maven repository or the Android SDK). Locally:

```bash
rustup target add aarch64-linux-android x86_64-linux-android
ANDROID_NDK_HOME=… ANDROID_HOME=… aegis/android/build.sh
adb install aegis/android/app/build/outputs/apk/debug/app-debug.apk
```

### Release build

```bash
ANDROID_HOME=… aegis/android/build.sh release
```

This builds an unsigned release APK that anyone can rebuild byte for byte: `app/build/outputs/apk/release/app-release-unsigned.apk`. It needs x86_64 Linux, JDK 17, `rustup` and an Android SDK with platform 35, `cmdline-tools` and accepted licences.

What keeps the bytes the same:

* **Pinned tools.** [release-toolchain.env](release-toolchain.env) names the exact Rust and NDK versions, which the script installs if they are missing. Gradle is pinned by hash in [gradle.sh](gradle.sh), and every Maven artifact in `gradle/verification-metadata.xml`. The script accepts any JDK 17 and any revision of platform 35, because Google serves only the newest revision; it prints both. Use a Temurin JDK, which brings its own zlib. Zulu and some Linux distributions' JDKs compress with the system's zlib. Ubuntu 24.04's gives the same bytes, but Fedora's (zlib-ng) does not, so the check below would fail.
* **No machine paths.** Rust panic messages carry source paths, so the checkout, cargo's home and an installed `rust-src` map to fixed names.
* **A clean start.** The script removes earlier output, uses no Gradle build cache and drops environment settings that would change the APK, such as `RUSTFLAGS`, `GRADLE_OPTS` and `LIBRARY_PATH`. It gives `rustup`, cargo and Gradle new homes under `target/`, so it reads none of your settings and downloads everything again each time. This matters: these tools check a file when they download it, not when they use the unpacked copy again, so an altered library in your own cargo home would go into the APK without a message. `build.sh release` stops if the checkout or a folder above it has a `.cargo/config.toml`, because cargo would read it, or if there is an `aegis/android/local.properties`, which can name another Android SDK. The Android SDK and NDK are the ones in `ANDROID_HOME`; the script checks only their versions.
* **Nothing extra in the APK.** No git revision, and no dependency list encrypted to Google.

The [release workflow](../../.github/workflows/aegis-android-release.yml) builds the APK twice, on two OS images with different paths, home directories, time zones, locales and umasks, and fails if one byte differs.

### Check a published APK

1. Check that the commit the release names is on `main`: `git fetch origin && git merge-base --is-ancestor COMMIT origin/main && echo yes`. GitHub also serves commits that exist only in a pull request. Then check it out and run `aegis/android/build.sh release`.
2. Stay on that commit, so that a later change to the script on `main` cannot affect the answer, and compare the published APK with your build:

   ```bash
   python3 scripts/verify_aegis_apk.py published.apk aegis/android/app/build/outputs/apk/release/app-release-unsigned.apk
   ```

   `SAME` means that the published APK is your build plus a signature. [verify_aegis_apk.py](../../scripts/verify_aegis_apk.py) allows only the signing block, the zero padding before it and the one offset that they move. `DIFFERENT` lists the files that differ.
3. Check who signed it: `apksigner verify --print-certs published.apk` must print exactly one certificate, and its SHA-256 fingerprint must be the one that the project publishes.

A match shows that the APK comes from this source. It does not show that the source is right, or that the pinned compilers and build tools are honest: both builds use the same ones.

### Signing a release (maintainer)

No release has been signed yet, and no key exists. The key never goes on a build machine or into this repository. The maintainer:

1. Decides on the application id, `org.continuon.aegis`, before the first release. It cannot change afterwards without a new app.
2. Creates the key on a computer they control, and keeps an offline backup. An update must be signed with the same key. If the key is lost, owners must uninstall the app, which deletes the payee book and the ledger.

   ```bash
   keytool -genkeypair -alias aegis -keystore aegis-release.p12 -storetype PKCS12 -keyalg RSA -keysize 4096 -validity 10000
   ```
3. Publishes the certificate's SHA-256 fingerprint in this file and in a second place.
4. For each release: raises `versionCode` and `versionName` in a pull request and builds it on their own computer. Every change of version changes the unsigned SHA-256, so the same pull request must also record the new one in [security-review.json](security-review.json), after a review of what changed. Merges it to `main`, runs the release gate by hand on `main` while it is still at that commit, builds that commit on their own computer, and checks that both give the same SHA-256. Then tags the commit. (Only a run on `main` can say "Ready" and record the unsigned APK on GitHub. A pull request's run builds the merge with `main`, not the commit itself.)
5. Signs it with exactly these options. Without `--alignment-preserved`, apksigner may move the files inside the APK. Without `--v1-signing-enabled false`, it adds three files of the old signature scheme, which Android 11 and later (our minimum) do not need. Either way the check above fails.

   ```bash
   apksigner sign --alignment-preserved --v1-signing-enabled false --v4-signing-enabled false --ks aegis-release.p12 --out aegis.apk app-release-unsigned.apk
   ```
6. Runs `verify_aegis_apk.py` on the result, then publishes the APK, the commit and both SHA-256 values.

[check-release-signing.sh](check-release-signing.sh) runs steps 5 and 6 in the workflow with a key it makes and throws away.

**Where it is published matters.** Google Play takes an app bundle for a new app, then builds and signs the APKs itself, so an APK from Play will not pass this check. A signed APK published directly, for example on the GitHub release, will. The store choice, the developer account and Android's developer verification are open in the [roadmap](../roadmap.md#2-from-debug-app-to-v1-release).

### Safety gate

The [release gate](../../.github/workflows/aegis-release-gate.yml) answers one question about one file: is this APK fit to install? It runs on every pull request that can change the app, every Monday, and by hand. It builds the APK twice, signs one copy with a key it throws away, and checks that copy:

| Check | Fails if |
| --- | --- |
| Build | the two builds differ, or the signed copy is anything but that build plus a signature ([make-candidate.sh](make-candidate.sh)) |
| Reach | permissions, entry points, Android classes or native functions differ in any line from the reviewed [apk-surface.txt](apk-surface.txt) ([aegis_apk_surface.py](../../scripts/aegis_apk_surface.py)). Contacts, SMS, microphone, location, accessibility, web views and code loading are refused even if someone adds them to the list. The list also says what each package uses by itself, so the app cannot use the web or reflection classes that the Kotlin library names |
| Network | the app sends one packet before the owner sets a server, or one packet anywhere else afterwards, or looks up any name ([network-test](network-test/drive.py), on an emulator). It also fails if the app's window does not hide what other apps draw over it. The run ends by pointing the app at another address, another port and another name, to show that each would have been noticed |
| Known flaws | OSV-Scanner knows a flaw in a library inside the app, or malware in a build tool. Flaws in build tools are listed, not failed |
| MobSF, CodeQL | either has a finding that is not in the table below. MobSF runs in a container without a network |

[accepted-findings.json](accepted-findings.json) names each finding that was looked at and accepted in review, with the reason. A known flaw is accepted only until a date. For CodeQL the entry holds the line of code, and which one it is if the file has that line more than once, so it covers no other place in that file. A scanner that stopped half-way fails: each must show that it read the app and had its data. For MobSF that includes one decompiled file for each of the app's own top-level classes (a nested class is in its outer class's file).

The run's `aegis-test-build` artifact holds `aegis-test.apk`, the unsigned build it was made from (which Android will not install), `report.md` and `report.json`, which name the test APK's SHA-256. The report says "Ready to install for testing" only if every check passed on that file and [security-review.json](security-review.json) records a finished security review of that same build, with no serious finding open, and the run was on `main`. After an app change the unsigned SHA-256 differs, so the report says "Do not install yet" until someone reviews the change and updates that file.

A run on `main` whose checks all pass also records on GitHub which commit made both APKs and the report. That shows where a file comes from, not that it is ready to install: read the report too. To check a download: `sha256sum aegis-test.apk`, and that `main` made it:

```bash
gh attestation verify aegis-test.apk --repo continuon-org/core \
  --signer-workflow continuon-org/core/.github/workflows/aegis-release-gate.yml --source-ref refs/heads/main
```

The command refuses an APK built before 26 December 2026, because GitHub recorded it under the old name, `post-quantum-reserve/core`. Use a newer build.

If the reach check fails, read each line it prints. If the change is wanted, take the lines over (`python3 scripts/aegis_apk_surface.py APK --bless` with your own release build) and say why in the pull request.

**Limits.** No scanner can certify an app. The network test covers the screens it opens and about ten minutes; it sends no payment and uses no Trezor. It runs the x86_64 library; the arm64 one, which phones use, is never run. A pull request runs its own copy of the checks, so its report never says "Ready", and a change to the checks or the lists needs a maintainer's review pass (AGENTS.md §1.7). The native library imports `syscall`, so what it could do is limited by its source, not by the reach check. The throwaway key means that a newer test build installs only after an uninstall, which deletes the app's data.

### Gradle supply chain (issue #270)

`cargo deny` sees only the Rust graph, so the Gradle side has its own gate. Both builds go through [gradle.sh](gradle.sh), which:

* downloads Gradle 8.14.3 once and checks it against the SHA-256 pinned in the script (the one Gradle publishes);
* runs [scripts/check_gradle_licences.py](../../scripts/check_gradle_licences.py) first: each project's `gradle/verification-metadata.xml` must exist with a SHA-256 for every artifact, and every component in it must have an entry in [gradle-licences.json](gradle-licences.json) that the [deny.toml](../../deny.toml) allowlist satisfies, or a named build-tool exception with a reason;
* runs Gradle with strict dependency verification, so an artifact that is not listed, or whose hash differs, fails the build.

After assembling the APK, `build.sh` writes every component on the app's compile and runtime classpaths (`:app:shippedComponents`) and checks them with `--shipped`: those must be allowlisted outright, with no exception. `jni-smoke/run.sh` does the same for the smoke test's classpaths. Today they are ZXing core, the Kotlin standard library and JetBrains annotations (app), and the Kotlin standard library, annotations and Robolectric's `android-all` (smoke test), all Apache-2.0. The check refuses an empty list, metadata with `trusted-artifacts`, `trusted-keys` or `ignored-keys`, and any artifact without its own SHA-256.

The build tools themselves are not all permissive. The Android Gradle plugin and the Kotlin compiler pull in about 20 components under other licences (the Android SDK licence, LGPL-2.1, MPL-1.1, CDDL, EPL-2.0 BOMs, JDOM, and parent POMs with none). Each one is listed in `build_tool_exceptions` with its reason, and none of them can ship. The maintainer accepted this policy on 2026-12-21 ([decision record](https://github.com/post-quantum-reserve/core/pull/263#issuecomment-7907738186)): the shipped APK stays strict (`--shipped` allows no exception), and the build tools are allowed only by name. A new build-only component outside the allowlist needs its own named entry, and so its own review.

To change a Gradle dependency: regenerate the metadata where Google's Maven repository is reachable with an empty Gradle home, so every POM and BOM is fetched and recorded (`GRADLE_USER_HOME=$(mktemp -d) gradle -Dorg.gradle.dependency.verification=lenient --write-verification-metadata sha256 assembleDebug assembleRelease :app:shippedComponents` in `aegis/android`, `… run` in `jni-smoke`), draft licences with `check_gradle_licences.py --from-cache ~/.gradle/caches/modules-2/files-2.1`, review every new entry by hand, and commit all three files. [test_check_gradle_licences.py](../../scripts/test_check_gradle_licences.py) fails if the scripts stop running the gate.

## Tests

| Test | What it checks |
| --- | --- |
| `cargo test -p aegis-jni` ([app_flow.rs](../../crates/aegis-jni/tests/app_flow.rs)) | The bridge's Rust layer with an in-memory store on a BIP 84 "abandon … about" wallet: enrollment and payee writes refused without authentication; a MATCH confirmed without authentication shows the rebuilt PSBT and is read back from the written file; a failed write shows nothing and changes nothing; a new payee waits a day, can be cancelled without unlock, and is released only once the phone clock and the chain's median time past both pass; a cap WAIT likewise; a loosening waits a day and settling it is not an owner write; removing a payee cancels its holds; a due hold whose signing QR cannot be built is not released; a MATCH whose signing PSBT is over the 4 MiB QR transport limit is not confirmed; a payment replaced on chain cannot be shown again, also after a restart; a nonce repeated from an earlier payment is withheld, also when only the phone's own record holds that payment, and a missing history is stated; unknown outputs, stale chain data and malformed bytes; strict document decoding; descriptors; addresses (BIP 173 and Bitcoin wiki examples). |
| `cargo test -p aegis-jni` ([backup_check.rs](../../crates/aegis-jni/tests/backup_check.rs)) | The backup check by spare signer (§4.5): the BCR-2020-015 account QR, or an account descriptor as text, in BBQr, or split into receive and change lines, passes against its own account and fails against another, naming the differences; an unfinished scan records nothing; words, a SeedQR, seed URs and a private key are refused and not repeated; the last result is stored without an unlock and cleared when another account is enrolled; the recovery card's text. |
| [jni-smoke/run.sh](jni-smoke/run.sh) | The app's own `Native.kt` against the host build of `libaegis_jni.so` on a desktop JVM: every export's name and signature (run.sh fails if the smoke test leaves one uncalled), an animated UR and a BBQr round trip through the Rust encoder and scanner, the store callback refusing, throwing and succeeding, receive addresses with and without a sync, a backup check, and reopening from the written bytes. [SyncSmoke.kt](jni-smoke/src/SyncSmoke.kt) runs the app's own `ElectrumLink.kt` and the Rust sync over real sockets against `aegis-chain`'s regtest chain: TLS with an accepted certificate, an unknown one, another one and one for the wrong host, and servers that speak only one TLS version from 1.0 to 1.3; plain TCP; silent, dripping and closing servers; cancel, also while connecting; and a store that cannot be saved. It also runs the app's own `CoverGuard.kt`, where a gesture that is covered from the start or halfway is dropped whole, and `SealedFile.kt`: altered, cut, swapped and mislabelled files do not open. [StartOverSmoke.kt](jni-smoke/src/StartOverSmoke.kt) runs the app's own `Aegis.kt` and `ChainSync.kt`, with plain files and a software key in place of `Vault.kt`: starting over drops the snapshot at once, also when stopped, and replaces the stored blocks only when it succeeds. It also stops the phone clock while the time since boot runs on, as when the clock is set back: a payee or a loosening dated on the old snapshot is refused, and a tightening still applies. So are an older sealed snapshot put back after a sync, and a sync that was paused for over an hour. |
| [Promise machine](jni-smoke/promises/README.md), in `run.sh` | Promises 1 to 10 of [promises.md](../promises.md) over long random histories, through the app's own Kotlin with the real `Vault.kt`, the bridge and the sync: failed saves at every step, killed processes, power cuts, restarts, moved clocks, older files, a dishonest computer and signer, and a lying server. The known breaks are expected failures. The screens, the Trezor path and a real phone are not covered. |
| `cargo test -p aegis-jni` ([electrum_sync.rs](../../crates/aegis-jni/tests/electrum_sync.rs)) | The sync itself against that chain's independent Python model: used indices, funding, confirmations and times; reuse of the kept store; a false Merkle proof and a silent server give no chain data; made-up unconfirmed transactions stay out of the snapshot; the exact limits on downloaded and kept transactions and on the snapshot; the backfill to a first-use height; binding to account, network and window; checkpoint and settings checks. |
| [test_verify_aegis_apk.py](../../scripts/test_verify_aegis_apk.py) | The published-APK check accepts a signature and refuses a change to any byte outside the signing block, an added v3.1 signer, a second signer in a v2 or v3 block, unknown blocks, non-zero padding and malformed blocks. It does not look inside the one signer, so extra data there goes unnoticed. The app never reads it. |
| `cargo test -p aegis-jni` ([trezor.rs](../../crates/aegis-jni/tests/trezor.rs)) | Enrollment through the bridge with a software Trezor: the account is stored only after both answers and the unlock, and only the account the owner confirmed; a wrong address, a No, a refusal on the device, another model and a lost connection store nothing. Signing, for P2WPKH and P2TR: a software Trezor that learns the payment only from the phone signs it; another wallet hears nothing of it; a held, spent or outdated payment starts no session; a broken signature is not handed over. It also writes [trezor_payment.json](../../crates/aegis-jni/tests/data/trezor_payment.json), which the next test replays. |
| [TrezorSmoke.kt](jni-smoke/src/TrezorSmoke.kt), in `run.sh` | The app's own `TrezorRun.kt` and the bridge with a software Trezor written from the brief: a whole enrollment, second taps, a Yes that comes too soon, unplugging, silence, cancel with a late answer or none, and closing the screen. It also signs a payment, and is unplugged, declined and cancelled part-way. `TrezorUsb.kt` and the screens are not covered: they need Android. |
| [test_aegis_release_gate.py](../../scripts/test_aegis_release_gate.py) | The safety gate refuses each kind of difference, finding, missing result and result about another APK. |
| [Android process restart test](restart-test/README.md) | A separate test APK uses the production Kotlin, Keystore and JNI code. Eight processes exercise persisted intent, Cancel, release, signed return, rollback and recovery with a synthetic fixture. |

This test drives the storage and payment APIs directly. Phase 2 still needs the full UI, Sparrow, two physical QR signers, P01 cases, device reboot and clock-change tests.

## Open points

1. **Rollback boundary.** The generation marker detects file-only rollback while the app’s Keystore survives. It is not a hardware monotonic counter. It cannot protect a whole-device rollback, a compromised process or erasure of both stores.
2. **Debug signing key.** Each CI run signs with a fresh debug key, so installing a newer build over an older one needs an uninstall, which deletes the state.
3. **Chain trust.** One server can leave transactions out (above). The regtest import is trusted as it is, so only the debug build offers it. The network code has not yet run on a device.
4. **Gradle build-tool exceptions.** The Gradle gate (above) records 23 build-only components outside the allowlist. They never ship. The maintainer accepted them by name on 2026-12-21 (strict APK, named build-tool exceptions); replacing any of them with a permissive alternative is still welcome.
5. **Spends are seen only at a sync.** With no background sync, the app learns that an approved payment was replaced or mined the next time it syncs. Caps stay reserved until then.
6. **Main-thread work.** Syncs run in the background, but checks, Keystore signing and the sealed write run on the main thread. So does the first read of the chain snapshot after a start or a sync; its age and tip are then kept in memory. They are fast on the fixtures; a large PSBT or a long history may stutter the UI. So may the check of a signed return, which verifies every earlier signature in the history.
7. **No report for a Trezor's result.** For a refused result from a Trezor over USB, the app does not build the report (§7.1) yet. The reasons are there, and `build_signed_report` needs no more than them, the approval and the chain data. The local record holds the reasons but not the returned bytes, which `aegis-trezor` does not hand out.
8. **No real Trezor yet.** The Trezor code has run only against software devices on a desktop. The USB code has never moved a packet on a phone. A payment too large for a signing QR cannot be confirmed, so a Trezor cannot sign it either.

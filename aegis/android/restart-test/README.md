# Android process restart test

Use a clean disposable x86_64 emulator (API 30 or later) with a device credential, JDK 17, Linux x86_64, the Android SDK platform 35 and build tools 35.0.0, NDK r27c, and Rust target `x86_64-linux-android`. Set `ANDROID_HOME`, `ANDROID_NDK_HOME` and `ANDROID_SERIAL` for that emulator. The separate test-only package is `org.continuon.aegis.restart`. Its activity and synthetic data stay outside the debug app. Never use real wallet data.

From the repository root, build and install once. The build uses the Kotlin compiler bundled with the project's pinned Gradle distribution, checks both runtime jars against the app's verification metadata and runs the licence check. For an offline build, cache Gradle and Cargo dependencies first and set `ZXING_JAR` to a local copy of ZXing core 3.5.3.

```sh
aegis/android/restart-test/build.sh
adb install -t aegis/android/restart-test/build/probe.apk
adb logcat -s AegisRestart:I AndroidRuntime:E
```

In a second terminal, run the following steps. Wait for the matching `PASS <step> token=- pid=…` before continuing (or run `run.sh`, which does all of this unattended). Enter the emulator credential when prompted at init, release and recover. Each force-stop must yield a new process. A failed assertion, a missing PASS or an authentication error fails the test. If a configuration change relaunches the probe within a step, the new instance logs `RELAUNCH ignored` and leaves the step to the first one, so the step never runs twice in a process. A different step started in the same process fails at once (`FAIL stale process`). `run.sh` prints the system's relaunch events after a step that saw a relaunch, and also prints the biometric service lines when a step fails.

```sh
package=org.continuon.aegis.restart
for step in init missing cancel release again rollback recover final; do
    adb shell am force-stop "$package"
    adb shell am start --activity-clear-task -n "$package/org.continuon.aegis.RestartProbe" --es step "$step"
    printf 'After PASS %s, press Enter\n' "$step"
    read -r answer
done
```

| Step | Required result |
| --- | --- |
| init | Authenticate the config and hold a 50,000 sat payment with exact script and 52,081 sat debit. No Relay or Approved bytes exist. |
| missing | Reopen the sealed hold and simulate an authenticated writer omitting the instruction. |
| cancel | Refuse that release, allow Cancel without unlock, hold the same txid again and reject the old unlock generation. |
| release | Recover the full instruction. Lagging MTP prevents release. After unlock and fresh import, exactly one generation adds both Relay and Approved. |
| again | Compare the rebuilt PSBT, verify the signed return, refuse changed and unsigned returns, stale redisplay and late Cancel. Restore the earlier file and require HOLD. |
| rollback | Refuse to open the replayed file. Restore the exact latest sealed file. |
| recover | Require HOLD even after restoration, then accept fresh chain import and authenticated recovery. |
| final | Reopen and redisplay the same approval without a second charge. |

The Rust fixture exporter in [app_flow.rs](../../../crates/aegis-jni/tests/app_flow.rs) builds the BIP 84 example wallet and PSBT. The probe backdates enrollment and Confirm by 91,000 seconds and supplies synthetic chain snapshots. The wait uses both clocks without changing device time. It also runs on the phone's running time, so the probe adds the same 91,000 seconds to the saved count. [signed.hex](signed.hex) is the finalized transaction from embit 0.8.0 signing the exported Relay PSBT with the public BIP 39 example mnemonic, as in [the independent Relay test](../../../crates/aegis-check/tests/cross/embit_relay.py). No signer, node or network is needed at runtime.

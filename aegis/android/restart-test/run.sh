#!/usr/bin/env bash
# Runs every restart-probe step on the one attached, disposable device or
# emulator (ANDROID_SERIAL if several), without a person at the keyboard:
# sets a test PIN as the device credential, installs the probe, starts each
# step in a fresh process and types the PIN whenever a step waits for it.
# Never point this at a phone with real data: it sets the lock-screen PIN.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
apk="${1:-$here/build/probe.apk}"
pin="${AEGIS_TEST_PIN:-1234}"
package=org.continuon.aegis.restart
step_timeout="${AEGIS_STEP_TIMEOUT:-300}"

adb wait-for-device
# Keep the screen on and unlocked, then set the credential the probe's
# auth-per-use keys need. A device that already has this PIN keeps it.
adb shell svc power stayon true
adb shell settings put system screen_off_timeout 2147483647
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard >/dev/null 2>&1 || true
# Outputs are captured, not piped into grep -q: under pipefail a closed pipe
# (SIGPIPE) would turn a match into a failure.
set_out=$(adb shell locksettings set-pin "$pin" 2>&1 || true)
if ! grep -qi "set to" <<<"$set_out"; then
    verify_out=$(adb shell locksettings verify --old "$pin" 2>&1 || true)
    grep -qi "verified" <<<"$verify_out" || {
        echo "Cannot set the test PIN: the device already has another credential." >&2
        echo "$set_out" >&2
        exit 1
    }
fi
adb install -r -t "$apk" >/dev/null

enter_pin() {
    adb shell input text "$pin"
    adb shell input keyevent KEYCODE_ENTER
}

# The probe's own log lines, Java crashes (AndroidRuntime) and native ones
# (libc "Fatal signal", the DEBUG tombstone), captured once per poll.
probe_log() { adb logcat -d -v brief AegisRestart:I AndroidRuntime:E libc:F DEBUG:I '*:S'; }
# A crash of the probe's process only. Reads the captured log; the final grep
# has no -q, so it reads all its input and no stage dies of SIGPIPE.
crashed() {
    { grep -A3 "FATAL EXCEPTION" <<<"$1" | grep -F "Process: $package" ||
        grep "Fatal signal" <<<"$1" | grep -F "aegis.restart"; } >/dev/null
}

last_pid=""
for step in init missing cancel release again rollback recover final; do
    adb shell am force-stop "$package"
    adb logcat -c
    adb shell am start -n "$package/org.continuon.aegis.RestartProbe" --es step "$step" >/dev/null
    start=$SECONDS
    next_pin=$((SECONDS + 5))
    while :; do
        log=$(probe_log)
        line=$(grep -m1 "PASS $step pid=" <<<"$log" || true)
        if [[ -n "$line" ]]; then
            pid=${line##*pid=}
            pid=${pid//[^0-9]/}
            if [[ -z "$pid" || "$pid" == "$last_pid" ]]; then
                echo "FAIL $step: no new process (pid ${pid:-none})" >&2
                exit 1
            fi
            last_pid=$pid
            echo "PASS $step pid=$pid ($((SECONDS - start)) s)"
            break
        fi
        if grep -q "AegisRestart.*FAIL" <<<"$log" || crashed "$log"; then
            echo "FAIL $step" >&2
            echo "$log" >&2
            exit 1
        fi
        if (( SECONDS - start > step_timeout )); then
            echo "FAIL $step: no PASS within ${step_timeout}s" >&2
            echo "$log" >&2
            adb shell dumpsys window | grep -E "mCurrentFocus|mFocusedApp" >&2 || true
            exit 1
        fi
        # Steps that unlock wait at the system credential screen; typing the
        # PIN anywhere else is harmless. Retry, since the screen can be slow.
        if (( SECONDS >= next_pin )); then
            enter_pin
            next_pin=$((SECONDS + 10))
        fi
        sleep 2
    done
done
echo "Restart probe: all steps passed."

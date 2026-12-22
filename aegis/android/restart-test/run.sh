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
# A fresh start: init requires no sealed file from an earlier run.
adb shell pm clear "$package" >/dev/null

log_file="$here/build/logcat.log"
mkdir -p "$here/build"
: >"$log_file"

# Every adb call in the loop is bounded, so a wedged transport cannot outlive
# the step timeout.
a() { timeout 30 adb "$@"; }

enter_pin() {
    # Clear anything a raced earlier attempt typed, then type the PIN.
    for _ in 1 2 3 4 5 6 7 8; do a shell input keyevent KEYCODE_DEL || true; done
    a shell input text "$pin" || true
    a shell input keyevent KEYCODE_ENTER || true
}

# The probe's own lines, Java crashes (AndroidRuntime) and native ones (libc
# "Fatal signal", the DEBUG tombstone, ART's JNI checks), captured once per poll.
probe_log() { a logcat -d -v brief AegisRestart:I AndroidRuntime:E libc:F DEBUG:I art:F '*:S' || true; }
# A crash of the probe's process only. Reads the captured log; the final grep
# has no -q, so it reads all its input and no stage dies of SIGPIPE.
crashed() {
    { grep -A3 "FATAL EXCEPTION" <<<"$1" | grep -F "Process: $package" ||
        grep -E "Fatal signal|JNI DETECTED ERROR" <<<"$1" | grep -F "aegis.restart"; } >/dev/null
}
fail() {
    echo "FAIL $step: $1" >&2
    echo "$log" >&2
    a logcat -d -v threadtime >>"$log_file" || true
    exit 1
}

declare -A seen_pid=()
for step in init missing cancel release again rollback recover final; do
  attempt=1
  while :; do
    token="$step-$RANDOM$RANDOM-$(date +%s%N)"
    a shell am force-stop "$package"
    # A system dialog (such as "System UI isn't responding" on a fresh
    # emulator) takes focus, and the system then cancels the credential prompt.
    a shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null || true
    a logcat -c
    a shell am start -n "$package/org.continuon.aegis.RestartProbe" --es step "$step" --es token "$token" >/dev/null
    start=$SECONDS
    next_pin=$((SECONDS + 5))
    retry=
    while :; do
        log=$(probe_log)
        # Code 5 (ERROR_CANCELED) comes from the system, not from the person or
        # the probe, and is raised before the step changes anything, so the
        # step starts again in a new process. A cause in the app itself would
        # recur on every attempt and still fail.
        # Only a bare system cancel: a crash or any other FAIL in the same poll
        # still fails at once (Codex on #369).
        # No -q after a pipe: under pipefail an early exit would SIGPIPE the
        # first grep and invert the test (DeepSeek on #369).
        other_fail=$(grep "AegisRestart.*FAIL" <<<"$log" | grep -v "FAIL 5 " || true)
        if grep -q "AegisRestart.*FAIL 5 " <<<"$log" && (( attempt < 3 )) &&
            ! crashed "$log" && [[ -z "$other_fail" ]]; then
            echo "RETRY $step: the system canceled the credential prompt (attempt $attempt)" >&2
            a shell dumpsys window | grep -E "mCurrentFocus|mFocusedApp" >&2 || true
            a logcat -d -v threadtime >>"$log_file" || true
            retry=1
            break
        fi
        # A FAIL or crash wins over a PASS logged in the same poll.
        if grep -q "AegisRestart.*FAIL" <<<"$log"; then fail "the probe reported a failure"; fi
        if crashed "$log"; then fail "the probe crashed"; fi
        line=$(grep -m1 -F "PASS $step token=$token pid=" <<<"$log" || true)
        if [[ -n "$line" ]]; then
            pid=${line##*pid=}
            pid=${pid//[^0-9]/}
            [[ -n "$pid" ]] || fail "no pid in the PASS line"
            [[ -z "${seen_pid[$pid]:-}" ]] || fail "pid $pid already ran step ${seen_pid[$pid]}: no new process"
            seen_pid[$pid]=$step
            # Give a late FAIL or crash from this process a moment to show.
            sleep 2
            log=$(probe_log)
            if grep -q "AegisRestart.*FAIL" <<<"$log"; then fail "the probe reported a failure"; fi
            if crashed "$log"; then fail "the probe crashed"; fi
            echo "PASS $step pid=$pid ($((SECONDS - start)) s)"
            a logcat -d -v threadtime >>"$log_file" || true
            break
        fi
        if (( SECONDS - start > step_timeout )); then
            a shell dumpsys window | grep -E "mCurrentFocus|mFocusedApp" >&2 || true
            fail "no PASS within ${step_timeout}s"
        fi
        # Only these steps unlock: they wait at the system credential screen.
        # Retry, since the screen can be slow to take input.
        case "$step" in
            init | release | recover)
                if (( SECONDS >= next_pin )); then
                    enter_pin
                    next_pin=$((SECONDS + 10))
                fi
                ;;
        esac
        sleep 2
    done
    [[ -n "$retry" ]] || break
    attempt=$((attempt + 1))
  done
done
echo "Restart probe: all steps passed."

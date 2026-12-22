#!/usr/bin/env bash
# CI entry point: boot a disposable x86_64 emulator, build the restart probe
# and run every step unattended (run.sh). Needs JDK 17, Rust with
# x86_64-linux-android, ANDROID_HOME with cmdline-tools, ANDROID_NDK_HOME and
# hardware acceleration (/dev/kvm). Kept outside the workflow file so the
# steps can change without a G1 workflow change.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
api="${AEGIS_EMULATOR_API:-34}"
image="system-images;android-$api;google_apis;x86_64"
sdk="${ANDROID_HOME:?}"
bin="$sdk/cmdline-tools/latest/bin"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"

mkdir -p "$here/build"
# Accept the SDK licences non-interactively (build-only tools; the shipped APK
# carries none of them). `yes` dies of SIGPIPE when sdkmanager stops reading.
{ yes || true; } | "$bin/sdkmanager" --licenses >"$here/build/sdk.log" 2>&1
if ! "$bin/sdkmanager" --install platform-tools emulator "platforms;android-35" \
    "build-tools;35.0.0" "$image" >>"$here/build/sdk.log" 2>&1; then
    echo "Android SDK install failed:" >&2
    tail -50 "$here/build/sdk.log" >&2
    exit 1
fi
# One AVD directory for avdmanager and the emulator: left to defaults, the
# two can look in different places (seen on ubuntu-24.04 runners).
export ANDROID_AVD_HOME="$here/build/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$bin/avdmanager" create avd -n aegis-restart -k "$image" --force >"$here/build/avd.log" 2>&1
if [[ ! -f "$ANDROID_AVD_HOME/aegis-restart.ini" ]]; then
    echo "AVD creation failed:" >&2
    cat "$here/build/avd.log" >&2
    exit 1
fi
emulator -avd aegis-restart -no-window -no-audio -no-boot-anim -no-snapshot \
    -gpu swiftshader_indirect -camera-back none -camera-front none >"$here/build/emulator.log" 2>&1 &
emu=$!
trap 'adb emu kill >/dev/null 2>&1 || kill "$emu" 2>/dev/null || true' EXIT
export ANDROID_SERIAL=emulator-5554

# Build while the emulator boots.
"$here/build.sh"

# One loop for the device to appear and boot, so an emulator that dies early
# fails at once with its log.
deadline=$((SECONDS + 900))
until [[ "$(adb get-state 2>/dev/null)" == device &&
         "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; do
    if (( SECONDS > deadline )) || ! kill -0 "$emu" 2>/dev/null; then
        echo "The emulator did not boot." >&2
        tail -50 "$here/build/emulator.log" >&2
        exit 1
    fi
    sleep 5
done
"$here/run.sh" "$here/build/probe.apk"

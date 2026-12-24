#!/usr/bin/env bash
# Boot Android 14, install the APK and print Android's own flags for it.
set -euo pipefail
sudo chmod 666 /dev/kvm
bin="$ANDROID_HOME/cmdline-tools/latest/bin"; export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
image="system-images;android-34;google_apis;x86_64"
{ yes || true; } | "$bin/sdkmanager" --licenses >/dev/null 2>&1
"$bin/sdkmanager" --install platform-tools emulator "$image" >sdk.log 2>&1 || { tail sdk.log; exit 1; }
export ANDROID_AVD_HOME="$RUNNER_TEMP/avd"; mkdir -p "$ANDROID_AVD_HOME"
echo no | "$bin/avdmanager" create avd -n t -k "$image" --force >/dev/null
emulator -avd t -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect >emu.log 2>&1 &
export ANDROID_SERIAL=emulator-5554
for i in $(seq 180); do [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 4; done
for i in $(seq 30); do adb shell pm path android >/dev/null 2>&1 && break; sleep 2; done
echo "Z install $(adb install "$1" 2>&1 | tail -1)"
adb shell dumpsys package org.continuon.aegis | grep -E '^\s*(flags|pkgFlags)=' | sed 's/^/Z /'
adb emu kill || true

#!/usr/bin/env bash
# Boot a disposable x86_64 emulator and run drive.py on a signed release APK.
#
#   ANDROID_HOME=/path/to/sdk aegis/android/network-test/ci.sh SIGNED.apk OUT.json
#
# Needs cmdline-tools and hardware acceleration (/dev/kvm). Logs and a capture
# of the emulator's whole traffic go to build/.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
apk=$(realpath "${1:?usage: ci.sh SIGNED.apk OUT.json}")
out=$(realpath -m "${2:?usage: ci.sh SIGNED.apk OUT.json}")
# google_apis images give root to adb; google_apis_playstore ones do not.
image="system-images;android-34;google_apis;x86_64"
sdk="${ANDROID_HOME:?}"
bin="$sdk/cmdline-tools/latest/bin"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
logs="$here/build"
mkdir -p "$logs/avd"
export ANDROID_AVD_HOME="$logs/avd"

{ yes || true; } | "$bin/sdkmanager" --licenses >"$logs/sdk.log" 2>&1
if ! "$bin/sdkmanager" --install platform-tools emulator "$image" >>"$logs/sdk.log" 2>&1; then
  tail -50 "$logs/sdk.log" >&2
  exit 1
fi
"$bin/avdmanager" create avd -n aegis-network -k "$image" -d pixel_5 --force </dev/null >"$logs/avd.log" 2>&1 ||
  { cat "$logs/avd.log" >&2; exit 1; }
echo "hw.keyboard=yes" >>"$ANDROID_AVD_HOME/aegis-network.avd/config.ini"

emulator -avd aegis-network -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect \
  -camera-back emulated -camera-front none -tcpdump "$logs/traffic.pcap" >"$logs/emulator.log" 2>&1 &
emu=$!
trap 'adb logcat -d -v threadtime >"$logs/logcat.log" 2>/dev/null || true; adb emu kill >/dev/null 2>&1 || kill "$emu" 2>/dev/null || true' EXIT
export ANDROID_SERIAL=emulator-5554
deadline=$((SECONDS + 600))
until [[ "$(adb get-state 2>/dev/null)" == device &&
  "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; do
  if ((SECONDS > deadline)) || ! kill -0 "$emu" 2>/dev/null; then
    echo "The emulator did not boot." >&2
    tail -50 "$logs/emulator.log" >&2
    exit 1
  fi
  sleep 3
done
python3 "$here/drive.py" "$apk" "$out"

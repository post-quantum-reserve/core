#!/usr/bin/env bash
# Build the Aegis debug APK: libaegis_jni.so for each ABI with cargo and the
# NDK's clang as linker, then the app with Gradle (Android Gradle Plugin).
#
#   ANDROID_NDK_HOME=/path/to/ndk ANDROID_HOME=/path/to/sdk aegis/android/build.sh
#
# Needs: Rust with the aarch64-linux-android and x86_64-linux-android
# targets, an Android NDK (r26 or later), the Android SDK with platform 35,
# JDK 17+ and curl (gradle.sh fetches the pinned Gradle). Output: app/build/outputs/apk/debug/app-debug.apk.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-}}"
if [ -z "$ndk" ] || [ ! -d "$ndk" ]; then
  echo "Set ANDROID_NDK_HOME to an Android NDK." >&2
  exit 1
fi
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
api=30 # minSdk

for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  target=${pair%%:*}
  abi=${pair##*:}
  var=$(echo "$target" | tr 'a-z-' 'A-Z_')
  export "CARGO_TARGET_${var}_LINKER=$bin/${target}${api}-clang"
  # 16 KB page alignment, required for apps on Android 15+ devices with 16 KB pages.
  export "CARGO_TARGET_${var}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384"
  cargo build --manifest-path "$root/Cargo.toml" --locked --release -p aegis-jni --target "$target"
  mkdir -p "$here/app/src/main/jniLibs/$abi"
  cp "$root/target/$target/release/libaegis_jni.so" "$here/app/src/main/jniLibs/$abi/"
done

cd "$here"
"$here/gradle.sh" --no-daemon assembleDebug :app:shippedComponents
python3 "$root/scripts/check_gradle_licences.py" --shipped app/build/shipped-components.txt
ls -l app/build/outputs/apk/debug/

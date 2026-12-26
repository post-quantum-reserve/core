#!/usr/bin/env bash
# Build the Aegis APK: libaegis_jni.so for each ABI with cargo and the NDK's
# clang as linker, then the app with Gradle (Android Gradle Plugin).
#
#   ANDROID_NDK_HOME=/path/to/ndk ANDROID_HOME=/path/to/sdk aegis/android/build.sh
#   ANDROID_HOME=/path/to/sdk aegis/android/build.sh release
#
# debug (the default) uses the Rust and NDK it finds: Rust with the
# aarch64-linux-android and x86_64-linux-android targets, NDK r26 or later.
# release builds an unsigned APK that anyone can rebuild byte for byte: it
# installs and uses the versions in release-toolchain.env and starts clean,
# with new homes for rustup, cargo and Gradle. So it downloads everything again.
# Both need the Android SDK with platform 35, JDK 17 and curl (gradle.sh
# fetches the pinned Gradle), on x86_64 Linux.
#
# Output: app/build/outputs/apk/debug/app-debug.apk or
# app/build/outputs/apk/release/app-release-unsigned.apk.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
mode="${1:-debug}"
target_dir="$root/target"
jni="$here/app/src/main/jniLibs"
case "$mode" in
debug)
  toolchain=()
  ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-}}"
  if [ -z "$ndk" ] || [ ! -d "$ndk" ]; then
    echo "Set ANDROID_NDK_HOME to an Android NDK." >&2
    exit 1
  fi
  tasks=(assembleDebug)
  apk=app/build/outputs/apk/debug/app-debug.apk
  ;;
release)
  . "$here/release-toolchain.env"
  RUST_VERSION="$RUST_VERSION-x86_64-unknown-linux-gnu"
  # cargo reads settings from the checkout and every folder above it. They can even replace a crate.
  dir="$root/."
  while [ "$dir" != / ]; do
    dir=$(dirname "$dir")
    for file in "${dir%/}"/.cargo/config{,.toml}; do
      if [ -e "$file" ]; then
        echo "cargo would read $file, which can change this APK. Remove the file, or build in a checkout that is not in or below its folder." >&2
        exit 1
      fi
    done
  done
  # Gradle prefers the SDK named there to ANDROID_HOME, whose NDK and platform are checked here. Git ignores the file.
  if [ -e "$here/local.properties" ]; then
    echo "$here/local.properties can point Gradle at another Android SDK. Remove it." >&2
    exit 1
  fi
  # Settings of the caller that would change the APK, or what the tools below say.
  for name in $(compgen -e); do
    case "$name" in
    CARGO_BUILD_* | CARGO_PROFILE_* | CARGO_TARGET_* | CARGO_ENCODED_RUSTFLAGS | CARGO_INCREMENTAL | RUSTFLAGS | RUSTC* | RUSTUP_* | CFLAGS* | LDFLAGS* | CC | CC_* | CXX | CXX_* | AR | AR_* | CCC_OVERRIDE_OPTIONS | \
      HOST_* | TARGET_* | SOURCE_DATE_EPOCH | CARGO_SOURCE_* | CARGO_REGISTR* | LD_PRELOAD | LD_AUDIT | LIBRARY_PATH | COMPILER_PATH | CPATH | C_INCLUDE_PATH | \
      ORG_GRADLE_PROJECT_* | GRADLE_OPTS | JAVA_OPTS | JAVA_TOOL_OPTIONS | _JAVA_OPTIONS | JDK_JAVA_OPTIONS | ANDROID_PREFS_ROOT)
      unset "$name"
      ;;
    esac
  done
  java="${JAVA_HOME:+$JAVA_HOME/bin/}java"
  if ! "$java" -version 2>&1 | grep -q "version \"$JDK_MAJOR\\."; then
    echo "The release build needs JDK $JDK_MAJOR." >&2
    exit 1
  fi
  # New homes, because these tools check a hash when they download a file, not
  # when they use the unpacked copy: a crate edited in the caller's cargo home
  # would go into the APK without a message (#651).
  homes="$root/target/aegis-release-homes"
  rm -rf "$homes"
  trap 'rm -rf "$homes" || true' EXIT
  export RUSTUP_HOME="$homes/rustup" CARGO_HOME="$homes/cargo" GRADLE_USER_HOME="$homes/gradle" \
    AEGIS_GRADLE_CACHE="$homes/gradle-zip" ANDROID_USER_HOME="$homes/android"
  mkdir -p "$RUSTUP_HOME" "$CARGO_HOME" "$GRADLE_USER_HOME" "$ANDROID_USER_HOME"
  rustup toolchain install "$RUST_VERSION" --profile minimal --no-self-update \
    --target aarch64-linux-android --target x86_64-linux-android
  toolchain=("+$RUST_VERSION")
  ndk="${ANDROID_HOME:?Set ANDROID_HOME to an Android SDK.}/ndk/$NDK_VERSION"
  if [ ! -d "$ndk" ]; then
    # Accepts no licence for you: sdkmanager stops if this SDK's are not accepted.
    "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "ndk;$NDK_VERSION" < /dev/null
  fi
  grep -qx "Pkg.Revision *= *$NDK_VERSION" "$ndk/source.properties"
  cd "$root" # so that cargo reads no settings from the caller's folder
  target_dir="$root/target/aegis-release"
  rm -rf "$target_dir" "$jni" "$here/.gradle"
  # The option, because a gradle.user.home set in any other way beats the variable.
  tasks=(--gradle-user-home "$GRADLE_USER_HOME" clean assembleRelease --no-build-cache)
  apk=app/build/outputs/apk/release/app-release-unsigned.apk
  if [ -n "$(git -C "$root" status --porcelain 2>/dev/null)" ]; then
    echo "Warning: uncommitted changes; this APK matches no commit." >&2
  fi
  ;;
*)
  echo "usage: build.sh [debug|release]" >&2
  exit 2
  ;;
esac
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
api=30 # minSdk

# Panic messages carry source paths. Map the three that depend on the machine
# (checkout, cargo's registry, an installed rust-src) to fixed names.
# cargo must see the same spelling of its home as the flag, so resolve links.
mkdir -p "${CARGO_HOME:-$HOME/.cargo}"
CARGO_HOME=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
export CARGO_HOME
sysroot=$(rustc "${toolchain[@]}" --print sysroot)
commit=$(rustc "${toolchain[@]}" -vV | sed -n 's/^commit-hash: //p')
flags=(
  "--remap-path-prefix=$root=/aegis"
  "--remap-path-prefix=$CARGO_HOME=/cargo"
  "--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
  # 16 KB page alignment, required for apps on Android 15+ devices with 16 KB pages.
  "-Clink-arg=-Wl,-z,max-page-size=16384"
  "-Cstrip=symbols"
)
# Separated by 0x1f, so a path may contain spaces.
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
export CARGO_ENCODED_RUSTFLAGS

for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  target=${pair%%:*}
  abi=${pair##*:}
  var=$(echo "$target" | tr 'a-z-' 'A-Z_')
  export "CARGO_TARGET_${var}_LINKER=$bin/${target}${api}-clang"
  cargo "${toolchain[@]}" build --manifest-path "$root/Cargo.toml" --target-dir "$target_dir" \
    --locked --release -p aegis-jni --target "$target"
  mkdir -p "$jni/$abi"
  cp "$target_dir/$target/release/libaegis_jni.so" "$jni/$abi/"
done

cd "$here"
"$here/gradle.sh" --no-daemon "${tasks[@]}" :app:shippedComponents
python3 "$root/scripts/check_gradle_licences.py" --shipped app/build/shipped-components.txt
if [ "$mode" = release ]; then
  echo "Built with: $(rustc "${toolchain[@]}" -V); NDK $NDK_VERSION; $("$java" -version 2>&1 | sed -n 2p);" \
    "Android platform 35 revision $(sed -n 's/^Pkg.Revision *= *//p' "$ANDROID_HOME/platforms/android-35/source.properties")"
fi
sha256sum "$apk"

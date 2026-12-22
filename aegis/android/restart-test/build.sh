#!/usr/bin/env bash
# Standalone x86_64 test package. No test component or fixture goes into app/src.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"
out="$here/build"
tools="${ANDROID_HOME:?}/build-tools/35.0.0"
platform="$ANDROID_HOME/platforms/android-35/android.jar"
ndk="${ANDROID_NDK_HOME:?}/toolchains/llvm/prebuilt/linux-x86_64/bin"
mkdir -p "$out/assets" "$out/lib/x86_64"
# The pinned, checksum-verified Gradle, extracted fresh for its Kotlin jars.
"$here/../gradle.sh" --extract-to "$out"
lib="$out/gradle-8.14.3/lib"
stdlib="$lib/kotlin-stdlib-2.0.21.jar"
zxing="$out/core-3.5.3.jar"
if [[ -n "${ZXING_JAR:-}" ]]; then
    cp "$ZXING_JAR" "$zxing"
elif [[ ! -f "$zxing" ]]; then
    curl -fsSL --retry 3 -o "$zxing" https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.jar
fi
# Use only the two runtime jars pinned and allowlisted by the app.
python3 - "$here/../gradle/verification-metadata.xml" "$stdlib" "$zxing" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
metadata = ET.parse(sys.argv[1])
for jar in map(Path, sys.argv[2:]):
    digest = sha256(jar.read_bytes()).hexdigest()
    if metadata.find(f".//{{*}}artifact[@name='{jar.name}']/{{*}}sha256[@value='{digest}']") is None:
        sys.exit(f"Unverified jar: {jar.name}")
PY
printf '%s\n' com.google.zxing:core:3.5.3 org.jetbrains.kotlin:kotlin-stdlib:2.0.21 > "$out/shipped.txt"
python3 scripts/check_gradle_licences.py --shipped "$out/shipped.txt"

AEGIS_RESTART_ASSETS="$out/assets" cargo test --locked -p aegis-jni --test app_flow \
    export_android_restart_fixtures -- --ignored --exact
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$ndk/x86_64-linux-android30-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cargo build --locked -p aegis-jni --release --target x86_64-linux-android
"$ndk/llvm-strip" -o "$out/lib/x86_64/libaegis_jni.so" target/x86_64-linux-android/release/libaegis_jni.so

java -cp "$lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
    -classpath "$stdlib:$zxing:$platform" aegis/android/app/src/main/java/org/continuon/aegis/*.kt \
    "$here/RestartProbe.kt" -d "$out/app.jar"
cd "$out"
"$tools/aapt2" link -I "$platform" -o probe.zip --manifest "$here/AndroidManifest.xml" -A assets
"$tools/d8" --min-api 30 --lib "$platform" --output . app.jar "$zxing" "$stdlib"
zip -q probe.zip classes.dex lib/x86_64/libaegis_jni.so
"$tools/zipalign" -f 4 probe.zip unsigned.apk
if [[ ! -f test.jks ]]; then
    keytool -genkeypair -alias probe -keystore test.jks -storepass android -keypass android \
        -keyalg RSA -validity 30 -dname "CN=Isolated Restart Test"
fi
"$tools/apksigner" sign --ks test.jks --ks-pass pass:android --out probe.apk unsigned.apk
"$tools/apksigner" verify probe.apk
echo "$out/probe.apk"

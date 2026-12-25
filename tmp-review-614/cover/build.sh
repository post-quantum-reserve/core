#!/usr/bin/env bash
# Build cover.apk with the SDK's own tools: build.sh OUT.apk
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=$(realpath -m "$1")
bt="$ANDROID_HOME/build-tools/35.0.0"; jar="$ANDROID_HOME/platforms/android-35/android.jar"
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
"$bt/aapt2" link -o "$w/a.apk" -I "$jar" --manifest "$here/AndroidManifest.xml"
javac -nowarn -source 17 -target 17 -cp "$jar" -d "$w/c" "$here"/*.java
"$bt/d8" --release --min-api 30 --lib "$jar" --output "$w" $(find "$w/c" -name '*.class')
(cd "$w" && zip -q a.apk classes.dex)
"$bt/zipalign" -f 4 "$w/a.apk" "$w/b.apk"
keytool -genkeypair -alias k -keystore "$w/k.p12" -storetype PKCS12 -storepass throwaway -keyalg EC -groupname secp256r1 -validity 3650 -dname CN=cover 2>/dev/null
"$bt/apksigner" sign --ks "$w/k.p12" --ks-pass pass:throwaway --out "$out" "$w/b.apk"

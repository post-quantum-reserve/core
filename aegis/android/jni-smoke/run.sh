#!/usr/bin/env bash
# Build libaegis_jni.so for the host and run the JNI smoke test on a JVM.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cargo build --manifest-path "$here/../../../Cargo.toml" --locked -p aegis-jni
cd "$here"
# JNI resolves an external fun only at its first call, so a wrong export name
# or signature shows up on the device. Every one must be called here.
native="$here/../app/src/main/java/org/continuon/aegis/Native.kt"
missing=0
for f in $(sed -n 's/.*external fun \([A-Za-z0-9_]*\).*/\1/p' "$native"); do
  grep -q "Native\.$f(" src/*.kt || { echo "The smoke test never calls Native.$f" >&2; missing=1; }
done
[ "$missing" = 0 ]
# Throwaway self-signed certificates for the TLS cases, made fresh each run.
rm -rf build/tls
mkdir -p build/tls
for name in localhost other; do
  keytool -genkeypair -alias s -keystore "build/tls/$name.p12" -storetype PKCS12 -storepass aegis-smoke \
    -keyalg EC -groupname secp256r1 -validity 2 -dname "CN=$name" -ext "SAN=dns:$name" 2>/dev/null
done
"$here/../gradle.sh" --no-daemon -q shippedComponents run
python3 "$here/../../../scripts/check_gradle_licences.py" --shipped build/shipped-components.txt

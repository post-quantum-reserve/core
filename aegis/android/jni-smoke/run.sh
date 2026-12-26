#!/usr/bin/env bash
# Build libaegis_jni.so for the host and run the JNI smoke test and the promise
# machine on a JVM.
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
"$here/../gradle.sh" --no-daemon -q shippedComponents promisesPath run
python3 "$here/../../../scripts/check_gradle_licences.py" --shipped build/shipped-components.txt

# The promise machine (promises/README.md): the known breaks, and random
# histories, the same ones on every run. Optimised, with overflow checks.
CARGO_PROFILE_DEV_OPT_LEVEL=2 cargo build --manifest-path "$here/../../../Cargo.toml" --locked --target-dir "$here/../../../target/promises" -p aegis-jni
machine() { "$here/promises/machine.sh" "$@"; }
first=${PROMISES_FIRST:-1} each=${PROMISES_EACH:-40} jobs=()
machine breaks &
jobs+=($!)
for n in 0 1 2; do
  machine run $((first + n * each)) "$each" &
  jobs+=($!)
done
# Histories in which an old sync made a shown end too early, or a phone clock
# before 1970 made it absurd (#706).
for s in 10066 10089 10150; do machine run "$s" 1; done &
jobs+=($!)
bad=0
for j in "${jobs[@]}"; do wait "$j" || bad=1; done
[ "$bad" = 0 ]

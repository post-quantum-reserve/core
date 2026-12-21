#!/usr/bin/env bash
# Build libaegis_jni.so for the host and run the JNI smoke test on a JVM.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cargo build --manifest-path "$here/../../../Cargo.toml" --locked -p aegis-jni
cd "$here"
"$here/../gradle.sh" --no-daemon -q shippedComponents run
python3 "$here/../../../scripts/check_gradle_licences.py" --shipped build/shipped-components.txt

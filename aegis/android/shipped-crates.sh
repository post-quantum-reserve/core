#!/usr/bin/env bash
# Every published crate that goes into the app's native library or runs while
# it is compiled, one name@version per line.
set -euo pipefail
cd "$(dirname "$0")/../.."
for target in aarch64-linux-android x86_64-linux-android; do
  cargo tree --locked -p aegis-jni -e normal,build --target "$target" --prefix none --format '{p}'
done | sed -E '/ \(\/.*\)$/d; /^$/d; s/ \((\*|proc-macro)\)//g; s/^([^ ]+) v([^ ]+)$/\1@\2/' | sort -u

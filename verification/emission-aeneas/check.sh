#!/usr/bin/env bash
# Translates crates/core-types/src/emission.rs to Lean again, compares the result with the
# committed Generated.lean, then builds the proof and checks its axioms.
#
# usage: check.sh            fail if Generated.lean is out of date or the proof fails
#        check.sh --bless    write the new translation to Generated.lean first
#
# Needs the tools from install.sh on PATH.
set -euo pipefail

bless=false
case "${1-}" in
  "") ;;
  --bless) bless=true ;;
  *) echo "usage: check.sh [--bless]" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "=== Translating emission.rs ==="
(
  cd "$here/../../crates/core-types"
  CARGO_TARGET_DIR="$tmp/target" charon cargo --preset=aeneas \
    --start-from core_types::emission --dest-file "$tmp/emission.llbc" -- --locked
)
aeneas -backend lean "$tmp/emission.llbc" -dest "$tmp/out"

if $bless; then
  cp "$tmp/out/Emission.lean" "$here/EmissionAeneas/Generated.lean"
elif ! diff -u "$here/EmissionAeneas/Generated.lean" "$tmp/out/Emission.lean"; then
  echo "error: Generated.lean is out of date. Run check.sh --bless and check the proof." >&2
  exit 1
fi

echo "=== Building the proof ==="
cd "$here"
# --no-cache and the variable: compile Mathlib and Aeneas here instead of downloading built files.
export MATHLIB_NO_CACHE_ON_UPDATE=1
# Aeneas's lakefile builds differently when CI is set. Always set it, so every machine does the same.
export CI=true
lake build --no-cache
lake exe axioms

#!/bin/sh
# Drift check: regenerate the Charon+Aeneas extraction of emission.rs
# with the pinned toolchain and fail if it differs from the committed
# lean/emission-aeneas/EmissionAeneas/Generated.lean.
#
# Any change to crates/core-types/src/emission.rs (or a toolchain bump)
# that alters the extracted Lean makes this check fail until
# Generated.lean is regenerated with scripts/extract-emission.sh and
# the equivalence proofs are re-checked. See
# lean/emission-aeneas/README.md ("Drift check").
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
COMMITTED="$ROOT/lean/emission-aeneas/EmissionAeneas/Generated.lean"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

sh "$ROOT/scripts/extract-emission.sh" "$TMP/Generated.lean"
if diff -u "$COMMITTED" "$TMP/Generated.lean"; then
  echo "no drift: Generated.lean matches the pinned extraction of emission.rs"
else
  echo "DRIFT: committed Generated.lean differs from the pinned extraction." >&2
  echo "Regenerate with: sh scripts/extract-emission.sh" >&2
  exit 1
fi

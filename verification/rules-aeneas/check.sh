#!/usr/bin/env bash
# Translates the Rust named below to Lean again, compares the result with the committed
# Generated.lean, then builds the proofs, checks their axioms and checks the proofs again.
#
# usage: check.sh            fail if Generated.lean is out of date or a proof fails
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

echo "=== Translating core-types ==="
# Charon follows calls, so everything that these use is translated too. `--start-from` takes a
# method of a type by its path, as for `div_rem`. The form `{core_types::u256::U256}::div_rem` fails.
(
  cd "$here/../../crates/core-types"
  CARGO_TARGET_DIR="$tmp/target" charon cargo --preset=aeneas \
    --start-from core_types::emission::scheduled_supply_after \
    --start-from core_types::emission::subsidy_at_height \
    --start-from core_types::merkle::domain_merkle_root \
    --start-from '{impl core_types::codec::Wire for core_types::codec::BlockHeader}::read' \
    --start-from core_types::u256::U256::div_rem \
    --dest-file "$tmp/generated.llbc" -- --locked
)
aeneas -backend lean "$tmp/generated.llbc" -dest "$tmp/out"

if $bless; then
  cp "$tmp/out/Generated.lean" "$here/RulesAeneas/Generated.lean"
elif ! diff -u "$here/RulesAeneas/Generated.lean" "$tmp/out/Generated.lean"; then
  echo "error: Generated.lean is out of date. Run check.sh --bless and check the proofs." >&2
  exit 1
fi

echo "=== Building the proofs ==="
cd "$here"
# --no-cache and the variable: compile Mathlib and Aeneas here instead of downloading built files.
export MATHLIB_NO_CACHE_ON_UPDATE=1
# Aeneas's lakefile builds differently when CI is set. Always set it, so every machine does the same.
export CI=true
lake build --no-cache
lake exe axioms

echo "=== Checking the proofs again ==="
# A Lean file can run code while it compiles, and that code can add a theorem without a valid proof.
# So give everything in this package to the kernel once more, one module at a time: leanchecker reads
# a name as a prefix, and it crashes on more than one module. That rules out RulesAeneas.lean, so
# Axioms.lean refuses any declaration there.
find RulesAeneas -name '*.lean' | sed 's,/,.,g; s,[.]lean$,,' | xargs -P 4 -n 1 lake env leanchecker
echo "All modules accepted."

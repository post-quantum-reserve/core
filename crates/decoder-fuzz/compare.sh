#!/usr/bin/env bash
# Compares the Rust decoders with the Lean specification and with the Python decoder of
# docs/p2p-wire.md, on the seeds, a corpus of fuzz.sh and changed copies of both.
#
#     crates/decoder-fuzz/compare.sh <count> <random seed> [<directory of fuzz.sh>]
#
# <count> changed inputs are made for each object. The same arguments and corpus give the same
# cases. Needs `lake` and `leanc` of the version in lean/wire-codec/lean-toolchain on PATH.
set -euo pipefail

count=${1:?usage: compare.sh <count> <random seed> [<directory>]}
seed=${2:?usage: compare.sh <count> <random seed> [<directory>]}
corpus=()
if [ -n "${3:-}" ]; then corpus=("$(cd "$3/corpus" && pwd)"); fi
cd "$(dirname "$0")/../.."
reference=$PWD/crates/decoder-fuzz/reference
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A release build, as a node would run: no overflow checks and no debug assertions.
cargo build --release --locked -p decoder-fuzz
target/release/decoder-fuzz seeds "$work/seeds"
target/release/decoder-fuzz cases "$count" "$seed" "$work/seeds" "${corpus[@]}" > "$work/cases"

# Compiled, because the interpreter takes several times as long.
(
  cd lean/wire-codec
  lake build WireCodec:static DomainMerkle:static
  lake env lean --root="$reference" -c "$work/Decode.c" "$reference/Decode.lean"
  lake env leanc -O3 -o "$work/decode" "$work/Decode.c" \
    .lake/build/lib/libwire_x2dcodec_WireCodec.a \
    ../domain-merkle/.lake/build/lib/libdomain_x2dmerkle_DomainMerkle.a
)

"$work/decode" "$work/cases" &
lean=$!
python=0
python3 -I "$reference/decode_p2p.py" "$work/cases" || python=$?
wait "$lean"
exit "$python"

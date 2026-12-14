#!/bin/sh
# Regenerate lean/emission-aeneas/EmissionAeneas/Generated.lean from
# crates/core-types/src/emission.rs with the pinned Charon+Aeneas pair.
#
# Pinned toolchain (matched pair; bump together or not at all — Aeneas
# rejects LLBC from any Charon other than its pinned counterpart):
#   Charon  release nightly-2026.12.05        (AeneasVerif/charon)
#   Aeneas  release nightly-2026.12.07-7d2dc39 (AeneasVerif/aeneas,
#           commit 7d2dc3990a5947c7769da8ef5e16c028fc49b592;
#           aeneas-linux-x86_64.tar.gz sha256
#           29b36e7105413024152b041050c3d9e5e0e6059ff0ca617513bca770c394e36f)
#   Rust    nightly-2026-11-25 + rustc-dev, llvm-tools, rust-src
#   Lean    leanprover/lean4:v4.36.0 (the Aeneas backend pin)
#
# The extraction runs on a scratch crate whose src/emission.rs is a
# byte-identical copy of crates/core-types/src/emission.rs, so the
# generated namespace (ci_emission) and source line references match the
# committed Generated.lean. The script fails if the copy is not
# byte-identical.
#
# Usage: sh scripts/extract-emission.sh [output.lean]
#   Default output: lean/emission-aeneas/EmissionAeneas/Generated.lean
# Requires `charon` and `aeneas` (pinned releases above) on PATH.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-"$ROOT/lean/emission-aeneas/EmissionAeneas/Generated.lean"}
SRC="$ROOT/crates/core-types/src/emission.rs"

command -v charon >/dev/null 2>&1 || { echo "error: charon not on PATH (pinned release nightly-2026.12.05)"; exit 1; }
command -v aeneas >/dev/null 2>&1 || { echo "error: aeneas not on PATH (pinned release nightly-2026.12.07-7d2dc39)"; exit 1; }

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

mkdir -p "$SCRATCH/ci-emission/src"
cp "$SRC" "$SCRATCH/ci-emission/src/emission.rs"
cmp "$SRC" "$SCRATCH/ci-emission/src/emission.rs"
cat > "$SCRATCH/ci-emission/Cargo.toml" <<'EOF'
[package]
name = "ci-emission"
version = "0.1.0"
edition = "2021"

[workspace]
EOF
cat > "$SCRATCH/ci-emission/src/lib.rs" <<'EOF'
pub type Amount = u64;
pub type BlockHeight = u64;
pub mod emission;
EOF

export RUSTUP_TOOLCHAIN=nightly-2026-11-25
(cd "$SCRATCH/ci-emission" && charon cargo --preset=aeneas --dest-file=../emission.llbc)
mkdir -p "$SCRATCH/out"
aeneas -backend lean "$SCRATCH/emission.llbc" -dest "$SCRATCH/out"

GEN=$(find "$SCRATCH/out" -name '*.lean' | head -n 1)
[ -n "$GEN" ] || { echo "error: aeneas produced no .lean output"; exit 1; }
mkdir -p "$(dirname -- "$OUT")"
cp "$GEN" "$OUT"
echo "wrote $OUT (unmodified aeneas output)"

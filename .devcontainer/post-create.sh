#!/usr/bin/env bash
set -euo pipefail

echo "=== Installing cargo-deny (Gate G0) ==="
if ! command -v cargo-deny >/dev/null 2>&1; then
  cargo install --locked cargo-deny
fi

lean_toolchain="$(<lean/CoreLemmas/lean-toolchain)"
echo "=== Installing elan & $lean_toolchain (Gate G2) ==="
if ! command -v elan >/dev/null 2>&1; then
  curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh -s -- -y --default-toolchain "$lean_toolchain"
else
  elan toolchain install "$lean_toolchain"
fi
export PATH="$HOME/.elan/bin:$PATH"

echo "=== Warming Rust workspace & Lean 4 packages ==="
cargo test --workspace --locked
(cd lean/CoreLemmas && lake build)
(cd lean/mersenne31 && lake build)
(cd lean/monetary-invariants && lake build)
(cd lean/open-challenges && lake build)

echo "Dev container ready! Run 'cargo test --workspace --locked' or prove an open challenge in lean/open-challenges/."

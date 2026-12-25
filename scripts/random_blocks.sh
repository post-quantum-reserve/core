#!/usr/bin/env bash
# Compares the compiled Lean consensus rules with the Rust ones on random blocks (#618).
#
# usage: scripts/random_blocks.sh [SEED]      needs lake and cargo; SEED is 1 if left out
#
# Lean makes the blocks and says which are valid (lean/consensus-rules/RandomBlocks.lean). Two Rust
# tests replay them. The same seed always gives the same blocks. A failure prints the seed and the
# block.
set -euo pipefail

seed=${1:-1}
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

echo "seed $seed"
(cd lean/consensus-rules && lake build random-blocks)
cargo test --release --locked -p core-types -p node --test spend_vectors --test random_chain --no-run

random_blocks=lean/consensus-rules/.lake/build/bin/random-blocks
pids=()
"$random_blocks" spend "$seed" 20000 > "$out/spends" & pids+=($!)
for part in 1 2 3; do
  # Every part needs a seed of its own.
  "$random_blocks" chain "$((seed * 4 + part))" 2 400 > "$out/chains$part" & pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid"; done

RANDOM_SPENDS="$out/spends" cargo test --release --locked -p core-types --test spend_vectors \
  random_blocks_match_lean -- --exact --ignored --nocapture
for part in 1 2 3; do
  RANDOM_CHAINS="$out/chains$part" cargo test --release --locked -p node --test random_chain \
    random_block_trees_match_lean -- --exact --ignored --nocapture
done

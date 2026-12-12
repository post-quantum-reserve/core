#!/usr/bin/env bash
# Devcontainer setup for issue #80: pinned Charon/Aeneas/Lean extraction
# toolchain. All pins live in scripts/install-charon-aeneas.sh (single
# source of truth); the repo's own Rust toolchain (G0/G3) is untouched —
# Charon's nightly is installed side by side and only used through
# `charon cargo` with RUSTUP_TOOLCHAIN=nightly-2026-11-25.
set -euo pipefail
cd "$(dirname "$0")/.."

bash scripts/install-charon-aeneas.sh

echo "Devcontainer ready. Extraction: sh scripts/extract-emission.sh"
echo "Drift check: sh scripts/check-emission-drift.sh"
echo "Proofs: cd lean/emission-aeneas && lake build && lake exe axioms"

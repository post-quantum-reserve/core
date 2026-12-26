#!/usr/bin/env bash
# Third SLH-DSA reference (#373): runs the crypto-diff SLH-DSA cases through the
# executable FIPS 205 of anthropics/crypto-notes note 000014, a clause-by-clause
# transcription of the standard into Lean.
#
#   crates/crypto-diff/scripts/lean_fips205.sh [WORK_DIR]
#
# Needs git, python3, and `lake`, `lean` and `leanc` of Lean 4.36.0 on PATH (the
# release zip from github.com/leanprover/lean4 is enough; elan is not needed).
# Nothing from crypto-notes is copied into this repository: the script fetches
# the pinned commit into WORK_DIR (default: a new temporary directory), builds
# the note's vector runner with the note's own tools/runner.py, writes the cases
# with slh_dsa_lean_vectors.py and runs them with tests/fixtures/
# slh_dsa_one_check.vec. It fails unless every case passes. From a fresh fetch
# it takes a little over two minutes on four cores, most of it building.
set -euo pipefail

COMMIT=a9d52cd52f439085d5bcb306a8c318cd258878e9
NOTE=notes/000014-standards
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${1:-$(mktemp -d)}
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)

for tool in git python3 lake lean leanc; do
    command -v "$tool" > /dev/null || { echo "missing: $tool" >&2; exit 1; }
done
lean --version | grep -q 'version 4\.36\.0' || {
    echo "warning: expected Lean 4.36.0, found: $(lean --version)" >&2
}

if [[ ! -d "$WORK/crypto-notes/.git" ]]; then
    git init -q "$WORK/crypto-notes"
    git -C "$WORK/crypto-notes" remote add origin https://github.com/anthropics/crypto-notes
fi
git -C "$WORK/crypto-notes" fetch -q --depth 1 origin "$COMMIT"
git -C "$WORK/crypto-notes" checkout -q --detach "$COMMIT"
[[ $(git -C "$WORK/crypto-notes" rev-parse HEAD) == "$COMMIT" ]]

# The note pins Lean 4.34.1 in lean-toolchain; a lake binary on PATH without
# elan ignores that file and builds with the Lean that runs it.
(cd "$WORK/crypto-notes/$NOTE" && python3 tools/runner.py Fips205 "$WORK/runner" fast)

python3 "$HERE/slh_dsa_lean_vectors.py" "$WORK/vectors"
cp "$HERE/../tests/fixtures/slh_dsa_one_check.vec" "$WORK/vectors/"
echo "$(lean --version); crypto-notes $COMMIT"
"$WORK/runner/run" "$WORK/vectors/acvp.vec" "$WORK/vectors/adversarial.vec" "$WORK/vectors/slh_dsa_one_check.vec"

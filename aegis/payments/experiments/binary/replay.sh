#!/usr/bin/env bash
# AEGIS_ENGINE must be the absolute arm64-semantics path of the pinned checkout.
set -euo pipefail
unset LEAN_PATH LEAN_SRC_PATH
export LC_ALL=C LEAN_NUM_THREADS=3
src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
engine=${AEGIS_ENGINE:?set AEGIS_ENGINE}
rustc --version | grep '^rustc 1.90.0 '
lean --version | grep 'version 4.35.0'
(cd "$engine/ProofLib" && lake build ProofLib.VDec.Lift.FnCert ProofLib.VDec.Lift.FnSound)
export LEAN_PATH="$work:$(cd "$engine/ProofLib" && lake env printenv LEAN_PATH)"
cp "$src/recipient.rs" .
compile() {
  rustc --crate-type lib --target aarch64-unknown-linux-gnu -Copt-level=s --emit=obj,asm recipient.rs
  python3 "$src/atom.py"
}
compile
echo '6f9b9bcc12aaf357668d4f9110e736ca8103a7ab71678d1087b3d889cac586e0  recipient.bin' | sha256sum -c -
"${DECOMP:?set DECOMP}" --atoms RecipientAtoms.lean --atom recipient --atom-import RecipientAtoms \
  --atom-expr Payment.recipientAtom --namespace Payment --fn-name recipient \
  --args x0,x1,x2,x3 --ret x0 --v2 --out RecipientDecomp.lean
wc -lc RecipientDecomp.lean
lean -o RecipientAtoms.olean RecipientAtoms.lean
lean -o RecipientDecomp.olean RecipientDecomp.lean
leanexport RecipientDecomp -- Payment.recipient_decompiled Payment.recipient_all64 > cert.ndjson
leanchecker --from-export cert.ndjson
con-ron --verified --jobs=2 cert.ndjson
python3 "$src/vectors.py" "$src/../emulator"
mkdir mutant
cd mutant
sed 's/0\.\.22/0..21/' ../recipient.rs >recipient.rs
compile
if cmp -s ../recipient.bin recipient.bin; then exit 1; fi
python3 "$src/vectors.py" "$src/../emulator" --mutant

#!/usr/bin/env bash
# Installs the pinned Lean release in a new directory. Used by CI on x86_64 Linux.
#
# usage: install_lean.sh <new directory>      then add <directory>/bin to PATH
#
# elan would run an installer from its master branch and then fetch whatever release a
# lean-toolchain file names, without comparing a checksum. To move to another release, change
# VERSION and SHA256 (sha256sum of the .tar.zst) together with every lean/*/lean-toolchain.
set -euo pipefail

VERSION=4.36.0
SHA256=2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb

[ $# -eq 1 ] || { echo "usage: install_lean.sh <new directory>" >&2; exit 2; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
for pin in "$root"/lean/*/lean-toolchain; do
  # Without elan nothing else reads this file, so a different pin would be ignored silently.
  if [ "$(cat "$pin")" != "leanprover/lean4:v$VERSION" ]; then
    echo "::error::${pin#"$root"/} does not pin leanprover/lean4:v$VERSION, the release in scripts/install_lean.sh" >&2
    exit 1
  fi
done

mkdir "$1"
curl -fsSL --retry 3 -o "$1/lean.tar.zst" \
  "https://github.com/leanprover/lean4/releases/download/v$VERSION/lean-$VERSION-linux.tar.zst"
echo "$SHA256  $1/lean.tar.zst" | sha256sum --check --quiet -
tar --zstd -xf "$1/lean.tar.zst" -C "$1" --strip-components=1
rm "$1/lean.tar.zst"
"$1/bin/lean" --version

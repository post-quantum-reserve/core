#!/usr/bin/env bash
# Installs the pinned tools for check.sh on x86_64 Linux: Aeneas with its bundled Charon, the Rust
# nightly Charon needs, the Rust of the released programs, and Lean. Needs curl, rustup, tar and unzip.
# check.sh also needs bubblewrap (`sudo apt-get install bubblewrap`), which this does not install.
#
# usage: install.sh <new directory>      then add <directory>/bin to PATH
#
# The Aeneas release, Rust nightly and Lean version were first pinned by @georgeonweb3 in #113.
set -euo pipefail

AENEAS_TAG=nightly-2026.12.07-7d2dc39
AENEAS_SHA256=29b36e7105413024152b041050c3d9e5e0e6059ff0ca617513bca770c394e36f
RUST_NIGHTLY=nightly-2026-11-25 # the version Charon is linked against (aeneas/rust-toolchain)
LEAN_VERSION=4.36.0
LEAN_SHA256=92a996be487b48e1c2f2985be6b150490475c94d02f5a5e26665a9dab780902a

[ $# -eq 1 ] || { echo "usage: install.sh <new directory>" >&2; exit 2; }
mkdir "$1"
dir=$(cd "$1" && pwd)
mkdir "$dir/bin" "$dir/aeneas"

curl -fsSL --retry 3 -o "$dir/aeneas.tar.gz" \
  "https://github.com/AeneasVerif/aeneas/releases/download/$AENEAS_TAG/aeneas-linux-x86_64.tar.gz"
curl -fsSL --retry 3 -o "$dir/lean.zip" \
  "https://github.com/leanprover/lean4/releases/download/v$LEAN_VERSION/lean-$LEAN_VERSION-linux.zip"
sha256sum -c - <<SUMS
$AENEAS_SHA256  $dir/aeneas.tar.gz
$LEAN_SHA256  $dir/lean.zip
SUMS

tar -xzf "$dir/aeneas.tar.gz" -C "$dir/aeneas"
unzip -q "$dir/lean.zip" -d "$dir"
rm "$dir/aeneas.tar.gz" "$dir/lean.zip"
rustup toolchain install "$RUST_NIGHTLY" --profile minimal \
  -c rustc-dev -c llvm-tools -c rust-src -c miri
# The compiler of the released programs. Read the file as text, because it is not locked.
released() { sed -n "s/^$1=\([a-z0-9_.-]*\)\$/\1/p" "$(dirname "$0")/../../scripts/release-toolchain.env"; }
rustup toolchain install "$(released RUST_VERSION)-$(released RUST_HOST)" --profile minimal \
  --target "$(released RUST_TARGET)"

# Charon starts charon-driver from its own directory, so link the programs instead of copying them.
for tool in aeneas charon charon-driver; do ln -s "$dir/aeneas/$tool" "$dir/bin/$tool"; done
for tool in lake lean leanchecker; do ln -s "$dir/lean-$LEAN_VERSION-linux/bin/$tool" "$dir/bin/$tool"; done
echo "Installed. Now run: export PATH=$dir/bin:\$PATH"

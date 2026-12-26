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
root=$(cd "$(dirname "$0")/../.." && pwd)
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
# The compiler of the released programs. check.sh and repro_build.sh have the same function.
release_settings() {
  local n=$'\n' file="$root/scripts/release-toolchain.env"
  if ! [[ $(LC_ALL=C grep -avxE '(#[ -~]*)?' "$file" | LC_ALL=C tr -c '\n -~' '!') =~ \
    ^RUST_VERSION=([0-9]+[.][0-9]+[.][0-9]+)${n}RUST_HOST=([a-z0-9_-]+)${n}RUST_TARGET=([a-z0-9_-]+)$ ]]; then
    echo "error: $file may have only comments in plain ASCII, and one line each for RUST_VERSION, RUST_HOST and" \
      "RUST_TARGET, in this order and without quotes" >&2
    return 1
  fi
  RUST_VERSION=${BASH_REMATCH[1]} RUST_HOST=${BASH_REMATCH[2]} RUST_TARGET=${BASH_REMATCH[3]}
}
release_settings
rustup toolchain install "$RUST_VERSION-$RUST_HOST" --profile minimal --target "$RUST_TARGET"

# Charon starts charon-driver from its own directory, so link the programs instead of copying them.
for tool in aeneas charon charon-driver; do ln -s "$dir/aeneas/$tool" "$dir/bin/$tool"; done
for tool in lake lean leanchecker; do ln -s "$dir/lean-$LEAN_VERSION-linux/bin/$tool" "$dir/bin/$tool"; done
echo "Installed. Now run: export PATH=$dir/bin:\$PATH"

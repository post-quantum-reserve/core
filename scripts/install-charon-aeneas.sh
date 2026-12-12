#!/usr/bin/env bash
# Pinned Charon + Aeneas installation for issue #80.
# Every version below is exact; bump only as a matched pair (see
# lean/emission-aeneas/README.md "Toolchain pins"). This is the pair that
# produced the committed Generated.lean (fork CI run record: ci-output
# commit 7fc7b7b6d4adb3786a6100eebd006b8b170b2fbd on
# georgeonweb3/core@charon-aeneas-ci).
set -euo pipefail

CHARON_TAG="nightly-2026.12.05"
CHARON_COMMIT="1f8245f92152cbb2a2f61f45258d1e7a61624907"
CHARON_VERSION="0.1.336"
AENEAS_TAG="nightly-2026.12.07-7d2dc39"
AENEAS_COMMIT="7d2dc3990a5947c7769da8ef5e16c028fc49b592"
AENEAS_CHARON_PIN="e24d723784bbaf54f33165d3b50ef1fe056de168"  # charon-pin at AENEAS_COMMIT
AENEAS_TARBALL_SHA256="29b36e7105413024152b041050c3d9e5e0e6059ff0ca617513bca770c394e36f"
RUST_TOOLCHAIN="nightly-2026-11-25"   # charon/rust-toolchain at CHARON_COMMIT
LEAN_TOOLCHAIN="leanprover/lean4:v4.36.0"  # aeneas backends/lean/lean-toolchain

PREFIX="${CHARON_AENEAS_PREFIX:-$HOME/.local/charon-aeneas}"
mkdir -p "$PREFIX/dl" "$PREFIX/bin"

# --- Rust toolchain (charon-driver links against this exact rustc) ---
rustup toolchain install "$RUST_TOOLCHAIN" \
  --component rustc-dev --component llvm-tools --component rust-src

# --- Charon: pinned release tarball ---
CHARON_ASSET="charon-linux-x86_64.tar.gz"
if [ ! -x "$PREFIX/charon/charon" ]; then
  gh release download "$CHARON_TAG" --repo AeneasVerif/charon \
    --pattern "$CHARON_ASSET" --dir "$PREFIX/dl" --clobber
  sha256sum "$PREFIX/dl/$CHARON_ASSET" | tee "$PREFIX/charon-tarball.sha256"
  mkdir -p "$PREFIX/charon"
  tar -xzf "$PREFIX/dl/$CHARON_ASSET" -C "$PREFIX/charon"
fi
CHARON_BIN="$(find "$PREFIX/charon" -maxdepth 3 -name charon -type f | head -1)"
test -n "$CHARON_BIN"
"$CHARON_BIN" version | grep -F "$CHARON_VERSION"

# --- Aeneas: pinned release tarball, SHA256 asserted ---
AENEAS_ASSET="aeneas-linux-x86_64.tar.gz"
if [ ! -x "$PREFIX/aeneas/aeneas" ]; then
  gh release download "$AENEAS_TAG" --repo AeneasVerif/aeneas \
    --pattern "$AENEAS_ASSET" --dir "$PREFIX/dl" --clobber
  echo "$AENEAS_TARBALL_SHA256  $PREFIX/dl/$AENEAS_ASSET" | sha256sum -c -
  mkdir -p "$PREFIX/aeneas"
  tar -xzf "$PREFIX/dl/$AENEAS_ASSET" -C "$PREFIX/aeneas" --strip-components=1 2>/dev/null \
    || tar -xzf "$PREFIX/dl/$AENEAS_ASSET" -C "$PREFIX/aeneas"
fi
AENEAS_BIN="$(find "$PREFIX/aeneas" -maxdepth 3 -name aeneas -type f | head -1)"
test -n "$AENEAS_BIN"
"$AENEAS_BIN" -version | grep -F "$AENEAS_TAG"

# charon, charon-driver and cargo-charon must sit side by side: cargo-charon
# invokes `charon`, which spawns `charon-driver` from its own directory.
CHARON_DIR="$(dirname "$CHARON_BIN")"
for b in charon charon-driver cargo-charon; do
  test -x "$CHARON_DIR/$b" && cp "$CHARON_DIR/$b" "$PREFIX/bin/$b"
done
cp "$AENEAS_BIN" "$PREFIX/bin/aeneas"
chmod +x "$PREFIX/bin/"*

# --- Lean (Aeneas backend pin; isolated to lean/emission-aeneas) ---
command -v elan >/dev/null || { curl -sSf https://elan.lean-lang.org -o /tmp/elan-init.sh && sh /tmp/elan-init.sh -y --default-toolchain none; }
export PATH="$HOME/.elan/bin:$PREFIX/bin:$PATH"
elan toolchain install "$LEAN_TOOLCHAIN"

echo "charon-aeneas toolchain ready:"
echo "  charon  $CHARON_TAG ($CHARON_VERSION, $CHARON_COMMIT)"
echo "  aeneas  $AENEAS_TAG ($AENEAS_COMMIT, charon-pin $AENEAS_CHARON_PIN)"
echo "  rust    $RUST_TOOLCHAIN"
echo "  lean    $LEAN_TOOLCHAIN"
echo "Add to PATH: $PREFIX/bin"

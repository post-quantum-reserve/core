#!/usr/bin/env bash
# Build a release binary twice, from two copies of the tree at different paths,
# and compare the bytes. A first step toward reproducible node and wallet
# releases (#99, #71). It follows aegis/android/build.sh release, which already
# builds the Aegis APK reproducibly (#217).
#
# Usage: [RUST_VERSION=x.y.z] scripts/repro_build.sh [package] [binary]
#   defaults: wallet pqr-wallet, Rust 1.97.0 (the version CI's G3e job pins)
#
# Exit 0 when both builds are byte-identical, 1 when they differ, 2 on an error.
# It changes nothing in the working tree; the copies live under a temporary
# directory. The hash it prints holds only for these settings and this Rust
# version; a plain `cargo build --release` gives a different binary.
set -euo pipefail

pkg="${1:-wallet}"
bin="${2:-pqr-wallet}"
rust="${RUST_VERSION:-1.97.0}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"

# The copy comes from HEAD's tracked files, so a dirty tree would not match the commit it is labelled with.
if [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
  echo "commit or stash local changes first: the build copies tracked files at HEAD" >&2
  exit 2
fi

# Settings of the caller that would change the binary (as in aegis/android/build.sh).
for name in $(compgen -e); do
  case "$name" in
  CARGO_BUILD_* | CARGO_PROFILE_* | CARGO_TARGET_* | CARGO_ENCODED_RUSTFLAGS | CARGO_INCREMENTAL | RUSTFLAGS | RUSTC* | RUSTUP_TOOLCHAIN | CFLAGS* | LDFLAGS*)
    unset "$name"
    ;;
  esac
done
for file in "${CARGO_HOME:-$HOME/.cargo}"/config{,.toml}; do
  [ ! -e "$file" ] || echo "Warning: your settings in $file can change this binary." >&2
done

# Fixed epoch: the commit's timestamp, so build scripts that read it agree.
SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH LC_ALL=C TZ=UTC

if ! rustc "+$rust" --version >/dev/null 2>&1; then
  rustup toolchain install "$rust" --profile minimal --no-self-update >&2
fi

# cargo must see the same spelling of its home as the remap flag, so resolve links.
mkdir -p "${CARGO_HOME:-$HOME/.cargo}"
CARGO_HOME="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
export CARGO_HOME
sysroot="$(rustc "+$rust" --print sysroot)"
commit="$(rustc "+$rust" -vV | sed -n 's/^commit-hash: //p')"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
work="$(cd "$work" && pwd -P)"

build() {
  local src="$work/$1/src"
  mkdir -p "$src"
  # Tracked files at HEAD only, so untracked local files cannot change the result. Symlinks stay symlinks.
  (cd "$root" && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$src"
  # Panic messages carry source paths; map the three that depend on the machine to fixed names.
  local flags=(
    "--remap-path-prefix=$src=/pqr"
    "--remap-path-prefix=$CARGO_HOME=/cargo"
    "--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
  )
  # Separated by 0x1f, so a path may contain spaces.
  CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${flags[*]}")" \
    cargo "+$rust" build --manifest-path "$src/Cargo.toml" --locked --release \
    -p "$pkg" --bin "$bin" --target-dir "$work/$1/target" >&2 || exit 2
  sha256sum "$work/$1/target/release/$bin" | cut -d' ' -f1
}

a="$(build a)"
b="$(build b)"
echo "commit:    $(git -C "$root" rev-parse HEAD)"
echo "toolchain: $(rustc "+$rust" --version)"
echo "build a:   $a"
echo "build b:   $b"
if [ "$a" = "$b" ]; then
  echo "identical"
else
  echo "DIFFERENT" >&2
  exit 1
fi

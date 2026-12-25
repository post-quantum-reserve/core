#!/usr/bin/env bash
# Build a release binary twice, from two copies of the tree at different paths,
# and compare the bytes. A first step toward reproducible node and wallet
# releases (#99, #71). It follows aegis/android/build.sh release, which already
# builds the Aegis APK reproducibly (#217).
#
# Usage: scripts/repro_build.sh [package] [binary]     (default: wallet pqr-wallet)
#
# The compiler and target come from scripts/release-toolchain.env. The result is
# a static program linked only with files from that Rust toolchain: the usual
# target takes start-up code from the machine's own C compiler, so two Linux
# versions give different bytes. Needs rustup, git, and a C compiler for the
# build scripts, which are not part of the result; on x86_64 Linux with glibc
# (not Alpine). It downloads the crates anew on every run.
#
# Exit 0 when both builds are byte-identical, 1 when they differ, 2 on an error.
# It changes nothing in the working tree; the copies live under a temporary
# directory. The hash holds only for these settings; a plain
# `cargo build --release` gives a different binary.
set -euo pipefail

pkg="${1:-wallet}"
bin="${2:-pqr-wallet}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"

die() {
  echo "$*" >&2
  exit 2
}

# Drop every setting of the caller except those that find programs and reach the network.
for name in $(compgen -e); do
  case "$name" in
  PATH | HOME | TMPDIR | RUSTUP_HOME | *_proxy | *_PROXY | SSL_CERT_FILE | SSL_CERT_DIR | CARGO_HTTP_* | CARGO_NET_*) ;;
  *) unset "$name" ;;
  esac
done

# The copy comes from HEAD's tracked files, so a dirty tree would not match the commit it is labelled with.
dirty="$(git -C "$root" status --porcelain --untracked-files=no)" || die "git cannot read $root"
[ -z "$dirty" ] || die "commit or stash local changes first: the build copies tracked files at HEAD"
# git archive leaves out or rewrites files that carry these attributes, which can also come from the machine's own git settings.
attributes="$(git -C "$root" ls-files -z | git -C "$root" check-attr -z --stdin export-ignore export-subst \
  | tr '\0' '\n' | sed -n '3~3p' | sort -u)" || die "git cannot read the file attributes"
[ "$attributes" = unspecified ] \
  || die "a git attribute, export-ignore or export-subst, would change the source: look in .gitattributes and your git settings"
. "$root/scripts/release-toolchain.env"
RUST_VERSION="$RUST_VERSION-$RUST_HOST"

# Fixed epoch: the commit's timestamp, so build scripts that read it agree.
SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)" || die "no commit to build"
export SOURCE_DATE_EPOCH LC_ALL=C TZ=UTC

rustup toolchain install "$RUST_VERSION" --profile minimal --no-self-update --target "$RUST_TARGET" >&2 \
  || die "cannot install Rust $RUST_VERSION for $RUST_TARGET"

sysroot="$(rustc "+$RUST_VERSION" --print sysroot)" || die "rustc does not run"
commit="$(rustc "+$RUST_VERSION" -vV | sed -n 's/^commit-hash: //p')" || die "rustc does not run"

work="$(mktemp -d)" || die "cannot create a temporary folder"
trap 'rm -rf "$work"' EXIT
work="$(cd "$work" && pwd -P)" || die "cannot open the temporary folder"
# A cargo home of its own: cargo checks a crate against Cargo.lock only when it
# downloads it, so an edited copy in the caller's home would enter both builds.
export CARGO_HOME="$work/cargo"
mkdir "$CARGO_HOME" || die "cannot create $CARGO_HOME"

# cargo also reads settings from every folder above the source, such as /tmp, where others may write.
dir="$work"
while :; do
  for file in "$dir"/.cargo/config{,.toml}; do
    [ ! -e "$file" ] || die "cargo would read $file, which can change the binary: set TMPDIR to another folder"
  done
  [ "$dir" != / ] || break
  dir="$(dirname "$dir")"
done

# build <folder>: prints the digest. Every step ends in die, because bash does
# not apply `set -e` inside $(...).
build() {
  local src="$work/$1/src" out="$work/$1/target" sum
  mkdir -p "$src" || die "cannot create $src"
  # Tracked files at HEAD only, so untracked local files cannot change the result.
  git -C "$root" archive HEAD | tar -xf - -C "$src" >&2 || die "cannot copy the source"
  # Panic messages carry source paths; map the three that depend on the machine to fixed names.
  local flags=(
    "--remap-path-prefix=$src=/pqr"
    "--remap-path-prefix=$CARGO_HOME=/cargo"
    "--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
    # Link with the toolchain's own linker, C library and start-up files, not the machine's.
    "-Clinker=rust-lld"
    "-Clinker-flavor=ld.lld"
    "-Clink-self-contained=yes"
  )
  # Built from inside the copy, so cargo reads no settings from the caller's folder.
  # Flags are separated by 0x1f, so a path may contain spaces.
  (
    cd "$src" || exit
    CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${flags[*]}")" \
      cargo "+$RUST_VERSION" build --locked --release --target "$RUST_TARGET" \
      -p "$pkg" --bin "$bin" --target-dir "$out"
  ) >&2 || die "the build failed"
  sum="$(sha256sum "$out/$RUST_TARGET/release/$bin")" || die "the build left no $bin"
  echo "${sum%% *}"
}

a="$(build a)" || exit 2
b="$(build b/deeper)" || exit 2
echo "commit:    $(git -C "$root" rev-parse HEAD)"
echo "toolchain: $(rustc "+$RUST_VERSION" --version) for $RUST_TARGET"
echo "build a:   $a"
echo "build b:   $b"
if [ "$a" = "$b" ]; then
  echo "identical"
else
  echo "DIFFERENT" >&2
  exit 1
fi

#!/usr/bin/env bash
# Build a release binary twice, from two copies of the tree at different paths,
# and compare the bytes. A first step toward reproducible node and wallet
# releases (#99, #71). It follows aegis/android/build.sh release, which already
# builds the Aegis APK reproducibly (#217).
#
# Usage: scripts/repro_build.sh [package] [binary]     (default: wallet pqr-wallet)
#
# The compiler and target come from scripts/release-toolchain.env, which this
# script reads as text and never runs. The result is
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

# Start again with none of the caller's settings except those that find programs and reach the
# network. `unset` is not enough: it leaves exported shell functions, which can stand in for cargo,
# and names such as CFLAGS_x86_64-unknown-linux-musl. exec keeps the process number.
if [ "${REPRO_BUILD_CLEAN:-}" != "$$" ]; then
  keep=("REPRO_BUILD_CLEAN=$$")
  for name in $(compgen -e); do
    case "$name" in
    PATH | HOME | TMPDIR | RUSTUP_HOME | *_proxy | *_PROXY | SSL_CERT_FILE | SSL_CERT_DIR | CARGO_HTTP_* | CARGO_NET_*)
      keep+=("$name=${!name}") ;;
    esac
  done
  exec env -i "${keep[@]}" bash "$0" "$@"
fi
unset REPRO_BUILD_CLEAN

# Read the files that the commit names, not stand-ins set with `git replace`.
export GIT_NO_REPLACE_OBJECTS=1
# The copy comes from HEAD's tracked files, so a dirty tree would not match the commit it is labelled with.
dirty="$(git -C "$root" status --porcelain --untracked-files=no)" || die "git cannot read $root"
[ -z "$dirty" ] || die "commit or stash local changes first: the build copies tracked files at HEAD"
tree="$(git -C "$root" rev-parse 'HEAD^{tree}')" || die "no commit to build"
# This script and the compiler's version are read from the working tree, where git can hide a change:
# assume-unchanged, or a filter that an untracked .gitattributes names. So compare their raw bytes.
for file in scripts/repro_build.sh scripts/release-toolchain.env; do
  [ "$(git -C "$root" hash-object --no-filters "$file")" = "$(git -C "$root" rev-parse "HEAD:$file")" ] \
    || die "$file differs from the commit's: look for git settings that hide or make local changes"
done
# Read as text, because as shell code any line could change what is built below. check.sh in verification/rules-aeneas
# has the same function: it proves the rules for the compiler and the target that are read here.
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
release_settings || exit 2
RUST_VERSION="$RUST_VERSION-$RUST_HOST"

# Fixed epoch: the commit's timestamp, so build scripts that read it agree.
SOURCE_DATE_EPOCH="$(git -C "$root" -c log.showSignature=false log -1 --format=%ct)" || die "no commit to build"
export SOURCE_DATE_EPOCH LC_ALL=C TZ=UTC

rustup toolchain install "$RUST_VERSION" --profile minimal --no-self-update --target "$RUST_TARGET" >&2 \
  || die "cannot install Rust $RUST_VERSION for $RUST_TARGET"

sysroot="$(rustc "+$RUST_VERSION" --print sysroot)" || die "rustc does not run"
# cargo runs the first rustc in PATH, which may be a wrapper that adds flags. Name the toolchain's own.
export RUSTC="$sysroot/bin/rustc"
commit="$("$RUSTC" -vV | sed -n 's/^commit-hash: //p')" || die "rustc does not run"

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
  local src="$work/$1/src" out="$work/$1/target" copied sum
  mkdir -p "$src" || die "cannot create $src"
  # Tracked files at HEAD only, so untracked local files cannot change the result.
  git -C "$root" -c core.autocrlf=false archive HEAD | tar -xf - -C "$src" >&2 || die "cannot copy the source"
  # git archive leaves out or rewrites files as attributes and filters say, also those in the machine's
  # own git settings. So hash the copy with a git that has none: it must be the commit's own tree. Its
  # info/attributes outranks every other attributes file, so that git add hashes the bytes as they are.
  copied="$(
    export GIT_DIR="$work/$1/git" GIT_WORK_TREE="$src" GIT_CONFIG_NOSYSTEM=1 HOME="$work"
    cd "$src" && git init -q --template= >&2 && mkdir -p "$GIT_DIR/info" \
      && echo '* -text -eol -ident -filter -working-tree-encoding' >"$GIT_DIR/info/attributes" && git add -A -f . >&2 && git write-tree
  )" || die "cannot check the copied source"
  [ "$copied" = "$tree" ] \
    || die "git changed the source while copying it: look in .gitattributes, .git/info/attributes and your git settings"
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
echo "toolchain: $("$RUSTC" --version) for $RUST_TARGET"
echo "build a:   $a"
echo "build b:   $b"
if [ "$a" = "$b" ]; then
  echo "identical"
else
  echo "DIFFERENT" >&2
  exit 1
fi

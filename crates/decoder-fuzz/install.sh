#!/usr/bin/env bash
# Installs the fuzzer, and fails if the AFL++ inside it is not under the Apache licence.
#
# `cargo-afl` says Apache-2.0 in every version, but that covers only its own code. It brings the
# source of AFL++, which changed to the AGPL in 5.00c. deny.toml does not allow the AGPL, and
# `cargo deny` does not see programs that `cargo install` builds. So a new version needs a look at
# that licence first.
set -euo pipefail

version=0.18.2 # AFL++ 4.40c
licence=c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 # Apache-2.0

cd "$(dirname "$0")/../.."
# Its own directory, because cargo-afl copies the source of AFL++ over that of any other version it
# installed before, and builds the mixture.
tools=$PWD/target/afl-tools
rm -rf "$tools"
XDG_DATA_HOME=$tools cargo install cargo-afl --version "$version" --locked --root "$tools"
# `cargo install` hides it when AFL++ does not build. Its version is missing here then.
if [ "$(XDG_DATA_HOME=$tools "$tools/bin/cargo-afl" afl --version)" != "cargo-afl $version (AFL++ version 4.40c)" ]; then
  echo "error: AFL++ did not build. To see why, run:" >&2
  echo "  XDG_DATA_HOME=$tools $tools/bin/cargo-afl afl config --build --force --verbose" >&2
  exit 1
fi
# The copy that was built.
echo "$licence  $tools/afl.rs/AFLplusplus/LICENSE" | sha256sum --check --strict -
# The plugins for GCC are under the GPL. They are built where the headers of GCC's plugins are.
find "$tools/afl.rs" -name 'afl-gcc-*.so' -delete

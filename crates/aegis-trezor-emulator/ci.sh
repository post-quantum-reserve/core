#!/usr/bin/env bash
# Fetch one pinned emulator and run every case against it:
#
#   bash ci.sh <T2B1|T3B1|T3T1|T2T1> <firmware>
#
# For a disposable x86-64 Ubuntu 26.04 machine: it installs packages.
set -euo pipefail
model=$1 firmware=$2
here=$(cd "$(dirname "$0")" && pwd)
name=trezor-emu-core-$model-v$firmware
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pin=$(grep -E "^[0-9a-f]{64}  ${name//./\\.}\$" "$here/emulators.sha256") || {
  echo "::error::No pinned SHA-256 for $name."
  exit 1
}

# The emulators load a window library even without a window: SDL 3 in the newest,
# SDL 2 in the others.
sudo apt-get update -q >/dev/null
sudo apt-get install -qy --no-install-recommends \
  libsdl2-2.0-0 libsdl2-image-2.0-0 libsdl3-0 libsdl3-image0 libjpeg62 >/dev/null

cargo build --locked --manifest-path "$here/Cargo.toml" --example emulators

curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$work/$name" \
  "https://data.trezor.io/dev/firmware/releases/emulators-new/$model/$name"
(cd "$work" && sha256sum --strict -c - <<<"$pin")

"$here/../../target/debug/examples/emulators" "$work/$name" "$model" "$firmware"

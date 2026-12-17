#!/usr/bin/env bash
# Offline by default after acquiring the reviewed MIT package.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
obtain() {
  if [[ -n ${AEGIS_CACHE:-} ]]; then
    cp "$AEGIS_CACHE/$1" "$1"
  else
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 -o "$1" "$2"
  fi
}
name=embit-0.8.0.tar.gz
obtain "$name" "https://files.pythonhosted.org/packages/83/88/b054b00ade6d2a41749e15976cdcec4b7ec4656ac1cb917ce3de395528d1/$name"
python3 -I -B -S "$src/dependency.py" "$name" "$work/deps"
run() {
  python3 -I -B -S -c '
import runpy, sys
src, module, deps = sys.argv[1:]
sys.path[:0] = [src, deps]
sys.argv = [module]
runpy.run_path(src + "/" + module, run_name="__main__")
' "$src" "$1" "$work/deps"
}
run adapter.py
run test_gate.py
if [[ -z ${EMULATOR:-} ]]; then
  echo 'Offline replay only. Set EMULATOR to the absolute pinned external target for live regtest.'
  exit 0
fi
[[ "$EMULATOR" = /* && -f "$EMULATOR" ]]
core=bitcoin-29.0-x86_64-linux-gnu.tar.gz
obtain "$core" "https://bitcoincore.org/bin/bitcoin-core-29.0/$core"
echo "a681e4f6ce524c338a105f214613605bac6c33d58c31dc5135bbc02bc458bb6c  $core" | sha256sum -c -
tar -xzf "$core" bitcoin-29.0/bin/bitcoind bitcoin-29.0/bin/bitcoin-cli
export PATH="$work/bitcoin-29.0/bin:$PATH" HOME="$work"
run run.py
if [[ -n ${AEGIS_OUTPUT:-} ]]; then
  mkdir "$AEGIS_OUTPUT"
  cp one.json two.json three.json "$AEGIS_OUTPUT/"
fi

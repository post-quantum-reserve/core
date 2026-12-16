#!/usr/bin/env bash
# Linux x86_64 with curl, sha256sum, tar, xz, zstd, Python 3, binutils and a C linker.
set -euo pipefail
# Inherited search paths could substitute other compiled modules for the ones audited below.
unset LEAN_PATH LEAN_SRC_PATH LEAN_SYSROOT
export LC_ALL=C LEAN_NUM_THREADS=3
[[ $(uname -sm) == 'Linux x86_64' ]]
src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
obtain() {
  local name=$1 hash=$2 url=$3
  if [[ -n ${AEGIS_ARCHIVES:-} ]]; then
    cp "$AEGIS_ARCHIVES/$name" "$name"
  else
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 600 "$url" -o "$name"
  fi
  echo "$hash  $name" | sha256sum -c -
}

rev=72cffaefbd014bdc9dea1765251eb851cf02914a
obtain lean.tar.zst 7289597a44543246c9227b8cae501767e095ce17f6d448b95fc4a8dc97268f6d https://releases.lean-lang.org/lean4/v4.35.0/lean-4.35.0-linux.tar.zst
obtain engine.tar.gz 1ee79172d812ae5423ef6510dfb6e1bb28a95eba59cb0fa662321dd51914f673 "https://codeload.github.com/google-deepmind/code-verification/tar.gz/$rev"
tar --zstd -xf lean.tar.zst
tar -xzf engine.tar.gz --strip-components=1 "code-verification-$rev/arm64-semantics" \
  "code-verification-$rev/third_party/iris-lean-391b22c6"
export PATH="$work/lean-4.35.0-linux/bin:$PATH"
lean --version

install_rust() {
  local pkg="$1-1.90.0-$2-unknown-linux-gnu"
  obtain "$pkg.tar.xz" "$3" "https://static.rust-lang.org/dist/2025-09-18/$pkg.tar.xz"
  tar -xf "$pkg.tar.xz"
  "$pkg/install.sh" --prefix="$work/rust" --disable-ldconfig
  rm -rf "$pkg"
}
install_rust rustc x86_64 48c2a42de9e92fcae8c24568f5fe40d5734696a6f80e83cc6d46eef1a78f13c9
install_rust rust-std x86_64 663f4ab7945b392d5e5294dec1b050a66820a20e86f084ec37eeb0f2f7ff5569
install_rust rust-std aarch64 4952abb7d9d3ed7cea4f7ea44dcb23dc67631fae4ac44a5f059b90a4b5e9223f
export PATH="$work/rust/bin:$PATH"
rustc -Vv
for opt in 0 3; do
  rustc -Dwarnings --test -C opt-level="$opt" "$src/payment.rs" -o tests
  ./tests
done
rustc -Dwarnings --crate-type lib --target aarch64-unknown-linux-gnu -O --emit=obj "$src/payment.rs" -o payment.o
python3 - "$src/Amounts.lean" <<'PYTHON'
import ast, pathlib, re, subprocess, sys

def inspect(flag):
    return subprocess.check_output(["readelf", flag, "payment.o"], text=True)

# Require a unique executable section, a whole-section symbol and no fixups.
sections = re.findall(r"^\s*\[\s*(\d+)\] \.text\.amounts\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)\s+00\s+AX\s", inspect("-SW"), re.M)
(index, offset, size), = sections
symbol, = [line.split() for line in inspect("-sW").splitlines() if line.endswith(" amounts")]
if symbol[1:-1] != ["0000000000000000", "12", "FUNC", "GLOBAL", "DEFAULT", index]:
    sys.exit("unexpected amounts symbol")
if int(size, 16) != 12 or re.search(r"\.rela?\.text\.amounts", inspect("-rW")):
    sys.exit("unexpected code length or relocation")
start = int(offset, 16)
code = pathlib.Path("payment.o").read_bytes()[start:start+12]
line, = [s for s in pathlib.Path(sys.argv[1]).read_text().splitlines() if s.startswith("def image :")]
expected = bytes(ast.literal_eval(line.split(":=", 1)[1].strip()))
if code != expected:
    sys.exit("Rust output differs from Lean image")
print("Matched amounts:", code.hex())
PYTHON
cd "$work/arm64-semantics/Arm64"
lake build Arm64
# Compile each proof module, then audit the compiled declarations in a separate
# process. Printed `#print axioms` lines are informational only.
mkdir "$work/olean"
check_module() (
  local module=$1
  shift
  export LEAN_PATH="$work/olean:$work/arm64-semantics/Arm64/.lake/build/lib/lean"
  cd "$work/olean"
  cp "$src/$module.lean" .
  lean -DwarningAsError=true -o "$module.olean" "$module.lean"
  lean -DwarningAsError=true --run "$src/Audit.lean" "$module" "$@"
)
check_module Payment quot:Aegis.exact none:Aegis.boundaries
check_module Amounts std:Aegis.amounts std:Aegis.runImage quot:Aegis.belowImage
if [[ ${AEGIS_PROOFLIB:-0} == 1 ]]; then
  cd ../ProofLib
  lake build ProofLib.VDec.V2
  echo 'import ProofLib.VDec.V2' > "$work/Smoke.lean"
  lake env lean "$work/Smoke.lean"
fi

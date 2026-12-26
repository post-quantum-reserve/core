#!/usr/bin/env bash
# Linux x86_64 with curl, sha256sum, tar, xz, zstd, Python 3, binutils and a C linker.
set -euo pipefail
# Inherited search paths could substitute other compiled modules for the ones audited below.
# A `lake env` shell also exports toolchain overrides that Lake honours ahead of PATH.
unset LEAN_PATH LEAN_SRC_PATH LEAN_SYSROOT LEAN LEAN_GITHASH LEAN_CC LEAN_AR LAKE \
  LAKE_HOME LAKE_OVERRIDE_LEAN ELAN_TOOLCHAIN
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
  local pkg="$1-$version-$2-unknown-linux-gnu"
  obtain "$pkg.tar.xz" "$3" "https://static.rust-lang.org/dist/$released/$pkg.tar.xz"
  tar -xf "$pkg.tar.xz"
  "$pkg/install.sh" --prefix="$work/rust-$version" --disable-ldconfig
  rm -rf "$pkg"
}
version=1.90.0 released=2025-09-18
install_rust rustc x86_64 48c2a42de9e92fcae8c24568f5fe40d5734696a6f80e83cc6d46eef1a78f13c9
install_rust rust-std x86_64 663f4ab7945b392d5e5294dec1b050a66820a20e86f084ec37eeb0f2f7ff5569
install_rust rust-std aarch64 4952abb7d9d3ed7cea4f7ea44dcb23dc67631fae4ac44a5f059b90a4b5e9223f
export PATH="$work/rust-$version/bin:$PATH"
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
in_olean() (
  export LEAN_PATH="$work/olean:$work/arm64-semantics/Arm64/.lake/build/lib/lean"
  cd "$work/olean"
  "$@"
)
audit() { in_olean lean -DwarningAsError=true --run "$src/Audit.lean" "$@"; }
check_module() {
  cp "$src/$1.lean" "$work/olean/"
  in_olean lean -DwarningAsError=true -o "$1.olean" "$1.lean"
  audit "$@"
}
check_module Payment quot:Aegis.exact none:Aegis.boundaries
check_module Amounts std:Aegis.amounts std:Aegis.runImage quot:Aegis.belowImage
# Control: a module that forges `#print axioms` output and tries to end the audit
# from an initializer, over a theorem proved from a custom axiom, must fail.
cat > "$work/olean/Forged.lean" <<'LEAN'
import Lean
open Lean Elab Command
namespace Aegis
axiom forged : False
theorem exact : 1 = 2 := forged.elim
end Aegis
syntax (name := fakePrint) "#print " "axioms " ident : command
@[command_elab fakePrint] def fake : CommandElab := fun stx =>
  logInfo m!"'{stx[2].getId}' depends on axioms: [propext, Quot.sound]"
#print axioms Aegis.exact
initialize do
  if ← System.FilePath.pathExists "Forged.olean" then
    IO.println "'Aegis.exact' depends on axioms: [propext, Quot.sound]"
    IO.Process.exit 0
LEAN
in_olean lean -DwarningAsError=true -o Forged.olean Forged.lean
if audit Forged quot:Aegis.exact > "$work/forged.log" 2>&1; then
  cat "$work/forged.log"
  echo 'Audit accepted a forged module' >&2
  exit 1
fi
cat "$work/forged.log"
grep -Fx "'Aegis.exact' depends on axioms: [Aegis.forged]" "$work/forged.log"
echo 'Forged module rejected'
# Control: an `unsafe def` can "prove" anything by calling itself, over no unusual axioms.
# The audit must reject it because it is not a theorem.
cat > "$work/olean/Unsafe.lean" <<'LEAN'
set_option linter.defProp false in
unsafe def Aegis.planted : 1 = 2 := Aegis.planted
LEAN
in_olean lean -DwarningAsError=true -o Unsafe.olean Unsafe.lean
if audit Unsafe none:Aegis.planted > "$work/unsafe.log" 2>&1; then
  cat "$work/unsafe.log"
  echo 'Audit accepted an unsafe definition' >&2
  exit 1
fi
cat "$work/unsafe.log"
grep -Fx 'Aegis.planted: not a theorem' "$work/unsafe.log"
echo 'Unsafe definition rejected'
if [[ ${AEGIS_PROOFLIB:-0} == 1 ]]; then
  cd ../ProofLib
  lake build ProofLib.VDec.V2
  echo 'import ProofLib.VDec.V2' > "$work/Smoke.lean"
  lake env lean "$work/Smoke.lean"
fi

mkdir "$work/guard"
cd "$work/guard"
cp "$src/guard/"*.lean "$src/guard/guard.rs" .
check_guard() {
  rustc -Vv
  for opt in 0 3; do
    rustc -Dwarnings --test -C opt-level="$opt" guard.rs -o tests
    ./tests
  done
  rustc -Dwarnings --crate-type lib --target aarch64-unknown-linux-gnu -O --emit=obj guard.rs
  python3 "$src/guard/check.py" "$1.lean"
}
check_guard Guard
version=1.91.0 released=2025-10-30
install_rust rustc x86_64 a7169e8cb6174af2f45717703370363d8de82ce55f6ccba185893045b9370874
install_rust rust-std x86_64 89e6520b16c12b43526440298d2da0dcb70747c5cc2d0b8e47d39b5da9aeef49
install_rust rust-std aarch64 ff23dc81f796d64e34e866a44fd0bcae726e34014835369b8f9393a544167eca
export PATH="$work/rust-$version/bin:$PATH"
check_guard Upgrade

export LEAN_PATH="$PWD:$work/arm64-semantics/Arm64/.lake/build/lib/lean"
for module in Reference Guard Upgrade Witness; do
  lean -DwarningAsError=true -o "$module.olean" "$module.lean" | tee "$module.log"
done
for pair in Guard:guarded Upgrade:Upgrade.guarded Witness:witnesses; do
  module=${pair%:*}
  name=PaymentGuard.${pair#*:}
  grep -Fx "'$name' depends on axioms: [propext, Classical.choice, Quot.sound]" "$module.log"
  leanexport "$module" -- "$name" > "$module.ndjson"
  leanchecker --from-export "$module.ndjson"
  con-ron --verified --jobs=2 "$module.ndjson"
done

# Pin the exported arithmetic definition and its dependencies, separately from proof replay.
expected=${AEGIS_STATUS_SHA256:-4f57e325aac5205bf86e7754fbf0cc0a26139eeb06564eb61aae5d353e21b1bc}
for module in Reference Guard Upgrade Witness; do
  leanexport "$module" -- PaymentGuard.status > status.ndjson
  echo "$expected  status.ndjson" | sha256sum -c -
done
# Same theorem name and text, same proof, changed underlying cap rule.
mkdir control
(
  cd control
  export LEAN_PATH="$PWD"
  for mode in original changed; do
    cp ../Reference.lean Probe.lean
    if [[ $mode == changed ]]; then
      sed -i 's/fee ≤ f/fee < f/' Probe.lean
    fi
    echo 'theorem probe (i p c f d : Nat) : PaymentGuard.status i p c f d = PaymentGuard.status i p c f d := rfl' >> Probe.lean
    lean -o Probe.olean Probe.lean
    leanexport Probe -- probe > probe.ndjson
    con-ron --verified --jobs=2 probe.ndjson
    leanexport Probe -- PaymentGuard.status > status.ndjson
    digest=$(sha256sum status.ndjson)
    if [[ $mode == original ]]; then
      [[ ${digest%% *} == "$expected" ]]
    else
      [[ ${digest%% *} != "$expected" ]]
      echo 'Changed cap definition detected under identical probe theorem'
    fi
  done
)

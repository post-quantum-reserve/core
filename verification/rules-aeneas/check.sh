#!/usr/bin/env bash
# Translates the Rust named below to Lean again, compares the result with the committed
# Generated.lean, then builds the proofs, checks their axioms and checks the proofs again.
#
# usage: check.sh            fail if Generated.lean is out of date or a proof fails
#        check.sh --bless    write the new translation to Generated.lean first
#
# Needs the tools from install.sh on PATH.
set -euo pipefail

bless=false
case "${1-}" in
  "") ;;
  --bless) bless=true ;;
  *) echo "usage: check.sh [--bless]" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "=== Checking what the tools will read ==="
# None of these files is G1-locked, so refuse here what could make this check prove something else.
python3 -I - "$here" "$tmp/modules" <<'PY'
import json, os, re, subprocess, sys
from pathlib import Path

here, modules = map(Path, sys.argv[1:])
root = here.parents[1]
crate = root / "crates" / "core-types"

def refuse(message):
    sys.exit(f"error: {message}")

# Charon must see the code that users build. A Cargo config, a toolchain file, a build script, a
# dependency (it can bring a macro) or options for Charon in Cargo.toml can give it other code. Cargo reads
# the first two from the folder that a user is in, so allow them nowhere in the repository.
for path, dirs, files in os.walk(root):
    for name in {".cargo", "rust-toolchain", "rust-toolchain.toml"}.intersection(dirs + files):
        refuse(f"{path}/{name} can change what is translated or what users build")
    dirs[:] = set(dirs) - {".git", ".lake", "target"}
# The job runs only when a file in these folders changes, so none may be a link to a file elsewhere.
for folder in crate, root / "lean", here:
    if folder.resolve() != root.resolve() / folder.relative_to(root):
        refuse(f"{folder} is a link, or is in one, so a change to its target would not be checked")
    for path, dirs, files in os.walk(folder):
        for name in dirs + files:
            if name != ".lake" and os.path.islink(os.path.join(path, name)):
                refuse(f"{path}/{name} is a link, so a change to its target would not be checked")
        if ".lake" in dirs:
            dirs.remove(".lake")
metadata = subprocess.run(["cargo", "metadata", "--no-deps", "--locked", "--format-version=1"],
                          cwd=crate, check=True, stdout=subprocess.PIPE).stdout
package = next(p for p in json.loads(metadata)["packages"]
               if (crate / "Cargo.toml").samefile(p["manifest_path"]))
# Cargo builds a program too, such as src/main.rs, and Charon would then keep that instead of the library.
extra = [t["src_path"] for t in package["targets"] if t["kind"][0] not in ("test", "bench", "example")
         and not (t["kind"] == ["lib"] and (crate / "src" / "lib.rs").samefile(t["src_path"]))]
extra += [d["name"] for d in package["dependencies"] if d["kind"] != "dev"]
extra += ["package.metadata"] if package["metadata"] else []
if extra:
    refuse(f"core-types may have only its library, with no build script, dependencies or metadata: {extra}")

# Code that runs while a proof file is built could change the compiled statements or the tools. No
# proof needs it, so refuse the usual words for it, also in comments, to keep this simple. A word can
# start right after another token, as in `0run_cmd`, so do not ask for a word boundary before it.
runs_code = re.compile(r"#eval|\[\s*(?:builtin_)?init\b|(?:Lean|IO|unsafe|extern|implemented_by"
                       r"|native_decide|(?:builtin_)?initialize|d?simproc\w*|elab|elab_rules|\w+_elab"
                       r"|run_(?:cmd|elab|meta|tac|conv))\b")
folders = [here, *filter(Path.is_dir, (root / "lean").iterdir())]
# A module name must belong to one file. leanchecker takes A.B.lean for A/B.lean, and Lean prints some
# names without quotes, so A.B/_hyg.lean and A/B/_hyg.lean are both A.B._hyg. So allow no such dots.
for folder in folders:
    for path in folder.rglob("*.lean"):
        name = path.relative_to(folder)
        if ".lake" not in name.parts and not re.fullmatch(r"(\w+/)*\w+\.lean", str(name), re.ASCII):
            refuse(f"use only letters, digits and _ in the name of {path}")

# Generated.lean is not locked. It is compared with a new translation before anything is built.
generated = here / "RulesAeneas" / "Generated.lean"

def imports(paths):
    """What each file imports, read by the function that Lake uses to find out what to build."""
    answers = json.loads(subprocess.run(["lean", "--deps-json", *paths], cwd=here, check=True,
                                        stdout=subprocess.PIPE).stdout)["imports"]
    for path, answer in zip(paths, answers, strict=True):
        if answer["errors"]:
            refuse(f"{path}: Lean cannot read the imports: {answer['errors'][0]}")
        yield path, [i["module"] for i in answer["result"]["imports"]]

def locked(path):
    return path.name.endswith("Spec.lean") or path.name == "Axioms.lean" and path.parent in folders

todo = {here / "Axioms.lean", here / "RulesAeneas.lean", *(here / "RulesAeneas").rglob("*.lean")}
seen = {}
while todo:
    for path in todo:
        folder = next(f for f in folders if path.is_relative_to(f))
        seen[path] = ".".join(path.relative_to(folder).with_suffix("").parts)
        found = runs_code.search(path.read_text(encoding="utf-8"))
        if found and not locked(path) and path != generated:
            refuse(f"{path} may not run code while it is built, so do not use this word: {found[0]}")
    now, todo = sorted(todo), set()
    for path, names in imports(now):
        for name in names:
            if not re.fullmatch(r"\w+(\.\w+)*", name, re.ASCII):
                refuse(f"{path}: use only letters, digits and _ in the name of the import {name}")
            for file in (f / (name.replace(".", "/") + ".lean") for f in folders):
                if file.is_file():
                    todo.add(file)
                    if path.name.endswith("Spec.lean") and not locked(file) and file != generated:
                        refuse(f"{path} is locked, but it imports {file}, which is not")
    todo -= seen.keys()

# Every module of this repository that the proofs use. The two at the top declare no theorem.
top = {"Axioms", "RulesAeneas"}
modules.write_text("".join(f"{name}\n" for name in sorted(set(seen.values()) - top)))
PY

echo "=== Translating core-types ==="
# Every function in the list of claims in Axioms.lean must be here. Charon follows calls, so everything
# that these use is translated too. `--start-from` takes a method of a type by its path, as for `div_rem`.
# The form `{core_types::u256::U256}::div_rem` fails. -Ztrace-macros reports what every macro_rules!
# macro reads and writes, for the check below. A profile in Cargo.toml can turn off the overflow checks, so
# turn them on.
translate() { # <target> <new folder>
  mkdir "$2"
  (cd "$here/../../crates/core-types" && CARGO_TARGET_DIR="$2/target" charon cargo --preset=aeneas \
    --rustc-arg=-Ztrace-macros --rustc-arg=-Coverflow-checks=on \
    --start-from core_types::emission::scheduled_supply_after \
    --start-from core_types::emission::subsidy_at_height \
    --start-from core_types::merkle::domain_merkle_root \
    --start-from '{impl core_types::codec::Wire for core_types::codec::BlockHeader}::read' \
    --start-from core_types::u256::U256::div_rem \
    --start-from core_types::asert::compress \
    --start-from core_types::asert::expand \
    --dest-file "$2/generated.llbc" -- --locked --target "$1" --message-format=json) > "$2/compiler.json" \
    || { python3 -I -c 'import json, sys
for line in sys.stdin: print((json.loads(line).get("message") or {}).get("rendered") or "")' < "$2/compiler.json"; exit 1; }
}
# The compiler works out array lengths, `const` blocks and more before Charon reads the code, so Charon shows
# only the result for one system. So translate for the system of the released programs, and once more for one
# that differs from it as much as possible, also in the size of usize.
translate x86_64-unknown-linux-musl "$tmp/release"
translate i686-pc-windows-gnu "$tmp/other"
# These two agree on much that a third system answers in another way. So the source may not ask how or for
# what it is compiled, in any file that the compiler read. Without a name from the standard library it can do
# that only with the words below: the rest of what Rust always has in scope depends on the size of usize at
# most. debug_assert! is code that a release build leaves out. Another file, such as /proc/self/environ or
# .git/HEAD, can tell the source the same. And a #[no_mangle] function named bcmp replaces the one that
# compares arrays in the finished program, which no translation shows. A macro can take a word from where it
# is allowed and write cfg!(panic = "abort") with it, so no macro may read or write any of these.
if [ -n "$(find "$here/../.." -name .lake -prune -o -name $'*\n*' -print -quit)" ]; then
  echo "error: a file name with a line break hides a file from this check" >&2
  exit 1
fi
python3 -I - "$here/../.." "$tmp/release" <<'PY'
import json, re, sys
from pathlib import Path

root, out = (Path(arg).resolve() for arg in sys.argv[1:])
asks = re.compile(r"\b(?:std|core|alloc|extern|cfg\w*|env|option_env|file|include(?:_str|_bytes)?|stringify"
                  r"|debug_assert\w*|(?:size|align)_of\w*|(?:to|from)_(?:ne_bytes|[bl]e)"
                  r"|unsafe|no_mangle|export_name|link_section|(?:global_)?asm)\b")
allowed = re.compile(r'#\[cfg\((?:test|kani)\)\]|\bcore-types\b|\bcore::(?:cmp::Ordering|sync::atomic)\b'
                     r'|\binclude_str!\("\.\./\.\./\.\./vectors/\w+\.json"\)', re.ASCII)
files = {name for deps in (out / "target").rglob("core_types-*.d")
         for name in re.findall(r"^(\S.*):$", deps.read_text(encoding="utf-8"), re.M)}
if "crates/core-types/src/lib.rs" not in files:
    sys.exit("error: cannot tell which source files were translated")
for name in sorted(files):
    if (not re.fullmatch(r"crates/core-types/src/(\w+/)*\w+\.rs", name, re.ASCII)
            or (root / name).resolve() != root / name):
        sys.exit(f"error: core-types may not read {name}, which is not one of its source files")
    if found := asks.search(allowed.sub(" ", (root / name).read_text(encoding="utf-8"))):
        sys.exit(f"error: {name}: {found[0]} can give users other code than the code that is proved. The rules may use"
                 " this word, also in a comment, only as in #[cfg(test)], #[cfg(kani)], core::cmp::Ordering,"
                 " core::sync::atomic or a test vector")
messages = [json.loads(line).get("message") for line in (out / "compiler.json").read_text("utf-8").splitlines()]
macros = [m["children"] for m in messages if m and m["message"] == "trace_macro"]
if not macros:
    sys.exit("error: cannot tell what the macros of core-types do")
for call in macros:
    for step in call:
        if found := asks.search(step["message"]):
            sys.exit(f"error: {found[0]} in a macro of core-types can give users other code than the code that is"
                     f" proved:\n{call[0]['message']}\n{step['message']}")
PY
# Aeneas writes what it finds in the Rust into the Lean file as it is. So `impl X<'/', '-'>` starts a comment
# there, and a name such as λ is a keyword. The rules need neither.
python3 -I - "$tmp/release/generated.llbc" <<'PY'
import json, re, sys
from pathlib import Path

def plain(item):
    name = item["Ident"][0] if "Ident" in item else item.get("name")
    if isinstance(name, str) and not re.fullmatch(r"'?\w+", name, re.ASCII):
        sys.exit(f"error: use only letters, digits and _ in the names of the translated Rust, not {name!r}")
    return item

llbc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"), object_hook=plain)
del llbc["translated"]["target_information"]  # the sizes of all types, used or not
if '"Char"' in json.dumps(llbc):
    sys.exit("error: the translated Rust may not use a char")
PY
for folder in "$tmp/release" "$tmp/other"; do
  aeneas -emit-json -backend lean "$folder/generated.llbc" -dest "$folder/out"
done
if ! diff -u "$tmp/release/out/Generated.lean" "$tmp/other/out/Generated.lean"; then
  echo "error: the translated Rust gives other code on 32-bit Windows than in the released programs" >&2
  exit 1
fi
# A function elsewhere in the Rust can have the same name in Lean as one of these, or even the same path,
# if it is inside another function. So list the ones that Charon found by looking up the paths above, as the
# compiler does for users. Axioms.lean then compares them with the claims.
python3 -I - "$tmp/release/generated.llbc" "$tmp/release/out/translation.json" "$tmp/started" <<'PY'
import json, sys
from pathlib import Path

llbc, translation = (json.loads(Path(arg).read_text(encoding="utf-8")) for arg in sys.argv[1:3])
started = {f["def_id"] for f in llbc["translated"]["fun_decls"] if f and f["item_meta"]["started_from"]}
Path(sys.argv[3]).write_text("".join(
    f"{f['lean_name']} {f['rust_name']}\n" for f in translation["functions"]
    if f["def_id"] in started and "loop" not in f), encoding="utf-8")
PY
# Aeneas does not escape a double quote, so a string in the Rust could end early and go on as Lean code.
# The rules need no strings. Names from the Rust can mislead Lean too, but they cannot run code, so
# Axioms.lean checks them after the build.
if grep '"' "$tmp/release/out/Generated.lean" | grep -vxE '@\[reducible, rust_trait_impl "[][A-Za-z0-9_:<>@, ]+"\]'; then
  echo "error: the translated Rust may not use a string" >&2
  exit 1
fi

if $bless; then
  cp "$tmp/release/out/Generated.lean" "$here/RulesAeneas/Generated.lean"
elif ! diff -u "$here/RulesAeneas/Generated.lean" "$tmp/release/out/Generated.lean"; then
  echo "error: Generated.lean is out of date. Run check.sh --bless and check the proofs." >&2
  exit 1
fi

echo "=== Building the proofs ==="
cd "$here"
# --no-cache and the variable: compile Mathlib and Aeneas here instead of downloading built files.
export MATHLIB_NO_CACHE_ON_UPDATE=1
# Aeneas's lakefile builds differently when CI is set. Always set it, so every machine does the same.
export CI=true
lake build --no-cache
lake exe axioms "$tmp/used" "$tmp/started"
# Compare the list of modules from above with the ones that Lean really loaded.
grep -qx RulesAeneas "$tmp/used"
if missed=$(grep -vxF -e RulesAeneas -f "$tmp/modules" "$tmp/used"); then
  echo "error: the proofs use a module that the first check did not see:" $missed >&2
  exit 1
fi

echo "=== Checking the proofs again ==="
# A Lean file can run code while it compiles, and that code can add a theorem without a valid proof.
# So give every module of this repository that the proofs use to the kernel once more, one at a time:
# leanchecker reads a name as a prefix, and it crashes on more than one module. That rules out
# RulesAeneas.lean, so Axioms.lean refuses any declaration there.
xargs -P 4 -n 1 lake env leanchecker < "$tmp/modules"
echo "All modules accepted."

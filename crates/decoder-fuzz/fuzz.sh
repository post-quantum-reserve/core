#!/usr/bin/env bash
# Fuzzes every decoder at once for a number of seconds, one process for each target.
#
#     crates/decoder-fuzz/fuzz.sh <seconds> <directory>
#
# Run install.sh once before. <directory>/corpus/<target>/ holds the
# inputs to start from and gets those that reached new code, so a later run goes on from there.
# Fails if any input broke a rule, took too long or used too much memory. Those inputs are then in
# <directory>/failures/.
set -euo pipefail

seconds=${1:?usage: fuzz.sh <seconds> <directory>}
dir=${2:?usage: fuzz.sh <seconds> <directory>}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
cd "$(dirname "$0")/../.."
# Only the version from install.sh: another one can be under another licence. By its path, because
# cargo looks for `cargo afl` in ~/.cargo/bin first. So set CARGO as cargo does for its commands.
export CARGO=cargo XDG_DATA_HOME=$PWD/target/afl-tools
afl=$XDG_DATA_HOME/bin/cargo-afl
if [ "$("$afl" afl --version || true)" != "cargo-afl 0.18.2 (AFL++ version 4.40c)" ]; then
  echo "error: run crates/decoder-fuzz/install.sh first" >&2
  exit 1
fi
targets=(parts transaction block message)

# `cargo afl` also turns on overflow checks and debug assertions, so an overflow that a release
# build would hide is a crash here.
"$afl" afl build --release --locked -p decoder-fuzz --features afl --target-dir target/afl
fuzzer=target/afl/release/decoder-fuzz-afl
tool=target/afl/release/decoder-fuzz
cmin=$(ls "$XDG_DATA_HOME"/afl.rs/rustc-*/afl.rs-0.18.2/afl/bin/afl-cmin.awk)
# Instrumented programs also run without the fuzzer.
"$tool" seeds "$dir/corpus"

export AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
# An input from an older corpus that fails now must count as a failure, not stop the start.
export AFL_CRASHING_SEEDS_AS_NEW_CRASH=1
rm -rf "$dir/out" "$dir/failures"
mkdir -p "$dir/out"
pids=()
for target in "${targets[@]}"; do
  # At most 1 s and 512 MiB for one input, and inputs of at most 64 KiB.
  "$afl" afl fuzz -i "$dir/corpus/$target" -o "$dir/out/$target" -V "$seconds" \
    -x "$dir/corpus/dictionary" -t 1000 -m 512 -G 65536 -- "$fuzzer" "$target" > "$dir/out/$target.log" 2>&1 &
  pids+=("$!")
done

failed=0
for i in "${!targets[@]}"; do
  target=${targets[$i]}
  if ! wait "${pids[$i]}"; then
    echo "error: the fuzzer of $target stopped early:" >&2
    tail -n 30 "$dir/out/$target.log" >&2
    failed=1
    continue
  fi
  found="$dir/out/$target/default"
  grep -E '^(execs_done|execs_per_sec|corpus_count|edges_found|total_edges|stability|saved_crashes|saved_hangs) ' \
    "$found/fuzzer_stats" | sed "s/^/$target /"
  for input in "$found"/crashes/id* "$found"/hangs/id*; do
    if [ -f "$input" ]; then
      mkdir -p "$dir/failures/$target"
      # GitHub refuses to store a file with a colon in its name.
      name=$(basename "$input")
      cp "$input" "$dir/failures/$target/${name//:/_}"
      failed=1
    fi
  done
  # AFL++ leaves out an input of the corpus that takes too long at the start, and goes on. Only its
  # log says so.
  log="$dir/out/$target.log"
  while IFS= read -r name; do
    mkdir -p "$dir/failures/$target"
    cp "$found/queue/$name" "$dir/failures/$target/start_${name//:/_}"
  done < <(sed -nE "/Attempting dry run with/{s/.*with '(.*)'\.\.\..*/\1/;h}; /results in a timeout/{g;p}" "$log")
  if grep -qE 'results in a timeout|Skipped [0-9]+ test cases' "$log"; then failed=1; fi
  # Keeps the smallest set of inputs that reaches the same code. Not with `cargo afl cmin`: the
  # Python script behind it keeps nothing in 4.40c and still says that all went well. The bash one
  # is 20 times slower.
  AFL_PATH=$(dirname "$cmin") "$cmin" -i "$found/queue" -o "$dir/out/$target/smallest" -t 1000 -m 512 \
    -- "$PWD/$fuzzer" "$target" > "$dir/out/$target.cmin.log" 2>&1
  if [ -z "$(ls "$dir/out/$target/smallest")" ]; then
    echo "error: no input of $target was kept" >&2
    exit 1
  fi
  rm -rf "${dir:?}/corpus/$target"
  mv "$dir/out/$target/smallest" "$dir/corpus/$target"
done

if [ "$failed" -ne 0 ]; then
  echo "error: fuzzing failed. Try an input again with:" >&2
  echo "  cargo run -p decoder-fuzz --bin decoder-fuzz -- check <target> <file>" >&2
  if [ -d "$dir/failures" ]; then find "$dir/failures" -type f >&2; fi
  exit 1
fi

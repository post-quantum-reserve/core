#!/usr/bin/env bash
# Run the promise machine that run.sh built: breaks | run FIRST COUNT | show SEED
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec java -Djava.library.path="$here/../../../../target/promises/debug" -cp "$(cat "$here/../build/promises-path.txt")" promises.MainKt "$@"

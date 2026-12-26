#!/usr/bin/env bash
# Run a pinned, checksum-verified Gradle for the Aegis Android builds.
#
#   aegis/android/gradle.sh <gradle arguments…>
#   aegis/android/gradle.sh --extract-to DIR   (verified Gradle home in DIR/gradle-<version>)
#
# Downloads the Gradle distribution once into a cache. Every run checks a
# copy of it against the SHA-256 pinned here and runs a fresh extraction. Dependency verification (each project's
# gradle/verification-metadata.xml) and the licence check
# (scripts/check_gradle_licences.py) run first, so no unpinned or
# non-allowlisted artifact is resolved.
set -euo pipefail

version=8.14.3
# Published by Gradle at https://services.gradle.org/distributions/gradle-8.14.3-bin.zip.sha256
sha256=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# Gradle takes these files too, some in place of the .kts files that are reviewed.
other=$(cd "$here" && find . -name build -prune -o \( \( -name '*.gradle' -o -name '*.gradle.dcl' -o -name gradle-daemon-jvm.properties \) ! -type d -o -name buildSrc \) -print)
if [ -n "$other" ]; then
  echo "gradle.sh: Gradle would read these files, which are not part of this build. Remove them:" $other >&2
  exit 1
fi
python3 "$root/scripts/check_gradle_licences.py"

cache="${AEGIS_GRADLE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/aegis-gradle}"
mkdir -p "$cache"
zip="$cache/gradle-$version-bin.zip"
if [ ! -f "$zip" ]; then
  curl -fsSL --retry 3 -o "$zip.part" "https://services.gradle.org/distributions/gradle-$version-bin.zip"
  mv "$zip.part" "$zip"
fi
# Nothing in the cache is trusted: copy the zip into a fresh directory,
# check the copy against the pin, and run Gradle from that extraction only.
work=$(mktemp -d "$cache/run.XXXXXX")
trap 'rm -rf "$work"' EXIT
cp "$zip" "$work/gradle.zip"
if ! echo "$sha256  $work/gradle.zip" | sha256sum -c --quiet -; then
  rm -f "$zip"
  echo "gradle.sh: cached Gradle $version does not match the pinned SHA-256; removed it, run again to download." >&2
  exit 1
fi
if [ "${1:-}" = "--extract-to" ]; then
  # For callers that need the verified distribution's jars (restart-test).
  dest="${2:?--extract-to needs a directory}"
  rm -rf "$dest/gradle-$version"
  mkdir -p "$dest"
  unzip -q "$work/gradle.zip" -d "$dest"
  exit 0
fi
(cd "$work" && unzip -q gradle.zip)
"$work/gradle-$version/bin/gradle" -Dorg.gradle.dependency.verification=strict "$@"

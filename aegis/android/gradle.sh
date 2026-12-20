#!/usr/bin/env bash
# Run a pinned, checksum-verified Gradle for the Aegis Android builds.
#
#   aegis/android/gradle.sh <gradle arguments…>
#
# Downloads the Gradle distribution once into a cache, checks it against the
# SHA-256 pinned here, then runs it. Dependency verification (each project's
# gradle/verification-metadata.xml) and the licence check
# (scripts/check_gradle_licences.py) run first, so no unpinned or
# non-allowlisted artifact is resolved.
set -euo pipefail

version=8.14.3
# Published by Gradle at https://services.gradle.org/distributions/gradle-8.14.3-bin.zip.sha256
sha256=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
python3 "$root/scripts/check_gradle_licences.py"

cache="${AEGIS_GRADLE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/aegis-gradle}"
home="$cache/gradle-$version"
if [ ! -x "$home/bin/gradle" ]; then
  mkdir -p "$cache"
  zip="$cache/gradle-$version-bin.zip"
  curl -fsSL --retry 3 -o "$zip.part" "https://services.gradle.org/distributions/gradle-$version-bin.zip"
  echo "$sha256  $zip.part" | sha256sum -c --quiet -
  mv "$zip.part" "$zip"
  rm -rf "$home"
  (cd "$cache" && unzip -q "$zip")
  rm -f "$zip"
fi
exec "$home/bin/gradle" -Dorg.gradle.dependency.verification=strict "$@"

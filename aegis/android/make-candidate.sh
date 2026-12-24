#!/usr/bin/env bash
# Sign the unsigned release APK with a key that is made here and thrown away,
# check the result against the unsigned build, and write the gate's build.json.
#
#   ANDROID_HOME=/path/to/sdk aegis/android/make-candidate.sh UNSIGNED.apk SECOND_SHA256 OUT_DIR
#
# Android installs only signed files. Nobody keeps this key, so nobody can
# make an update that Android accepts over the app: to change versions,
# uninstall first. A release for real funds is signed with the maintainer's
# own key instead (README.md, "Signing a release (maintainer)").
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
own="${1:?unsigned APK}" second="${2:?digest of the second build}" out="${3:?output directory}"
apksigner="${ANDROID_HOME:?}/build-tools/35.0.0/apksigner"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

unsigned=$(sha256sum "$own" | cut -d' ' -f1)
if [[ "$unsigned" != "$second" ]]; then
  echo "The second build gave $second, this one is $unsigned." >&2
  exit 1
fi
password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
keytool -genkeypair -alias throwaway -keystore "$work/key.p12" -storetype PKCS12 -storepass "$password" \
  -keyalg EC -groupname secp256r1 -validity 3650 -dname "CN=Aegis test build (key thrown away)"
KEY_PASS="$password" "$apksigner" sign --alignment-preserved --v1-signing-enabled false --v4-signing-enabled false \
  --ks "$work/key.p12" --ks-pass env:KEY_PASS --out "$out/aegis-test.apk" "$own"
"$apksigner" verify --print-certs "$out/aegis-test.apk" | tee "$work/certs"
python3 -I "$here/../../scripts/verify_aegis_apk.py" "$out/aegis-test.apk" "$own"
cert=$(sed -nE 's/.*certificate SHA-256 digest: ([0-9a-f]{64})$/\1/p' "$work/certs")
[[ "$cert" =~ ^[0-9a-f]{64}$ ]] || { echo "Expected exactly one certificate." >&2; exit 1; }
signed=$(sha256sum "$out/aegis-test.apk" | cut -d' ' -f1)
printf '{"check": "build", "passed": true, "open": {}, "accepted": {}, "notes": [], "apk_sha256": "%s", "unsigned_sha256": "%s", "certificate_sha256": "%s"}\n' \
  "$signed" "$unsigned" "$cert" >"$out/build.json"
echo "aegis-test.apk $signed"

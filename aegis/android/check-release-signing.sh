#!/usr/bin/env bash
# Sign the unsigned release APK the way README.md tells the maintainer to, but
# with a throwaway key, and check that verify_aegis_apk.py accepts the result
# and refuses a changed copy.
#
#   ANDROID_HOME=/path/to/sdk aegis/android/check-release-signing.sh UNSIGNED.apk
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
own="${1:?usage: check-release-signing.sh UNSIGNED.apk}"
verify="$here/../../scripts/verify_aegis_apk.py"
apksigner="${ANDROID_HOME:?}/build-tools/35.0.0/apksigner"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

keytool -genkeypair -alias throwaway -keystore "$work/throwaway.p12" -storetype PKCS12 \
  -storepass throwaway -keyalg EC -groupname secp256r1 -validity 1 -dname "CN=Throwaway CI key"
"$apksigner" sign --alignment-preserved --v1-signing-enabled false --v4-signing-enabled false \
  --ks "$work/throwaway.p12" --ks-pass pass:throwaway --out "$work/signed.apk" "$own"
"$apksigner" verify --verbose --print-certs "$work/signed.apk"
python3 -I "$verify" "$work/signed.apk" "$own"

# A validly signed APK with one changed byte in a native library must fail.
python3 -I - "$own" "$work/changed.apk" <<'PY'
import sys
import zipfile
data = bytearray(open(sys.argv[1], "rb").read())
info = zipfile.ZipFile(sys.argv[1]).getinfo("lib/arm64-v8a/libaegis_jni.so")
data[data.index(b"\x7fELF", info.header_offset) + 9] ^= 1  # an ELF padding byte
open(sys.argv[2], "wb").write(data)
PY
"$apksigner" sign --alignment-preserved --v1-signing-enabled false --v4-signing-enabled false \
  --ks "$work/throwaway.p12" --ks-pass pass:throwaway --out "$work/changed-signed.apk" "$work/changed.apk"
if python3 -I "$verify" "$work/changed-signed.apk" "$own"; then
  echo "verify_aegis_apk.py accepted a changed APK." >&2
  exit 1
fi
echo "Release signing check: passed."

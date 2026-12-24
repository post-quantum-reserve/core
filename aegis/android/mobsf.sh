#!/usr/bin/env bash
# Scan an APK with MobSF in a container that has no network, so nothing about
# the app leaves this machine.
#
#   aegis/android/mobsf.sh APK OUT.json
set -euo pipefail
apk="${1:?usage: mobsf.sh APK OUT.json}" out="${2:?usage: mobsf.sh APK OUT.json}"
# opensecurity/mobile-security-framework-mobsf:v4.7.1
image=opensecurity/mobile-security-framework-mobsf@sha256:1b45341273da0e3e520a979903b5c75a5814d165e31e3093fe20540ae70dec96
name="mobsf-$$"
docker pull -q "$image" >/dev/null
docker run -d --rm --name "$name" --network none -e MOBSF_API_KEY=local "$image" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
api() { docker exec "$name" curl -sSf -H "Authorization: local" "$@"; }
for _ in $(seq 60); do
  api -o /dev/null http://localhost:8000/api_docs 2>/dev/null && break
  sleep 2
done
docker cp -q "$apk" "$name:/tmp/aegis.apk"
api -F file=@/tmp/aegis.apk http://localhost:8000/api/v1/upload >/dev/null
api -m 900 --data "hash=$(md5sum "$apk" | cut -d' ' -f1)" http://localhost:8000/api/v1/scan >"$out"
test -s "$out"

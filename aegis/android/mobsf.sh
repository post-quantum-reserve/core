#!/usr/bin/env bash
# Scan an APK with MobSF in a container that has no network, so nothing about
# the app leaves this machine. The report also gets `java_files`, the classes that
# the decompiler wrote: MobSF does not say when it crashed half-way.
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
hash=$(md5sum "$apk" | cut -d' ' -f1)
work=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
api -m 900 --data "hash=$hash" http://localhost:8000/api/v1/scan >"$work/scan.json"
docker exec "$name" sh -c 'cd ~/.MobSF/uploads/"$1"/java_source && find . -name "*.java" -size +0' - "$hash" >"$work/files"
python3 -I - "$work/scan.json" "$work/files" >"$out" <<'EOF'
import json, sys
scan = json.load(open(sys.argv[1]))
scan["java_files"] = sorted(x.strip()[2:-len(".java")].replace("/", ".") for x in open(sys.argv[2]))
json.dump(scan, sys.stdout)
EOF

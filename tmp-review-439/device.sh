#!/usr/bin/env bash
# Install crafted copies of a tiny signed APK on an emulator and print whose certificate Android records.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); work=$(mktemp -d); cd "$work"
bt="$ANDROID_HOME/build-tools/35.0.0"
cat > AndroidManifest.xml <<'M'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.sigtest" android:versionCode="1">
<uses-sdk android:minSdkVersion="30" android:targetSdkVersion="35"/><application android:hasCode="false" android:label="sigtest"/></manifest>
M
"$bt/aapt2" link -I "$ANDROID_HOME/platforms/android-35/android.jar" --manifest AndroidManifest.xml -o raw.apk
"$bt/zipalign" -f 4 raw.apk own.apk
mkdir keys
for k in official attacker; do keytool -genkeypair -alias $k -keystore keys/$k.p12 -storetype PKCS12 -storepass throwaway -keyalg EC -groupname secp256r1 -validity 30 -dname "CN=$k test key" 2>/dev/null; done
PYTHONPATH="$here" python3 - <<'P'
from sigblock import *
O,A=Key('keys/official.p12'),Key('keys/attacker.p12'); a=Apk(open('own.apk','rb').read()); d=a.dig
o3=v3signer(O,d,24,MAX); x=lambda lo,hi=MAX: v3signer(A,d,lo,hi); o2=block([v2signer(O,d)]); a2=block([v2signer(A,d)])
def java(b):
    h=0
    for c in b: h=(31*h+(c-256 if c>127 else c))&0xffffffff
    return f"{h:x}"
cases={'1-official':[(V2,o2),(V3,block([o3]))],'2-attacker':[(V2,a2),(V3,block([x(24)]))],
 '3-v3-attacker-then-official':[(V2,o2),(V3,block([x(24),o3]))],'4-v3-official-then-attacker':[(V2,o2),(V3,block([o3,x(24)]))],
 '5-v3-attacker33-then-official':[(V2,o2),(V3,block([x(33),o3]))],
 '6-v2-attacker-v3-official':[(V2,a2),(V3,block([o3]))],'7-v2-garbage-v3-official':[(V2,b'zz'*400),(V3,block([o3]))],
 '8-v3-trailing-bytes':[(V2,o2),(V3,block([o3])+b'x'*50)],
 '9-v31-attacker-added':[(V2,o2),(V3,block([o3])),(V31,block([x(33)]))]}
for n,p in cases.items(): open(n+'.apk','wb').write(a.build(p))
open('hashes','w').write(f"official {java(O.cert)}\nattacker {java(A.cert)}\n")
P
cat hashes
echo "SDK $(adb shell getprop ro.build.version.sdk) release $(adb shell getprop ro.build.version.release)"
for f in 1-*.apk 2-*.apk 9-*.apk; do
  adb uninstall org.example.sigtest >/dev/null 2>&1 || true
  r=$(adb install "$f" 2>&1 | tr '\r\n' '  ' || true)
  sig=$(adb shell dumpsys package org.example.sigtest | grep -m1 -oE 'signatures:\[[0-9a-f, ]*\]' || true)
  who=$(awk -v s="$sig" 'index(s,$2){print $1}' hashes | tr '\n' ' ')
  c=$("$bt/apksigner" verify --print-certs "$f" 2>/dev/null | grep -oE 'CN=[a-z]+' | tr '\n' ' ' || true)
  v=$(python3 -I "$here/../tree/scripts/verify_aegis_apk.py" "$f" own.apk | head -1 | cut -c1-90 || true)
  echo "CASE $f | script: $v | apksigner prints: ${c:-nothing} | installed as: ${who:-not installed} $sig | ${r:0:230}"
done

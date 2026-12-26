#!/usr/bin/env python3
"""Compare what a built Aegis APK can reach with the reviewed list.

    ANDROID_HOME=/path/to/sdk python3 scripts/aegis_apk_surface.py APK
    ANDROID_HOME=/path/to/sdk python3 scripts/aegis_apk_surface.py APK --bless
    ANDROID_HOME=/path/to/sdk python3 scripts/aegis_apk_surface.py APK --result OUT.json

It reads the finished APK, not the source, and writes down five things:

* the whole compiled manifest (permissions, features, activities, receivers,
  what other apps can open, backup and debug switches) and every XML resource;
* every file in the APK besides classes.dex, without its size. A second dex file
  is a new line: code in it could call what the app inherits without being seen;
* every class outside the APK that the app's bytecode names, except plain
  Java and Kotlin helpers: Android, network, TLS, process, reflection and
  class-loading classes. For a few broad classes, each method it calls,
  and each method the app's own classes inherit and call;
* the same again for each package by itself (`uses`), because the Kotlin
  library already names web and reflection classes that the app must not use,
  and how many classes each library package has, so that the app's code cannot
  hide in one;
* the system functions and libraries that the native library imports.

The result must equal aegis/android/apk-surface.txt line for line. Nothing is
matched against a list of bad things, so a new permission, an extra receiver
or a new class such as android.webkit.WebView fails until a person reviews the
new list and commits it (--bless writes it). FORBIDDEN lines fail even then.

Limits. Code can reach a class by a name built at run time. The app's own
classes may not use the reflection that this needs. The native
library imports `syscall`, which can do anything the app may do. The recorded
network run (aegis/android/network-test) covers what this cannot see.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REVIEWED = ROOT / "aegis" / "android" / "apk-surface.txt"
BUILD_TOOLS = "35.0.0"

# Never part of Aegis, whatever the reviewed list says. Matched against whole
# lines, so --bless cannot let one through by accident.
FORBIDDEN = [
    r'manifest .*uses-permission.*android\.permission\.(READ|WRITE|GET)_(CONTACTS|SMS|CALL_LOG|CALENDAR|ACCOUNTS|EXTERNAL_STORAGE)\b.*',
    r'manifest .*android\.permission\.(RECORD_AUDIO|ACCESS_(FINE|COARSE|BACKGROUND)_LOCATION|SEND_SMS|RECEIVE_SMS|READ_PHONE_STATE'
    r'|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|QUERY_ALL_PACKAGES|MANAGE_EXTERNAL_STORAGE|BIND_ACCESSIBILITY_SERVICE'
    r'|BIND_DEVICE_ADMIN|BIND_NOTIFICATION_LISTENER_SERVICE|PACKAGE_USAGE_STATS)\b.*',
    r'manifest .*(debuggable|testOnly|usesCleartextTraffic|sharedUserId)\b.*',
    r'manifest .*allowBackup=(?!false( |$)).*',
    r'class (android\.webkit|android\.telephony|android\.location|android\.accounts|android\.accessibilityservice|dalvik\.system)\..*',
    r'class android\.app\.DownloadManager.*',
    r'class java\.lang\.ProcessBuilder.*',
    r'method android\.system\.Os\.(socket|connect|sendto|execve?|dup2)',
    r'method android\.(content\.Context|app\.Activity)\.(bindService|startService|startForegroundService|createPackageContext)',
    r'method android\.app\.PendingIntent\.get(Foreground)?Service',
    r'method inherited\.(bindService|startService|startForegroundService|createPackageContext)',
    # What the libraries name for their own use, the app's own classes may not.
    r'uses org\.continuon\.aegis (android\.webkit|dalvik|java\.lang\.(reflect|invoke|ClassLoader|Runtime|Process|ProcessBuilder)'
    r'|java\.nio\.channels|java\.util\.(jar|ServiceLoader|ResourceBundle)|java\.net\.(URL|Http|Jar|Datagram|Multicast|ServerSocket|Proxy)'
    r'|javax\.net\.ssl\.Https)\S*',
    r'uses org\.continuon\.aegis java\.lang\.Class\.(forName|newInstance|get(Declared|Enclosing)?(Method|Constructor|Field|Class)(es|s|Loader)?|getResource\w*)',
    r'uses org\.continuon\.aegis (java\.lang\.System\.load|invoke-.*)',
    r'native .* (socket|connect|sendto|getaddrinfo|execve|execvp|fork|posix_spawnp?|dlopen|system|popen)$',
]

# Outside classes that cannot reach the phone or the network. The rest is listed.
PLAIN = re.compile(r"(java\.(lang|util|io|math|text|time|nio)|kotlin)(\.|$)")
NOT_PLAIN = re.compile(r"java\.lang\.(Process|ProcessBuilder|Runtime|ClassLoader|System|reflect|invoke)\b"
                       r"|java\.nio\.channels|java\.util\.(prefs|logging|jar|ServiceLoader|ResourceBundle)|java\.io\.Object")
# Classes that can do harmless and harmful things: their methods are listed too.
APP = "org.continuon.aegis."
METHODS_OF = {"android.system.Os", "java.lang.System", "java.lang.ClassLoader", "java.lang.Class",
              "android.content.Context", "android.content.ContentResolver", "android.app.Activity",
              "android.app.PendingIntent"}


class Bad(Exception):
    pass


def manifest_lines(dump: str) -> list[str]:
    """One line per element of an `aapt2 dump xmltree`: its path and attributes.

    Line numbers are dropped: they move with every comment in the source."""
    out: list[str] = []
    path: list[tuple[int, str]] = []
    for raw in dump.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        text = raw.strip()
        if text.startswith("N: "):
            continue
        if m := re.fullmatch(r"E: (\S+) \(line=\d+\)", text):
            while path and path[-1][0] >= indent:
                path.pop()
            path.append((indent, m[1]))
            out.append("/".join(name for _, name in path))
        elif (m := re.fullmatch(r"A: (?:http://schemas\.android\.com/apk/res/android:)?([A-Za-z0-9_.:]+)"
                                r"(?:\(0x[0-9a-f]+\))?=(.*)", text)) and out:
            value = re.sub(r' \(Raw: ".*"\)$', "", m[2])
            out[-1] += f" {m[1]}={value}"
        else:
            raise Bad(f"unexpected line from aapt2: {raw!r}")
    if not out:
        raise Bad("aapt2 printed no elements")
    return out


def dex_types(dex: bytes) -> tuple[set[str], set[str], set[str]]:
    """(class names used, class names defined, METHODS_OF methods used) in one classes.dex."""
    if dex[:4] != b"dex\n" or len(dex) < 0x70:
        raise Bad("not a dex file")
    string_size, string_off, type_size, type_off = struct.unpack_from("<4I", dex, 0x38)
    method_size, method_off = struct.unpack_from("<2I", dex, 0x58)
    class_size, class_off = struct.unpack_from("<2I", dex, 0x60)

    def string(i: int) -> str:
        if i >= string_size:
            raise Bad("dex string index out of range")
        pos = struct.unpack_from("<I", dex, string_off + 4 * i)[0]
        while dex[pos] & 0x80:  # the length, a uleb128
            pos += 1
        return dex[pos + 1:dex.index(b"\0", pos + 1)].decode("utf-8", "surrogatepass")

    def name(i: int) -> str | None:
        d = string(struct.unpack_from("<I", dex, type_off + 4 * i)[0]).lstrip("[")
        return d[1:-1].replace("/", ".") if d.startswith("L") else None

    names = [name(i) for i in range(type_size)]
    defined = {names[struct.unpack_from("<I", dex, class_off + 32 * i)[0]] for i in range(class_size)}
    # Which methods each class in this file has itself.
    own = set()
    for i in range(class_size):
        pos = struct.unpack_from("<I", dex, class_off + 32 * i + 24)[0]
        if not pos:
            continue

        def number() -> int:  # a uleb128
            nonlocal pos
            value = shift = 0
            while True:
                b = dex[pos]
                pos += 1
                value |= (b & 0x7F) << shift
                shift += 7
                if b < 0x80:
                    return value

        fields, direct, virtual = number() + number(), number(), number()
        for _ in range(2 * fields):
            number()
        for count in (direct, virtual):
            index = 0
            for _ in range(count):
                index += number()
                own.add(index)
                number(), number()
    methods = set()
    for i in range(method_size):
        owner, _, called = struct.unpack_from("<2HI", dex, method_off + 8 * i)
        # `startActivity` on MainActivity names MainActivity, which only inherits it.
        inherited = (names[owner] or "").startswith(APP) and names[owner] in defined and i not in own
        if names[owner] in METHODS_OF or inherited:
            methods.add(f"{'inherited' if inherited else names[owner]}.{string(called)}")
    return {n for n in names if n}, {n for n in defined if n}, methods


# A class name in an instruction of `dexdump -d`, with the member it names.
NAMED = re.compile(r"(?:^|[ ,])\[*L([^;, ]+);(?:\.([^: ]+):\S*)? // (method|type|field)@")


def listed(name: str) -> bool:
    return bool(NOT_PLAIN.match(name) or not PLAIN.match(name))


def package(name: str) -> str:
    return ".".join(name.split(".")[:-1][:3])


def dex_uses(dump: str, classes: int) -> set[tuple[str, str, str]]:
    """(class, class it names, method called or "") from `dexdump -d` of one dex file."""
    out: set[tuple[str, str, str]] = set()
    own, seen = "", 0
    for line in dump.splitlines():
        if m := re.fullmatch(r"  Class descriptor  : 'L(.+);'", line):
            own = m[1].replace("/", ".")
            seen += 1
        elif m := re.fullmatch(r"  Superclass        : 'L(.+);'|    #\d+ +: 'L(.+);'", line):
            out.add((own, (m[1] or m[2]).replace("/", "."), ""))
        elif m := re.match(r"[0-9a-f]+: [^|]*\|[0-9a-f]{4,}: (\S+)(.*)", line):
            if m[1].startswith(("invoke-custom", "invoke-polymorphic", "const-method")):
                out.add((own, "invoke-by-handle", ""))
            elif not m[1].startswith("const-string") and (n := NAMED.search(m[2])):
                out.add((own, n[1].replace("/", "."), n[2] if n[3] == "method" else ""))
    # A text in the app that looks like a header must not move code to another class.
    if seen != classes:
        raise Bad(f"dexdump printed {seen} classes of {classes}")
    return out


def uses(named: set[tuple[str, str, str]], defined: set[str]) -> list[str]:
    """What each package names outside the APK, one line each."""
    out = set()
    for own, name, method in named:
        if name in defined:
            continue
        if name in METHODS_OF and method:
            out.add(f"uses {package(own)} {name}.{method}")
        elif listed(name):
            out.add(f"uses {package(own)} {name}")
    return sorted(out)


def app_classes(apk: zipfile.ZipFile) -> set[str]:
    """The app's own classes, without those inside another: a decompiler writes one file for each."""
    dexes = [data for n in apk.namelist() if (data := apk.read(n))[:4] == b"dex\n"]
    return {n for data in dexes for n in dex_types(data)[1] if n.startswith(APP) and "$" not in n}


def native_imports(readelf: str) -> list[str]:
    """Imported functions and libraries from `readelf -W --dyn-syms -d`."""
    out = set()
    for line in readelf.splitlines():
        if m := re.search(r"\bUND\s+([^\s@]+)(@\S+)?(\s+\(\d+\))?\s*$", line):
            out.add(m[1])
        elif m := re.search(r"\(NEEDED\).*\[(.+)\]", line):
            out.add("library:" + m[1])
        elif "(RPATH)" in line or "(RUNPATH)" in line:
            raise Bad("the native library sets a library search path")
    if not any(x.startswith("library:") for x in out):
        raise Bad("readelf printed no libraries")
    return sorted(out)


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True, errors="surrogateescape").stdout


def surface(apk: Path, aapt2: str) -> list[str]:
    out: list[str] = []
    dexdump = str(Path(aapt2).with_name("dexdump"))
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        if len(names) != len(set(names)):
            raise Bad("a file name appears twice in the APK")
        out += [f"file {n}" for n in sorted(names) if n != "classes.dex"]
        if "classes.dex" not in names:
            raise Bad("no classes.dex in the APK")
        for xml in ["AndroidManifest.xml"] + sorted(n for n in names if n.startswith("res/") and n.endswith(".xml")):
            kind = "manifest" if xml == "AndroidManifest.xml" else xml
            lines = manifest_lines(run(aapt2, "dump", "xmltree", "--file", xml, str(apk)))
            # The version changes with every release and grants nothing.
            out += [f"{kind} " + re.sub(r" version(Code|Name)=(\"[^\"]*\"|\S+)", "", line) for line in lines]
        used: set[str] = set()
        defined: set[str] = set()
        called: set[str] = set()
        named: set[tuple[str, str, str]] = set()
        # Any dex the APK carries, wherever it is and whatever its name.
        for n in names:
            data = z.read(n)
            if data[:4] == b"dex\n":
                u, d, m = dex_types(data)
                used |= u
                defined |= d
                called |= m
                with tempfile.TemporaryDirectory() as tmp:
                    f = Path(tmp) / "classes.dex"
                    f.write_bytes(data)
                    named |= dex_uses(run(dexdump, "-d", str(f)), len(d))
            elif re.fullmatch(r"classes\d*\.dex", n):
                raise Bad(f"{n} is not a dex file")
        out += [f"class {n}" for n in sorted(used - defined) if listed(n)]
        out += [f"method {m}" for m in sorted(called)]
        # The app's own code and the two libraries it ships; no other package.
        packages = Counter(package(n) for n in defined)
        out += [f"package {p}" + ("" if p + "." == APP else f" {n} classes") for p, n in sorted(packages.items())]
        out += uses(named, defined)
        with tempfile.TemporaryDirectory() as tmp:
            for n in sorted(names):
                if z.read(n)[:4] == b"\x7fELF":
                    f = Path(tmp) / "lib.so"
                    f.write_bytes(z.read(n))
                    out += [f"native {n} {s}" for s in native_imports(run("readelf", "-W", "--dyn-syms", "-d", str(f)))]
    return out


def forbidden(lines: list[str]) -> list[str]:
    return [line for line in lines if any(re.fullmatch(p, line) for p in FORBIDDEN)]


def judge(found: list[str], reviewed: list[str]) -> list[str]:
    """Every reason to refuse; empty if the APK is as reviewed."""
    out = [f"never allowed: {line}" for line in forbidden(found)]
    a, b = list(found), list(reviewed)
    for line in b:
        if line in a:
            a.remove(line)
        else:
            out.append(f"reviewed, but not in the APK: {line}")
    out += [f"in the APK, but not reviewed: {line}" for line in a]
    if not out and found != reviewed:
        out.append("the same lines in another order")
    return out


HEADER = "# What the release APK can reach. Written by scripts/aegis_apk_surface.py --bless; review every change.\n"


def main(argv: list[str]) -> int:
    match argv:
        case [apk]:
            bless, out = False, None
        case [apk, "--bless"]:
            bless, out = True, None
        case [apk, "--result", out]:
            bless = False
        case _:
            apk = "-"
    if apk.startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    aapt2 = os.environ.get("AAPT2") or f"{os.environ['ANDROID_HOME']}/build-tools/{BUILD_TOOLS}/aapt2"
    try:
        found = surface(Path(apk), aapt2)
    except Bad as e:
        print(f"REFUSED: {e}")
        return 1
    if bless:
        if bad := forbidden(found):
            print("\n".join(f"never allowed: {line}" for line in bad))
            return 1
        REVIEWED.write_text(HEADER + "\n".join(found) + "\n")
        print(f"wrote {REVIEWED}")
        return 0
    reviewed = [x for x in REVIEWED.read_text().splitlines() if x and not x.startswith("#")]
    problems = judge(found, reviewed)
    if out:  # for aegis_release_gate.py
        Path(out).write_text(json.dumps({
            "check": "surface", "passed": not problems, "open": {f"line {i}": p for i, p in enumerate(problems, 1)},
            "accepted": {}, "apk_sha256": hashlib.sha256(Path(apk).read_bytes()).hexdigest(),
            "notes": ["permission " + m[1] for x in found if (m := re.search(r'uses-permission name="([^"]+)"', x))]}, indent=2) + "\n")
    if problems:
        print("\n".join(problems))
        print(f"REFUSED: {len(problems)} difference(s) from {REVIEWED.relative_to(ROOT)}.")
        return 1
    print(f"OK: the APK matches the reviewed list ({len(found)} lines).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

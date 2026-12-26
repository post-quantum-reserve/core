#!/usr/bin/env python3
"""Licence gate for the Aegis Android Gradle builds (issue #270, lesson L-261215-enhj).

`cargo deny` sees only the Cargo graph. The Android app and its JNI smoke
test resolve Gradle plugins and Maven artifacts, which this script checks:

1. Each Gradle project under aegis/android has gradle/verification-metadata.xml
   (SHA-256 for every artifact, so Gradle's strict verification refuses any
   artifact that is not listed) and sets strict verification. The projects
   are named in PROJECTS; a settings file or a buildSrc anywhere else under
   aegis/android fails, since nothing here would check that build.
2. Every component listed there has an entry in aegis/android/gradle-licences.json
   whose SPDX expression the deny.toml allowlist satisfies, or a named
   build-tool exception with a reason (a component that runs only inside the
   build, such as the Kotlin compiler's own libraries), and the table names
   nothing the metadata does not.
3. With --shipped FILE (written by each project's shippedComponents task),
   every component on the app's compile or runtime classpath, or the smoke
   test's, is allowlisted outright: no build-tool exception may be code that
   is compiled against or shipped.

    python3 scripts/check_gradle_licences.py
    python3 scripts/check_gradle_licences.py --shipped aegis/android/app/build/shipped-components.txt
    python3 scripts/check_gradle_licences.py --from-cache ~/.gradle/caches/modules-2/files-2.1

`--from-cache` prints a draft table from the POMs Gradle downloaded (with
parent POMs followed), for review before it is committed. It never edits the
table itself.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "aegis" / "android"
PROJECTS = [ANDROID, ANDROID / "jni-smoke"]
TABLE = ANDROID / "gradle-licences.json"
NS = "{https://schema.gradle.org/dependency-verification}"


def allowlist(deny: Path = ROOT / "deny.toml") -> set[str]:
    return set(tomllib.loads(deny.read_text())["licenses"]["allow"])


def satisfied(expr: str, allow: set[str]) -> bool:
    """An SPDX expression of ids joined by OR / AND, with parentheses.

    OR needs one allowed side; AND needs both. WITH (exceptions) and anything
    else unexpected is refused rather than guessed.
    """
    if re.sub(r"[()A-Za-z0-9.+\-\s]", "", expr):
        return False
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+", expr)
    pos = 0

    def atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(expr)
        t = tokens[pos]
        pos += 1
        if t == "(":
            v = disj()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError(expr)
            pos += 1
            return v
        if t in ("AND", "OR", "WITH", ")"):
            raise ValueError(expr)
        return t in allow

    def conj() -> bool:
        nonlocal pos
        v = atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            v = atom() and v
        return v

    def disj() -> bool:
        nonlocal pos
        v = conj()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            v = conj() or v
        return v

    try:
        v = disj()
    except ValueError:
        return False
    return v and pos == len(tokens)


# The only shape accepted: what each element may contain, and what must occur once.
# No trusted-artifacts, trusted-keys or ignored-keys: they let strict verification skip the pins.
CHILDREN = {"verification-metadata": {"configuration", "components"},
            "configuration": {"verify-metadata", "verify-signatures"},
            "components": {"component"}, "component": {"artifact"}, "artifact": {"sha256"}}
ONCE = {"verification-metadata": ("configuration", "components"),
        "configuration": ("verify-metadata", "verify-signatures")}


XML_DECL = b'<?xml version="1.0" encoding="UTF-8"?>'


def shape(el, name: str, metadata: Path) -> None:
    if el.tag != NS + name:
        raise ValueError(f"{metadata}: unexpected element {el.tag!r}")
    tags = [c.tag for c in el]
    for once in ONCE.get(name, ()):
        if tags.count(NS + once) != 1:
            raise ValueError(f"{metadata}: <{name}> needs exactly one <{once}>")
    for c in el:
        local = c.tag.removeprefix(NS)
        if local not in CHILDREN.get(name, ()):
            raise ValueError(f"{metadata}: <{local}> is not allowed in <{name}>")
        shape(c, local, metadata)


METADATA_ROOT = (
    '<verification-metadata xmlns="https://schema.gradle.org/dependency-verification" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
    'xsi:schemaLocation="https://schema.gradle.org/dependency-verification '
    'https://schema.gradle.org/dependency-verification/dependency-verification-1.3.xsd">')
VALUE = re.compile(r"[A-Za-z0-9._+\- ]+")


def canonical(tree, metadata: Path) -> bytes:
    """The bytes Gradle 8.14 writes for this (already shape-checked) tree."""
    def attrs(el, names: tuple[str, ...]) -> str:
        if tuple(el.attrib) != names or not all(VALUE.fullmatch(v) for v in el.attrib.values()):
            raise ValueError(f"{metadata}: <{el.tag.removeprefix(NS)}> needs exactly the attributes {names}")
        return "".join(f' {n}="{el.get(n)}"' for n in names)

    def text(el) -> str:
        if len(el) or el.text not in ("true", "false"):
            raise ValueError(f"{metadata}: <{el.tag.removeprefix(NS)}> must be true or false")
        return el.text

    config = tree.find(f"{NS}configuration")
    # Gradle always writes both, in this order.
    settings = [(n, text(config.find(f"{NS}{n}"))) for n in ONCE["configuration"]]
    lines = [XML_DECL.decode(), METADATA_ROOT, "   <configuration>"]
    lines += [f"      <{n}>{v}</{n}>" for n, v in settings]
    lines += ["   </configuration>", "   <components>"]
    for c in tree.find(f"{NS}components"):
        lines.append(f"      <component{attrs(c, ('group', 'name', 'version'))}>")
        for a in c:
            lines.append(f"         <artifact{attrs(a, ('name',))}>")
            for h in a:
                lines.append(f"            <sha256{attrs(h, ('value', 'origin'))}/>")
            lines.append("         </artifact>")
        lines.append("      </component>")
    lines += ["   </components>", "</verification-metadata>", ""]
    return "\n".join(lines).encode()


def components(metadata: Path) -> set[str]:
    # Check and parse the same bytes. Plain ASCII under a UTF-8 declaration
    # means the text checked below is the text every XML parser reads; a
    # UTF-16 file could hide "<!" from a byte search (DeepSeek on #366).
    raw = metadata.read_bytes()
    if not raw.startswith(XML_DECL) or not raw.isascii() or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", raw):
        raise ValueError(f"{metadata}: must be plain ASCII starting with {XML_DECL.decode()}")
    if re.search(rb"&|<[!?]", raw[len(XML_DECL):]):
        raise ValueError(f"{metadata}: entities, comments, CDATA and processing instructions are not allowed")
    tree = ET.fromstring(raw)
    # Gradle matches the raw tag name and ignores namespaces, so an
    # element in another (or no) namespace would be honoured but not checked.
    for el in tree.iter():
        if not isinstance(el.tag, str) or not el.tag.startswith(NS):
            raise ValueError(f"{metadata}: element {el.tag!r} is outside the Gradle verification namespace")
    shape(tree, "verification-metadata", metadata)
    config = tree.find(f"{NS}configuration")
    if config is None or config.findtext(f"{NS}verify-metadata") != "true":
        raise ValueError(f"{metadata}: verify-metadata must be true")
    # Last and decisive: the file must be byte for byte what Gradle itself
    # writes for the parsed content. Anything a parser could read in two ways
    # (processing instructions, references, odd whitespace, attributes the
    # checker doesn't model) changes the bytes and is refused, so the checker
    # and Gradle cannot disagree about what the file says (third bypass of
    # this kind on #366).
    if raw != canonical(tree, metadata):
        raise ValueError(f"{metadata}: not in the exact form Gradle writes; regenerate it with Gradle")
    out = set()
    for c in tree.iter(f"{NS}component"):
        coord = f"{c.get('group')}:{c.get('name')}:{c.get('version')}"
        artifacts = list(c.iter(f"{NS}artifact"))
        if not artifacts:
            raise ValueError(f"{metadata}: {coord} lists no artifact")
        for a in artifacts:
            sums = [h.get("value", "") for h in a.findall(f"{NS}sha256")]
            if not sums or not all(re.fullmatch(r"[0-9a-f]{64}", v) for v in sums):
                raise ValueError(f"{metadata}: {coord} {a.get('name')} has no valid sha256")
        out.add(coord)
    return out


def verification_mode(props: Path) -> str | None:
    """The single value of org.gradle.dependency.verification, or None when it
    is missing, set more than once (a later line would win in Gradle) or the
    file has bytes that Java and Python could read differently."""
    if not props.is_file():
        return None
    raw = props.read_bytes()
    # Java unescapes keys and joins continued lines, so a backslash can hide a
    # second setting from this parser. Python also ends lines and trims at
    # characters that Java does not (form feed, U+00A0). Refuse them all
    # rather than model them.
    if not raw.isascii() or re.search(rb"[\\\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", raw):
        return None
    text = raw.decode("ascii")
    values = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        key, _, value = _split(line)
        if key == "org.gradle.dependency.verification":
            values.append(value)
    return values[0] if len(values) == 1 else None


def _split(line: str) -> tuple[str, str, str]:
    m = re.match(r"([^=:\s]+)\s*([=:\s])\s*(.*)$", line)
    return (m.group(1), m.group(2), m.group(3).strip()) if m else (line, "", "")


def unchecked_projects(android: Path = ANDROID, projects=PROJECTS) -> list[str]:
    """Errors unless the Gradle builds under `android` are exactly `projects`.

    A settings file is what makes a directory a build of its own: without one
    Gradle uses the nearest parent's build and refuses a project not in it.
    buildSrc is the exception: run directly, it is a build with no settings
    file. A build with no metadata file verifies nothing, even in strict mode
    (all seen with Gradle 8.14.3).

    Any link is an error too, `android` itself included: the search does not
    follow links, so a build behind one would go unseen. That covers a link with
    no target yet, which os.walk lists as a file.

    Limit: Gradle 8 also runs a build whose settings file has another name when
    a command gives it with -c. This search does not see such a build.
    """
    links = [p for p in [android, *(Path(d) / n for d, dirs, files in os.walk(android) for n in dirs + files)]
             if p.is_symlink()]
    found = {Path(d) for d, _, files in os.walk(android)
             if Path(d).name == "buildSrc" or any(f.startswith("settings.gradle") for f in files)}
    return ([f"{p}: a link, which this checker does not follow" for p in sorted(links)]
            + [f"{p}: a Gradle project this checker does not cover; add it to PROJECTS"
               for p in sorted(found - set(projects))]
            + [f"{p}: listed in PROJECTS but has no settings.gradle file" for p in sorted(set(projects) - found)])


def check(projects=PROJECTS, table=TABLE, allow=None) -> list[str]:
    allow = allowlist() if allow is None else allow
    errors: list[str] = []
    seen: set[str] = set()
    for p in projects:
        meta = p / "gradle" / "verification-metadata.xml"
        props = p / "gradle.properties"
        if not meta.is_file():
            errors.append(f"{meta.relative_to(ROOT) if meta.is_relative_to(ROOT) else meta}: missing")
            continue
        if verification_mode(props) != "strict":
            errors.append(f"{props}: must set org.gradle.dependency.verification=strict, once")
        try:
            seen |= components(meta)
        except (ValueError, ET.ParseError) as e:
            errors.append(str(e))
    try:
        entries, exceptions = load(table)
    except (OSError, ValueError, KeyError) as e:
        return errors + [f"{table}: unreadable ({e})"]
    for c in sorted(seen):
        lic = entries.get(c)
        if lic is None:
            errors.append(f"{c}: no licence entry in {table.name}")
        elif not satisfied(lic, allow) and not exceptions.get(c, "").strip():
            errors.append(f"{c}: licence {lic!r} is not on the deny.toml allowlist")
    for c in sorted(set(entries) - seen):
        errors.append(f"{c}: in {table.name} but in no verification-metadata.xml")
    for c in sorted(set(exceptions) - set(entries)):
        errors.append(f"{c}: build-tool exception for a component with no licence entry")
    return errors


def load(table: Path) -> tuple[dict, dict]:
    doc = json.loads(table.read_text())
    return doc["components"], doc.get("build_tool_exceptions", {})


def check_shipped(shipped: Path, table=TABLE, allow=None) -> list[str]:
    allow = allowlist() if allow is None else allow
    try:
        entries, _ = load(table)
        comps = [l.strip() for l in shipped.read_text().splitlines() if l.strip()]
    except (OSError, ValueError, KeyError) as e:
        return [f"unreadable ({e})"]
    if not comps:
        return [f"{shipped}: lists no components (the classpath task did not run?)"]
    errors = []
    for c in comps:
        lic = entries.get(c)
        if lic is None or not satisfied(lic, allow):
            errors.append(f"{c}: on a compile or runtime classpath but licence {lic!r} is not on the deny.toml allowlist")
    return errors


# ---------------------------------------------------------------- draft table

SPDX = [
    (r"apache.*2|apache-2\.0|asl.*2", "Apache-2.0"),
    (r"\bmit\b", "MIT"),
    (r"bsd.*3|3-clause|new bsd|revised bsd", "BSD-3-Clause"),
    (r"bsd.*2|2-clause|simplified bsd", "BSD-2-Clause"),
    (r"\bisc\b", "ISC"),
    (r"zlib", "Zlib"),
]


def spdx(name: str, url: str) -> str:
    s = f"{name} {url}".lower()
    for pat, sid in SPDX:
        if re.search(pat, s):
            return sid
    return f"UNKNOWN({name.strip()}|{url.strip()})"


def pom_licences(cache: Path, g: str, a: str, v: str, depth=0) -> list[str]:
    poms = sorted((cache / g / a / v).glob("*/*.pom"))
    if not poms or depth > 10:
        return []
    root = ET.parse(poms[0]).getroot()
    ns = root.tag[: root.tag.index("}") + 1] if root.tag.startswith("{") else ""
    lics = [
        spdx(l.findtext(f"{ns}name") or "", l.findtext(f"{ns}url") or "")
        for l in root.iter(f"{ns}license")
    ]
    if lics:
        return lics
    parent = root.find(f"{ns}parent")
    if parent is None:
        return []
    return pom_licences(
        cache,
        parent.findtext(f"{ns}groupId") or g,
        parent.findtext(f"{ns}artifactId") or "",
        parent.findtext(f"{ns}version") or "",
        depth + 1,
    )


def draft(cache: Path) -> dict:
    seen: set[str] = set()
    for p in PROJECTS:
        meta = p / "gradle" / "verification-metadata.xml"
        if meta.is_file():
            seen |= components(meta)
    out = {}
    for c in sorted(seen):
        g, a, v = c.split(":")
        lics = sorted(set(pom_licences(cache, g, a, v)))
        out[c] = " OR ".join(lics) if lics else "UNKNOWN(no licence in POM)"
    return {"components": out}


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--from-cache":
        print(json.dumps(draft(Path(argv[1]).expanduser()), indent=2, sort_keys=True))
        return 0
    if len(argv) == 2 and argv[0] == "--shipped":
        errors = check_shipped(Path(argv[1]))
    elif argv:
        print(__doc__, file=sys.stderr)
        return 2
    else:
        errors = unchecked_projects() + check()
    for e in errors:
        print(f"gradle licences: {e}", file=sys.stderr)
    if errors:
        return 1
    print("gradle licences: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

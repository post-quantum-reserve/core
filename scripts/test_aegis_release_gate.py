"""Tests for the Aegis release gate: each bad app or scan must be refused."""
import contextlib
import copy
import datetime
import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

sys.path.insert(0, str(HERE))
import aegis_apk_surface as surface  # noqa: E402
import aegis_release_gate as gate  # noqa: E402

DAY = datetime.date(2026, 12, 24)
A = "http://schemas.android.com/apk/res/android:"
DUMP = f"""N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    A: package="org.example" (Raw: "org.example")
      E: uses-permission (line=6)
        A: {A}name(0x01010003)="android.permission.INTERNET" (Raw: "android.permission.INTERNET")
      E: application (line=16)
        A: {A}allowBackup(0x01010280)=false
          E: receiver (line=34)
            A: {A}name(0x01010003)="org.example.R" (Raw: "org.example.R")
      E: uses-feature (line=40)
"""


def dex(strings, types, classes=(), methods=()):
    """A minimal dex: string indices for types, type indices for classes
    (with the method indices each defines), (type, name) for methods."""
    head = 0x70
    string_ids, type_ids = head, head + 4 * len(strings)
    method_ids = type_ids + 4 * len(types)
    class_defs = method_ids + 8 * len(methods)
    data = class_defs + 32 * len(classes)
    body, offsets = b"", []
    for s in strings:
        offsets.append(data + len(body))
        body += bytes([len(s)]) + s.encode() + b"\0"
    defs = b""
    for t, own in classes:
        at = data + len(body)
        # No fields, no direct methods, then virtual ones: index step, flags, code.
        body += bytes([0, 0, 0, len(own)])
        last = 0
        for m in own:
            body += bytes([m - last, 1, 0])
            last = m
        defs += struct.pack("<8I", t, 0, 0, 0, 0, 0, at, 0)
    out = bytearray(b"dex\n039\0".ljust(head, b"\0"))
    struct.pack_into("<4I", out, 0x38, len(strings), string_ids, len(types), type_ids)
    struct.pack_into("<4I", out, 0x58, len(methods), method_ids, len(classes), class_defs)
    return bytes(out) + struct.pack(f"<{len(strings)}I", *offsets) + struct.pack(f"<{len(types)}I", *types) \
        + b"".join(struct.pack("<2HI", t, 0, n) for t, n in methods) + defs + body


def quietly(call, *args):
    """(exit code, what it printed)"""
    text = io.StringIO()
    with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
        return call(list(args)), text.getvalue()


# As dexdump 35 prints it.
DUMPED = """Class #0            -
  Class descriptor  : 'Lkotlin/io/Net;'
  Superclass        : 'Ljava/lang/Object;'
  Interfaces        -
0005e0: 2200 0100                              |0000: new-instance v0, Ljava/net/URL; // type@0001
Class #1            -
  Class descriptor  : 'Lorg/continuon/aegis/Main;'
  Superclass        : 'Landroid/app/Activity;'
  Interfaces        -
    #0              : 'Landroid/view/View$OnClickListener;'
0005f0: 1a00 0000                              |0000: const-string v0, "x, Landroid/webkit/WebView; // type@0009" // string@0000
0005f4: 7110 0100 0000                         |0002: invoke-static {v0}, Ljava/lang/Class;.forName:(Ljava/lang/String;)Ljava/lang/Class; // method@0001
0005fa: 6200 0100                              |0005: sget-object v0, Landroid/os/Build;.MODEL:Ljava/lang/String; // field@0001
0005fe: 1f00 0200                              |0007: check-cast v0, [Landroid/net/Uri; // type@0002
000602: 7010 0300 0000                         |0009: invoke-direct {v0}, Lkotlin/io/Net;.<init>:()V // method@0003
000608: fc10 0000 0000                         |000c: invoke-custom {v0}, call_site@0000
"""


class Surface(unittest.TestCase):
    def test_manifest_lines_keep_the_nesting_and_drop_line_numbers(self):
        self.assertEqual(surface.manifest_lines(DUMP), [
            'manifest package="org.example"',
            'manifest/uses-permission name="android.permission.INTERNET"',
            "manifest/application allowBackup=false",
            'manifest/application/receiver name="org.example.R"',
            "manifest/uses-feature",
        ])

    def test_a_line_aapt2_never_printed_before_is_refused(self):
        for bad in ("        T: 'text'\n", "", "        A: strange\n"):
            with self.assertRaises(surface.Bad):
                surface.manifest_lines(DUMP + bad if bad else bad)

    def test_dex_names_outside_classes_and_inherited_calls(self):
        strings = ["Landroid/system/Os;", "Lorg/continuon/aegis/Main;", "[Landroid/webkit/WebView;", "I", "socket", "startActivity", "home"]
        used, defined, methods = surface.dex_types(dex(
            strings, [0, 1, 2, 3], classes=[(1, [2])], methods=[(0, 4), (1, 5), (1, 6)]))
        self.assertEqual(used - defined, {"android.system.Os", "android.webkit.WebView"})
        self.assertEqual(defined, {"org.continuon.aegis.Main"})
        # home() is the app's own; startActivity() only looks like it.
        self.assertEqual(methods, {"android.system.Os.socket", "inherited.startActivity"})

    def test_what_each_package_uses(self):
        named = surface.dex_uses(DUMPED, 2)
        self.assertEqual(surface.uses(named, {"kotlin.io.Net", "org.continuon.aegis.Main"}), [
            "uses kotlin.io java.net.URL",
            "uses org.continuon.aegis android.app.Activity",
            "uses org.continuon.aegis android.net.Uri",
            "uses org.continuon.aegis android.os.Build",
            "uses org.continuon.aegis android.view.View$OnClickListener",
            "uses org.continuon.aegis invoke-by-handle",
            "uses org.continuon.aegis java.lang.Class.forName",
        ])
        with self.assertRaises(surface.Bad):  # a header that is not one, or a format this does not know
            surface.dex_uses(DUMPED, 1)
        with self.assertRaises(surface.Bad):
            surface.dex_uses("", 1)

    def apk(self, folder, files, name="a.apk"):
        with zipfile.ZipFile(Path(folder) / name, "w") as z:
            for n, data in files:
                z.writestr(n, data)
        return Path(folder) / name

    def test_a_whole_apk(self):
        code = dex(["Lorg/continuon/aegis/Main;", "Landroid/net/Uri;", "La/B;", "Ljava/lang/Runtime;"], [0, 1, 2, 3],
                   classes=[(0, []), (2, [])], methods=[])
        dumped = "  Class descriptor  : 'Lorg/continuon/aegis/Main;'\n  Class descriptor  : 'La/B;'\n"

        def run(tool, *args):
            return {"aapt2": DUMP, "dexdump": dumped, "readelf": " (NEEDED) x [libc.so]\n 1: 0 0 F G D UND write\n"}[Path(tool).name]
        files = [("AndroidManifest.xml", "x"), ("classes.dex", code), ("lib/x/l.so", b"\x7fELF")]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(surface, "run", run):
            lines = surface.surface(self.apk(tmp, files), "/sdk/aapt2")
            for want in ("file lib/x/l.so", "manifest manifest/application allowBackup=false", "class android.net.Uri", "class java.lang.Runtime",
                         "package a 1 classes", "package org.continuon.aegis", "native lib/x/l.so library:libc.so", "native lib/x/l.so write"):
                self.assertIn(want, lines)
            # Code under another name counts too.
            hidden = surface.surface(self.apk(tmp, files + [("assets/more", dex(
                ["La/C;", "La/D;", "Landroid/webkit/WebView;"], [0, 1, 2], classes=[(0, []), (1, [])], methods=[]))]), "/sdk/aapt2")
            self.assertIn("class android.webkit.WebView", hidden)
            self.assertIn("package a 3 classes", hidden)
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                twice = self.apk(tmp, files + [files[0]])
            for bad in (twice, self.apk(tmp, files[::2], "b.apk")):
                with self.assertRaises(surface.Bad):
                    surface.surface(bad, "/sdk/aapt2")

    def test_the_command_fails_on_a_difference(self):
        reviewed = [x for x in surface.REVIEWED.read_text().splitlines() if x and not x.startswith("#")]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", AAPT2="aapt2"):
            apk, out = Path(tmp) / "a.apk", Path(tmp) / "r.json"
            apk.write_bytes(b"apk")
            for lines, code in ((reviewed, 0), (reviewed + ["class android.x.Y"], 1)):
                with mock.patch.object(surface, "surface", lambda *_: lines):
                    self.assertEqual(quietly(surface.main, str(apk), "--result", str(out))[0], code)
                    self.assertEqual(quietly(surface.main, str(apk))[0], code)
                r = json.loads(out.read_text())
                self.assertEqual((r["passed"], r["apk_sha256"]), (code == 0, hashlib.sha256(b"apk").hexdigest()))

    def test_native_imports(self):
        text = """     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND write@LIBC (2)
     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND connect
     3: 0000000000001000     8 FUNC    GLOBAL DEFAULT   12 Java_x
 0x0000000000000001 (NEEDED)             Shared library: [libc.so]
"""
        self.assertEqual(surface.native_imports(text), ["connect", "library:libc.so", "write"])
        with self.assertRaises(surface.Bad):
            surface.native_imports("")
        with self.assertRaises(surface.Bad):
            surface.native_imports(text + " 0x1d (RUNPATH)  Library runpath: [/data/local/tmp]\n")

    def test_every_kind_of_difference_is_refused(self):
        reviewed = ["file a", "class android.net.Uri", "class android.net.Uri"]
        self.assertEqual(surface.judge(list(reviewed), reviewed), [])
        for found in (reviewed[:2], reviewed + ["class android.x.Y"], ["file b", *reviewed[1:]], reviewed[::-1]):
            self.assertTrue(surface.judge(found, reviewed), found)

    def test_some_lines_are_refused_even_when_reviewed(self):
        for line in (
            'manifest manifest/uses-permission name="android.permission.READ_CONTACTS"',
            'manifest manifest/uses-permission-sdk-23 name="android.permission.RECORD_AUDIO"',
            'manifest manifest/application/service permission="android.permission.BIND_ACCESSIBILITY_SERVICE"',
            "manifest manifest/application debuggable=true",
            "manifest manifest/application label=\"Aegis\" allowBackup=true theme=@0x1",
            "class android.webkit.WebView", "class android.location.LocationManager", "class dalvik.system.DexClassLoader",
            "class java.lang.ProcessBuilder", "method android.system.Os.connect", "method inherited.startService",
            "native lib/arm64-v8a/libaegis_jni.so connect", "native lib/arm64-v8a/libaegis_jni.so dlopen",
            *("uses org.continuon.aegis " + x for x in (
                "java.net.URL", "java.net.URLConnection", "java.net.HttpURLConnection", "javax.net.ssl.HttpsURLConnection", "java.net.DatagramSocket",
                "java.lang.Class.forName", "java.lang.Class.getMethod", "java.lang.Class.getDeclaredConstructors", "java.lang.Class.getClassLoader",
                "java.lang.reflect.Method", "java.lang.invoke.MethodHandles", "java.lang.ClassLoader.loadClass", "java.lang.Runtime",
                "java.lang.System.load", "android.webkit.WebView", "dalvik.system.InMemoryDexClassLoader", "invoke-by-handle")),
        ):
            self.assertEqual(surface.judge([line], [line]), [f"never allowed: {line}"])

    def test_the_reviewed_list_itself_has_none_of_them(self):
        lines = [x for x in surface.REVIEWED.read_text().splitlines() if not x.startswith("#")]
        self.assertEqual(surface.forbidden(lines), [])
        self.assertEqual(sorted(x for x in lines if "uses-permission" in x), [
            f'manifest manifest/uses-permission name="android.permission.{p}"'
            for p in ("CAMERA", "HIDE_OVERLAY_WINDOWS", "INTERNET", "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED", "USE_BIOMETRIC")])
        # What the Kotlin library names, the app's own classes do not.
        self.assertIn("uses kotlin.io java.net.URL", lines)
        self.assertIn("uses org.continuon.aegis java.net.Socket", lines)
        for abi in ("arm64-v8a", "x86_64"):
            self.assertIn(f"file lib/{abi}/libaegis_jni.so", lines)


def package(name, version, eco="crates.io", *flaws):
    return {"package": {"name": name, "version": version, "ecosystem": eco},
            "vulnerabilities": [{"id": f, "summary": "bad"} for f in flaws]}


class Scanners(unittest.TestCase):
    CRATES, SHIPPED = {"k@1.0.0"}, {"g:zx:3"}

    def osv(self, *packages):
        return gate.osv({"results": [{"packages": list(packages)}]}, self.CRATES, self.SHIPPED)

    def test_osv_counts_only_flaws_in_the_app(self):
        zx, k = package("g:zx", "3", "Maven"), package("k", "1.0.0", "crates.io", "RUSTSEC-1")
        found, notes, n = self.osv(zx, k, package("g:tool", "1", "Maven", "GHSA-1"), package("k", "2.0.0", "crates.io", "RUSTSEC-2"))
        self.assertEqual((found, n), ({"RUSTSEC-1 k": "k@1.0.0: bad"}, 4))
        self.assertIn("2 known flaws in 2", notes[0])
        self.assertEqual(list(self.osv(package("g:zx", "3", "Maven", "GHSA-9"), k)[0]), ["GHSA-9 g:zx", "RUSTSEC-1 k"])

    def test_osv_refuses_malware_in_a_build_tool_and_a_scan_that_missed_a_library(self):
        zx, k = package("g:zx", "3", "Maven"), package("k", "1.0.0")
        self.assertEqual(list(self.osv(zx, k, package("g:tool", "1", "Maven", "MAL-1"))[0]), ["MAL-1 g:tool"])
        alias = package("g:tool", "1", "Maven", "GHSA-2")
        alias["vulnerabilities"][0]["aliases"] = ["MAL-2"]
        self.assertEqual(list(self.osv(zx, k, alias)[0]), ["GHSA-2 g:tool"])
        for seen in ((zx,), (k,), (zx, package("k", "1.0.1"))):
            with self.assertRaises(gate.Bad):
                self.osv(*seen)

    def test_an_accepted_finding_expires(self):
        table = {"F": {"reason": "why", "until": "2026-12-25"}, "GONE": {"reason": "old"}}
        r = gate.result("osv", {"F": "x"}, table, DAY)
        self.assertTrue(r["passed"])
        self.assertIn("GONE", r["notes"][0])
        self.assertFalse(gate.result("osv", {"F": "x"}, table, DAY + datetime.timedelta(1))["passed"])
        self.assertFalse(gate.result("osv", {"F": "x", "G": "y"}, table, DAY)["passed"])

    def test_the_committed_table_is_well_formed(self):
        for tool in ("osv", "mobsf", "codeql"):
            gate.accepted(tool)

    def scan(self):
        return {"sha256": "aa", "manifest_analysis": {"manifest_findings": []}, "certificate_analysis": {"certificate_findings": []},
                "network_security": {"network_findings": []}, "code_analysis": {"findings": {}, "summary": {"high": 0, "info": 1}}, "android_api": {"api_tcp": {}},
                "binary_analysis": [{"name": "lib/x/l.so", "nx": {"severity": "info", "description": "d"}}],
                "trackers": {"trackers": []}, "domains": {}, "firebase_urls": [],
                "exported_count": {"exported_activities": 0, "exported_services": 0, "exported_receivers": 0, "exported_providers": 0}}

    def test_mobsf(self):
        self.assertEqual(gate.mobsf(self.scan(), "aa"), {})
        with self.assertRaises(gate.Bad):
            gate.mobsf(self.scan(), "bb")
        # As MobSF reports it when its decompiler times out.
        for part in ("android_api", "code_analysis", "binary_analysis"):
            with self.assertRaises(gate.Bad):
                gate.mobsf(self.scan() | {part: {"findings": {}, "summary": {}} if part == "code_analysis" else {}}, "aa")
        for change in (
            lambda s: s["manifest_analysis"]["manifest_findings"].append({"rule": "r", "severity": "high", "title": "t"}),
            lambda s: s["certificate_analysis"]["certificate_findings"].append(["warning", "text", "title"]),
            lambda s: s["network_security"]["network_findings"].append({"severity": "high", "description": "d", "scope": ["*"]}),
            lambda s: s["code_analysis"]["findings"].update(r={"metadata": {"severity": "warning", "description": "d"}, "files": {"f": "1"}}),
            lambda s: s["binary_analysis"][0]["nx"].update(severity="high"),
            lambda s: s["trackers"]["trackers"].append({"name": "T"}),
            lambda s: s["domains"].update({"example.com": {}}),
            lambda s: s["firebase_urls"].append("https://x.firebaseio.com"),
            lambda s: s["exported_count"].update(exported_services=1),
        ):
            s = self.scan()
            change(s)
            self.assertEqual(len(gate.mobsf(s, "aa")), 1)

    def sarif(self, *uris, read=(), **kinds):
        def at(uris):
            return [{"physicalLocation": {"artifactLocation": {"uri": u}, "region": {"startLine": 3}}} for u in uris]
        notes = [{"descriptor": {"id": f"rust/diagnostics/{k.replace('_', '-')}"}, "locations": at([u])}
                 for k, us in ({"successfully_extracted_files": read} | kinds).items() for u in us]
        return {"runs": [{"invocations": [{"toolExecutionNotifications": notes}],
                          "results": [{"ruleId": "r", "message": {"text": "m"}, "locations": at([u])} for u in uris]}]}

    def test_codeql_needs_both_languages_and_reads_only_the_app(self):
        sarif, app = self.sarif, "crates/aegis-check/src/tx.rs"
        found, notes = gate.codeql({"java-kotlin/java.sarif": sarif(), "rust/rust.sarif": sarif(
            app, "crates/node/src/x.rs", "crates/aegis-check/tests/t.rs")}, set())
        self.assertEqual(list(found), [f"r {app} x1"])
        # A second finding of the same kind in the same file is not covered by an acceptance of the first.
        twice, _ = gate.codeql({"java": sarif(), "rust": sarif(app, app)}, set())
        self.assertEqual(list(twice), [f"r {app} x2"])
        self.assertIn("2 result(s)", notes[0])
        for one in ("rust", "java"):
            with self.assertRaises(gate.Bad):
                gate.codeql({one: sarif()}, set())
        for crate in ("check", "chain", "jni", "qr", "report", "trezor"):
            self.assertTrue(gate.IN_APP.fullmatch(f"crates/aegis-{crate}/src/lib.rs"))

    def test_codeql_must_have_read_every_file_of_the_app(self):
        app, java = "crates/aegis-check/src/tx.rs", {"java": self.sarif()}
        gate.codeql(java | {"rust": self.sarif(read=[app], extraction_warnings=["crates/node/src/x.rs"])}, {app})
        for rust in (self.sarif(), self.sarif(read=[app], extraction_warnings=[app]), self.sarif(read=[app], extraction_errors=[app])):
            with self.assertRaises(gate.Bad):
                gate.codeql(java | {"rust": rust}, {app})
        sources = gate.app_sources()
        for path in ("crates/aegis-jni/src/lib.rs", "aegis/android/app/src/main/java/org/continuon/aegis/Vault.kt"):
            self.assertIn(path, sources)
        self.assertFalse([x for x in sources if "/tests/" in x or "node" in x])

    def test_osv_needs_both_databases(self):
        with tempfile.TemporaryDirectory() as tmp:
            zips = [Path(tmp) / "osv-scalibr" / n / "all.zip" for n in ("crates.io", "Maven")]
            for z in zips:
                z.parent.mkdir(parents=True)
                with zipfile.ZipFile(z, "w") as f:
                    f.writestr("GHSA-1.json", "{}")
            gate.databases(Path(tmp))
            good = zips[0].read_bytes()
            for z in zips:
                for bad in (None, b"", good[:20], b"PK\5\6" + bytes(18)):  # the last is a zip with nothing in it
                    z.unlink()
                    if bad is not None:
                        z.write_bytes(bad)
                    with self.assertRaises(gate.Bad):
                        gate.databases(Path(tmp))
                    z.write_bytes(good)

    def test_the_command_fails_on_an_open_finding_or_a_missing_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            table = t / "accepted.json"
            table.write_text(json.dumps({"osv": {}}))
            for n in ("crates.io", "Maven"):
                (t / "db/osv-scalibr" / n).mkdir(parents=True)
                with zipfile.ZipFile(t / "db/osv-scalibr" / n / "all.zip", "w") as f:
                    f.writestr("x", "")
            (t / "crates").write_text("k@1.0.0\n")
            (t / "shipped").write_text("")
            args = ["osv", *(str(t / x) for x in ("scan", "db", "crates", "shipped", "out/r.json"))]
            with mock.patch.object(gate, "ACCEPTED", table):
                for flaws, code in (((), 0), (("RUSTSEC-1",), 1)):
                    (t / "scan").write_text(json.dumps({"results": [{"packages": [package("k", "1.0.0", "crates.io", *flaws)]}]}))
                    self.assertEqual(quietly(gate.main, *args)[0], code)
                    self.assertEqual(json.loads((t / "out/r.json").read_text())["passed"], code == 0)
                (t / "out/r.json").unlink()
                (t / "db/osv-scalibr/Maven/all.zip").unlink()
                self.assertEqual(quietly(gate.main, *args)[0], 1)
                self.assertFalse((t / "out/r.json").exists())


class Report(unittest.TestCase):
    APK, UNSIGNED, COMMIT = "a" * 64, "b" * 64, "c" * 40

    def results(self):
        out = {n: {"check": n, "passed": True, "open": {}, "accepted": {}, "notes": []} | ({"apk_sha256": self.APK} if about else {})
               for n, (_, about) in gate.CHECKS.items()}
        out["build"] |= {"unsigned_sha256": self.UNSIGNED, "certificate_sha256": "d" * 64}
        return out

    def make(self, results, record=None, ref="refs/heads/main"):
        return gate.report(results, self.APK, self.UNSIGNED, self.COMMIT, ref, "now", record)

    def test_all_good_still_waits_for_the_review_of_this_build(self):
        record = {"unsigned_sha256": self.UNSIGNED, "open_serious": 0, "date": "d", "reviewer": "r", "url": "u"}
        data, md = self.make(self.results(), record)
        self.assertTrue(data["passed"] and "**Ready to install for testing.**" in md and self.APK in md)
        for other in (None, record | {"unsigned_sha256": "e" * 64}, record | {"open_serious": 1}):
            data, md = self.make(self.results(), other)
            self.assertTrue(data["passed"])
            self.assertNotIn("Ready to install", md)
            self.assertIn("Do not install yet", md)

    def test_only_main_can_say_ready(self):
        record = {"unsigned_sha256": self.UNSIGNED, "open_serious": 0, "date": "d", "reviewer": "r", "url": "u"}
        for ref in ("refs/pull/7/merge", "refs/heads/x", "refs/tags/v1", "refs/heads/main2", ""):
            data, md = self.make(self.results(), record, ref)
            self.assertTrue(data["passed"] and not data["ready"])
            self.assertNotIn("Ready to install", md)
            self.assertIn("not merged", md)
            self.assertIn(f"`{ref}`, not of `main`", md)

    def test_the_command_reads_the_file_and_fails_with_the_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "a.apk").write_bytes(b"apk")
            digest = hashlib.sha256(b"apk").hexdigest()
            (t / "review.json").write_text(json.dumps(
                {"unsigned_sha256": self.UNSIGNED, "open_serious": 0, "date": "d", "reviewer": "r", "url": "u"}))
            (t / "results").mkdir()

            def run(change=lambda r: None):
                results = self.results()
                for r in results.values():
                    r |= {"apk_sha256": digest} if "apk_sha256" in r else {}
                change(results)
                for n, r in results.items():
                    (t / "results" / f"{n}.json").write_text(json.dumps(r))
                with mock.patch.object(gate, "REVIEW", t / "review.json"):
                    code, _ = quietly(gate.main, "report", str(t / "results"), str(t / "a.apk"), self.UNSIGNED, self.COMMIT, "refs/heads/main", str(t / "out"))
                return code, json.loads((t / "out/report.json").read_text()), (t / "out/report.md").read_text()
            code, data, md = run()
            self.assertEqual((code, data["ready"], data["apk_sha256"]), (0, True, digest))
            self.assertIn("**Ready to install for testing.**", md)
            for change in (lambda r: r["osv"].update(passed=False), lambda r: [x.update(apk_sha256="f" * 64) for x in r.values()]):
                code, data, md = run(change)
                self.assertEqual((code, data["ready"]), (1, False))
                self.assertNotIn("Ready to install", md)

    def test_one_missing_failed_or_foreign_result_fails_it(self):
        for name, (_, about) in gate.CHECKS.items():
            changes = [lambda r: r.pop(name), lambda r: r[name].update(passed=False),
                       lambda r: r[name].update(open={"x": "y"}), lambda r: r[name].update(check="other")]
            if about:
                changes.append(lambda r: r[name].update(apk_sha256="f" * 64))
            if name == "build":
                changes.append(lambda r: r[name].update(unsigned_sha256="f" * 64))
            for i, change in enumerate(changes):
                r = copy.deepcopy(self.results())
                change(r)
                data, md = self.make(r)
                self.assertFalse(data["passed"], f"{name} {i}")
                self.assertIn("Do not install this build", md)

    def test_the_workflow_makes_every_result(self):
        text = (HERE.parent / ".github/workflows/aegis-release-gate.yml").read_text()
        for name in gate.CHECKS:
            self.assertRegex(text, rf"results/{name}\.json" if name != "build" else r"mv candidate/build\.json results/")
        self.assertIn('"$GITHUB_SHA" "$GITHUB_REF" out', text)
        # Only the job without repository code may write anything.
        head, attest = text.split("\n  attest:\n")
        self.assertNotIn(": write", head)
        self.assertNotIn("actions/checkout", attest)


if __name__ == "__main__":
    unittest.main()

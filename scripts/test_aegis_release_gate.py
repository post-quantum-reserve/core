"""Tests for the Aegis release gate: each bad app or scan must be refused."""
import copy
import datetime
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[path.stem] = module
    spec.loader.exec_module(module)
    return module


surface = load(HERE / "aegis_apk_surface.py")
gate = load(HERE / "aegis_release_gate.py")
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
        ):
            self.assertEqual(surface.judge([line], [line]), [f"never allowed: {line}"])

    def test_the_reviewed_list_itself_has_none_of_them(self):
        lines = [x for x in surface.REVIEWED.read_text().splitlines() if not x.startswith("#")]
        self.assertEqual(surface.forbidden(lines), [])
        self.assertEqual(sorted(x for x in lines if "uses-permission" in x), [
            f'manifest manifest/uses-permission name="android.permission.{p}"'
            for p in ("CAMERA", "INTERNET", "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED", "USE_BIOMETRIC")])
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
                "network_security": {"network_findings": []}, "code_analysis": {"findings": {}},
                "binary_analysis": [{"name": "lib/x/l.so", "nx": {"severity": "info", "description": "d"}}],
                "trackers": {"trackers": []}, "domains": {}, "firebase_urls": [],
                "exported_count": {"exported_activities": 0, "exported_services": 0, "exported_receivers": 0, "exported_providers": 0}}

    def test_mobsf(self):
        self.assertEqual(gate.mobsf(self.scan(), "aa"), {})
        with self.assertRaises(gate.Bad):
            gate.mobsf(self.scan(), "bb")
        for change in (
            lambda s: s["manifest_analysis"]["manifest_findings"].append({"rule": "r", "severity": "high", "title": "t"}),
            lambda s: s["certificate_analysis"]["certificate_findings"].append(["warning", "text", "title"]),
            lambda s: s["network_security"]["network_findings"].append({"severity": "high", "description": "d", "scope": ["*"]}),
            lambda s: s["code_analysis"]["findings"].update(r={"metadata": {"severity": "warning", "description": "d"}, "files": {"f": "1"}}),
            lambda s: s["binary_analysis"][0]["nx"].update(severity="high"),
            lambda s: s["trackers"]["trackers"].append({"name": "T"}),
            lambda s: s["domains"].update({"example.com": {}}),
            lambda s: s["exported_count"].update(exported_services=1),
        ):
            s = self.scan()
            change(s)
            self.assertEqual(len(gate.mobsf(s, "aa")), 1)

    def test_codeql_needs_both_languages_and_reads_only_the_app(self):
        def sarif(*uris):
            return {"runs": [{"results": [{"ruleId": "r", "message": {"text": "m"}, "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": u}, "region": {"startLine": 3}}}]} for u in uris]}]}
        app = "crates/aegis-check/src/tx.rs"
        found, notes = gate.codeql({"java-kotlin/java.sarif": sarif(), "rust/rust.sarif": sarif(app, "crates/node/src/x.rs", "crates/aegis-check/tests/t.rs")})
        self.assertEqual(list(found), [f"r {app} x1"])
        # A second finding of the same kind in the same file is not covered by an acceptance of the first.
        twice, _ = gate.codeql({"java": sarif(), "rust": sarif(app, app)})
        self.assertEqual(list(twice), [f"r {app} x2"])
        self.assertIn("2 result(s)", notes[0])
        with self.assertRaises(gate.Bad):
            gate.codeql({"rust/rust.sarif": sarif()})


class Report(unittest.TestCase):
    APK, UNSIGNED, COMMIT = "a" * 64, "b" * 64, "c" * 40

    def results(self):
        out = {n: {"check": n, "passed": True, "open": {}, "accepted": {}, "notes": []} | ({"apk_sha256": self.APK} if about else {})
               for n, (_, about) in gate.CHECKS.items()}
        out["build"] |= {"unsigned_sha256": self.UNSIGNED, "certificate_sha256": "d" * 64}
        return out

    def make(self, results, record=None):
        return gate.report(results, self.APK, self.UNSIGNED, self.COMMIT, "now", record)

    def test_all_good_still_waits_for_the_review_of_this_build(self):
        record = {"unsigned_sha256": self.UNSIGNED, "open_serious": 0, "date": "d", "reviewer": "r", "url": "u"}
        data, md = self.make(self.results(), record)
        self.assertTrue(data["passed"] and "**Ready to install for testing.**" in md and self.APK in md)
        for other in (None, record | {"unsigned_sha256": "e" * 64}, record | {"open_serious": 1}):
            data, md = self.make(self.results(), other)
            self.assertTrue(data["passed"])
            self.assertNotIn("Ready to install", md)
            self.assertIn("Do not install yet", md)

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
        # Only the job without repository code may write anything.
        head, attest = text.split("\n  attest:\n")
        self.assertNotIn(": write", head)
        self.assertNotIn("actions/checkout", attest)


if __name__ == "__main__":
    unittest.main()

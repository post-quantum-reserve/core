"""Tests for scripts/verify_aegis_apk.py: only a signature may differ.

The signed files are assembled here from the published APK Signing Block
layout (size, ID-value pairs, size, magic). The Android release workflow runs
the script on a file signed by the real apksigner.
"""
import io
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_aegis_apk as v  # noqa: E402

V2, V3, PAD, GOOGLE = 0x7109871A, 0xF05368C0, 0x42726577, 0x504B4453


def signers(*each: bytes) -> bytes:
    """The value of a v2 or v3 block: a length-prefixed list of length-prefixed signers."""
    body = b"".join(struct.pack("<L", len(s)) + s for s in each)
    return struct.pack("<L", len(body)) + body


SIG = signers(b"sig")


def unsigned(files=(("classes.dex", b"dex"), ("lib/arm64-v8a/libaegis_jni.so", b"\x7fELF"))) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files:
            z.writestr(zipfile.ZipInfo(name), data)
    return out.getvalue()


def block(pairs) -> bytes:
    body = b"".join(struct.pack("<QL", len(d) + 4, i) + d for i, d in pairs)
    size = struct.pack("<Q", len(body) + 24)
    return size + body + size + b"APK Sig Block 42"


def signed(apk: bytes, pairs=((V2, SIG), (V3, SIG), (PAD, bytes(9))), padding=bytes(100)) -> bytes:
    offset = struct.unpack("<L", apk[-6:-2])[0]
    extra = padding + block(pairs)
    end = apk[-22:-6] + struct.pack("<L", offset + len(extra)) + apk[-2:]
    return apk[:offset] + extra + apk[offset:-22] + end


class VerifyApk(unittest.TestCase):
    def refused(self, published, own, reason):
        with self.assertRaisesRegex(v.Mismatch, reason):
            v.compare(published, own)

    def test_signature_is_the_only_allowed_difference(self):
        own = unsigned()
        self.assertEqual(v.compare(signed(own), own), [V2, V3, PAD])
        # Every byte outside the signing block counts, wherever it is.
        good = signed(own)
        offset = struct.unpack("<L", own[-6:-2])[0]
        inside = range(offset + 100, len(good) - (len(own) - offset))
        for i in range(len(good)):
            if i not in inside:
                bad = good[:i] + bytes([good[i] ^ 1]) + good[i + 1:]
                with self.assertRaises(v.Mismatch, msg=i):
                    v.compare(bad, own)

    def test_changed_added_and_removed_files(self):
        own = unsigned()
        self.refused(signed(unsigned((("classes.dex", b"DEX"), ("lib/arm64-v8a/libaegis_jni.so", b"\x7fELF")))), own, "files inside")
        self.refused(signed(unsigned((("classes.dex", b"dex"),))), own, "files inside")
        self.refused(signed(unsigned((("classes.dex", b"dex"), ("lib/arm64-v8a/libaegis_jni.so", b"\x7fELF"), ("x", b"")))), own, "files inside")

    def test_bytes_hidden_around_the_signature(self):
        own = unsigned()
        self.refused(signed(own, padding=b"\0hidden\0"), own, "files inside")
        self.refused(signed(own, padding=bytes(4096)), own, "files inside")
        self.refused(signed(own, pairs=((V2, SIG), (PAD, b"hidden"))), own, "padding is not zero")
        self.refused(signed(own, pairs=((V2, SIG), (GOOGLE, b"x"))), own, "0x504b4453")
        self.refused(signed(own, pairs=((V2, SIG), (V2, SIG))), own, "repeated")
        # A v3.1 block names another signer for Android 13 and later.
        self.refused(signed(own, pairs=((V2, SIG), (V3, SIG), (0x1B93AD61, b"sig"))), own, "0x1b93ad61")
        # Two signers in one block, extra data after the signer, and no signer list at all.
        for bad in (signers(b"theirs", b"sig"), SIG + b"x", signers(), b"sig", b""):
            for block_id in (V2, V3):
                self.refused(signed(own, pairs=((block_id, bad),)), own, "exactly one signer")
        self.refused(signed(own) + b"x", own, "end record")
        self.refused(signed(own)[:-2] + b"\1\0x", own, "end record")

    def test_missing_signature_and_wrong_order(self):
        own = unsigned()
        self.refused(own, own, "no v2 or later signature")
        self.refused(signed(own, pairs=((PAD, b""),)), own, "no signature")
        self.refused(signed(own), signed(own), "your own build is signed")
        self.refused(b"", own, "not a zip")

    def test_malformed_blocks(self):
        own = unsigned()
        good = signed(own)
        at = good.index(b"APK Sig Block 42") - 8
        for size in (0, 23, 1 << 40, struct.unpack("<Q", good[at:at + 8])[0] - 1):
            self.refused(good[:at] + struct.pack("<Q", size) + good[at + 8:], own, "malformed")
        pair = good.index(struct.pack("<QL", len(SIG) + 4, V2))
        for length in (0, 3, 1 << 40):
            self.refused(good[:pair] + struct.pack("<Q", length) + good[pair + 8:], own, "malformed")

    def test_command_line(self):
        script = Path(v.__file__)
        with tempfile.TemporaryDirectory() as d:
            own, good, bad = Path(d, "own.apk"), Path(d, "good.apk"), Path(d, "bad.apk")
            own.write_bytes(unsigned())
            good.write_bytes(signed(unsigned()))
            bad.write_bytes(signed(unsigned((("classes.dex", b"DEX"), ("lib/arm64-v8a/libaegis_jni.so", b"\x7fELF")))))
            run = lambda *a: subprocess.run([sys.executable, "-I", str(script), *map(str, a)], capture_output=True, text=True)
            ok = run(good, own)
            self.assertEqual((ok.returncode, ok.stdout[:5]), (0, "SAME:"))
            diff = run(bad, own)
            self.assertEqual(diff.returncode, 1)
            self.assertIn("DIFFERENT", diff.stdout)
            self.assertIn("classes.dex", diff.stdout)
            self.assertNotIn("libaegis_jni.so", diff.stdout)
            self.assertEqual(run().returncode, 2)


class ReleaseBuildPins(unittest.TestCase):
    def test_every_tool_is_an_exact_version(self):
        android = Path(__file__).resolve().parents[1] / "aegis" / "android"
        env = (android / "release-toolchain.env").read_text()
        self.assertRegex(env, r"(?m)^RUST_VERSION=\d+\.\d+\.\d+$")
        self.assertRegex(env, r"(?m)^NDK_VERSION=\d+\.\d+\.\d+$")
        gradle = (android / "app" / "build.gradle.kts").read_text()
        for setting in ("vcsInfo.include = false", "includeInApk = false", "checkReleaseBuilds = false"):
            self.assertIn(setting, gradle)
        self.assertNotIn("signingConfig", gradle, "no key belongs in the build")


if __name__ == "__main__":
    unittest.main()

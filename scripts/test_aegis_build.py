"""Tests for `aegis/android/build.sh release` with stand-in tools: what the
caller's machine may not bring into the APK (#651)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Each stand-in writes down where it ran and which homes it was given.
RECORD = 'echo "$(basename "$0")|$PWD|$RUSTUP_HOME|$CARGO_HOME|$GRADLE_USER_HOME|${RUSTUP_TOOLCHAIN-}|${ORG_GRADLE_PROJECT_x-}${RUSTUP_DIST_SERVER-}${GRADLE_OPTS-}${JAVA_TOOL_OPTIONS-}${LIBRARY_PATH-}${CCC_OVERRIDE_OPTIONS-}${CC_aarch64_linux_android-}|$AEGIS_GRADLE_CACHE|$ANDROID_USER_HOME|$*" >> "$LOG"\n'
CARGO = """[ "$2" = build ] || exit 1
[ -z "$(ls "$CARGO_HOME")" ] || [ -e "$CARGO_HOME/mine" ] || exit 9
touch "$CARGO_HOME/mine"
while [ $# -gt 0 ]; do
  case "$1" in --target-dir) out=$2 ;; --target) target=$2 ;; esac
  shift
done
mkdir -p "$out/$target/release"
echo lib > "$out/$target/release/libaegis_jni.so"
"""


class ReleaseBuild(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name).resolve()
        self.root, self.home = self.top / "src/core", self.top / "home"
        here = self.root / "aegis/android"
        here.mkdir(parents=True)
        for f in ("build.sh", "release-toolchain.env"):
            shutil.copy(ROOT / "aegis/android" / f, here)
        pins = dict(x.split("=") for x in (here / "release-toolchain.env").read_text().splitlines() if "=" in x and x[0] != "#")
        self.rust = pins["RUST_VERSION"] + "-x86_64-unknown-linux-gnu"
        self.tool(here / "gradle.sh", RECORD + 'mkdir -p app/build/outputs/apk/release; echo apk > app/build/outputs/apk/release/app-release-unsigned.apk\n')
        (self.root / "scripts").mkdir()
        (self.root / "scripts/check_gradle_licences.py").write_text("")
        for name, body in (("rustup", RECORD), ("cargo", RECORD + CARGO), ("rustc", "echo /sysroot\n"),
                           ("java", f'[ -z "${{JAVA_TOOL_OPTIONS-}}${{JDK_JAVA_OPTIONS-}}${{_JAVA_OPTIONS-}}" ]\necho \'openjdk version "{pins["JDK_MAJOR"]}.0.1"\' >&2\n')):
            self.tool(self.top / "bin" / name, body)
        sdk = self.top / "sdk"
        for f, text in ((f"ndk/{pins['NDK_VERSION']}", f"Pkg.Revision = {pins['NDK_VERSION']}\n"), ("platforms/android-35", "Pkg.Revision=2\n")):
            (sdk / f).mkdir(parents=True)
            (sdk / f / "source.properties").write_text(text)
        # What the caller has: an altered crate and settings of their own.
        for f in (".cargo/registry/src/k/lib.rs", ".cargo/config.toml", ".gradle/init.d/x.gradle"):
            (self.home / f).parent.mkdir(parents=True, exist_ok=True)
            (self.home / f).write_text("altered")
        self.env = {"PATH": f"{self.top / 'bin'}:{os.environ['PATH']}", "HOME": str(self.home), "LOG": str(self.top / "log"), "ANDROID_HOME": str(sdk),
                    "CARGO_HOME": str(self.home / ".cargo"), "GRADLE_USER_HOME": str(self.home / ".gradle"), "RUSTUP_HOME": str(self.home / ".rustup"),
                    "RUSTUP_TOOLCHAIN": "nightly", "RUSTUP_DIST_SERVER": "https://example.com", "GRADLE_OPTS": "-Dx=y", "JAVA_TOOL_OPTIONS": "-Dx=y", "LIBRARY_PATH": "/x", "CCC_OVERRIDE_OPTIONS": "+x", "CC_aarch64_linux_android": "/x",
                    "AEGIS_GRADLE_CACHE": "/x", "ANDROID_USER_HOME": "/x", "ORG_GRADLE_PROJECT_x": "1"}

    def tool(self, path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/usr/bin/env bash\nset -eu\n" + body)
        path.chmod(0o755)

    def build(self):
        return subprocess.run([self.root / "aegis/android/build.sh", "release"], cwd=self.home, env=self.env, capture_output=True, text=True)

    def test_it_uses_nothing_from_the_callers_homes(self):
        homes = self.root / "target/aegis-release-homes"
        (homes / "cargo").mkdir(parents=True)
        (homes / "cargo/planted").write_text("left from an earlier run")
        (self.root / "aegis/android/.gradle").mkdir()
        r = self.build()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [x.split("|") for x in (self.top / "log").read_text().splitlines()]
        self.assertEqual([c[0] for c in calls], ["rustup", "cargo", "cargo", "gradle.sh"])
        for name, folder, *rest, args in calls:
            self.assertEqual(rest, [str(homes / x) for x in ("rustup", "cargo", "gradle")] + ["", ""] + [str(homes / x) for x in ("gradle-zip", "android")], name)
            self.assertIn(self.rust if name != "gradle.sh" else "assembleRelease", args)
            if name == "gradle.sh":  # the option wins over a gradle.user.home in GRADLE_OPTS, the variable does not
                self.assertIn(f"--gradle-user-home {homes / 'gradle'} ", args)
                self.assertFalse((self.root / "aegis/android/.gradle").exists())
            if name == "cargo":
                self.assertEqual(folder, str(self.root))
        self.assertFalse(homes.exists())

    def test_it_stops_if_cargo_would_read_settings(self):
        for folder in (self.top, self.root.parent, self.root):
            for name in ("config", "config.toml"):
                f = folder / ".cargo" / name
                f.parent.mkdir(exist_ok=True)
                f.write_text("")
                r = self.build()
                self.assertEqual(r.returncode, 1)
                self.assertIn(str(f), r.stderr)
                self.assertFalse((self.top / "log").exists())
                f.unlink()
        self.assertEqual(self.build().returncode, 0)

    def test_it_stops_if_gradle_would_use_another_sdk(self):
        f = self.root / "aegis/android/local.properties"
        f.write_text("sdk.dir=/x")
        r = self.build()
        self.assertEqual((r.returncode, (self.top / "log").exists()), (1, False))
        self.assertIn(str(f), r.stderr)

    def test_the_gate_loads_no_python_file_in_place_of_pythons_own(self):
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / "scripts"
            scripts.mkdir()
            for name in ("aegis_release_gate.py", "aegis_apk_surface.py"):
                shutil.copy(ROOT / "scripts" / name, scripts)
            for name in ("subprocess", "tempfile", "struct"):
                (scripts / f"{name}.py").write_text("raise SystemExit('planted')")
            r = subprocess.run([sys.executable, "-I", scripts / "aegis_release_gate.py", "--help"], capture_output=True, text=True)
            self.assertNotIn("planted", r.stderr + r.stdout)

    def test_gradle_stops_at_a_script_that_nobody_reviewed(self):
        here = self.root / "aegis/android"
        shutil.copy(ROOT / "aegis/android/gradle.sh", here)
        self.tool(self.top / "bin/curl", "echo downloading >&2\nexit 7\n")
        def run():
            return subprocess.run([here / "gradle.sh", "help"], env={"PATH": self.env["PATH"], "HOME": str(self.home)}, capture_output=True, text=True).stderr
        (here / ".gradle").mkdir()  # Gradle's own folder, and what a build leaves behind
        (here / "app/build").mkdir(parents=True)
        (here / "app/build/x.gradle").write_text("")
        (here / "settings.gradle.kts").write_text("")
        self.assertIn("downloading", run())
        for name in ("settings.gradle", "build.gradle", "app/build.gradle", "settings.gradle.dcl", "gradle/gradle-daemon-jvm.properties", "buildSrc"):
            f = here / name
            f.parent.mkdir(exist_ok=True)
            f.mkdir() if name == "buildSrc" else f.write_text("")
            err = run()
            self.assertIn(name, err)
            self.assertNotIn("downloading", err)
            f.rmdir() if name == "buildSrc" else f.unlink()


if __name__ == "__main__":
    unittest.main()

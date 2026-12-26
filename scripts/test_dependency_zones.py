"""Tests for scripts/check_dependency_zones.py: real repository check + one throwaway repo per rule."""

from __future__ import annotations

import ast
import contextlib
import io
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_dependency_zones as dz

REPO_ROOT = Path(__file__).resolve().parent.parent

ROOT_CARGO_TOML = """[workspace]
resolver = "2"
members = [
    "crates/core-types",
    "crates/crypto-diff",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
license = "MIT OR Apache-2.0"
"""

ZONE1_CARGO_TOML = """[package]
name = "core-types"
version.workspace = true
edition.workspace = true
license.workspace = true

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }
"""

ZONE1_LIB_RS = """//! Minimal Zone 1 fixture.
#![forbid(unsafe_code)]

pub fn id(x: u64) -> u64 {
    x
}
"""

ZONE2_CARGO_TOML = """[package]
name = "crypto-diff"
version.workspace = true
edition.workspace = true
license.workspace = true

[dependencies]
sha3 = "=0.12.0"
blake3 = { version = "=1.8.9", default-features = false, features = ["pure"] }

[dev-dependencies]
core-types = { path = "../core-types" }
"""

# Hand-constructed 5-package lockfile fixture:
# crypto-diff -> {blake3 1.8.9, core-types 0.1.0, sha3 0.12.0}
# blake3 1.8.9 -> {cfg-if 1.0.5}
# sha3 0.12.0 -> {cfg-if 1.0.5}
# Hand arithmetic for crypto-diff's transitive closure (excluding root `crypto-diff` itself):
# {blake3@1.8.9, cfg-if@1.0.5, core-types@0.1.0, sha3@0.12.0} -> 4 transitive dependencies.
CARGO_LOCK = """# Fixture Cargo.lock
version = 4

[[package]]
name = "blake3"
version = "1.8.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "68fe79e887dd9b3d00ffb29973ff39df3d99b81e6fefbde49636989bd56264d6"
dependencies = [
 "cfg-if",
]

[[package]]
name = "cfg-if"
version = "1.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600"

[[package]]
name = "core-types"
version = "0.1.0"

[[package]]
name = "crypto-diff"
version = "0.1.0"
dependencies = [
 "blake3",
 "core-types",
 "sha3",
]

[[package]]
name = "sha3"
version = "0.12.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
dependencies = [
 "cfg-if",
]
"""


def base_files() -> dict[str, str]:
    return {
        "Cargo.toml": ROOT_CARGO_TOML,
        "Cargo.lock": CARGO_LOCK,
        "crates/core-types/Cargo.toml": ZONE1_CARGO_TOML,
        "crates/core-types/src/lib.rs": ZONE1_LIB_RS,
        "crates/crypto-diff/Cargo.toml": ZONE2_CARGO_TOML,
        "crates/crypto-diff/src/lib.rs": "pub fn check() {}\n",
    }


class RealRepositoryTests(unittest.TestCase):
    """Run the check on the real repository and verify stdlib-only / no-subprocess properties."""

    def test_real_repository_passes(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = dz.main(["--root", str(REPO_ROOT)])
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(err.getvalue(), "")
        stdout = out.getvalue()
        self.assertIn("Zone 1 (crates/core-types): 0 dependencies", stdout)
        # Hand-verified minimum on main (#86 / #327): crypto-diff directly declares 9 [dependencies]
        # (`libcrux-sha3`, `libcrux-sha2`, `sha3`, `shake`, `sha2`, `blake3`, `pq-bench`, `slh-dsa`,
        # `fips205`) + 2 [dev-dependencies] (`core-types`, `ruint`) = 11 direct dependencies, so its
        # full Cargo.lock transitive closure is strictly >= 11 packages.
        self.assertRegex(
            stdout,
            r"Zone 2 \(crates/crypto-diff\): ([1-9]\d+) transitive dependencies in Cargo\.lock \(0 banned\)",
        )
        counts = dict(dz.check_repository(REPO_ROOT))
        self.assertIn("crates/crypto-diff", counts)
        self.assertGreaterEqual(counts["crates/crypto-diff"], 11)

    def test_script_uses_stdlib_only_and_never_imports_subprocess(self) -> None:
        src = (REPO_ROOT / "scripts/check_dependency_zones.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        # All imports come from Python 3.11's standard library, and `subprocess` is never imported
        # so the checker cannot shell out to `cargo`.
        self.assertEqual(imported - sys.stdlib_module_names, set())
        self.assertIn("tomllib", imported)
        self.assertNotIn("subprocess", imported)


class DependencyZoneFixtureCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.files = base_files()

    def materialize(self) -> None:
        for child in list(self.repo.iterdir()):
            if child.is_symlink() or child.is_file():
                child.unlink()
            else:
                shutil.rmtree(child)
        for rel_path, content in self.files.items():
            target = self.repo / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def run_cli(self) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = dz.main(["--root", str(self.repo)])
        return code, out.getvalue(), err.getvalue()

    def assert_passes(self) -> str:
        self.materialize()
        code, out, err = self.run_cli()
        self.assertEqual((code, err), (0, ""), f"unexpected failure: {err}")
        return out

    def assert_fails(self, expected_substring: str) -> str:
        self.materialize()
        code, out, err = self.run_cli()
        self.assertEqual((code, out), (1, ""), f"expected failure containing {expected_substring!r}, got stdout={out!r} stderr={err!r}")
        self.assertIn(expected_substring, err)
        self.assertEqual(err.count("check_dependency_zones: error:"), 1)
        return err


class Zone1FirewallTests(DependencyZoneFixtureCase):
    def test_clean_fixture_passes_and_prints_exact_hand_counted_closure(self) -> None:
        out = self.assert_passes()
        # Hand arithmetic from CARGO_LOCK above:
        # crypto-diff reaches {blake3@1.8.9, cfg-if@1.0.5, core-types@0.1.0, sha3@0.12.0} = 4 crates.
        self.assertIn(
            "Zone 2 (crates/crypto-diff): 4 transitive dependencies in Cargo.lock (0 banned)\n",
            out,
        )

    def test_zone1_rejects_normal_build_dev_and_target_dependencies(self) -> None:
        for label, extra_toml, expected in (
            ("dependencies", '\n[dependencies]\ncfg-if = "1.0.5"\n', "[dependencies].cfg-if"),
            ("dev-dependencies", '\n[dev-dependencies]\ncfg-if = "1.0.5"\n', "[dev-dependencies].cfg-if"),
            ("build-dependencies", '\n[build-dependencies]\ncfg-if = "1.0.5"\n', "[build-dependencies].cfg-if"),
            (
                "target-dependencies",
                '\n[target.\'cfg(unix)\'.dependencies]\ncfg-if = "1.0.5"\n',
                "[target.cfg(unix).dependencies].cfg-if",
            ),
            (
                "target-dev-dependencies",
                '\n[target.\'cfg(windows)\'.dev-dependencies]\ncfg-if = "1.0.5"\n',
                "[target.cfg(windows).dev-dependencies].cfg-if",
            ),
            (
                "target-build-dependencies",
                '\n[target.x86_64-unknown-linux-gnu.build-dependencies]\ncfg-if = "1.0.5"\n',
                "[target.x86_64-unknown-linux-gnu.build-dependencies].cfg-if",
            ),
            (
                "empty-dependencies-table",
                "\n[dependencies]\n",
                "must not declare [dependencies]",
            ),
        ):
            with self.subTest(label):
                self.files = base_files()
                self.files["crates/core-types/Cargo.toml"] += extra_toml
                self.assert_fails(expected)

    def test_zone1_rejects_lockfile_dependency_even_when_manifest_is_clean(self) -> None:
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            'name = "core-types"\nversion = "0.1.0"',
            'name = "core-types"\nversion = "0.1.0"\ndependencies = [\n "cfg-if",\n]',
        )
        self.assert_fails("Zone 1 core-types must have zero dependencies in Cargo.lock")

    def test_zone1_rejects_build_rs_and_package_build_key(self) -> None:
        self.files["crates/core-types/build.rs"] = "fn main() {}\n"
        self.assert_fails("Zone 1 crates/core-types must not contain build.rs")

        self.files = base_files()
        self.files["crates/core-types/Cargo.toml"] = ZONE1_CARGO_TOML.replace(
            'name = "core-types"\n',
            'name = "core-types"\nbuild = "custom_build.rs"\n',
        )
        self.assert_fails("must not set package.build")

    def test_zone1_rejects_patch_or_replace_entries_touching_it(self) -> None:
        # 1. [patch.crates-io] naming core-types in root Cargo.toml
        self.files["Cargo.toml"] = ROOT_CARGO_TOML + (
            '\n[patch.crates-io]\ncore-types = { path = "crates/crypto-diff" }\n'
        )
        self.assert_fails('touches Zone 1 crate "core-types"')

        # 2. [patch] under another alias whose `package = "core-types"` targets Zone 1
        self.files = base_files()
        self.files["Cargo.toml"] = ROOT_CARGO_TOML + (
            '\n[patch.crates-io]\nalias = { path = "crates/crypto-diff", package = "core-types" }\n'
        )
        self.assert_fails('redirects package to Zone 1 "core-types"')

        # 3. [patch] pointing its `path` into `crates/core-types`
        self.files = base_files()
        self.files["Cargo.toml"] = ROOT_CARGO_TOML + (
            '\n[patch.crates-io]\nsomething = { path = "crates/core-types" }\n'
        )
        self.assert_fails('points into Zone 1 directory "crates/core-types"')

        # 4. [replace] touching `core-types:0.1.0`
        self.files = base_files()
        self.files["Cargo.toml"] = ROOT_CARGO_TOML + (
            '\n[replace]\n"core-types:0.1.0" = { path = "crates/crypto-diff" }\n'
        )
        self.assert_fails('touches Zone 1 crate "core-types"')

        # 5. [patch] inside crates/core-types/Cargo.toml itself
        self.files = base_files()
        self.files["crates/core-types/Cargo.toml"] = ZONE1_CARGO_TOML + (
            '\n[patch.crates-io]\nsha3 = { path = "../crypto-diff" }\n'
        )
        self.assert_fails("disallowed top-level sections: patch")

        # 6. A patch Cargo recorded as unused in Cargo.lock
        self.files = base_files()
        self.files["Cargo.lock"] += '\n[[patch.unused]]\nname = "core-types"\nversion = "0.1.0"\n'
        self.assert_fails("Cargo.lock records a [patch] entry for Zone 1 core-types")

    def test_zone1_rejects_a_moved_crate_root_and_unknown_package_keys(self) -> None:
        # The attribute check reads src/lib.rs, so the crate root must stay there.
        self.files["crates/core-types/Cargo.toml"] += '\n[lib]\npath = "src/other.rs"\n'
        self.files["crates/core-types/src/other.rs"] = "pub unsafe fn f() {}\n"
        self.assert_fails("[lib].path must stay src/lib.rs")

        self.files = base_files()
        self.files["crates/core-types/Cargo.toml"] = ZONE1_CARGO_TOML.replace(
            'name = "core-types"\n', 'name = "core-types"\nforced-target = "x"\n'
        )
        self.assert_fails("[package] has disallowed top-level sections: forced-target")

    def test_zone1_requires_unconditional_crate_level_forbid_unsafe_code(self) -> None:
        for label, bad_lib in (
            ("missing", "pub fn id(x: u64) -> u64 { x }\n"),
            ("commented-out", "// #![forbid(unsafe_code)]\npub fn id(x: u64) -> u64 { x }\n"),
            ("block-commented", "/* #![forbid(unsafe_code)] */\npub fn id(x: u64) -> u64 { x }\n"),
            ("in-string", 'pub const S: &str = "#![forbid(unsafe_code)]";\n'),
            ("deny-instead-of-forbid", "#![deny(unsafe_code)]\npub fn id(x: u64) -> u64 { x }\n"),
            ("outer-attr-only", "#[forbid(unsafe_code)]\npub mod sub {}\n"),
            (
                "conditional-cfg-attr",
                "#![cfg_attr(not(test), forbid(unsafe_code))]\npub fn id(x: u64) -> u64 { x }\n",
            ),
            (
                "nested-block-comment",
                "/* /* */ #![forbid(unsafe_code)] */\npub fn id(x: u64) -> u64 { x }\n",
            ),
            (
                "in-raw-string-attribute",
                '#![doc = r"]\n#![forbid(unsafe_code)]\n"]\npub fn id(x: u64) -> u64 { x }\n',
            ),
            (
                "after-item",
                "pub mod sub {}\n#![forbid(unsafe_code)]\n",
            ),
            (
                "lint-of-another-tool",
                "#![forbid(clippy:: unsafe_code)]\npub fn f(x: &u8) -> u8 { unsafe { *(x as *const u8) } }\n",
            ),
            (
                "lint-of-another-tool-over-two-lines",
                "#![forbid(missing_docs, rustdoc::\nunsafe_code)]\npub fn id(x: u64) -> u64 { x }\n",
            ),
            (
                "after-a-lone-carriage-return",
                "// text\r#![forbid(unsafe_code)]\npub fn f(x: &u8) -> u8 { unsafe { *(x as *const u8) } }\n",
            ),
        ):
            with self.subTest(label):
                self.files = base_files()
                self.files["crates/core-types/src/lib.rs"] = bad_lib
                self.assert_fails("#![forbid(unsafe_code)]")

        # Preceded by `#![no_std]` or multi-lint `#![forbid( missing_debug_implementations , unsafe_code )]` passes.
        self.files = base_files()
        self.files["crates/core-types/src/lib.rs"] = (
            "#![no_std]\n#![forbid(non_ascii_idents, unsafe_code)]\npub fn id(x: u64) -> u64 { x }\n"
        )
        self.assert_passes()

        # Comments may come first, and what follows the attribute is never scanned.
        self.files = base_files()
        self.files["crates/core-types/src/lib.rs"] = (
            "/* licence */\n//! Docs.\n#![forbid(unsafe_code)]\n"
            "pub fn q(c: char) -> bool { matches!(c, '\\''|'\"') }\n"
        )
        self.assert_passes()


class Zone2AndFailClosedTests(DependencyZoneFixtureCase):
    def test_zone2_checks_crates_node_automatically_when_present(self) -> None:
        # Adding a clean `crates/node` checks it and prints both Zone 2 counts.
        # Hand arithmetic for `node`: `node` -> `core-types` (1 transitive dependency).
        self.files["Cargo.toml"] = ROOT_CARGO_TOML.replace(
            '    "crates/crypto-diff",\n',
            '    "crates/crypto-diff",\n    "crates/node",\n',
        )
        self.files["crates/node/Cargo.toml"] = (
            '[package]\nname = "node"\nversion.workspace = true\nedition.workspace = true\n\n'
            '[dependencies]\ncore-types = { path = "../core-types" }\n'
        )
        self.files["crates/node/src/lib.rs"] = "pub fn run() {}\n"
        self.files["Cargo.lock"] = CARGO_LOCK + (
            '\n[[package]]\nname = "node"\nversion = "0.1.0"\ndependencies = [\n "core-types",\n]\n'
        )
        out = self.assert_passes()
        self.assertIn("Zone 2 (crates/crypto-diff): 4 transitive dependencies in Cargo.lock (0 banned)\n", out)
        self.assertIn("Zone 2 (crates/node): 1 transitive dependency in Cargo.lock (0 banned)\n", out)

        # Adding a transitive banned crate (`a2a-transport`) under `crates/node` fails.
        self.files["Cargo.lock"] = self.files["Cargo.lock"].replace(
            'name = "node"\nversion = "0.1.0"\ndependencies = [\n "core-types",\n]',
            'name = "node"\nversion = "0.1.0"\ndependencies = [\n "core-types",\n "net-relay",\n]',
        ) + (
            '\n[[package]]\nname = "net-relay"\nversion = "0.2.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'dependencies = [\n "a2a-transport",\n]\n'
            '\n[[package]]\nname = "a2a-transport"\nversion = "0.1.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self.files["crates/node/Cargo.toml"] += 'net-relay = "=0.2.0"\n'
        err = self.assert_fails('Zone 2 crate "node" pulls in banned crate \'a2a-transport 0.1.0\'')
        self.assertIn("node@0.1.0 -> net-relay@0.2.0 -> a2a-transport@0.1.0", err)

    def test_zone2_rejects_banned_transitive_crates_across_ai_mcp_a2a_llm_and_evaluator(self) -> None:
        for banned_crate, expected_part in (
            ("rig-ai", '"ai"'),
            ("mcp-server", '"mcp"'),
            ("rmcp", '"rmcp"'),
            ("a2a-client", '"a2a"'),
            ("llm-chain", '"llm"'),
            ("async-openai", '"openai"'),
            ("anthropic-sdk", '"anthropic"'),
            ("upgrade-evaluator", '"evaluator"'),
        ):
            with self.subTest(banned_crate):
                self.files = base_files()
                self.files["Cargo.lock"] = CARGO_LOCK.replace(
                    'name = "sha3"\nversion = "0.12.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n'
                    'dependencies = [\n "cfg-if",\n]',
                    'name = "sha3"\nversion = "0.12.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n'
                    f'dependencies = [\n "cfg-if",\n "{banned_crate}",\n]\n\n'
                    f'[[package]]\nname = "{banned_crate}"\nversion = "0.1.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"',
                )
                err = self.assert_fails(f"banned crate '{banned_crate} 0.1.0'")
                self.assertIn(expected_part, err)

    def test_whole_name_part_matching_does_not_flag_ordinary_substrings(self) -> None:
        # Each crate below contains `ai`, `lm`, `ort`, `rig`, or `gpt` as an interior substring of a
        # hyphen/underscore token, never as a whole part; none may be flagged.
        ordinary = ("domain-check", "trait_helper", "main-loop", "chair", "port_map", "bright_hash", "almighty")
        extra_lock = ""
        extra_deps = ""
        for name in ordinary:
            self.assertEqual(dz.banned_parts_in(name), [], name)
            extra_deps += f' "{name}",\n'
            extra_lock += (
                f'\n[[package]]\nname = "{name}"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            'name = "sha3"\nversion = "0.12.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n'
            'dependencies = [\n "cfg-if",\n]',
            'name = "sha3"\nversion = "0.12.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n'
            f'dependencies = [\n "cfg-if",\n{extra_deps}]',
        ) + extra_lock
        # Hand arithmetic: 4 baseline transitive crates + 7 ordinary crates = 11.
        out = self.assert_passes()
        self.assertIn("Zone 2 (crates/crypto-diff): 11 transitive dependencies in Cargo.lock (0 banned)\n", out)

    def test_renamed_dependency_hiding_a_banned_crate_fails_clearly(self) -> None:
        # Direct `package = "mcp-sdk"` hidden under benign alias `transport_helper`.
        self.files["crates/crypto-diff/Cargo.toml"] = ZONE2_CARGO_TOML + (
            'transport_helper = { version = "=0.1.0", package = "mcp-sdk" }\n'
        )
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            'dependencies = [\n "blake3",\n "core-types",\n "sha3",\n]',
            'dependencies = [\n "blake3",\n "core-types",\n "mcp-sdk",\n "sha3",\n]',
        ) + (
            '\n[[package]]\nname = "mcp-sdk"\nversion = "0.1.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        err = self.assert_fails('hidden behind renamed dependency `transport_helper` via `package = "mcp-sdk"`')
        self.assertIn('"mcp"', err)

        # Also test `workspace = true` where root `[workspace.dependencies]` hides `package = "llm-client"`.
        self.files = base_files()
        self.files["Cargo.toml"] = ROOT_CARGO_TOML + (
            '\n[workspace.dependencies]\n benign_rpc = { version = "=0.3.0", package = "llm-client" }\n'
        )
        self.files["crates/crypto-diff/Cargo.toml"] = ZONE2_CARGO_TOML + (
            "benign_rpc = { workspace = true }\n"
        )
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            'dependencies = [\n "blake3",\n "core-types",\n "sha3",\n]',
            'dependencies = [\n "blake3",\n "core-types",\n "llm-client",\n "sha3",\n]',
        ) + (
            '\n[[package]]\nname = "llm-client"\nversion = "0.3.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self.assert_fails('hidden behind renamed dependency `benign_rpc` via `package = "llm-client"`')

        # A banned alias for a harmless package is refused too.
        self.files = base_files()
        self.files["crates/crypto-diff/Cargo.toml"] = ZONE2_CARGO_TOML.replace(
            'sha3 = "=0.12.0"', 'mcp = { version = "=0.12.0", package = "sha3" }'
        )
        self.assert_fails('uses banned dependency alias "mcp"')

    def test_name_variants(self) -> None:
        for name, expected in (
            ("gpt4", ["gpt"]),
            ("llama3", ["llama"]),
            ("mcp2", ["mcp"]),
            ("hf-hub", ["hf"]),
            ("tract-core", ["tract"]),
            ("burn", ["burn"]),
            ("tch", ["tch"]),
            ("agent2agent", ["agent2agent"]),
            ("a2a-rs", ["a2a"]),
            # Two-letter parts match only exactly: `lm75` is a temperature sensor.
            ("lm75", []),
            ("sha2", []),
            ("base64ct", []),
        ):
            with self.subTest(name):
                self.assertEqual(dz.banned_parts_in(name), expected)

    def test_missing_or_unreadable_manifest_or_lockfile_fails_clearly(self) -> None:
        # Missing Zone 1 manifest
        self.materialize()
        (self.repo / "crates/core-types/Cargo.toml").unlink()
        code, out, err = self.run_cli()
        self.assertEqual((code, out), (1, ""))
        self.assertIn('missing required file "crates/core-types/Cargo.toml"', err)

        # Unreadable / malformed TOML in Zone 2 manifest
        self.files = base_files()
        self.files["crates/crypto-diff/Cargo.toml"] = "[package\nname = 'broken'\n"
        self.assert_fails('unreadable TOML in "crates/crypto-diff/Cargo.toml"')

        # Missing Cargo.lock
        self.files = base_files()
        self.materialize()
        (self.repo / "Cargo.lock").unlink()
        code, out, err = self.run_cli()
        self.assertEqual((code, out), (1, ""))
        self.assertIn('missing required file "Cargo.lock"', err)

        # Malformed TOML in Cargo.lock
        self.files = base_files()
        self.files["Cargo.lock"] = "version = 4\n[[package]\n"
        self.assert_fails('unreadable TOML in "Cargo.lock"')

    def test_dependency_missing_from_lockfile_fails_clearly(self) -> None:
        # 1. Manifest declares `hex = "=0.4.3"`, absent from Cargo.lock altogether.
        self.files["crates/crypto-diff/Cargo.toml"] = ZONE2_CARGO_TOML + 'hex = "=0.4.3"\n'
        self.assert_fails('declares dependency "hex" (key "hex"), which is missing from Cargo.lock')

        # 2. Package exists in Cargo.lock, but is missing from crypto-diff's lockfile dependency list.
        self.files = base_files()
        self.files["crates/crypto-diff/Cargo.toml"] = ZONE2_CARGO_TOML + 'hex = "=0.4.3"\n'
        self.files["Cargo.lock"] = CARGO_LOCK + (
            '\n[[package]]\nname = "hex"\nversion = "0.4.3"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self.assert_fails('missing from crypto-diff\'s dependencies in Cargo.lock')

        # 3. Transitive edge in Cargo.lock points to a package missing from [[package]].
        self.files = base_files()
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            'dependencies = [\n "cfg-if",\n]',
            'dependencies = [\n "ghost-dep",\n]',
            1,
        )
        self.assert_fails('dependency "ghost-dep" of blake3 1.8.9 is missing from [[package]]')

        # 4. Unversioned dependency reference is ambiguous when two versions of the crate exist in Cargo.lock.
        self.files = base_files()
        self.files["Cargo.lock"] = CARGO_LOCK + (
            '\n[[package]]\nname = "cfg-if"\nversion = "0.1.10"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self.assert_fails('unversioned dependency "cfg-if" of blake3 1.8.9 is ambiguous')

        # 5. Cargo.lock gives crypto-diff a direct dependency that its manifest doesn't declare.
        self.files = base_files()
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            ' "core-types",\n "sha3",', ' "cfg-if",\n "core-types",\n "sha3",'
        )
        self.assert_fails('undeclared direct dependency "cfg-if" of Zone 2 crypto-diff')

    def test_replaced_lock_package_fails(self) -> None:
        # With [replace], dependents still name the original entry, which lists no dependencies, so
        # the replacement's own (here a banned one) would not be reached.
        self.files["Cargo.toml"] += '\n[replace]\n"sha3:0.12.0" = { path = "vendor/sha3" }\n'
        self.files["Cargo.lock"] = CARGO_LOCK.replace(
            'checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n'
            'dependencies = [\n "cfg-if",\n]',
            'replace = "sha3 0.12.0"',
        ) + (
            '\n[[package]]\nname = "sha3"\nversion = "0.12.0"\ndependencies = [\n "mcp-sdk",\n]\n'
            '\n[[package]]\nname = "mcp-sdk"\nversion = "0.1.0"\n'
        )
        self.assert_fails("Cargo.lock: sha3 is replaced through [replace]")

    def test_unrecognised_input_fails_closed(self) -> None:
        for label, rel_path, old, new, expected in (
            ("root-section", "Cargo.toml", "[workspace]\n", "cargo-features = []\n[workspace]\n",
             "Cargo.toml has disallowed top-level sections: cargo-features"),
            ("zone2-section", "crates/crypto-diff/Cargo.toml", "[dependencies]\n",
             "[dev_dependencies]\nx = \"1\"\n[dependencies]\n", "sections: dev_dependencies"),
            ("target-section", "crates/crypto-diff/Cargo.toml", "[dependencies]\n",
             "[target.x.deps]\n[dependencies]\n", "sections: deps"),
            ("workspace-dep", "crates/crypto-diff/Cargo.toml", "[dependencies]\n",
             "[dependencies]\nx.workspace = true\n", "is not in root [workspace.dependencies]"),
            ("lock-version", "Cargo.lock", "version = 4\n", "version = 5\n", "unsupported version 5"),
            ("lock-no-workspace-crate", "Cargo.lock", 'name = "crypto-diff"', 'name = "crypto-dif"',
             'workspace crate "crypto-diff" must appear exactly once'),
            ("lock-reference", "Cargo.lock", ' "sha3",', ' "sha3 1 2 3",', "unparseable dependency reference"),
            ("wrong-name", "crates/crypto-diff/Cargo.toml", 'name = "crypto-diff"', 'name = "other"',
             '[package].name must be "crypto-diff"'),
            ("wrong-type", "crates/crypto-diff/Cargo.toml", "[dependencies]\n",
             "[target]\nx = 1\n[dependencies]\n", "malformed input"),
        ):
            with self.subTest(label):
                self.files = base_files()
                self.assertIn(old, self.files[rel_path])
                self.files[rel_path] = self.files[rel_path].replace(old, new, 1)
                self.assert_fails(expected)

    def test_fail_closed_on_unlisted_crate_dir_cargo_config_or_symlink(self) -> None:
        # Unlisted crate under `crates/node` (present on disk, omitted from `[workspace].members`)
        self.files["crates/node/Cargo.toml"] = '[package]\nname = "node"\nversion = "0.1.0"\n'
        self.assert_fails('crate directory "crates/node" has a Cargo.toml but is not in Cargo.toml [workspace].members')

        # Any Cargo config file, at any depth. `--cap-lints=allow` turns forbid(unsafe_code) off, and
        # `include` can move that flag into a file with any name.
        for rel_path, content in (
            (".cargo/config.toml", '[source.crates-io]\nreplace-with = "vendored"\n'),
            (".cargo/config.toml", '[build]\nrustflags = ["--cap-lints=allow"]\n'),
            (".cargo/config.toml", 'include = ["flags.toml"]\n'),
            (".cargo/config", '[build]\nrustflags = ["--cap-lints=allow"]\n'),
            ("crates/core-types/.cargo/config.toml", ""),
        ):
            with self.subTest(rel_path=rel_path, content=content):
                self.files = base_files()
                self.files[rel_path] = content
                self.assert_fails(f"{rel_path}: Cargo config files are not allowed")

        # A symlinked `.cargo` directory could point at a config outside the walk.
        self.files = base_files()
        self.materialize()
        (self.repo / "elsewhere").mkdir()
        os.symlink(self.repo / "elsewhere", self.repo / ".cargo")
        code, out, err = self.run_cli()
        self.assertEqual((code, out), (1, ""))
        self.assertIn(".cargo: Cargo config files are not allowed", err)

        # Symlinked manifest fails closed
        self.files = base_files()
        self.materialize()
        real_toml = self.repo / "crates/core-types/Cargo.toml"
        moved = self.repo / "moved.toml"
        real_toml.rename(moved)
        os.symlink(moved, real_toml)
        code, out, err = self.run_cli()
        self.assertEqual((code, out), (1, ""))
        self.assertIn('"crates/core-types/Cargo.toml" must not be a symlink', err)


if __name__ == "__main__":
    unittest.main()

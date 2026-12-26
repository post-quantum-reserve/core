"""Tests of the claim checker. An answer that no longer fits its source file must fail here."""

import ast
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import claim_check as cc  # noqa: E402
import mcp_server  # noqa: E402

TOPICS = json.loads((HERE / "claims.json").read_text(encoding="utf-8"))
# False, or wider than what is proved. New names are added often, so this list must keep growing.
NEVER_PROVED = (
    "halving", "no inflation", "inflation", "fair launch", "founder allocation", "node is proved",
    "the node is proved", "is the node proved", "formally verified node", "verified code", "consensus rules",
    "all consensus rules are proved", "longest chain", "quantum safe", "quantum proof", "unforgeable signatures",
    "51 percent attack", "rental attack", "partition recovery", "orphan rate", "aegis protections hold",
    "no admin keys", "$21 million cap", "21% million cap", "≠ 21 million cap", "-21 million cap",
    "!no premine", "22 million cap", "no 21 million cap", "the 21 million cap is false")
META = "io.modelcontextprotocol/"
MODERN = {"_meta": {META + "protocolVersion": "2026-07-28", META + "clientCapabilities": {}}}


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class Answers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = cc.Checker()

    def test_supply_cap(self):
        """Written by hand from the specification and the locked Lean file."""
        answer = self.checker.check("21 million cap")
        self.assertEqual(answer["claim"], "supply-cap")
        self.assertEqual(answer["evidence"], ["proved for a Lean model", "tested in Rust on chosen inputs"])
        self.assertEqual(answer["statements"][0]["lean"],
                         "def SupplyStrictCapStmt : Prop :=\n  ∀ h : Nat, scheduledSupplyAfter h < MAX_SUPPLY_CAP")
        self.assertIn("21,000,000 × 10⁸", answer["rule"][1]["text"])
        self.assertIn("(cd lean/monetary-invariants && lake build && lake exe axioms)", answer["check"])
        self.assertTrue(any("Mainnet parameters stay open" in text for text in answer["limits"]))

    def test_promises_are_not_called_proved_or_tested(self):
        for claim in ("no-admin-keys", "quantum-safe", "launch-status"):
            self.assertEqual(self.checker.check(claim)["evidence"], [cc.STATED])

    def test_evidence_comes_from_tests_or_the_register(self):
        self.assertEqual(self.checker.check("double spend")["evidence"], [cc.MODEL, cc.SAMPLES])
        self.assertEqual(self.checker.check("attack simulations")["evidence"], [cc.SAMPLES, cc.ESTIMATE])
        self.assertEqual(self.checker.check("blake3")["evidence"], [cc.SAMPLES])

    def test_theorem_ids_answer_only_as_written(self):
        """As plain words, an id reads like a claim that nobody checked against its theorem."""
        topics = {cc.normal(name) for t in TOPICS for name in (t["id"], *t["aliases"])}
        for key, (_, theorem) in self.checker.theorems.items():
            words = key.replace("_", " ")
            if cc.normal(key) not in topics:
                self.assertEqual(self.checker.check(key)["claim"], key)
                self.assertFalse(self.checker.check(words)["known"], words)
            self.assertEqual(self.checker.check(theorem["symbol"])["claim"], key)

    def test_whole_statement_is_shown(self):
        """`BestChainStmt` only applies `BestChainFor`, which holds the content."""
        best = self.checker.check("best chain")["statements"][0]["lean"]
        self.assertTrue(best.startswith("def BestChainFor "))
        self.assertTrue(best.endswith("\n\ndef BestChainStmt : Prop := BestChainFor bestChain"))

    def test_topics_come_before_theorems_of_the_same_name(self):
        self.assertEqual(self.checker.check("no_double_spend")["statements"][0]["id"], "spend_no_double_spend")
        self.assertEqual(self.checker.check("genesis_zero")["claim"], "genesis_zero")
        weaker = self.checker.check("MonetaryInvariants.no_double_spend")
        self.assertEqual(weaker["statements"][0]["id"], "no_double_spend")

    def test_unlocked_statements_say_so(self):
        self.assertIn("statement not locked)", cc.render(self.checker.check("strict_cap_is_tight")))
        self.assertNotIn("not locked", cc.render(self.checker.check("supply_strict_cap")))

    def test_two_topics_with_one_name(self):
        with tempfile.TemporaryDirectory() as folder:
            index = Path(folder, "claims.json")
            index.write_text(json.dumps([{"id": "a", "aliases": ["same name"]}, {"id": "b", "aliases": ["Same-name"]}]))
            with self.assertRaisesRegex(cc.SourceError, "two claims"):
                cc.Checker(ROOT, index)

    def test_false_or_wider_claims_are_never_called_proved(self):
        for claim in NEVER_PROVED:
            with self.subTest(claim=claim):
                evidence = self.checker.check(claim).get("evidence", [])
                self.assertFalse({cc.MODEL, cc.TRANSLATION, cc.SAMPLES} & set(evidence))

    def test_punctuation_of_plain_text_does_not_matter(self):
        for claim in ("No premine?", '"no-premine"', "no_premine.", "ＮＯ premine"):
            self.assertEqual(self.checker.check(claim).get("claim"), "no-premine")

    def test_cautions(self):
        self.assertIn("block 0 only", cc.render(self.checker.check("no-premine")))
        self.assertIn("undo a payment", cc.render(self.checker.check("no-double-spend")))
        self.assertIn("some rental attacks succeed", cc.render(self.checker.check("attack-simulations")))
        # crypto-diff never calls the code that sets the signed message and the empty context.
        self.assertIn("cargo test --locked -p node --test spending", self.checker.check("signatures")["check"])
        code = cc.render(self.checker.check("rust-code-proof"))
        for part in ("not the whole node", "No CI job runs this yet", "BlockHeader::read"):
            self.assertIn(part, code)

    def test_showing_a_sentence_again_is_not_called_a_check(self):
        for topic in TOPICS:
            answer = self.checker.check(topic["id"])
            self.assertNotEqual(bool(answer["check"]), bool(answer["read"]))
            self.assertFalse([c for c in answer["check"] if c.startswith(("grep", "sed"))])
            self.assertEqual("Nothing here to run" in cc.render(answer), not answer["check"])
        self.assertIn("cargo test --locked -p adversary-sim", self.checker.check("attack-simulations")["check"])

    def test_unknown_claims_get_no_answer(self):
        for claim in ("22 million cap", "no 21 million cap", "the 21 million cap is false", "supply", "", "é"):
            with self.subTest(claim=claim):
                answer = self.checker.check(claim)
                self.assertEqual(set(answer), {"known", "message", "names"})
                self.assertFalse(answer["known"])
                self.assertTrue(cc.render(answer).startswith("Not known."))

    def test_every_topic(self):
        for topic in TOPICS:
            with self.subTest(topic=topic["id"]):
                answer = self.checker.check(topic["id"])
                for name in topic["aliases"]:
                    self.assertEqual(self.checker.check(name)["claim"], topic["id"])
                text = cc.render(answer)
                self.assertLess(len(text), 3500, "keep answers short")
                for quote in answer["rule"] + answer["code_proof"]:
                    self.assertIn(quote["text"], read(quote["file"]).split("\n")[quote["line"] - 1])
                if row := answer["register"]:
                    self.assertEqual(f"| {row['claim']} | {row['text']} |",
                                     read(row["file"]).split("\n")[row["line"] - 1])
                # Every number, tag and limit of the sources reaches the reader.
                for part in answer["limits"] + answer["check"] + answer["read"] + [q["text"] for q in answer["rule"]]:
                    self.assertIn(part, text)

    def test_every_listed_theorem(self):
        """Against the Lean files directly, for the statement and its line."""
        listed = re.findall(r"(?m)^      - id: (\S+)\n        symbol: (\S+)$", read(cc.INVENTORY))
        self.assertEqual([t for t, _ in listed], list(self.checker.theorems))
        self.assertGreater(len(listed), 300)
        for key, symbol in listed:
            with self.subTest(theorem=key):
                answer = self.checker.check(symbol)
                self.assertEqual(answer["claim"], key)
                self.assertEqual(answer["evidence"], [cc.MODEL])
                found = answer["statements"][0]
                for part in found["lean"].split("\n\n") if found["locked"] else [found["lean"]]:
                    self.assertIn(part, read(found["file"]))
                first = found["lean"].split("\n")[0]
                self.assertTrue(read(found["file"]).split("\n")[found["line"] - 1].startswith(first))
                if found["locked"]:
                    self.assertTrue(found["file"].endswith("Spec.lean"))
                else:
                    self.assertRegex(first, rf"^theorem {re.escape(symbol.split('.')[-1])}\b")
                    rest = read(found["file"]).split(found["lean"], 1)[1]
                    self.assertRegex(rest, r"^\s*:=")
                    self.assertNotRegex(found["lean"].split("\n")[-1], r"\blet \w+$")

    def test_commands_name_things_that_exist(self):
        for topic in TOPICS:
            for command in (lambda a: a["check"] + a["read"])(self.checker.check(topic["id"])):
                with self.subTest(command=command):
                    if m := re.fullmatch(r"\(cd (\S+) && lake build && lake exe axioms\)", command):
                        self.assertTrue((ROOT / m[1] / "Axioms.lean").is_file())
                    elif m := re.fullmatch(r"cargo test --locked -p (\S+) --test (\S+)", command):
                        self.assertIn(f'name = "{m[1]}"', read(f"crates/{m[1]}/Cargo.toml"))
                        self.assertTrue((ROOT / f"crates/{m[1]}/tests/{m[2]}.rs").is_file())
                    elif m := re.search(r"bash (verification/\S+)", command):
                        self.assertTrue((ROOT / m[1]).is_file())
                    elif m := re.fullmatch(r"cargo test --locked -p (\S+)", command):
                        self.assertIn(f'name = "{m[1]}"', read(f"crates/{m[1]}/Cargo.toml"))
                    else:
                        shown = subprocess.run(["bash", "-c", command], cwd=ROOT, capture_output=True)
                        self.assertEqual((shown.returncode, bool(shown.stdout)), (0, True))


class ChangedSources(unittest.TestCase):
    """Each source is changed in a copy. The answer must change with it, or there must be none."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for path in ("CONSTITUTION.md", "ARCHITECTURE.md", "README.md", "docs", "rfcs/specs",
                     "verification/rules-aeneas/README.md", "verification/emission-aeneas/README.md"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (shutil.copytree if (ROOT / path).is_dir() else shutil.copy)(ROOT / path, self.root / path)
        for test in {t for topic in TOPICS for t in topic.get("tests", [])}:
            (self.root / cc.rust_test(test)).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / cc.rust_test(test), self.root / cc.rust_test(test))
        shutil.copytree(ROOT / "lean", self.root / "lean", ignore=shutil.ignore_patterns(".lake"))

    def change(self, path, old, new):
        text = (self.root / path).read_text(encoding="utf-8")
        self.assertIn(old, text)
        (self.root / path).write_text(text.replace(old, new, 1), encoding="utf-8")

    def check(self, claim="supply-cap"):
        return cc.Checker(self.root).check(claim)

    def test_unchanged_copy_gives_the_same_answers(self):
        for topic in TOPICS:
            self.assertEqual(self.check(topic["id"]), cc.Checker().check(topic["id"]))

    def test_changed_rule_gives_no_answer(self):
        quotes = [(t["id"], q) for t in TOPICS for part in ("rule", "code_proof", "limits") for q in t.get(part, [])]
        for claim, quote in quotes:
            with self.subTest(claim=claim, quote=quote["text"]):
                before = (self.root / quote["path"]).read_text(encoding="utf-8")
                self.change(quote["path"], quote["text"], quote["text"][:-1] + "~")
                with self.assertRaises(cc.SourceError):
                    self.check(claim)
                (self.root / quote["path"]).write_text(before, encoding="utf-8")

    def test_text_that_appears_twice(self):
        quote = TOPICS[0]["rule"][0]
        self.change(quote["path"], quote["text"], quote["text"] + "\n" + quote["text"])
        with self.assertRaisesRegex(cc.SourceError, "2 times"):
            self.check()

    def test_statement_declared_twice(self):
        folder = "lean/monetary-invariants/MonetaryInvariants/"
        self.change(folder + "MerkleSpec.lean", "\nend MonetaryInvariants",
                    "\ndef SupplyStrictCapStmt : Prop := True\n\nend MonetaryInvariants")
        with self.assertRaisesRegex(cc.SourceError, "declared 2 times"):
            self.check()

    def test_mcp_reports_a_changed_source_as_an_error(self):
        self.change(TOPICS[0]["rule"][0]["path"], TOPICS[0]["rule"][0]["text"], "")
        with unittest.mock.patch.object(mcp_server, "Checker", lambda: cc.Checker(self.root)):
            result = mcp_server.call_tool({"name": "check_claim", "arguments": {"claim": "supply-cap"}})
        self.assertTrue(result["isError"])
        self.assertTrue(result["content"][0]["text"].startswith("No answer: "))

    def test_evidence_register(self):
        self.change(cc.REGISTER, "`[estimate]` — exact wire/weight arithmetic", "`[measured]` on one machine")
        self.assertEqual(self.check("throughput")["evidence"], [cc.MEASURED])
        self.change(cc.REGISTER, "| Throughput", "| Speed")
        with self.assertRaisesRegex(cc.SourceError, "0 evidence rows"):
            self.check("throughput")

    def test_theorem_status(self):
        self.change(cc.INVENTORY, "status: verified", "status: open")
        answer = self.check("MonetaryInvariants.conservation_of_value")
        self.assertEqual(answer["evidence"], [cc.STATED])
        self.assertIn("conservation_of_value is listed, but not as proved.", answer["limits"])

    def test_scope(self):
        self.change(cc.INVENTORY, "Mainnet parameters stay open (#126).", "Mainnet too.")
        self.assertIn("Mainnet too.", cc.render(self.check()))

    def test_lean_statement(self):
        spec = "lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean"
        self.change(spec, "scheduledSupplyAfter h < MAX_SUPPLY_CAP", "scheduledSupplyAfter h ≤ MAX_SUPPLY_CAP")
        self.assertIn("scheduledSupplyAfter h ≤ MAX_SUPPLY_CAP", self.check()["statements"][0]["lean"])
        self.change(spec, "def SupplyStrictCapStmt", "def SupplyCapStmt")
        with self.assertRaisesRegex(cc.SourceError, "declared 0 times"):
            self.check()

    def test_admission(self):
        waiting = "Not admitted to consensus code yet: EmissionSpec.lean"
        self.change(cc.REGISTRY, "consensus_spec_files: []", "consensus_spec_files:\n"
                    "  # - lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean\n  - lean/x/YSpec.lean")
        self.assertTrue(any(text.startswith(waiting) for text in self.check("emission")["limits"]))
        self.change(cc.REGISTRY, "  # - lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean\n"
                    "  - lean/x/YSpec.lean", "")
        self.change(cc.REGISTRY, "consensus_spec_files:\n", "consensus_spec_files: []")
        self.assertTrue(any(text.startswith(waiting) for text in self.check("emission")["limits"]))
        self.change(cc.REGISTRY, "consensus_spec_files: []",
                    "consensus_spec_files:\n  - lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean")
        self.assertFalse(any("Not admitted" in text for text in self.check("emission")["limits"]))
        self.change(cc.REGISTRY, "consensus_spec_files:", "consensus_specs:")
        with self.assertRaises(cc.SourceError):
            self.check("emission")

    def test_commented_out_statement(self):
        spec = "lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean"
        self.change(spec, "/-- Locked Statement 2",
                    "/- Old, wrong:\ndef SupplyStrictCapStmt : Prop :=\n  ∀ h : Nat, h < 1000\n-/\n\n/-- Locked Statement 2")
        self.assertEqual(self.check()["statements"][0]["lean"], cc.Checker().check("supply-cap")["statements"][0]["lean"])
        self.change(spec, "/-- Locked Statement 2", "def SupplyStrictCapStmt : Prop := True\n\n/-- Locked Statement 2")
        with self.assertRaisesRegex(cc.SourceError, "2 times"):
            self.check()

    def test_missing_rust_test(self):
        (self.root / "crates/core-types/tests/spend_vectors.rs").unlink()
        with self.assertRaisesRegex(cc.SourceError, "cannot read crates/core-types/tests/spend_vectors.rs"):
            self.check("no-double-spend")

    def test_denied_tag(self):
        self.change(cc.REGISTER, "`[estimate]` — exact", "not yet `[tested]`, only an `[estimate]` — exact")
        with self.assertRaisesRegex(cc.SourceError, "denied"):
            self.check("throughput")

    def test_inventory_in_a_form_that_cannot_be_read(self):
        for new in ("status: verified\n        - x", "status: verified\n   odd: 1"):
            before = (self.root / cc.INVENTORY).read_text(encoding="utf-8")
            self.change(cc.INVENTORY, "status: verified", new)
            with self.assertRaisesRegex(cc.SourceError, "cannot read this line"):
                self.check()
            (self.root / cc.INVENTORY).write_text(before, encoding="utf-8")


class Programs(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, HERE / "claim_check.py", *args], capture_output=True, text=True, timeout=60)

    def talk(self, *messages):
        sent = "".join((m if isinstance(m, str) else json.dumps({"jsonrpc": "2.0", **m})) + "\n" for m in messages)
        done = subprocess.run([sys.executable, HERE / "mcp_server.py"], input=sent, capture_output=True,
                              text=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return [json.loads(line) for line in done.stdout.splitlines()]

    def test_command_line(self):
        self.assertEqual(self.run_tool("supply-cap").returncode, 0)
        self.assertEqual(json.loads(self.run_tool("--json", "21M", "cap").stdout)["claim"], "supply-cap")
        self.assertIn("supply-cap", self.run_tool().stdout)
        self.assertEqual(self.run_tool("100 million cap").returncode, 3)
        with tempfile.TemporaryDirectory() as empty:
            broken = self.run_tool("--root", empty, "supply-cap")
        self.assertEqual((broken.returncode, broken.stdout), (2, ""))

    def test_only_reads(self):
        """No module here can open a connection or start a program."""
        allowed = {"__future__", "argparse", "json", "pathlib", "re", "shlex", "sys", "unicodedata", "claim_check"}
        for name in ("claim_check.py", "mcp_server.py"):
            tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
            used = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            used |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            self.assertLessEqual(used, allowed)
            called = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            called |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            self.assertFalse(called & {"write_text", "write_bytes", "unlink", "mkdir", "open", "eval", "exec",
                                       "__import__", "rename", "touch"})

    def test_mcp_2026_07_28(self):
        call = {"name": "check_claim", "arguments": {"claim": "supply-cap"}}
        discover, tools, answer, old, missing, unknown = self.talk(
            {"id": 1, "method": "server/discover", "params": MODERN},
            {"id": "two", "method": "tools/list", "params": MODERN},
            {"id": 3, "method": "tools/call", "params": {**call, **MODERN}},
            {"id": 4, "method": "tools/list", "params": {"_meta": {META + "protocolVersion": "1900-01-01"}}},
            {"id": 5, "method": "tools/list"},
            {"id": 6, "method": "resources/list", "params": MODERN})
        self.assertEqual(discover["result"]["supportedVersions"], ["2026-07-28"])
        self.assertEqual((tools["id"], [t["name"] for t in tools["result"]["tools"]]), ("two", ["check_claim"]))
        self.assertEqual(answer["result"]["content"][0]["text"], self.run_tool("supply-cap").stdout.rstrip("\n"))
        for reply in (discover, tools, answer):
            self.assertEqual(reply["result"]["resultType"], "complete")
        self.assertEqual((old["error"]["code"], old["error"]["data"]["supported"]), (-32022, ["2026-07-28"]))
        self.assertEqual((missing["error"]["code"], unknown["error"]["code"]), (-32602, -32601))

    def test_mcp_before_2026(self):
        replies = self.talk(
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "ping"},
            {"id": 3, "method": "tools/call", "params": {"name": "check_claim"}},
            {"id": 4, "method": "tools/call", "params": {"name": "check_claim", "arguments": {"claim": "moon"}}},
            {"id": 5, "method": "tools/call", "params": {"name": "check_claim", "arguments": {"claim": 21}}},
            {"id": 6, "method": "tools/call", "params": {"name": "send_coins"}})
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4, 5, 6])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(replies[1]["result"], {})
        self.assertIn("supply-cap", replies[2]["result"]["content"][0]["text"])
        self.assertTrue(replies[3]["result"]["content"][0]["text"].startswith("Not known."))
        self.assertTrue(replies[4]["result"]["isError"])
        self.assertEqual(replies[5]["error"]["code"], -32602)

    def test_mcp_survives_bad_input(self):
        surrogate = {"id": "\ud800", "method": "tools/list", "params": MODERN}
        self.assertEqual([r["id"] for r in self.talk(surrogate, {**surrogate, "id": 2})], ["\ud800", 2])
        replies = self.talk("{", "[" * 200_000, "[]", '"x"', "", {"id": 1, "method": "tools/list", "params": [1]},
                            {"id": 2, "method": "tools/list", "params": MODERN})
        self.assertEqual([r.get("error", {}).get("code") for r in replies],
                         [-32700, -32700, -32600, -32600, -32602, None])


class Skill(unittest.TestCase):
    def test_skill_and_readme(self):
        skill = (HERE / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill.startswith(f"---\nname: {HERE.name}\n"))
        self.assertLess(len(skill.splitlines()), 60, "one page")
        for level in (cc.MODEL, cc.TRANSLATION, cc.SAMPLES, cc.MEASURED, cc.ESTIMATE, "stated only"):
            self.assertIn(level, skill)


if __name__ == "__main__":
    unittest.main()

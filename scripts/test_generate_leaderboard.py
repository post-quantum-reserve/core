#!/usr/bin/env python3
"""Unit tests for scripts/generate_leaderboard.py (issue #476)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_leaderboard as gl  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parent.parent
REAL_SCRIPT = REPO_ROOT / "scripts" / "generate_leaderboard.py"
REAL_LEDGER = REPO_ROOT / "LEDGER.json"
REAL_LEADERBOARD = REPO_ROOT / "LEADERBOARD.md"

TX_HASH_A = "0x" + "a1" * 32
TX_HASH_B = "0x" + "b2" * 32
TX_HASH_C = "0x" + "c3" * 32

# Split a Markdown table row into cell strings on unescaped pipes (`|` preceded
# by an even number of backslashes).
UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)(?:\\\\)*\|")


def split_markdown_table_cells(line: str) -> list[str]:
    """Return interior cell strings of a single-line Markdown table row."""
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        raise AssertionError(f"Row does not start and end with '|': {line!r}")
    # Strip outer leading and trailing '|', then split interior unescaped pipes.
    # Replace escaped `\|` (odd backslashes before `|`) with a placeholder first
    # so `re.split` never consumes preceding `\\` pairs.
    placeholder = "\x00PIPE\x00"
    protected = re.sub(r"((?:\\\\)*)\\\|", r"\1" + placeholder, stripped[1:-1])
    return [cell.replace(placeholder, r"\|").strip() for cell in protected.split("|")]


def make_populated_ledger() -> dict:
    """Synthetic 5-entry ledger worked out by hand arithmetic.

    Entries:
    1. ada_lovelace:    120 pts, $45.50, tx TX_HASH_A  (cents, payout #1)
    2. grace_hopper:     35 pts, $14.75, tx TX_HASH_A  (cents, payout #2, shared tx)
    3. alan_turing:     250 pts,  $0.00, tx None       (paid 0, explicit null hash)
    4. edsger_dijkstra:  40 pts,  $0.01, tx TX_HASH_B  (smallest payout, payout #3, tx #2)
    5. barbara_liskov:   10 pts,  $0.00, (no hash key) (paid 0, omitted hash)

    Hand totals:
    - total_credit_points   = 120 + 35 + 250 + 40 + 10 = 455
    - total_usdc_paid       = 45.50 + 14.75 + 0.00 + 0.01 + 0.00 = "60.26"
    - verified_entry_count  = 5
    - verified_payout_count = 3 (entries 1, 2, 4 have usdc_paid > 0.00)
    - verified_tx_count     = 2 ({TX_HASH_A, TX_HASH_B})
    """
    return {
        "schema_version": "1.0.0",
        "totals": {
            "total_usdc_paid": "60.26",
            "total_credit_points": 455,
            "verified_entry_count": 5,
            "verified_payout_count": 3,
            "verified_tx_count": 2,
        },
        "entries": [
            {
                "id": "PAY-0001",
                "tier": "T2",
                "contributor_github": "ada_lovelace",
                "assisted_by": "Antigravity (Gemini 3.1 Pro)",
                "usdc_paid": "45.50",
                "base_tx_hash": TX_HASH_A,
                "credit_points": 120,
            },
            {
                "id": "PAY-0002",
                "tier": "T1",
                "contributor_github": "grace_hopper",
                "assisted_by": "OpenCode / DeepSeek V4.1",
                "usdc_paid": "14.75",
                "base_tx_hash": TX_HASH_A,
                "credit_points": 35,
            },
            {
                "id": "PAY-0003",
                "tier": "T3",
                "contributor_github": "alan_turing",
                "assisted_by": None,
                "usdc_paid": "0.00",
                "base_tx_hash": None,
                "credit_points": 250,
            },
            {
                "id": "PAY-0004",
                "tier": "T1",
                "contributor_github": "edsger_dijkstra",
                "assisted_by": "Codex (GPT-5)",
                "usdc_paid": "0.01",
                "base_tx_hash": TX_HASH_B,
                "credit_points": 40,
            },
            {
                "id": "PAY-0005",
                "tier": "T0",
                "contributor_github": "barbara_liskov",
                "usdc_paid": "0.00",
                "credit_points": 10,
            },
        ],
    }


class TestVerifyLedgerIntegrity(unittest.TestCase):
    """Step 1: verify_ledger_integrity arithmetic and single-field mismatch reporting."""

    def test_empty_ledger_valid_and_each_wrong_total_reported(self) -> None:
        # Hand arithmetic for 0 entries: every total is 0 / "0.00".
        empty = {
            "totals": {
                "total_usdc_paid": "0.00",
                "total_credit_points": 0,
                "verified_entry_count": 0,
                "verified_payout_count": 0,
                "verified_tx_count": 0,
            },
            "entries": [],
        }
        self.assertEqual(gl.verify_ledger_integrity(empty), [])

        bad_values = (
            ("total_credit_points", 1, "totals.total_credit_points=1 != recomputed 0"),
            ("total_usdc_paid", "0.01", "totals.total_usdc_paid=0.01 != recomputed 0.00"),
            ("verified_entry_count", 1, "totals.verified_entry_count=1 != recomputed 0"),
            ("verified_payout_count", 1, "totals.verified_payout_count=1 != recomputed 0"),
            ("verified_tx_count", 1, "totals.verified_tx_count=1 != recomputed 0"),
        )
        for field, bad_val, expected_msg in bad_values:
            with self.subTest(field=field):
                broken = copy.deepcopy(empty)
                broken["totals"][field] = bad_val
                errors = gl.verify_ledger_integrity(broken)
                self.assertEqual(errors, [expected_msg])

    def test_populated_ledger_cents_shared_hash_missing_hash_and_zero_payout(self) -> None:
        ledger = make_populated_ledger()
        self.assertEqual(gl.verify_ledger_integrity(ledger), [])

        # Also check empty-string base_tx_hash is treated as absent (not a distinct tx).
        with_blank_hash = copy.deepcopy(ledger)
        with_blank_hash["entries"][4]["base_tx_hash"] = ""
        self.assertEqual(gl.verify_ledger_integrity(with_blank_hash), [])

    def test_each_wrong_total_gives_single_named_error_both_directions(self) -> None:
        # Perturb each of the 5 totals below and above the hand-computed value.
        cases = (
            ("total_credit_points", 454, "totals.total_credit_points=454 != recomputed 455"),
            ("total_credit_points", 456, "totals.total_credit_points=456 != recomputed 455"),
            ("total_usdc_paid", "60.25", "totals.total_usdc_paid=60.25 != recomputed 60.26"),
            ("total_usdc_paid", "60.27", "totals.total_usdc_paid=60.27 != recomputed 60.26"),
            ("verified_entry_count", 4, "totals.verified_entry_count=4 != recomputed 5"),
            ("verified_entry_count", 6, "totals.verified_entry_count=6 != recomputed 5"),
            ("verified_payout_count", 2, "totals.verified_payout_count=2 != recomputed 3"),
            ("verified_payout_count", 4, "totals.verified_payout_count=4 != recomputed 3"),
            ("verified_tx_count", 1, "totals.verified_tx_count=1 != recomputed 2"),
            ("verified_tx_count", 3, "totals.verified_tx_count=3 != recomputed 2"),
        )
        for field, wrong_value, expected_error in cases:
            with self.subTest(field=field, wrong_value=wrong_value):
                broken = make_populated_ledger()
                broken["totals"][field] = wrong_value
                errors = gl.verify_ledger_integrity(broken)
                self.assertEqual(len(errors), 1)
                self.assertIn(field, errors[0])
                self.assertEqual(errors[0], expected_error)


class TestNormalizeDisclosure(unittest.TestCase):
    """Step 3: normalize_disclosure across known tools, model families, empty/None, and unknown text."""

    def test_empty_none_and_sentinel_values(self) -> None:
        # Spec: empty, None, and case-insensitive {"none", "null", "n/a"} -> ("None / Undisclosed", "None").
        for raw in (None, "", "   ", "none", "None", "  NONE ", "null", "NULL", "n/a", "N/A"):
            with self.subTest(raw=raw):
                self.assertEqual(gl.normalize_disclosure(raw), ("None / Undisclosed", "None"))

    def test_known_tools_and_model_families(self) -> None:
        # Expected tuples derived directly from normalize_disclosure rules in scripts/generate_leaderboard.py.
        cases = (
            ("Antigravity (Gemini 3.1 Pro)", ("Antigravity", "Gemini")),
            ("ANTIGRAVITY / DEEPSEEK R1", ("Antigravity", "DeepSeek")),
            ("OpenCode / DeepSeek V4.1 Flash", ("OpenCode", "DeepSeek")),
            ("opencode (gemini-flash)", ("OpenCode", "Gemini")),
            ("Claude Code (Claude Opus 5.6)", ("Claude Code", "Claude")),
            ("claude code", ("Claude Code", "Claude")),
            ("Codex (o3-pro)", ("Codex", "OpenAI")),
            ("CODEX CLI", ("Codex", "OpenAI")),
            ("Cursor (GPT-5)", ("Cursor", "OpenAI")),
            ("Cursor / Claude Sonnet", ("Cursor", "Claude")),
            ("Gemini app (Gemini, version not shown)", ("Gemini app", "Gemini")),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(gl.normalize_disclosure(raw), expected)

    def test_unknown_tool_and_unknown_model_text(self) -> None:
        # Unknown harness splits before '/' and '(' and strips; empty prefix falls back to "Other".
        cases = (
            ("Aider (Llama 4 Maverick)", ("Aider", "Other / Unspecified")),
            ("Windsurf / Qwen 3 Coder", ("Windsurf", "Other / Unspecified")),
            ("CustomHarness", ("CustomHarness", "Other / Unspecified")),
            ("(Llama 4 only)", ("Other", "Other / Unspecified")),
            ("/Qwen 3 only", ("Other", "Other / Unspecified")),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(gl.normalize_disclosure(raw), expected)


class TestRenderLeaderboard(unittest.TestCase):
    """Step 2: render_leaderboard ranking, ties, skipped ranks, multiple tiers, disclosures, and escaping."""

    def test_contributor_ranking_ties_skipped_rank_and_multiple_tiers(self) -> None:
        # Entries are placed in reverse of expected rank order so stable sorting cannot mask
        # a missing sort key.
        #
        # Hand-worked contributor totals & expected competition ranks:
        # Rank 1: @zoe     — 1 entry,  T4,         300 pts, $0.00  (points beat USDC)
        # Rank 2: @zack    — 1 entry,  T2,         200 pts, $50.00 (USDC breaks 200-pt tie)
        # Rank 3: @bravo   — 3 entries, SR, T0, T3, 200 pts, $10.00 ('bravo' < 'charlie' ignoring case,
        #                                                            even though ASCII 'C' < 'b')
        # Rank 3: @Charlie — 1 entry,  T2,         200 pts, $10.00 (ties @bravo -> shared rank 3)
        # Rank 5: @dana    — 1 entry,  T1,         100 pts, $10.00 (next rank skips 4 -> 5; same $10.00)
        # Rank 6: @eli     — 1 entry,  T1,          50 pts, $90.00 (lower points despite highest USDC)
        #
        # Overall totals: 8 entries, 1050 pts, $170.00 across 6 payouts, 2 distinct tx hashes.
        ledger = {
            "totals": {
                "total_usdc_paid": "170.00",
                "total_credit_points": 1050,
                "verified_entry_count": 8,
                "verified_payout_count": 6,
                "verified_tx_count": 2,
            },
            "entries": [
                {
                    "contributor_github": "eli",
                    "tier": "T1",
                    "assisted_by": None,
                    "usdc_paid": "90.00",
                    "base_tx_hash": TX_HASH_A,
                    "credit_points": 50,
                },
                {
                    "contributor_github": "dana",
                    "tier": "T1",
                    "assisted_by": None,
                    "usdc_paid": "10.00",
                    "base_tx_hash": TX_HASH_A,
                    "credit_points": 100,
                },
                {
                    "contributor_github": "Charlie",
                    "tier": "T2",
                    "assisted_by": None,
                    "usdc_paid": "10.00",
                    "base_tx_hash": TX_HASH_B,
                    "credit_points": 200,
                },
                {
                    "contributor_github": "bravo",
                    "tier": "T3",
                    "assisted_by": None,
                    "usdc_paid": "4.25",
                    "base_tx_hash": TX_HASH_B,
                    "credit_points": 110,
                },
                {
                    "contributor_github": "bravo",
                    "tier": "SR",
                    "assisted_by": None,
                    "usdc_paid": "5.75",
                    "base_tx_hash": TX_HASH_B,
                    "credit_points": 60,
                },
                {
                    "contributor_github": "bravo",
                    "tier": "T0",
                    "assisted_by": None,
                    "usdc_paid": "0.00",
                    "base_tx_hash": None,
                    "credit_points": 30,
                },
                {
                    "contributor_github": "zack",
                    "tier": "T2",
                    "assisted_by": None,
                    "usdc_paid": "50.00",
                    "base_tx_hash": TX_HASH_A,
                    "credit_points": 200,
                },
                {
                    "contributor_github": "zoe",
                    "tier": "T4",
                    "assisted_by": None,
                    "usdc_paid": "0.00",
                    "base_tx_hash": None,
                    "credit_points": 300,
                },
            ],
        }
        self.assertEqual(gl.verify_ledger_integrity(ledger), [])

        rendered = gl.render_leaderboard(ledger)
        self.assertIn("- **Verified Ledger Entries:** `8`", rendered)
        self.assertIn("- **Total Recognition Credit Points:** `1050`", rendered)
        self.assertIn(
            "- **Historical Base USDC Settled:** `$170.00` across `6` payout entries (`2` distinct verified BaseScan transactions)",
            rendered,
        )

        contrib_section = rendered.split("## Contributors\n\n", 1)[1].split(
            "\n\n## Disclosed AI Harnesses & Model Families", 1
        )[0]
        contrib_lines = contrib_section.splitlines()
        expected_rows = [
            "| Rank | Contributor | Verified Entries | Tiers | `LEDGER.json` Credit | Historical Base USDC |",
            "| ---: | --- | ---: | --- | ---: | ---: |",
            "| 1 | `@zoe` | 1 | `T4` | **300 pts** | `$0.00` |",
            "| 2 | `@zack` | 1 | `T2` | **200 pts** | `$50.00` |",
            "| 3 | `@bravo` | 3 | `SR, T0, T3` | **200 pts** | `$10.00` |",
            "| 3 | `@Charlie` | 1 | `T2` | **200 pts** | `$10.00` |",
            "| 5 | `@dana` | 1 | `T1` | **100 pts** | `$10.00` |",
            "| 6 | `@eli` | 1 | `T1` | **50 pts** | `$90.00` |",
        ]
        self.assertEqual(contrib_lines, expected_rows)

    def test_disclosure_table_sort_keys(self) -> None:
        # Exercises every key of ranked_disclosures:
        # (-entries, -len(contributors), -credit_points, (harness, model))
        # Inserted in reverse order so Timsort stability cannot mask a missing key:
        # 1. OpenCode | DeepSeek    — 3 entries, 1 contributor,  30 pts (wins on entries: 3 > 2)
        # 2. Codex | OpenAI         — 2 entries, 2 contributors, 50 pts (wins on distinct contributors: 2 > 1)
        # 3. Claude Code | Claude   — 2 entries, 1 contributor, 200 pts (wins on points: 200 > 100)
        # 4. Antigravity | Claude   — 2 entries, 1 contributor, 100 pts (wins on model 'Claude' < 'Gemini')
        # 5. Antigravity | Gemini   — 2 entries, 1 contributor, 100 pts (wins on harness 'Antigravity' < 'Zed')
        # 6. Zed | Claude           — 2 entries, 1 contributor, 100 pts
        entries = [
            {"contributor_github": "u7", "tier": "T1", "assisted_by": "Zed (Claude)", "usdc_paid": "0.00", "credit_points": 50},
            {"contributor_github": "u7", "tier": "T1", "assisted_by": "Zed (Claude)", "usdc_paid": "0.00", "credit_points": 50},
            {"contributor_github": "u6", "tier": "T1", "assisted_by": "Antigravity (Gemini)", "usdc_paid": "0.00", "credit_points": 50},
            {"contributor_github": "u6", "tier": "T1", "assisted_by": "Antigravity (Gemini)", "usdc_paid": "0.00", "credit_points": 50},
            {"contributor_github": "u5", "tier": "T1", "assisted_by": "Antigravity (Claude)", "usdc_paid": "0.00", "credit_points": 50},
            {"contributor_github": "u5", "tier": "T1", "assisted_by": "Antigravity (Claude)", "usdc_paid": "0.00", "credit_points": 50},
            {"contributor_github": "u4", "tier": "T2", "assisted_by": "Claude Code (Claude)", "usdc_paid": "0.00", "credit_points": 100},
            {"contributor_github": "u4", "tier": "T2", "assisted_by": "Claude Code (Claude)", "usdc_paid": "0.00", "credit_points": 100},
            {"contributor_github": "u3", "tier": "T1", "assisted_by": "Codex (GPT-5)", "usdc_paid": "0.00", "credit_points": 25},
            {"contributor_github": "u2", "tier": "T1", "assisted_by": "Codex (GPT-5)", "usdc_paid": "0.00", "credit_points": 25},
            {"contributor_github": "u1", "tier": "T0", "assisted_by": "OpenCode / DeepSeek", "usdc_paid": "0.00", "credit_points": 10},
            {"contributor_github": "u1", "tier": "T0", "assisted_by": "OpenCode / DeepSeek", "usdc_paid": "0.00", "credit_points": 10},
            {"contributor_github": "u1", "tier": "T0", "assisted_by": "OpenCode / DeepSeek", "usdc_paid": "0.00", "credit_points": 10},
        ]
        # Hand totals: 13 entries, 100+100+100+200+50+30 = 580 pts, $0.00.
        ledger = {
            "totals": {
                "total_usdc_paid": "0.00",
                "total_credit_points": 580,
                "verified_entry_count": 13,
                "verified_payout_count": 0,
                "verified_tx_count": 0,
            },
            "entries": entries,
        }
        self.assertEqual(gl.verify_ledger_integrity(ledger), [])

        rendered = gl.render_leaderboard(ledger)
        disc_table = rendered.split(
            "| Harness | Model Family | Verified Entries | Distinct Contributors | Associated `LEDGER.json` Credit |\n",
            1,
        )[1].strip().splitlines()
        expected_disc_rows = [
            "| --- | --- | ---: | ---: | ---: |",
            "| OpenCode | DeepSeek | 3 | 1 | 30 pts |",
            "| Codex | OpenAI | 2 | 2 | 50 pts |",
            "| Claude Code | Claude | 2 | 1 | 200 pts |",
            "| Antigravity | Claude | 2 | 1 | 100 pts |",
            "| Antigravity | Gemini | 2 | 1 | 100 pts |",
            "| Zed | Claude | 2 | 1 | 100 pts |",
        ]
        self.assertEqual(disc_table, expected_disc_rows)

    def test_escaping_pipes_backticks_backslashes_and_line_breaks_preserves_tables(self) -> None:
        # Hand-worked expected escapes:
        # '\' -> '\\', '|' -> '\|', '`' -> '\`', '\n' -> ' ', then outer .strip().
        ledger = {
            "totals": {
                "total_usdc_paid": "0.00",
                "total_credit_points": 100,
                "verified_entry_count": 5,
                "verified_payout_count": 0,
                "verified_tx_count": 0,
            },
            "entries": [
                {
                    "contributor_github": "pipe|name",
                    "tier": "T1|pipe",
                    "assisted_by": "Pipe|Tool (Llama)",
                    "usdc_paid": "0.00",
                    "credit_points": 50,
                },
                {
                    "contributor_github": "tick`name",
                    "tier": "T2`tick",
                    "assisted_by": "Tick`Tool (Llama)",
                    "usdc_paid": "0.00",
                    "credit_points": 40,
                },
                {
                    "contributor_github": r"slash\name",
                    "tier": r"T3\slash",
                    "assisted_by": r"Slash\Tool (Llama)",
                    "usdc_paid": "0.00",
                    "credit_points": 5,
                },
                {
                    "contributor_github": "\nline\nbreak\n",
                    "tier": "\nT4\nline\n",
                    "assisted_by": "\nLine\nTool\n (Llama)",
                    "usdc_paid": "0.00",
                    "credit_points": 3,
                },
                {
                    "contributor_github": "mix\\|a`b\nc",
                    "tier": "SR\\|x`y\nz",
                    "assisted_by": "Mix\\|H`1\n2 (Llama)",
                    "usdc_paid": "0.00",
                    "credit_points": 2,
                },
            ],
        }
        self.assertEqual(gl.verify_ledger_integrity(ledger), [])
        rendered = gl.render_leaderboard(ledger)

        contrib_block = rendered.split("## Contributors\n\n", 1)[1].split(
            "\n\n## Disclosed AI Harnesses & Model Families", 1
        )[0]
        contrib_rows = contrib_block.splitlines()
        expected_contrib_rows = [
            "| Rank | Contributor | Verified Entries | Tiers | `LEDGER.json` Credit | Historical Base USDC |",
            "| ---: | --- | ---: | --- | ---: | ---: |",
            r"| 1 | `@pipe\|name` | 1 | `T1\|pipe` | **50 pts** | `$0.00` |",
            r"| 2 | `@tick\`name` | 1 | `T2\`tick` | **40 pts** | `$0.00` |",
            r"| 3 | `@slash\\name` | 1 | `T3\\slash` | **5 pts** | `$0.00` |",
            "| 4 | `@line break` | 1 | `T4 line` | **3 pts** | `$0.00` |",
            r"| 5 | `@mix\\\|a\`b c` | 1 | `SR\\\|x\`y z` | **2 pts** | `$0.00` |",
        ]
        self.assertEqual(contrib_rows, expected_contrib_rows)
        for row in contrib_rows:
            self.assertEqual(len(split_markdown_table_cells(row)), 6, row)

        disc_block = rendered.split(
            "*Self-reported `Assisted-by:` disclosure; not a model benchmark. Credit is earned by the human/operator contributor, not attributed exclusively to any tool.*\n\n",
            1,
        )[1].rstrip("\n")
        disc_rows = disc_block.splitlines()
        expected_disc_rows = [
            "| Harness | Model Family | Verified Entries | Distinct Contributors | Associated `LEDGER.json` Credit |",
            "| --- | --- | ---: | ---: | ---: |",
            r"| Pipe\|Tool | Other / Unspecified | 1 | 1 | 50 pts |",
            r"| Tick\`Tool | Other / Unspecified | 1 | 1 | 40 pts |",
            r"| Slash\\Tool | Other / Unspecified | 1 | 1 | 5 pts |",
            "| Line Tool | Other / Unspecified | 1 | 1 | 3 pts |",
            r"| Mix\\\|H\`1 2 | Other / Unspecified | 1 | 1 | 2 pts |",
        ]
        self.assertEqual(disc_rows, expected_disc_rows)
        for row in disc_rows:
            self.assertEqual(len(split_markdown_table_cells(row)), 5, row)

    def test_disclosure_model_column_is_escaped(self) -> None:
        # Ensure escape_cell is also applied to the model column in render_leaderboard.
        ledger = {
            "totals": {
                "total_usdc_paid": "0.00",
                "total_credit_points": 10,
                "verified_entry_count": 1,
                "verified_payout_count": 0,
                "verified_tx_count": 0,
            },
            "entries": [
                {
                    "contributor_github": "alice",
                    "tier": "T1",
                    "assisted_by": "custom",
                    "usdc_paid": "0.00",
                    "credit_points": 10,
                }
            ],
        }
        with patch.object(gl, "normalize_disclosure", return_value=("Tool|A", "Model|B\n`\\end")):
            rendered = gl.render_leaderboard(ledger)
        self.assertIn(r"| Tool\|A | Model\|B \`\\end | 1 | 1 | 10 pts |", rendered)


# Hand-constructed expected LEADERBOARD.md for TestMainLayout (never generated by render_leaderboard).
# Arithmetic:
# - maya: T2, 100 pts, $25.50, TX_HASH_C, Antigravity (Gemini 3.1 Pro) -> ("Antigravity", "Gemini")
# - noah: T1,  30 pts,  $0.00, None,      None                         -> ("None / Undisclosed", "None")
# Totals: 2 entries, 130 pts, $25.50, 1 payout, 1 tx.
HAND_MAIN_LEDGER = {
    "totals": {
        "total_usdc_paid": "25.50",
        "total_credit_points": 130,
        "verified_entry_count": 2,
        "verified_payout_count": 1,
        "verified_tx_count": 1,
    },
    "entries": [
        {
            "id": "PAY-0001",
            "tier": "T2",
            "contributor_github": "maya",
            "assisted_by": "Antigravity (Gemini 3.1 Pro)",
            "usdc_paid": "25.50",
            "base_tx_hash": TX_HASH_C,
            "credit_points": 100,
        },
        {
            "id": "PAY-0002",
            "tier": "T1",
            "contributor_github": "noah",
            "assisted_by": "None",
            "usdc_paid": "0.00",
            "base_tx_hash": None,
            "credit_points": 30,
        },
    ],
}

HAND_MAIN_LEADERBOARD = (
    "# Contributor & AI Disclosure Summary\n"
    "\n"
    "> Auto-generated deterministically from [`LEDGER.json`](./LEDGER.json) via `python3 scripts/generate_leaderboard.py` (enforced in CI).\n"
    "> **Important:** L1 emission is **strictly 0% premine (100% pure PoW)**—`credit_points` will **never** be minted from L1 genesis or block emissions. `credit_points` record open-source recognition only (not a cryptocurrency) and confer **no payout eligibility, entitlement, or conversion right**; any future off-protocol reward program would require separate [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) approval, funding, published terms, and public auditability against merged work.\n"
    "\n"
    "## Summary\n"
    "\n"
    "- **Verified Ledger Entries:** `2`\n"
    "- **Total Recognition Credit Points:** `130`\n"
    "- **Historical Base USDC Settled:** `$25.50` across `1` payout entries (`1` distinct verified BaseScan transactions)\n"
    "\n"
    "## Contributors\n"
    "\n"
    "| Rank | Contributor | Verified Entries | Tiers | `LEDGER.json` Credit | Historical Base USDC |\n"
    "| ---: | --- | ---: | --- | ---: | ---: |\n"
    "| 1 | `@maya` | 1 | `T2` | **100 pts** | `$25.50` |\n"
    "| 2 | `@noah` | 1 | `T1` | **30 pts** | `$0.00` |\n"
    "\n"
    "## Disclosed AI Harnesses & Model Families\n"
    "\n"
    "*Self-reported `Assisted-by:` disclosure; not a model benchmark. Credit is earned by the human/operator contributor, not attributed exclusively to any tool.*\n"
    "\n"
    "| Harness | Model Family | Verified Entries | Distinct Contributors | Associated `LEDGER.json` Credit |\n"
    "| --- | --- | ---: | ---: | ---: |\n"
    "| Antigravity | Gemini | 1 | 1 | 100 pts |\n"
    "| None / Undisclosed | None | 1 | 1 | 30 pts |\n"
)


class TestMainInTempLayout(unittest.TestCase):
    """Step 4: main() in an isolated temporary copy of the repo layout (never touching real files)."""

    def setUp(self) -> None:
        self._real_ledger_bytes = REAL_LEDGER.read_bytes()
        self._real_leaderboard_bytes = REAL_LEADERBOARD.read_bytes()

    def tearDown(self) -> None:
        self.assertEqual(REAL_LEDGER.read_bytes(), self._real_ledger_bytes)
        self.assertEqual(REAL_LEADERBOARD.read_bytes(), self._real_leaderboard_bytes)

    def _create_temp_layout(
        self,
        tmp_dir: str,
        ledger_obj: dict,
        leaderboard_text: str | None,
    ) -> tuple[Path, Path, Path]:
        root = Path(tmp_dir)
        scripts_dir = root / "scripts"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        script_copy = scripts_dir / "generate_leaderboard.py"
        shutil.copyfile(REAL_SCRIPT, script_copy)

        ledger_path = root / "LEDGER.json"
        ledger_path.write_text(json.dumps(ledger_obj, indent=2) + "\n", encoding="utf-8")

        leaderboard_path = root / "LEADERBOARD.md"
        if leaderboard_text is not None:
            leaderboard_path.write_text(leaderboard_text, encoding="utf-8")

        return script_copy, ledger_path, leaderboard_path

    @staticmethod
    def _files(root: Path) -> dict[str, bytes]:
        return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}

    def _run_main_in_temp(self, script_copy: Path, args: list[str]) -> tuple[int, str, str]:
        # Run the copy the way CI does: this covers the exit status, and the
        # copy cannot reach the real files however it works out its paths.
        root = script_copy.parent.parent
        before = self._files(root)
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(script_copy), *args],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if "--check" in args:
            self.assertEqual(self._files(root), before, "--check wrote a file")
        return proc.returncode, proc.stdout, proc.stderr

    def test_correct_files_pass_check_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script_copy, _, out_path = self._create_temp_layout(
                tmp, HAND_MAIN_LEDGER, HAND_MAIN_LEADERBOARD
            )
            before_stat = out_path.stat()
            rc, stdout, stderr = self._run_main_in_temp(script_copy, ["--check"])
            self.assertEqual(rc, 0, stderr)
            self.assertIn("up to date", stdout)
            self.assertEqual(stderr, "")
            self.assertEqual(out_path.read_text(encoding="utf-8"), HAND_MAIN_LEADERBOARD)
            self.assertEqual(out_path.stat().st_mtime_ns, before_stat.st_mtime_ns)

    def test_changed_leaderboard_fails_check_and_never_writes(self) -> None:
        stale_text = HAND_MAIN_LEADERBOARD.replace("**100 pts**", "**99 pts**")
        with tempfile.TemporaryDirectory() as tmp:
            script_copy, _, out_path = self._create_temp_layout(
                tmp, HAND_MAIN_LEDGER, stale_text
            )
            rc, stdout, stderr = self._run_main_in_temp(script_copy, ["--check"])
            self.assertEqual(rc, 1)
            self.assertEqual(stdout, "")
            self.assertIn("LEADERBOARD.md is out of date", stderr)
            # --check must never overwrite the changed file.
            self.assertEqual(out_path.read_text(encoding="utf-8"), stale_text)

    def test_missing_leaderboard_fails_check_and_never_creates_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script_copy, _, out_path = self._create_temp_layout(
                tmp, HAND_MAIN_LEDGER, leaderboard_text=None
            )
            self.assertFalse(out_path.exists())
            rc, stdout, stderr = self._run_main_in_temp(script_copy, ["--check"])
            self.assertEqual(rc, 1)
            self.assertEqual(stdout, "")
            self.assertIn("LEADERBOARD.md is out of date", stderr)
            # --check must never create LEADERBOARD.md.
            self.assertFalse(out_path.exists())

    def test_wrong_totals_fail_check_and_write_mode_without_touching_output(self) -> None:
        bad_ledger = copy.deepcopy(HAND_MAIN_LEDGER)
        bad_ledger["totals"]["total_credit_points"] = 999
        # This leaderboard matches the wrong total, so the total is the only fault.
        matching = HAND_MAIN_LEADERBOARD.replace("Points:** `130`", "Points:** `999`")
        self.assertNotEqual(matching, HAND_MAIN_LEADERBOARD)
        sentinel = "unchanged sentinel\n"

        with tempfile.TemporaryDirectory() as tmp:
            script_copy, _, out_path = self._create_temp_layout(tmp, bad_ledger, matching)
            rc_check, _, err_check = self._run_main_in_temp(script_copy, ["--check"])
            self.assertEqual(rc_check, 1)
            self.assertIn("total_credit_points", err_check)

            # Even without --check, wrong totals must fail and not overwrite LEADERBOARD.md.
            out_path.write_text(sentinel, encoding="utf-8")
            rc_write, _, err_write = self._run_main_in_temp(script_copy, [])
            self.assertEqual(rc_write, 1)
            self.assertIn("total_credit_points", err_write)
            self.assertEqual(out_path.read_text(encoding="utf-8"), sentinel)

    def test_generate_mode_writes_expected_leaderboard_in_temp_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script_copy, _, out_path = self._create_temp_layout(
                tmp, HAND_MAIN_LEDGER, leaderboard_text=None
            )
            rc, stdout, stderr = self._run_main_in_temp(script_copy, [])
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(stderr, "")
            self.assertIn("wrote", stdout)
            self.assertEqual(out_path.read_text(encoding="utf-8"), HAND_MAIN_LEADERBOARD)


if __name__ == "__main__":
    unittest.main()

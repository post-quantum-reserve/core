#!/usr/bin/env python3
"""Deterministically validate LEDGER.json arithmetic and generate LEADERBOARD.md (stdlib only)."""

from __future__ import annotations

import argparse
from collections import defaultdict
from decimal import Decimal
import json
from pathlib import Path
import sys


def escape_cell(text: str) -> str:
    """Escape Markdown table delimiters and backticks."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`").replace("\n", " ").strip()


def normalize_disclosure(raw: str | None) -> tuple[str, str]:
    """Split free-form Assisted-by strings into normalized (harness, model_family)."""
    text = (raw or "").strip()
    if not text or text.lower() in {"none", "null", "n/a"}:
        return ("None / Undisclosed", "None")

    lower = text.lower()
    if "antigravity" in lower:
        harness = "Antigravity"
    elif "opencode" in lower:
        harness = "OpenCode"
    elif "claude code" in lower:
        harness = "Claude Code"
    elif "codex" in lower:
        harness = "Codex"
    else:
        harness = text.split("/")[0].split("(")[0].strip() or "Other"

    if "gemini" in lower:
        model = "Gemini"
    elif "deepseek" in lower:
        model = "DeepSeek"
    elif "claude" in lower:
        model = "Claude"
    elif "gpt" in lower or "codex" in lower:
        model = "OpenAI"
    else:
        model = "Other / Unspecified"

    return (harness, model)


def verify_ledger_integrity(ledger: dict) -> list[str]:
    """Recompute all summary totals from entries and return any mismatches."""
    entries = ledger.get("entries", [])
    totals = ledger.get("totals", {})
    errors: list[str] = []

    calc_points = sum(int(e["credit_points"]) for e in entries)
    calc_usdc = sum((Decimal(str(e["usdc_paid"])) for e in entries), Decimal("0.00"))
    calc_entries = len(entries)
    calc_payouts = sum(1 for e in entries if Decimal(str(e["usdc_paid"])) > Decimal("0.00"))
    calc_txs = len({e["base_tx_hash"] for e in entries if e.get("base_tx_hash")})

    if totals.get("total_credit_points") != calc_points:
        errors.append(
            f"totals.total_credit_points={totals.get('total_credit_points')} != recomputed {calc_points}"
        )
    if Decimal(str(totals.get("total_usdc_paid", "0.00"))) != calc_usdc:
        errors.append(
            f"totals.total_usdc_paid={totals.get('total_usdc_paid')} != recomputed {calc_usdc:.2f}"
        )
    if totals.get("verified_entry_count") != calc_entries:
        errors.append(
            f"totals.verified_entry_count={totals.get('verified_entry_count')} != recomputed {calc_entries}"
        )
    if totals.get("verified_payout_count") != calc_payouts:
        errors.append(
            f"totals.verified_payout_count={totals.get('verified_payout_count')} != recomputed {calc_payouts}"
        )
    if totals.get("verified_tx_count") != calc_txs:
        errors.append(
            f"totals.verified_tx_count={totals.get('verified_tx_count')} != recomputed {calc_txs}"
        )

    return errors


def render_leaderboard(ledger: dict) -> str:
    entries = ledger.get("entries", [])
    totals = ledger.get("totals", {})

    contrib: dict[str, dict] = defaultdict(
        lambda: {"entries": 0, "credit_points": 0, "usdc": Decimal("0.00"), "tiers": set()}
    )
    disclosures: dict[tuple[str, str], dict] = defaultdict(
        lambda: {"entries": 0, "credit_points": 0, "contributors": set()}
    )

    for e in entries:
        gh = e["contributor_github"]
        pts = int(e["credit_points"])
        usdc = Decimal(str(e["usdc_paid"]))
        tier = e["tier"]
        harness, model = normalize_disclosure(e.get("assisted_by"))

        c = contrib[gh]
        c["entries"] += 1
        c["credit_points"] += pts
        c["usdc"] += usdc
        c["tiers"].add(tier)

        d = disclosures[(harness, model)]
        d["entries"] += 1
        d["credit_points"] += pts
        d["contributors"].add(gh)

    ranked_contribs = sorted(
        contrib.items(),
        key=lambda kv: (-kv[1]["credit_points"], -kv[1]["usdc"], kv[0].lower()),
    )
    ranked_disclosures = sorted(
        disclosures.items(),
        key=lambda kv: (-kv[1]["entries"], -len(kv[1]["contributors"]), -kv[1]["credit_points"], kv[0]),
    )

    lines: list[str] = [
        "# Contributor & AI Disclosure Summary",
        "",
        "> Auto-generated deterministically from [`LEDGER.json`](./LEDGER.json) via `python3 scripts/generate_leaderboard.py` (enforced in CI).",
        "> **Important:** L1 emission is **strictly 0% premine (100% pure PoW)**—`credit_points` will **never** be minted from L1 genesis or block emissions. `credit_points` record open-source recognition only (not a cryptocurrency) and confer **no payout eligibility, entitlement, or conversion right**; any future off-protocol reward program would require separate [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) approval, funding, published terms, and public auditability against merged work.",
        "",
        "## Summary",
        "",
        f"- **Verified Ledger Entries:** `{totals['verified_entry_count']}`",
        f"- **Total Recognition Credit Points:** `{totals['total_credit_points']}`",
        f"- **Historical Base USDC Settled:** `${totals['total_usdc_paid']}` across `{totals['verified_payout_count']}` payout entries (`{totals['verified_tx_count']}` distinct verified BaseScan transactions)",
        "",
        "## Contributors",
        "",
        "| Rank | Contributor | Verified Entries | Tiers | `LEDGER.json` Credit | Historical Base USDC |",
        "| ---: | --- | ---: | --- | ---: | ---: |",
    ]

    # Standard competition ranking (1, 2, 2, 4) on (credit_points, usdc)
    prev_key: tuple[int, Decimal] | None = None
    rank = 0
    for idx, (gh, data) in enumerate(ranked_contribs, start=1):
        key = (data["credit_points"], data["usdc"])
        if key != prev_key:
            rank = idx
            prev_key = key
        tiers_str = ", ".join(sorted(data["tiers"]))
        safe_gh = escape_cell(gh)
        lines.append(
            f"| {rank} | `@{safe_gh}` | {data['entries']} | `{escape_cell(tiers_str)}` | **{data['credit_points']} pts** | `${data['usdc']:.2f}` |"
        )

    lines.extend(
        [
            "",
            "## Disclosed AI Harnesses & Model Families",
            "",
            "*Self-reported `Assisted-by:` disclosure; not a model benchmark. Credit is earned by the human/operator contributor, not attributed exclusively to any tool.*",
            "",
            "| Harness | Model Family | Verified Entries | Distinct Contributors | Associated `LEDGER.json` Credit |",
            "| --- | --- | ---: | ---: | ---: |",
        ]
    )

    for (harness, model), data in ranked_disclosures:
        lines.append(
            f"| {escape_cell(harness)} | {escape_cell(model)} | {data['entries']} | {len(data['contributors'])} | {data['credit_points']} pts |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate LEDGER.json and generate LEADERBOARD.md")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if LEDGER.json totals mismatch or LEADERBOARD.md is out of date")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    ledger_path = repo_root / "LEDGER.json"
    out_path = repo_root / "LEADERBOARD.md"

    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    errors = verify_ledger_integrity(ledger)
    if errors:
        for err in errors:
            print(f"LEDGER.json integrity error: {err}", file=sys.stderr)
        return 1

    rendered_bytes = render_leaderboard(ledger).encode("utf-8")

    if args.check:
        if not out_path.exists() or out_path.read_bytes() != rendered_bytes:
            print("LEADERBOARD.md is out of date. Run: python3 scripts/generate_leaderboard.py", file=sys.stderr)
            return 1
        print("LEDGER.json integrity verified and LEADERBOARD.md is up to date.")
        return 0

    out_path.write_bytes(rendered_bytes)
    print(f"LEDGER.json integrity verified and wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Generate a collision-free lesson ID (L-<yymmdd>-<4chars>) for lessons/entries/<id>.json."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import secrets
import sys


ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def new_lesson_id(entries_dir: Path, now: datetime | None = None) -> str:
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    ymd = dt.strftime("%y%m%d")
    while True:
        suffix = "".join(secrets.choice(ALPHABET) for _ in range(4))
        candidate = f"L-{ymd}-{suffix}"
        if not (entries_dir / f"{candidate}.json").exists():
            return candidate


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    entries_dir = repo_root / "lessons" / "entries"
    print(new_lesson_id(entries_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())

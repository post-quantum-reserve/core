"""One request per selected PR head. Keep this helper under the workflow G1 lock."""
import json
import os
from pathlib import Path
import re
import subprocess
import time

REPO = "post-quantum-reserve/core"
SHA = r"[0-9a-f]{40}"


def api(path, *, expected_head=None):
    args = ["gh", "api", f"repos/{REPO}/{path}"]
    if expected_head is not None:
        args += ["--method", "PUT", "-f", f"expected_head_sha={expected_head}"]
    return json.loads(subprocess.check_output(args, timeout=30))


def targets(event, data, selection):
    if event == "push":
        result = {}
        for item in selection.split():
            match = re.fullmatch(rf"([1-9][0-9]*)@({SHA})", item)
            if not match or int(match[1]) in result:
                raise ValueError("Use unique PR numbers and full SHAs in PQR_REFRESH_PRS")
            result[int(match[1])] = match[2]
        return result

    if event != "issue_comment" or data.get("action") != "created":
        return {}
    if not data["issue"].get("pull_request"):
        return {}
    comment = data["comment"]
    match = re.fullmatch(rf"/refresh-branch(?: ({SHA}))?", comment["body"].strip())
    user = comment["user"]
    if not match or user["type"] != "User" or user["id"] != data["sender"]["id"]:
        return {}
    access = api(f"collaborators/{user['login']}/permission")
    if access["user"]["id"] != user["id"] or access["role_name"] not in ("maintain", "admin"):
        return {}
    return {int(data["issue"]["number"]): match[1]}


def refresh(number, expected):
    path = f"pulls/{number}"
    for attempt in range(3):
        pr = api(path)
        head, base = pr["head"], pr["base"]
        if pr["state"] != "open" or pr.get("draft") is not False:
            return "skip closed or draft"
        if any((side["repo"] or {}).get("full_name") != REPO for side in (head, base)):
            return "skip fork or missing repository"
        if base["ref"] != "main" or head["ref"] == "main":
            return "skip branch outside scope"
        if expected is not None and head["sha"] != expected:
            return "skip changed head"
        if pr.get("mergeable") is not None:
            break
        if attempt < 2:
            time.sleep(2)
    if pr.get("mergeable") is not True:
        return "skip conflicting or unknown mergeability"

    # The PR UI's merge state can be 'blocked' by pending reviews even when behind.
    comparison = api(f"compare/main...{head['sha']}?per_page=1")
    if comparison["behind_by"] == 0 or comparison["ahead_by"] == 0:
        return "skip current or already included"
    if expected is None:
        return f"preview only, eligible at {head['sha']}"
    api(f"{path}/update-branch", expected_head=expected)
    return f"update requested for {expected}, verify the resulting head and CI"


def main():
    data = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    selected = targets(os.environ["GITHUB_EVENT_NAME"], data, os.getenv("PQR_REFRESH_PRS", ""))
    if not selected:
        print("No eligible request.")
    failed = False
    for number, expected in selected.items():
        try:
            print(f"#{number} {refresh(number, expected)}", flush=True)
        except subprocess.SubprocessError:
            print(f"#{number} API request failed. Check the PR before retrying.", flush=True)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())

"""Exercise the G1-locked helper offline. No network or GitHub token needed."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import call, patch

helper = Path(__file__).resolve().parents[1] / ".github/workflows/refresh_pr.py"
spec = importlib.util.spec_from_file_location("refresh_pr", helper)
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)

SHA = "a" * 40
REPO = "post-quantum-reserve/core"
PR = {
    "state": "open", "draft": False, "mergeable": True,
    "head": {"repo": {"full_name": REPO}, "ref": "feat/test", "sha": SHA},
    "base": {"repo": {"full_name": REPO}, "ref": "main"},
}
COMMENT = {
    "action": "created", "sender": {"id": 17},
    "issue": {"number": 23, "pull_request": {"url": "example"}},
    "comment": {"body": "/refresh-branch " + SHA,
                "user": {"type": "User", "id": 17, "login": "maintainer"}},
}
BEHIND = {"behind_by": 2, "ahead_by": 1}


class TestRequests(unittest.TestCase):
    def test_opt_in(self):
        self.assertEqual(refresh.targets("push", {}, ""), {})
        self.assertEqual(refresh.targets("push", {}, f"23@{SHA}\n24@{SHA}"),
                         {23: SHA, 24: SHA})
        for bad in ["23", "23@abc", f"0@{SHA}", f"23@{SHA} 23@{SHA}", f"23@{SHA} x"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                refresh.targets("push", {}, bad)

    @patch.object(refresh, "api")
    def test_authorized_comment_and_preview(self, api):
        for role in ("admin", "maintain"):
            api.return_value = {"role_name": role, "user": {"id": 17}}
            for suffix, expected in [("", None), (" " + SHA, SHA)]:
                event = deepcopy(COMMENT)
                event["comment"]["body"] = "/refresh-branch" + suffix
                self.assertEqual(refresh.targets("issue_comment", event, f"24@{SHA}"),
                                 {23: expected})
                api.assert_called_with("collaborators/maintainer/permission")

    @patch.object(refresh, "api")
    def test_wrong_role_or_identity(self, api):
        for role, uid in [("read", 17), ("write", 17), ("admin", 99)]:
            api.return_value = {"role_name": role, "user": {"id": uid}}
            self.assertEqual(refresh.targets("issue_comment", COMMENT, ""), {})

    @patch.object(refresh, "api")
    def test_unrelated_events_and_malformed_commands(self, api):
        for body in ["/refresh-branch abc", "/refresh-branch\n" + SHA,
                     "text /refresh-branch", "/refresh-branch " + SHA + " extra"]:
            event = deepcopy(COMMENT)
            event["comment"]["body"] = body
            self.assertEqual(refresh.targets("issue_comment", event, ""), {})
        for change in [{"issue": {}}, {"sender": {"id": 22}}, {"action": "edited"}]:
            self.assertEqual(refresh.targets("issue_comment", COMMENT | change, ""), {})
        self.assertEqual(refresh.targets("pull_request", {}, f"23@{SHA}"), {})
        api.assert_not_called()


@patch.object(refresh, "api")
class TestRefresh(unittest.TestCase):
    def test_declines_ineligible_pr(self, api):
        for change in [
            {"draft": True}, {"state": "closed"}, {"mergeable": False},
            {"head": PR["head"] | {"ref": "main"}},
            {"base": PR["base"] | {"ref": "release"}},
            {"head": PR["head"] | {"repo": None}},
            {"head": PR["head"] | {"repo": {"full_name": "other/core"}},
             "maintainer_can_modify": True},
            {"head": PR["head"] | {"sha": "b" * 40}},
        ]:
            with self.subTest(change=change):
                api.reset_mock()
                api.return_value = PR | change
                self.assertIn("skip", refresh.refresh(23, SHA))
                api.assert_called_once_with("pulls/23")

    def test_unknown_mergeability(self, api):
        api.return_value = PR | {"mergeable": None}
        with patch.object(refresh.time, "sleep"):
            self.assertIn("skip", refresh.refresh(23, SHA))
        self.assertEqual(api.call_args_list, [call("pulls/23")] * 3)

    def test_no_write(self, api):
        for expected, comparison in [(None, BEHIND), (SHA, {"behind_by": 0, "ahead_by": 3}),
                                     (SHA, {"behind_by": 1, "ahead_by": 0})]:
            api.reset_mock()
            api.side_effect = [PR, comparison]
            result = refresh.refresh(23, expected)
            self.assertIn("skip" if expected else "preview", result)
            self.assertEqual(api.call_args_list, [
                call("pulls/23"), call(f"compare/main...{SHA}?per_page=1")])

    def test_only_write_is_guarded_update(self, api):
        api.side_effect = [PR, BEHIND, {"message": "Updating pull request branch."}]
        self.assertIn("requested", refresh.refresh(23, SHA))
        self.assertEqual(api.call_args_list, [
            call("pulls/23"), call(f"compare/main...{SHA}?per_page=1"),
            call("pulls/23/update-branch", expected_head=SHA)])

    def test_changed_head_rejection_has_no_fallback(self, api):
        api.side_effect = [PR, BEHIND, subprocess.CalledProcessError(1, "gh")]
        with self.assertRaises(subprocess.CalledProcessError):
            refresh.refresh(23, SHA)
        self.assertEqual(api.call_count, 3)


class TestTransport(unittest.TestCase):
    @patch.object(subprocess, "check_output", return_value=b"{}")
    def test_put_body(self, run):
        refresh.api("pulls/23/update-branch", expected_head=SHA)
        run.assert_called_once_with([
            "gh", "api", "repos/post-quantum-reserve/core/pulls/23/update-branch",
            "--method", "PUT", "-f", "expected_head_sha=" + SHA], timeout=30)

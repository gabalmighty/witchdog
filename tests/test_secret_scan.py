"""Exercise the E01 scanner using local, synthetic Git repositories only."""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools" / "secret_scan.py"
SPEC = importlib.util.spec_from_file_location("secret_scan", ROOT / "tools" / "secret_scan.py")
ENGINE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ENGINE)
GIT = shutil.which("git")
OLD = "synthetic_deleted_value_e01"
SIDE = "synthetic_branch_value_e01"
STAGED = "synthetic_staged_value_e01"
CURRENT = "synthetic_worktree_value_e01"
PATH_TOKEN = "synthetic_path_value_e01"


@unittest.skipUnless(GIT, "Git is required to create synthetic fixtures")
class SecretScanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.repo = self.root / "fixture-repo"
        self.repo.mkdir()
        self.env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        self.env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        self.git("init", "--initial-branch=main", "--object-format=sha1", "--template=", ".")
        self.write("README.txt", "Synthetic clean repository\n")
        self.stage_and_commit("Initial clean commit")

    def git(self, *args):
        return subprocess.run(
            [GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "core.autocrlf=false", "-c", "index.version=2", "-c", "gc.auto=0", *args],
            cwd=self.repo, env=self.env, capture_output=True, check=True,
        ).stdout.strip().decode("ascii", errors="replace")

    def write(self, path, content):
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content.encode("ascii"))

    def stage_and_commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def add_distinct_scope_matches(self):
        self.write("deleted.cfg", f"# fixture\npassword = '{OLD}'\n")
        old_commit = self.stage_and_commit("Add historical fixture")
        (self.repo / "deleted.cfg").unlink()
        self.write(f"app/{PATH_TOKEN}.cfg", "synthetic clean configuration\n")
        self.stage_and_commit("Remove historical fixture")
        self.git("switch", "-c", "feature/synthetic")
        self.write("side.cfg", f"client_secret = '{SIDE}'\n")
        side_commit = self.stage_and_commit("Add secondary branch fixture")
        self.git("switch", "main")
        self.write(f"app/{PATH_TOKEN}.cfg", f"# stage\napi_key = '{STAGED}'\n")
        self.git("add", f"app/{PATH_TOKEN}.cfg")
        self.write(f"app/{PATH_TOKEN}.cfg", f"# worktree\n# fixture\napi_key = '{CURRENT}'\n")
        self.write("untracked.cfg", "password = 'untracked_synthetic_value'\n")
        return old_commit, side_commit

    def cli(self, output):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(CLI), "--repo", str(self.repo),
             "--output", str(output)], cwd=self.root, capture_output=True, text=True,
        )

    def test_cli_reports_four_separate_scopes_without_values_or_paths(self):
        old_commit, side_commit = self.add_distinct_scope_matches()
        output = self.root / "report.json"
        result = self.cli(output)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "Witch Dog E01: FAIL\n")
        self.assertEqual(result.stderr, "")
        text = output.read_text(encoding="utf-8")
        report = json.loads(text)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["evidence_class"], "SOURCE_SECRET_SCAN")
        scopes = report["scopes"]
        self.assertEqual([scopes[name]["status"] for name in ENGINE.SCOPES], ["FINDINGS"] * 4)
        worktree, = scopes["worktree"]["findings"]
        staged, = scopes["index"]["findings"]
        tip, = scopes["branch_heads"]["findings"]
        historical = {item["commit"]: item for item in scopes["history"]["findings"]}
        self.assertEqual(set(historical), {old_commit, side_commit})
        self.assertEqual((worktree["line"], staged["line"], tip["line"], historical[old_commit]["line"]),
                         (3, 2, 1, 2))
        self.assertIsNone(worktree["commit"])
        self.assertIsNone(staged["commit"])
        self.assertEqual(tip, historical[side_commit])
        self.assertEqual(worktree["path_id"], staged["path_id"])
        self.assertNotEqual(worktree["fingerprint"], staged["fingerprint"])
        self.assertEqual(set(worktree), {"rule_id", "line", "commit", "path_id", "fingerprint"})
        self.assertRegex(worktree["fingerprint"], r"^[0-9a-f]{24}$")
        for value in (OLD, SIDE, STAGED, CURRENT, PATH_TOKEN, "deleted.cfg", "side.cfg",
                      "untracked_synthetic_value", self.repo.name):
            self.assertNotIn(value, text + result.stdout + result.stderr)
        self.assertEqual(scopes["dangling_objects"]["status"], "NOT_INSPECTED")
        self.assertEqual(scopes["ci_artifacts"]["status"], "NOT_INSPECTED")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    def test_clean_is_not_pass_and_does_not_launch_git_or_honor_its_config(self):
        self.write(".git/config", "[include]\npath = would-not-be-read\n"
                                  "[core]\nfsmonitor = would-not-run\n")
        self.write(".git/objects/info/alternates", "../../would-not-be-read\n")
        self.write(".gitleaks.toml", "untrusted rules are not loaded\n")
        with mock.patch("subprocess.Popen", side_effect=AssertionError("Process launch forbidden")):
            report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["status"], "UNKNOWN")
        for scope in ENGINE.SCOPES:
            self.assertEqual(report["scopes"][scope]["status"], "NO_MATCHES")
            self.assertEqual(report["scopes"][scope]["files_scanned"], 1)

    def test_packed_local_branch_and_shallow_history_are_separate(self):
        self.git("switch", "-c", "side")
        self.write("side.cfg", f"password = '{SIDE}'\n")
        side_commit = self.stage_and_commit("Add fixture on packed branch")
        self.git("switch", "main")
        self.git("pack-refs", "--all")
        self.write(".git/shallow", "not inspected\n")
        report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(report["scopes"]["branch_heads"]["status"], "FINDINGS")
        tip, = report["scopes"]["branch_heads"]["findings"]
        self.assertEqual(tip["commit"], side_commit)
        self.assertIn("shallow_history", report["scopes"]["history"]["coverage_gaps"])

    def test_loose_branch_overrides_an_older_packed_tip(self):
        self.write("old.cfg", f"password = '{OLD}'\n")
        old_commit = self.stage_and_commit("Add fixture to old branch tip")
        self.git("pack-refs", "--all")
        (self.repo / "old.cfg").unlink()
        self.stage_and_commit("Remove fixture from branch tip")
        report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["scopes"]["branch_heads"]["status"], "NO_MATCHES")
        historical, = report["scopes"]["history"]["findings"]
        self.assertEqual(historical["commit"], old_commit)

    def test_history_follows_a_merge_parent_after_its_branch_is_deleted(self):
        self.git("switch", "-c", "side")
        self.write("old.cfg", f"password = '{OLD}'\n")
        old_commit = self.stage_and_commit("Add fixture on side branch")
        (self.repo / "old.cfg").unlink()
        self.stage_and_commit("Remove fixture on side branch")
        self.git("switch", "main")
        self.git("merge", "--no-ff", "-m", "Merge synthetic side branch", "side")
        self.git("branch", "-d", "side")
        report = ENGINE.Scanner(self.repo).run()
        historical, = report["scopes"]["history"]["findings"]
        self.assertEqual(historical["commit"], old_commit)
        self.assertEqual(report["scopes"]["branch_heads"]["status"], "NO_MATCHES")
        next_run = ENGINE.Scanner(self.repo).run()
        next_match, = next_run["scopes"]["history"]["findings"]
        self.assertNotEqual(historical["fingerprint"], next_match["fingerprint"])
        self.assertNotEqual(historical["path_id"], next_match["path_id"])

    def test_missing_loose_blob_and_invalid_index_fail_closed(self):
        blob = self.git("rev-parse", "main:README.txt")
        path = self.repo / ".git" / "objects" / blob[:2] / blob[2:]
        path.chmod(stat.S_IREAD | stat.S_IWRITE)
        path.unlink()
        self.write(".git/index", "synthetic invalid index\n")
        report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["status"], "PARTIAL")
        for name in ("worktree", "index"):
            self.assertEqual(report["scopes"][name]["status"], "UNKNOWN")
        for name in ("branch_heads", "history"):
            self.assertEqual(report["scopes"][name]["status"], "PARTIAL")
            self.assertIn("loose_object_unavailable", report["scopes"][name]["coverage_gaps"])

    def test_global_limits_give_partial_and_preserve_redacted_findings(self):
        self.add_distinct_scope_matches()
        with mock.patch.dict(ENGINE.LIMITS, findings=1):
            report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(len(report["scopes"]["worktree"]["findings"]), 1)
        self.assertEqual(report["scopes"]["index"]["coverage_gaps"], ["finding_limit"])
        self.assertEqual(report["scopes"]["history"]["status"], "PARTIAL")
        for limits, gap in (({"seconds": 0}, "time_limit"), ({"input_bytes": 1}, "input_size_limit"),
                            ({"entries": 1}, "entry_limit")):
            with self.subTest(limit=gap), mock.patch.dict(ENGINE.LIMITS, limits):
                report = ENGINE.Scanner(self.repo).run()
                self.assertEqual(report["status"], "PARTIAL")
                self.assertEqual(report["scopes"]["worktree"]["coverage_gaps"], [gap])

    def test_per_file_limit_bounds_worktree_and_object_expansion(self):
        self.write("large.txt", "A" * ENGINE.LIMITS["file_bytes"] + CURRENT)
        self.stage_and_commit("Add oversized fixture")
        report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["status"], "PARTIAL")
        self.assertIn("file_size_limit", report["scopes"]["worktree"]["coverage_gaps"])
        for name in ("index", "branch_heads", "history"):
            self.assertIn("expanded_object_size_limit", report["scopes"][name]["coverage_gaps"])
            self.assertEqual(report["scopes"][name]["findings"], [])

    def test_worktree_hardlink_cannot_point_outside_scope(self):
        outside = self.root / "outside.txt"
        outside.write_bytes(f"password = '{CURRENT}'\n".encode("ascii"))
        target = self.repo / "README.txt"
        target.unlink()
        try:
            os.link(outside, target)
        except OSError as exc:
            self.skipTest(f"Hardlinks not supported: {exc}")
        report = ENGINE.Scanner(self.repo).run()
        self.assertEqual(report["scopes"]["worktree"]["status"], "PARTIAL")
        self.assertEqual(report["scopes"]["worktree"]["findings"], [])
        self.assertEqual(report["scopes"]["index"]["status"], "NO_MATCHES")

    def test_linked_git_directory_is_unknown_and_report_is_not_overwritten(self):
        other = self.root / "git-metadata"
        (self.repo / ".git").rename(other)
        self.write(".git", "gitdir: ../git-metadata\n")
        output = self.root / "report.json"
        result = self.cli(output)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["status"], "UNKNOWN")
        original = output.read_bytes()
        self.assertEqual(self.cli(output).returncode, 2)
        self.assertEqual(output.read_bytes(), original)
        inside = self.repo / "in-tree.json"
        self.assertEqual(self.cli(inside).returncode, 2)
        self.assertFalse(inside.exists())


if __name__ == "__main__":
    unittest.main()

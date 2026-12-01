"""Inert local Git fixtures; no checkout, fetch, hook, or editor is required."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("witchdog", ROOT / "tools" / "witchdog.py")
scanner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scanner)
provenance = scanner.trusted_module("git_provenance")
guard = scanner.developer_guard_module()
GIT = shutil.which("git")
PRIVATE_MARKER = "INERT_PRIVATE_TEXT_MUST_NOT_BE_REPORTED"


@unittest.skipUnless(GIT, "Git CLI required")
class GitProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name).resolve()
        self.repo = self.root / "synthetic"
        self.repo.mkdir()
        self.env = {key: os.environ[key] for key in ("SystemRoot", "PATH") if key in os.environ}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(self.root / "absent"),
                        GIT_AUTHOR_NAME="Synthetic", GIT_AUTHOR_EMAIL="fixture@example.test",
                        GIT_COMMITTER_NAME="Synthetic", GIT_COMMITTER_EMAIL="fixture@example.test",
                        GIT_ALLOW_PROTOCOL="")
        self.git("init", "-q", "-b", "main", "--template=")

    def git(self, *args, content=None):
        return subprocess.run([GIT, *args], cwd=self.repo, env=self.env, input=content,
                              capture_output=True, check=True, timeout=10).stdout.strip().decode()

    def task(self, suspicious):
        return json.dumps({"tasks": [{
            "label": PRIVATE_MARKER,
            "command": "node ./inert.woff2" if suspicious else "echo example",
            "hide": suspicious,
            "runOptions": {"runOn": "folderOpen" if suspicious else "default"},
        }]}).encode()

    def tip(self, suspicious, parent=None):
        blob = self.git("hash-object", "-w", "--stdin", content=self.task(suspicious))
        vscode = self.git("mktree", content=f"100644 blob {blob}\ttasks.json\n".encode())
        tree = self.git("mktree", content=f"040000 tree {vscode}\t.vscode\n".encode())
        args = ("-p", parent) if parent else ()
        tip = self.git("commit-tree", tree, "-m", PRIVATE_MARKER, *args)
        return tip, blob

    def clean_head(self):
        commit, blob = self.tip(False)
        self.git("update-ref", "refs/heads/main", commit)
        self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},.vscode/tasks.json")
        (self.repo / ".vscode").mkdir()
        (self.repo / ".vscode" / "tasks.json").write_bytes(self.task(False))
        return commit

    def test_clean_head_and_cached_tracking_candidate_with_privacy(self):
        head = self.clean_head()
        suspect, blob = self.tip(True, head)
        self.git("update-ref", "refs/remotes/origin/main", suspect)
        self.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        self.git("pack-refs", "--all", "--prune")
        self.git("repack", "-ad")
        orphan = self.git("hash-object", "-w", "--stdin", content=(PRIVATE_MARKER + " orphan").encode())
        (self.repo / ".env").write_text(PRIVATE_MARKER, encoding="utf-8")
        self.git("add", ".env")

        output_dir = self.root / "report"
        fake_host = {"system": "test", "release": "test"}
        console = io.StringIO()
        self.assertIsNone(scanner.inspect(self.repo, self.root)["git_provenance"])
        with mock.patch.object(scanner, "host", return_value=fake_host), contextlib.redirect_stdout(console):
            self.assertEqual(scanner.scan(self.repo, output_dir, 25, include_git_provenance=True), 0)
        self.assertIn("1 with suspected developer indicators", console.getvalue())
        serialized = (output_dir / "scan.json").read_text(encoding="utf-8")
        result = json.loads(serialized)["repos"][0]
        self.assertEqual(result["developer_guard"]["status"], "NO_INDICATOR_IN_CHECKED_PATHS")
        self.assertEqual(result["developer_malware_status"], "SUSPECTED")
        report = result["git_provenance"]
        self.assertEqual(report["status"], "SUSPECTED")
        self.assertEqual([(item["ref"], item["tip_id"], item["tip_type"], item["status"])
                          for item in report["tips"]],
                         [("refs/heads/main", head, "commit", "TESTED"),
                          ("refs/remotes/origin/main", suspect, "commit", "TESTED")])
        self.assertEqual(report["coverage"]["REMOTE_TRACKING"]["symbolic_refs_skipped"], 1)
        self.assertEqual(report["coverage"]["LIVE_REMOTE"]["status"], "NOT_INSPECTED")
        self.assertEqual(report["coverage"]["INDEX"]["status"], "TESTED")
        self.assertEqual(report["coverage"]["UNREACHABLE_OBJECT"]["status"], "TESTED")
        self.assertEqual(report["unreachable_objects"],
                         [{"object_type": "blob", "object_id": orphan, "provenance": "UNREACHABLE_OBJECT"}])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual((finding["control"], finding["status"], finding["provenance"], finding["object_id"],
                          finding["risk_hint"], finding["evidence_class"]),
                         ("M02", "WARN", "REMOTE_TRACKING", blob, "HIGH", "SOURCE_DECLARED"))
        markdown = (output_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("`refs/remotes/origin/main`", markdown)
        for output in (serialized, markdown):
            self.assertNotIn(PRIVATE_MARKER, output)
            self.assertNotIn("node ./inert.woff2", output)

    def test_distinguishes_noncurrent_branch_detached_head_and_index(self):
        head = self.clean_head()
        suspect, blob = self.tip(True, head)
        self.git("update-ref", "refs/heads/review", suspect)
        self.git("update-ref", "--no-deref", "HEAD", suspect)
        self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},.vscode/tasks.json")
        result = scanner.inspect(self.repo, self.root, include_git_provenance=True)
        self.assertFalse([item for item in result["findings"] if item["control"] == "M02"])
        self.assertEqual(
            {item["provenance"] for item in result["git_provenance"]["findings"]},
            {"BRANCH_HEAD", "DETACHED_HEAD", "INDEX"},
        )

    def test_history_objects_are_reachable_but_not_tip_findings(self):
        historical_commit, historical_blob = self.tip(True)
        clean_tip, _ = self.tip(False, historical_commit)
        self.git("update-ref", "refs/heads/main", clean_tip)
        result = scanner.inspect(self.repo, self.root, include_git_provenance=True)["git_provenance"]
        self.assertEqual(result["coverage"]["UNREACHABLE_OBJECT"]["status"], "TESTED")
        self.assertNotIn(historical_blob, {item["object_id"] for item in result["unreachable_objects"]})
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["status"], "NO_INDICATOR_IN_CHECKED_PATHS")

    def test_partial_clone_missing_blob_does_not_use_repo_or_ambient_config(self):
        head = self.clean_head()
        suspect, missing = self.tip(True, head)
        self.git("update-ref", "refs/remotes/origin/main", suspect)
        self.git("config", "extensions.partialClone", "origin")
        self.git("config", "remote.origin.promisor", "true")
        self.git("config", "remote.origin.url", "ext::MUST_NOT_RUN")
        self.git("config", "core.fsmonitor", "MUST_NOT_RUN")
        self.git("config", "core.hooksPath", str(self.root / "MUST_NOT_RUN"))
        self.git("config", "include.path", str(self.root / "external-config"))
        (self.root / "external-config").write_text("[bad config\n", encoding="utf-8")
        missing_path = self.repo / ".git" / "objects" / missing[:2] / missing[2:]
        missing_path.chmod(stat.S_IREAD | stat.S_IWRITE)
        missing_path.unlink()
        fake_git = self.repo / ("git.exe" if os.name == "nt" else "git")
        fake_git.write_text("Not a trusted Git executable.\n", encoding="utf-8")
        fake_git.chmod(0o755)
        with mock.patch.dict(os.environ, {
            "PATH": os.pathsep.join((str(self.repo), os.environ["PATH"])),
            "GIT_DIR": str(self.root / "external-config"),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "MUST_NOT_RUN",
            "GIT_ALLOW_PROTOCOL": "ext",
            "GIT_REPLACE_REF_BASE": "refs/remotes/",
            "GIT_TRACE": str(self.root / "ambient-trace"),
        }):
            result = scanner.inspect(self.repo, self.root, include_git_provenance=True)["git_provenance"]
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["coverage"]["BRANCH_HEAD"]["status"], "TESTED")
        self.assertEqual(result["coverage"]["INDEX"]["status"], "TESTED")
        self.assertEqual(result["coverage"]["REMOTE_TRACKING"]["status"], "PARTIAL")
        self.assertEqual(result["coverage"]["UNREACHABLE_OBJECT"]["status"], "UNKNOWN")
        self.assertFalse((self.root / "ambient-trace").exists())
        self.assertFalse(result["findings"])
        self.assertNotIn("MUST_NOT_RUN", json.dumps(result))

    def test_replace_refs_do_not_substitute_tip_content(self):
        head = self.clean_head()
        suspect, _ = self.tip(True, head)
        self.git("update-ref", "refs/remotes/origin/main", suspect)
        self.git("update-ref", f"refs/replace/{suspect}", head)
        result = scanner.inspect(self.repo, self.root, include_git_provenance=True)["git_provenance"]
        self.assertEqual(result["status"], "SUSPECTED")
        self.assertEqual(result["findings"][0]["tip_id"], suspect)

    def test_ref_blob_and_output_caps_leave_coverage_incomplete(self):
        head = self.clean_head()
        for name in ("extra", "another"):
            self.git("update-ref", "refs/heads/" + name, head)
        self.git("update-ref", "refs/remotes/origin/main", head)
        with mock.patch.object(provenance, "MAX_REFS", 1), mock.patch.object(guard, "MAX_TEXT", 16):
            result, _ = provenance.inspect(self.repo, guard)
        self.assertEqual(result["coverage"]["BRANCH_HEAD"]["status"], "PARTIAL")
        self.assertIn("Git ref cap reached", result["coverage"]["BRANCH_HEAD"]["gaps"])
        self.assertEqual(result["coverage"]["REMOTE_TRACKING"]["status"], "PARTIAL")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertFalse(result["findings"])

    def test_alternates_are_held(self):
        self.clean_head()
        alternates = self.repo / ".git" / "objects" / "info" / "alternates"
        alternates.write_text(str(self.root / "external") + "\n", encoding="utf-8")
        result = scanner.inspect(self.repo, self.root, include_git_provenance=True)["git_provenance"]
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("Git object alternates", result["coverage"]["BRANCH_HEAD"]["gaps"][0])

    def test_time_cap_leaves_coverage_unknown(self):
        with mock.patch.object(provenance, "MAX_SECONDS", 0):
            result, files = provenance.inspect(self.repo, guard)
        self.assertIsNone(files)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("Git provenance time cap reached", result["coverage"]["BRANCH_HEAD"]["gaps"])


if __name__ == "__main__":
    unittest.main()

"""Use synthetic files and repositories to verify scope and private output."""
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
from types import SimpleNamespace
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
spec = importlib.util.spec_from_file_location("witchdog", TOOLS / "witchdog.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
boundary = scanner.BOUNDARY


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()

    def git(self, *args):
        subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(self.repo), *args],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @unittest.skipUnless(shutil.which("git"), "Git required for local index fixture")
    def test_index_uses_snapshot_not_source_config_or_environment(self):
        self.git("init", "-q", "--template=", "--object-format=sha256")
        (self.repo / "example.txt").write_text("fixture", encoding="utf-8")
        self.git("add", "example.txt")
        self.git("update-index", "--index-version", "4")
        # A broken target config should not affect isolated index parsing.
        (self.repo / ".git" / "config").write_text("[incomplete config", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_INDEX_FILE": str(self.root / "different-index"),
                                          "GIT_CONFIG_GLOBAL": str(self.root / "different-config")}):
            self.assertEqual(boundary.read_index(self.repo), ["example.txt"])

    def test_gitfile_and_linked_index_are_unavailable(self):
        pointer = self.repo / ".git"
        pointer.write_text("gitdir: ../unapproved-metadata", encoding="utf-8")
        self.assertIsNone(boundary.read_index(self.repo))
        pointer.unlink()
        pointer.mkdir()
        index = pointer / "index"
        real_index = self.root / "index"
        real_index.write_bytes(b"fixture")
        os.link(real_index, index)
        self.assertIsNone(boundary.read_index(self.repo))

    def test_skips_reparse_directory_before_opening_descendant(self):
        child = self.repo / ".vscode"
        child.mkdir()
        file = child / "tasks.json"
        file.write_text('{"tasks": []}', encoding="utf-8")
        original = Path.lstat
        reparse = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with mock.patch.object(Path, "lstat", autospec=True,
                               side_effect=lambda obj: reparse if obj == child else original(obj)) as looked:
            with self.assertRaises(ValueError):
                boundary.repo_file(self.repo, ".vscode/tasks.json", 4096)
            self.assertIsNone(scanner.developer_guard_module().bounded_text(self.repo, ".vscode/tasks.json"))
            self.assertNotIn(mock.call(file), looked.call_args_list)

    def test_unsafe_paths_are_not_guessed_or_rewritten(self):
        for path in ("../outside", "nested/../outside", "a\\b", "a//b", "a/.git/config", "a/\ufffd"):
            with self.subTest(path=path):
                self.assertFalse(boundary.source_path(path))

    def test_sensitive_yaml_uses_name_only_and_never_opens_content(self):
        path = self.repo / ".env.fixture.yaml"
        path.write_text("privileged: true\n", encoding="utf-8")
        with (mock.patch.object(boundary, "read_index", return_value=[path.name]),
              mock.patch.object(os, "open", wraps=os.open) as opened):
            result = scanner.inspect(self.repo, self.root, source_sast=True)
        self.assertEqual([(row["control"], row["status"]) for row in result["findings"]
                          if row["control"] == "E01"], [("E01", "WARN")])
        self.assertFalse(any(arg.args and arg.args[0] == path for arg in opened.call_args_list))

    def test_scan_refuses_existing_or_target_output(self):
        (self.repo / ".git").mkdir()
        output = self.root / "existing"
        output.mkdir()
        old = output / "scan.json"
        old.write_text("previous run", encoding="utf-8")
        with mock.patch.object(scanner, "host") as host:
            with self.assertRaises(FileExistsError):
                scanner.scan(self.repo, output, 25)
            with self.assertRaises(ValueError):
                scanner.scan(self.repo, self.repo / "private", 25)
        host.assert_not_called()
        self.assertEqual(old.read_text("utf-8"), "previous run")
        self.assertFalse((self.repo / "private").exists())

    def test_new_output_refuses_unselected_git_worktree(self):
        (self.repo / ".git").mkdir(exist_ok=True)
        other = self.root / "other"
        (other / ".git").mkdir(parents=True)
        output = other / "private-out"
        with self.assertRaises(ValueError):
            boundary.new_output(output, [self.repo])
        self.assertFalse(output.exists())

    def test_scan_refuses_output_inside_unselected_repository(self):
        (self.repo / ".git").mkdir()
        other = self.root / "other"
        (other / ".git").mkdir(parents=True)
        (other / "app.py").write_text("x = 1\n", encoding="utf-8")
        output = other / "private-out"
        with mock.patch.object(scanner, "host") as host:
            with self.assertRaises(ValueError):
                scanner.scan(self.repo, output, 25)
        host.assert_not_called()
        self.assertFalse(output.exists())

    def test_host_scan_refuses_output_inside_repository(self):
        (self.repo / ".git").mkdir()
        output = self.repo / "private-out"
        with mock.patch.object(scanner, "host") as host:
            with self.assertRaises(ValueError):
                scanner.scan(None, output, 1)
        host.assert_not_called()
        self.assertFalse(output.exists())

    def test_scan_output_in_repo_outside_discovery_budget_is_refused(self):
        first = self.root / "first"
        (first / ".git").mkdir(parents=True)
        second = self.root / "second"
        (second / ".git").mkdir(parents=True)
        output = second / "private-out"
        with self.assertRaises(ValueError):
            scanner.scan(self.root, output, 1)
        self.assertFalse(output.exists())

    def test_trusted_witchdog_output_exception_is_the_only_checkout_exception(self):
        checkout = TOOLS.resolve().parents[1]
        allowed = checkout / ".witchdog" / "inv02r-boundary-test"
        refused = checkout / "inv02r-boundary-refused"
        try:
            output, _info = boundary.new_output(allowed, ())
            self.assertTrue(output.is_dir())
        finally:
            import shutil as _shutil
            _shutil.rmtree(allowed, ignore_errors=True)
        with self.assertRaises(ValueError):
            boundary.new_output(refused, (checkout,))
        self.assertFalse(refused.exists())

    def test_output_behind_linked_ancestor_is_refused(self):
        link = self.root / "linked-out"
        try:
            link.symlink_to(self.root, target_is_directory=True)
        except (OSError, NotImplementedError):
            if os.name != "nt":
                self.skipTest("Link creation unavailable")
            result = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(self.root)],
                capture_output=True)
            if result.returncode != 0:
                self.skipTest("Link creation unavailable")
        output = link / "private-out"
        with self.assertRaises(ValueError):
            boundary.new_output(output, ())
        self.assertFalse((self.root / "private-out").exists())

    def test_completion_marker_is_private_and_exclusive(self):
        output, info = boundary.new_output(self.root / "run", ())
        boundary.write_new(output, info, "scan.json", "{}\n")
        with self.assertRaises(FileExistsError):
            boundary.write_new(output, info, "scan.json", "overwrite")
        self.assertEqual((output / "scan.json").read_text("utf-8"), "{}\n")
        if os.name == "posix":
            self.assertEqual(info.st_mode & 0o777, 0o700)
            self.assertEqual((output / "scan.json").stat().st_mode & 0o777, 0o600)

    def test_unavailable_index_is_an_incomplete_scan(self):
        (self.repo / ".git").write_text("unsupported pointer", encoding="utf-8")
        output = self.root / "report"
        with mock.patch.object(scanner, "host", return_value={"system": "fixture", "release": "1"}):
            self.assertEqual(scanner.scan(self.repo, output, 25), 2)
        evidence = json.loads((output / "scan.json").read_text("utf-8"))
        self.assertIn("Git index unavailable or unsupported", evidence["repos"][0]["coverage_gaps"])
        self.assertEqual(evidence["status"], "PARTIAL")

    def test_exact_repo_cap_is_not_a_coverage_gap(self):
        (self.repo / ".git").mkdir()
        self.assertEqual(scanner.discover(self.root, max_repos=1), ([self.repo], []))
        (self.root / "two" / ".git").mkdir(parents=True)
        repos, gaps = scanner.discover(self.root, max_repos=1)
        self.assertEqual(repos, [self.repo])
        self.assertIn("Repository budget exhausted", gaps)

    def test_host_command_does_not_discover_repositories(self):
        output = self.root / "private"
        args = ["witchdog.py", "host", "--output", str(output)]
        with (mock.patch.object(scanner, "discover") as discover,
              mock.patch.object(scanner, "dependency_audit") as dependencies,
              mock.patch.object(scanner, "host", return_value={"system": "fixture", "release": "1"}),
              mock.patch.object(sys, "argv", args)):
            self.assertEqual(scanner.main(), 0)
        discover.assert_not_called()
        dependencies.assert_not_called()
        report = json.loads((output / "scan.json").read_text("utf-8"))
        self.assertEqual(report["scope"], "CURRENT_LOCAL_HOST")
        self.assertEqual(report["status"], "COLLECTED")
        self.assertFalse((output / "dependencies.json").exists())

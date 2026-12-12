"""WDG-INV-02 qualification: environment, capabilities, budgets, features."""
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


environment = load("environment")
witchdog = load("witchdog")


def classify_env(env=None, hints=None):
    signals = environment.live_signals(environ=env or {}, operator_hints=hints or {})
    return environment.classify(signals)


def by_id(selected, cid):
    return next(entry for entry in selected if entry["id"] == cid)


def select(env=None, hints=None, targets=("repository", "pull_request", "host")):
    doc = environment.assess(
        environment.live_signals(environ=env or {}, operator_hints=hints or {}),
        approved_targets=targets)
    return doc


class ClassificationTests(unittest.TestCase):
    def test_developer_workstation(self):
        doc = select({"VSCODE_PID": "1"}, {"machine_physical": True})
        self.assertEqual("PHYSICAL", doc["classification"]["machine"]["type"])
        self.assertEqual("DEVELOPER", doc["classification"]["workload_role"]["role"])
        for cid in ("source_review", "developer_malware", "source_sast", "pr_review"):
            self.assertEqual("SELECTED", by_id(doc["capabilities"], cid)["selection"], cid)

    def test_development_vm_selects_pr_review(self):
        doc = select({"VSCODE_PID": "1"}, {"machine_vm": True})
        self.assertEqual("VM", doc["classification"]["machine"]["type"])
        self.assertEqual("DEVELOPER", doc["classification"]["workload_role"]["role"])
        self.assertEqual("SELECTED", by_id(doc["capabilities"], "pr_review")["selection"])

    def test_production_vm_excludes_pr_review(self):
        doc = select({"APP_ENV": "production"}, {"machine_vm": True})
        self.assertEqual("VM", doc["classification"]["machine"]["type"])
        self.assertEqual("PRODUCTION", doc["classification"]["workload_role"]["role"])
        entry = by_id(doc["capabilities"], "pr_review")
        self.assertEqual("NOT_APPLICABLE", entry["selection"])
        self.assertIn("no development workflow", entry["reason"])
        self.assertEqual("NOT_APPLICABLE", entry["execution_status"])

    def test_ci_runner(self):
        doc = select({"GITHUB_ACTIONS": "true", "CI": "true"})
        self.assertEqual("CI_CD", doc["classification"]["workload_role"]["role"])
        self.assertEqual("SELECTED", by_id(doc["capabilities"], "pr_review")["selection"])
        self.assertEqual("SELECTED", by_id(doc["capabilities"], "git_provenance")["selection"])

    def test_machine_type_alone_does_not_set_role(self):
        result = classify_env({}, {"machine_vm": True})
        self.assertEqual("VM", result["machine"]["type"])
        self.assertEqual("UNKNOWN", result["workload_role"]["role"])
        self.assertEqual("LOW", result["workload_role"]["confidence"])

    def test_mixed_and_unknown_preserve_uncertainty(self):
        mixed = classify_env({"VSCODE_PID": "1", "APP_ENV": "production"})
        self.assertEqual("MIXED", mixed["workload_role"]["role"])
        self.assertIn("DEVELOPER", mixed["workload_role"]["roles_present"])
        self.assertIn("PRODUCTION", mixed["workload_role"]["roles_present"])
        doc = environment.assess(
            environment.live_signals(environ={"VSCODE_PID": "1", "APP_ENV": "production"}),
            approved_targets=("repository", "pull_request"))
        self.assertIn("Mixed role", by_id(doc["capabilities"], "pr_review")["reason"])
        unknown = select({}, {}, targets=("host", "repository", "pull_request"))
        self.assertEqual("UNKNOWN", unknown["classification"]["workload_role"]["role"])
        self.assertEqual("NOT_APPLICABLE",
                         by_id(unknown["capabilities"], "pr_review")["selection"])
        self.assertEqual("SELECTED",
                         by_id(unknown["capabilities"], "host_baseline")["selection"])

    def test_container_and_wsl_machines(self):
        container = classify_env({"KUBERNETES_SERVICE_HOST": "10.0.0.1"})
        self.assertEqual("CONTAINER", container["machine"]["type"])
        self.assertEqual("DEPLOYMENT", container["workload_role"]["role"])
        wsl = classify_env({"WSL_DISTRO_NAME": "Ubuntu"})
        self.assertEqual("WSL", wsl["machine"]["type"])

    def test_registry_shape_and_sentinel_planned(self):
        doc = select({"VSCODE_PID": "1"})
        required = {"applicable_workload_roles", "required_evidence",
                    "required_permissions", "implementation_status",
                    "execution_status", "coverage_limitations",
                    "recommended_additional_actions"}
        for entry in doc["capabilities"]:
            self.assertTrue(required <= set(entry), entry["id"])
        sentinel = by_id(doc["capabilities"], "sentinel")
        self.assertEqual("PLANNED", sentinel["implementation_status"])
        self.assertEqual("NOT_SELECTED", sentinel["selection"])

    def test_no_env_values_recorded(self):
        doc = select({"VSCODE_PID": "secret-editor-path", "APP_ENV": "production"})
        blob = json.dumps(doc)
        self.assertNotIn("secret-editor-path", blob)


@unittest.skipUnless(shutil.which("git"), "git required")
class ScannerBudgetTests(unittest.TestCase):
    def _repo(self, root, files):
        repo = root / "repo"
        repo.mkdir(parents=True)
        for rel, text in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        env = {"GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q", str(repo)], check=True,
                       capture_output=True, env={**__import__("os").environ, **env})
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
        return repo

    def test_collector_budget_never_suppresses_later_detectors(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            files = {f"Dockerfile.{i}": "FROM nginx:1.27-alpine\n" for i in range(12)}
            files[".vscode/tasks.json"] = json.dumps({"tasks": [{
                "label": "x", "type": "shell", "command": "echo x",
                "runOptions": {"runOn": "folderOpen"}}]})
            files["app.py"] = "import pickle\npickle.loads(b'x')\n"
            repo = self._repo(root, files)
            result = witchdog.inspect(
                repo, root, source_sast=True,
                budgets={"max_findings_per_collector": 3, "max_findings_per_repo": 100})
            controls = [row["control"] for row in result["findings"]]
            self.assertGreaterEqual(controls.count("F06"), 1)
            self.assertIn("M02", controls)  # developer guard ran after config spam
            self.assertIn("D09-PY-PICKLE", controls)  # SAST ran too
            collection = result["collection"]
            self.assertGreater(collection["omitted"], 0)
            self.assertTrue(collection["truncated"])
            self.assertGreater(
                collection["per_collector"]["source_config"]["omitted"], 0)
            self.assertTrue(any("truncated" in gap for gap in result["coverage_gaps"]))

    def test_report_groups_repeats_and_keeps_individuals(self):
        findings = [{"control": "F06", "status": "WARN",
                     "evidence": f"Dockerfile.{i}", "reason": "no digest",
                     "evidence_class": "SOURCE_DECLARED", "provenance": "WORKTREE"}
                    for i in range(10)]
        rows = witchdog.grouped_finding_rows(findings)
        self.assertEqual(3, len([r for r in rows if not r.get("_group_count")]))
        self.assertEqual(10, rows[-1]["_group_count"])

    def test_large_repository_tracked_count_over_10000(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = root / "big"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
            bulk = repo / "bulk"
            bulk.mkdir()
            for number in range(10005):
                (bulk / f"f{number:05d}.txt").write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            names = witchdog.BOUNDARY.read_index(repo, root)
            self.assertIsNotNone(names)
            self.assertGreater(len(names), 10000)
            result = witchdog.inspect(repo, root)
            self.assertGreater(result["tracked_count"], 10000)


@unittest.skipUnless(shutil.which("git"), "git required")
class FeatureScopeTests(unittest.TestCase):
    def _workspace(self, root):
        ws = root / "ws"
        repo = ws / "app"
        (repo / "apps" / "web").mkdir(parents=True)
        (repo / "apps" / "api").mkdir(parents=True)
        (repo / "apps" / "web" / "bad.py").write_text(
            "import pickle\npickle.loads(b'x')\n", encoding="utf-8")
        (repo / "apps" / "api" / "bad2.py").write_text(
            "import pickle\npickle.loads(b'y')\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
        return ws, repo

    def test_feature_resolves_parent_repo_and_nested_dirs(self):
        with tempfile.TemporaryDirectory() as folder:
            ws, repo = self._workspace(Path(folder))
            targets, gaps = witchdog.resolve_feature_scope(ws, ["app/apps/web"])
            self.assertEqual([], gaps)
            self.assertEqual([repo], [t["repo"] for t in targets])
            self.assertEqual(["apps/web"], targets[0]["features"])

    def test_multiple_features_and_repos(self):
        with tempfile.TemporaryDirectory() as folder:
            ws, repo = self._workspace(Path(folder))
            other = ws / "other"
            (other / "svc").mkdir(parents=True)
            (other / "svc" / "a.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(other)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(other), "add", "-A"], check=True, capture_output=True)
            targets, gaps = witchdog.resolve_feature_scope(
                ws, ["app/apps/web", "app/apps/api", "other/svc"])
            self.assertEqual([], gaps)
            self.assertEqual(2, len(targets))
            app = next(t for t in targets if t["repo"] == repo)
            self.assertEqual(["apps/web", "apps/api"], app["features"])

    def test_missing_and_unsafe_features_are_gaps(self):
        with tempfile.TemporaryDirectory() as folder:
            ws, _repo = self._workspace(Path(folder))
            targets, gaps = witchdog.resolve_feature_scope(
                ws, ["app/missing", "../outside", "app/apps/web/../../etc"])
            self.assertEqual([], targets)
            self.assertTrue(gaps)

    def test_linked_worktree_marker_resolves_with_index_gap(self):
        with tempfile.TemporaryDirectory() as folder:
            ws, _repo = self._workspace(Path(folder))
            linked = ws / "linked"
            (linked / "apps").mkdir(parents=True)
            (linked / ".git").write_text("gitdir: ../app/.git/worktrees/linked\n",
                                         encoding="utf-8")
            targets, gaps = witchdog.resolve_feature_scope(ws, ["linked/apps"])
            self.assertEqual([linked], [t["repo"] for t in targets])
            result = witchdog.inspect(linked, ws, feature_paths=["apps"])
            self.assertTrue(any("Git index unavailable" in g
                                for g in result["coverage_gaps"]))

    def test_root_feature_scan_filters_collection(self):
        with tempfile.TemporaryDirectory() as folder:
            ws, repo = self._workspace(Path(folder))
            output = Path(folder) / "out"
            code = witchdog.scan(repo / "apps" / "web", output, 25, source_sast=True)
            self.assertEqual(2, code)  # feature scope is an honest partial
            data = json.loads((output / "scan.json").read_text(encoding="utf-8"))
            entry = data["repos"][0]
            self.assertEqual("app", entry["repo"])
            self.assertEqual(["apps/web"], entry["investigation_features"])
            self.assertLess(entry["feature_tracked_count"], entry["tracked_count"])
            evidence = [row["evidence"] for row in entry["findings"]]
            self.assertTrue(any("apps/web/bad.py" in e for e in evidence))
            self.assertFalse(any("apps/api/bad2.py" in e for e in evidence))

    def test_secret_values_never_enter_scan_or_report(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            ws, repo = self._workspace(root)
            (repo / ".env").write_text("FAKE_TEST_KEY=synthetic-secret-marker\n",
                                        encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", ".env"],
                           check=True, capture_output=True)
            output = root / "out"
            witchdog.scan(ws, output, 25)
            blob = (output / "scan.json").read_text(encoding="utf-8") + \
                (output / "report.md").read_text(encoding="utf-8")
            self.assertNotIn("synthetic-secret-marker", blob)


@unittest.skipUnless(shutil.which("git"), "git required")
class EnvironmentExecutionTests(unittest.TestCase):
    def _fixture_repo(self, root):
        repo = root / "repo"
        repo.mkdir(parents=True)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
        return repo

    def test_missing_authorization_prevents_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._fixture_repo(root)
            out = root / "env-out"
            code = environment.main([
                "--output", str(out), "--root", str(repo),
                "--signal", "developer_workflow=true"])
            self.assertEqual(2, code)
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("HELD", doc["status"])
            self.assertFalse((out / "scan").exists())
            held = [e for e in doc["capabilities"] if e["selection"] == "SELECTED"]
            self.assertTrue(held)
            self.assertTrue(all(e["execution_status"] == "HELD_NO_AUTHORIZATION"
                                for e in held))

    def test_authorized_execution_runs_selected_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._fixture_repo(root)
            out = root / "env-out"
            code = environment.main([
                "--output", str(out), "--root", str(repo), "--authorized",
                "--signal", "developer_workflow=true"])
            self.assertEqual(0, code)
            self.assertTrue((out / "scan" / "scan.json").is_file())
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("EXECUTED",
                             by_id(doc["capabilities"], "source_review")["execution_status"])
            self.assertEqual("RECOMMENDED_NOT_EXECUTED",
                             by_id(doc["capabilities"], "pr_review")["execution_status"])


@unittest.skipUnless(shutil.which("git"), "git required")
class ReviewRegressionTests(unittest.TestCase):
    def _repo(self, root, files):
        repo = root / "repo"
        repo.mkdir(parents=True, exist_ok=True)
        for rel, text in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
        return repo

    def test_high_priority_flood_cannot_starve_later_detectors(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            files = {f"mod{i}.py": "import pickle\n" + "pickle.loads(b'x')\n" * 6
                     for i in range(30)}
            files[".vscode/tasks.json"] = json.dumps({"tasks": [{
                "label": "x", "type": "shell", "command": "echo x",
                "runOptions": {"runOn": "folderOpen"}}]})
            repo = self._repo(root, files)
            result = witchdog.inspect(
                repo, root, source_sast=True,
                budgets={"max_findings_per_collector": 5, "max_findings_per_repo": 40})
            controls = [row["control"] for row in result["findings"]]
            self.assertLessEqual(controls.count("D09-PY-PICKLE"), 5)
            self.assertIn("M02", controls)
            self.assertIn("A02", controls)
            self.assertIn("A03", controls)
            self.assertGreater(
                result["collection"]["per_collector"]["source_sast"]["omitted"], 0)

    def test_feature_scope_excludes_root_guard_and_provenance_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            files = {
                "apps/web/app.py": "x = 1\n",
                ".vscode/tasks.json": json.dumps({"tasks": [{
                    "label": "x", "type": "shell", "command": "echo x",
                    "runOptions": {"runOn": "folderOpen"}}]}),
                "package.json": json.dumps({"scripts": {"postinstall": "echo x"}}),
                ".gitignore": "!.env\n",
                "init": "require('child_process')\n",
            }
            repo = self._repo(root, files)
            result = witchdog.inspect(
                repo, root, include_git_provenance=True, feature_paths=["apps/web"])
            evidence = [row["evidence"] for row in result["findings"]]
            controls = [row["control"] for row in result["findings"]]
            self.assertNotIn("M02", controls)
            self.assertNotIn("M05", controls)
            self.assertFalse(any(e.startswith("package.json") for e in evidence))
            self.assertFalse(any(e == "init" for e in evidence))
            prov = result.get("git_provenance") or {}
            self.assertEqual([], prov.get("findings", []))

    def test_invalid_feature_paths_fail_closed_in_inspect(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {
                "apps/web/bad.py": "import pickle\npickle.loads(b'x')\n"})
            result = witchdog.inspect(
                repo, root, source_sast=True, feature_paths=["../outside"])
            self.assertEqual("FEATURE_PATHS", result["collection_scope"])
            self.assertEqual(0, result["feature_tracked_count"])
            self.assertFalse(any("bad.py" in row["evidence"]
                                 for row in result["findings"]))

    def test_environment_output_inside_repo_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {"app.py": "x = 1\n"})
            out = repo / "env-out"
            code = environment.main([
                "--output", str(out), "--root", str(repo), "--authorized",
                "--signal", "developer_workflow=true"])
            self.assertEqual(2, code)
            self.assertFalse(out.exists())

    def test_scan_missing_feature_output_inside_repo_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {"app.py": "x = 1\n"})
            out = repo / "audit-output"
            with self.assertRaises(ValueError):
                witchdog.scan(root, out, 25, features=["repo/missing"])
            self.assertFalse(out.exists())

    def test_host_only_run_does_not_claim_repository_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "env-out"
            code = environment.main([
                "--output", str(out), "--authorized", "--target", "repository",
                "--signal", "developer_workflow=true"])
            self.assertIn(code, (0, 2))
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("HELD", by_id(doc["capabilities"], "source_review")["execution_status"])
            self.assertIn(by_id(doc["capabilities"], "host_baseline")["execution_status"],
                          ("EXECUTED", "EXECUTED_WITH_GAPS"))

    def test_windows_feature_case_and_backslash(self):
        if sys.platform != "win32":
            self.skipTest("Windows path semantics only")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {"apps/web/app.py": "x = 1\n"})
            result = witchdog.inspect(repo, root, feature_paths=["Apps\\Web"])
            self.assertGreater(result["feature_tracked_count"], 0)


if __name__ == "__main__":
    unittest.main()

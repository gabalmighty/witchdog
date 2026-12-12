"""WDG-INV-02 qualification: environment, capabilities, budgets, features."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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
            self.assertEqual(2, code)
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("HELD", doc["status"])
            self.assertFalse((out / "scan").exists())
            self.assertEqual("HELD", by_id(doc["capabilities"], "source_review")["execution_status"])
            self.assertEqual("NOT_SELECTED",
                             by_id(doc["capabilities"], "host_baseline")["selection"])

    def test_windows_feature_case_and_backslash(self):
        if sys.platform != "win32":
            self.skipTest("Windows path semantics only")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {"apps/web/app.py": "x = 1\n"})
            result = witchdog.inspect(repo, root, feature_paths=["Apps\\Web"])
            self.assertGreater(result["feature_tracked_count"], 0)


@unittest.skipUnless(shutil.which("git"), "git required")
class Inv02RRegressionTests(unittest.TestCase):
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

    def _unknown_env(self):
        hints = (set(environment.CI_ENV) | set(environment.DEVELOPER_ENV)
                 | set(environment.PRODUCTION_ENV)
                 | {"CI", "WITCHDOG_WORKLOAD", "KUBERNETES_SERVICE_HOST",
                    "WSL_DISTRO_NAME", "INVOCATION_ID", "JOURNAL_STREAM"})
        return {key: value for key, value in os.environ.items() if key not in hints}

    def _clean_env_patch(self):
        return mock.patch.dict(os.environ, self._unknown_env(), clear=True)

    def test_unauthorized_run_never_discovers_reads_or_scans_target(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {"app.py": "x = 1\n"})
            out = root / "env-out"
            with mock.patch.object(environment, "_load_witchdog", return_value=witchdog), \
                    mock.patch.object(witchdog, "discover",
                                      wraps=witchdog.discover) as discover, \
                    mock.patch.object(
                        witchdog, "resolve_feature_scope",
                        wraps=witchdog.resolve_feature_scope) as resolve, \
                    mock.patch.object(
                        witchdog, "resolve_parent_repo",
                        wraps=witchdog.resolve_parent_repo) as parent, \
                    mock.patch.object(witchdog, "scan",
                                      wraps=witchdog.scan) as scan, \
                    mock.patch.object(
                        environment, "_pr_workflow_evidence",
                        wraps=environment._pr_workflow_evidence) as workflow:
                code = environment.main([
                    "--output", str(out), "--root", str(repo),
                    "--signal", "developer_workflow=true"])
            self.assertEqual(2, code)
            discover.assert_not_called()
            resolve.assert_not_called()
            parent.assert_not_called()
            scan.assert_not_called()
            workflow.assert_not_called()
            self.assertFalse((out / "scan").exists())
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("HELD", doc["status"])
            self.assertEqual("local_environment_only_no_supplied_target_inspection",
                             doc["minimal_preview"])
            self.assertFalse(doc["execution_result"]["ran_scan"])

    def test_unknown_role_approved_repository_runs_baseline(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {"app.py": "x = 1\n"})
            out = root / "env-out"
            with self._clean_env_patch():
                code = environment.main([
                    "--output", str(out), "--root", str(repo), "--authorized"])
            self.assertEqual(0, code)
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("UNKNOWN", doc["classification"]["workload_role"]["role"])
            self.assertEqual("ASSESSED", doc["status"])
            self.assertTrue((out / "scan" / "scan.json").is_file())
            for cid in ("source_review", "secret_filename", "developer_malware"):
                self.assertEqual("EXECUTED",
                                 by_id(doc["capabilities"], cid)["execution_status"], cid)
            self.assertEqual("NOT_APPLICABLE",
                             by_id(doc["capabilities"], "pr_review")["selection"])
            self.assertEqual("NOT_SELECTED",
                             by_id(doc["capabilities"], "host_baseline")["selection"])
            self.assertEqual("NOT_SELECTED",
                             by_id(doc["capabilities"], "host_inventory")["selection"])

    def test_repository_without_valid_root_is_held_without_host_substitution(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            missing = root / "no-such-root"
            out = root / "env-out"
            with mock.patch.object(environment, "_load_witchdog", return_value=witchdog), \
                    mock.patch.object(witchdog, "scan",
                                      wraps=witchdog.scan) as scan:
                code = environment.main([
                    "--output", str(out), "--root", str(missing), "--authorized",
                    "--signal", "developer_workflow=true"])
            self.assertEqual(2, code)
            scan.assert_not_called()
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("HELD", doc["status"])
            self.assertFalse((out / "scan").exists())
            self.assertFalse(doc["execution_result"]["ran_scan"])
            self.assertEqual("HELD",
                             by_id(doc["capabilities"], "source_review")["execution_status"])
            self.assertTrue(any("root" in gap or "repository" in gap
                                for gap in doc["execution_result"]["gaps"]))

    def test_no_executable_capability_selected_is_held(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "env-out"
            code = environment.main([
                "--output", str(out), "--authorized", "--target", "web_application",
                "--signal", "developer_workflow=true"])
            self.assertEqual(2, code)
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("HELD", doc["status"])
            self.assertFalse((out / "scan").exists())
            self.assertFalse(doc["execution_result"]["ran_scan"])
            self.assertIn("No requested executable check ran.",
                          doc["execution_result"]["gaps"])
            self.assertEqual("RECOMMENDED_NOT_EXECUTED",
                             by_id(doc["capabilities"], "web_baseline")["execution_status"])

    def test_production_vm_host_inventory_selection_and_stub_execution(self):
        doc = select({"APP_ENV": "production"}, {"machine_vm": True}, targets=("host",))
        self.assertEqual("VM", doc["classification"]["machine"]["type"])
        self.assertEqual("PRODUCTION", doc["classification"]["workload_role"]["role"])
        self.assertEqual("SELECTED", by_id(doc["capabilities"], "host_inventory")["selection"])
        self.assertEqual("NOT_APPLICABLE", by_id(doc["capabilities"], "pr_review")["selection"])
        runtime = by_id(doc["capabilities"], "runtime_evidence")
        self.assertEqual("PLANNED", runtime["implementation_status"])
        self.assertTrue(runtime["applicable"])
        self.assertEqual("RECOMMENDED_NOT_EXECUTED", runtime["execution_status"])
        inventory_actions = " ".join(
            by_id(doc["capabilities"], "host_inventory")["recommended_additional_actions"])
        self.assertIn("monitoring and alerting", inventory_actions)
        calls = []

        def fake_scan(scan_root, scan_output, max_repos, **kwargs):
            calls.append((scan_root, max_repos, kwargs))
            target = Path(scan_output)
            target.mkdir(parents=True, exist_ok=True)
            payload = {
                "status": "COLLECTED", "repos": [],
                "host": {"inventory": {"status": "OBSERVED"}
                         if kwargs.get("include_inventory") else {}},
            }
            (target / "scan.json").write_text(json.dumps(payload), encoding="utf-8")
            return 0

        with tempfile.TemporaryDirectory() as folder:
            result = environment.run_execution(
                doc["capabilities"], root=None, output_dir=Path(folder) / "out",
                witchdog=SimpleNamespace(scan=fake_scan), include_inventory=True,
                approved_targets=("host",))
            self.assertEqual([(None, 1, {"include_inventory": True})], calls)
            self.assertTrue(result["ran_scan"])
            self.assertEqual("EXECUTED",
                             by_id(doc["capabilities"], "host_inventory")["execution_status"])
            self.assertEqual("EXECUTED",
                             by_id(doc["capabilities"], "host_baseline")["execution_status"])
            self.assertIn("runtime_evidence", result["recommended_ids"])

    def test_repository_only_run_never_passes_host_inventory_to_scan(self):
        doc = select({"APP_ENV": "production"}, {"machine_vm": True},
                     targets=("repository",))
        self.assertEqual("NOT_SELECTED",
                         by_id(doc["capabilities"], "host_inventory")["selection"])
        calls = []

        def fake_scan(scan_root, scan_output, max_repos, **kwargs):
            calls.append(kwargs)
            target = Path(scan_output)
            target.mkdir(parents=True, exist_ok=True)
            payload = {"status": "COLLECTED", "repos": [{}], "host": {}}
            (target / "scan.json").write_text(json.dumps(payload), encoding="utf-8")
            return 0

        with tempfile.TemporaryDirectory() as folder:
            environment.run_execution(
                doc["capabilities"], root=Path(folder) / "approved",
                output_dir=Path(folder) / "out",
                witchdog=SimpleNamespace(scan=fake_scan), include_inventory=True,
                approved_targets=("repository",))
            self.assertEqual(1, len(calls))
            self.assertFalse(calls[0]["include_inventory"])

    def test_production_host_inventory_integration_wires_existing_collector(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "env-out"
            code = environment.main([
                "--output", str(out), "--authorized", "--target", "host",
                "--host-inventory", "--signal", "production=true",
                "--signal", "machine_vm=true"])
            self.assertIn(code, (0, 2))
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            scan_doc = json.loads((out / "scan" / "scan.json").read_text(encoding="utf-8"))
            self.assertIn("inventory", scan_doc["host"])
            self.assertEqual("host", doc["execution_result"]["scan_kind"])
            self.assertIn(by_id(doc["capabilities"], "host_inventory")["execution_status"],
                          ("EXECUTED", "EXECUTED_WITH_GAPS"))
            self.assertEqual("ASSESSED" if code == 0 else "PARTIAL", doc["status"])

    def test_pr_workflow_evidence_verifies_configuration_not_filename(self):
        pinned = (ROOT / "examples" / "witchdog-github-review.yml").read_text(
            encoding="utf-8")
        unpinned = (
            "name: Witch Dog PR Security Review\n"
            "on:\n  pull_request:\npermissions:\n  contents: read\n"
            "jobs:\n  review:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: gabalmighty/witchdog@main\n"
            "        with:\n          publish-comment: 'false'\n")
        misleading = (
            "name: Other\non:\n  push:\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo misleading-fixture-marker\n")
        commented = (
            "# on:\n#   pull_request:\n"
            "# uses: gabalmighty/witchdog@f4dff91185e3e04eb79c693769e5f20f13bcf2f6\n"
            "name: Other\non:\n  push:\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo gabalmighty/witchdog@f4dff91185e3e04eb79c693769e5f20f13bcf2f6\n")
        cases = [
            ("pinned", pinned, "VERIFIED_PINNED", "Verified pinned"),
            ("unpinned", unpinned, "PRESENT_UNPINNED", "not verified as pinned"),
            ("misleading", misleading, "FILENAME_ONLY", "filename as a hint only"),
            ("commented", commented, "FILENAME_ONLY", "filename as a hint only"),
            ("missing", None, "MISSING", "was not found"),
        ]
        for label, workflow_text, status, phrase in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                files = {"app.py": "x = 1\n"}
                if workflow_text is not None:
                    files[".github/workflows/witchdog-review.yml"] = workflow_text
                repo = self._repo(root, files)
                out = root / "env-out"
                code = environment.main([
                    "--output", str(out), "--root", str(repo), "--authorized",
                    "--signal", "developer_workflow=true"])
                self.assertEqual(0, code)
                doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
                self.assertEqual(status, doc["pr_workflow_evidence"]["status"])
                actions = " ".join(
                    by_id(doc["capabilities"], "pr_review")[
                        "recommended_additional_actions"])
                self.assertIn(phrase, actions)
                blob = (out / "environment.json").read_text(encoding="utf-8")
                self.assertNotIn("misleading-fixture-marker", blob)
                self.assertNotIn("f4dff91185e3e04eb79c693769e5f20f13bcf2f6", blob)

    def test_feature_scoped_execution_and_workflow_scope(self):
        pinned = (ROOT / "examples" / "witchdog-github-review.yml").read_text(
            encoding="utf-8")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = self._repo(root, {
                "apps/web/bad.py": "import pickle\npickle.loads(b'x')\n",
                "apps/api/bad2.py": "import pickle\npickle.loads(b'y')\n",
                ".github/workflows/witchdog-review.yml": pinned,
            })
            out = root / "env-out"
            code = environment.main([
                "--output", str(out), "--root", str(repo), "--authorized",
                "--feature", "apps/web", "--signal", "developer_workflow=true"])
            self.assertEqual(2, code)
            doc = json.loads((out / "environment.json").read_text(encoding="utf-8"))
            self.assertEqual("PARTIAL", doc["status"])
            self.assertEqual("NOT_INSPECTED_OUTSIDE_FEATURE_SCOPE",
                             doc["pr_workflow_evidence"]["status"])
            actions = " ".join(
                by_id(doc["capabilities"], "pr_review")[
                    "recommended_additional_actions"])
            self.assertIn("outside the approved feature scope", actions)
            self.assertEqual("EXECUTED_WITH_GAPS",
                             by_id(doc["capabilities"], "source_review")["execution_status"])
            scan_doc = json.loads((out / "scan" / "scan.json").read_text(encoding="utf-8"))
            entry = scan_doc["repos"][0]
            self.assertEqual(["apps/web"], entry["investigation_features"])
            evidence = [row["evidence"] for row in entry["findings"]]
            self.assertTrue(any("apps/web/bad.py" in item for item in evidence))
            self.assertFalse(any("apps/api/bad2.py" in item for item in evidence))
            self.assertNotIn("f4dff91185e3e04eb79c693769e5f20f13bcf2f6",
                             (out / "environment.json").read_text(encoding="utf-8"))

    def test_host_only_developer_does_not_select_repository_guard(self):
        doc = select({"VSCODE_PID": "1"}, {}, targets=("host",))
        self.assertEqual("NOT_SELECTED",
                         by_id(doc["capabilities"], "developer_malware")["selection"])

        def fake_scan(scan_root, scan_output, max_repos, **kwargs):
            target = Path(scan_output)
            target.mkdir(parents=True, exist_ok=True)
            payload = {"status": "COLLECTED", "repos": [],
                       "host": {"system": "fixture"}}
            (target / "scan.json").write_text(json.dumps(payload), encoding="utf-8")
            return 0

        with tempfile.TemporaryDirectory() as folder:
            result = environment.run_execution(
                doc["capabilities"], root=None, output_dir=Path(folder) / "out",
                witchdog=SimpleNamespace(scan=fake_scan), approved_targets=("host",))
            self.assertEqual("EXECUTED",
                             by_id(doc["capabilities"], "host_baseline")["execution_status"])
            self.assertNotIn("developer_malware", result["held_ids"])
            self.assertEqual("ASSESSED", environment._final_status(result))

    def test_workflow_parser_ignores_comments_suffixes_and_blank_lines(self):
        sha = "a" * 40
        suffix = environment._workflow_evidence_text(
            "on:\n  pull_request:\njobs:\n  x:\n    steps:\n"
            f"      - uses: gabalmighty/witchdog@{sha}-evil\n")
        self.assertNotIn("pinned_action_sha_present", suffix[1])
        self.assertEqual("PRESENT_UNPINNED", suffix[0])
        inline_comment = environment._workflow_evidence_text(
            "on: {push: {branches: [main]}} # pull_request coverage elsewhere\n"
            "jobs:\n  x:\n    steps:\n"
            f"      - uses: gabalmighty/witchdog@{sha}\n")
        self.assertNotIn("pull_request_trigger_present", inline_comment[1])
        self.assertEqual("PRESENT_UNPINNED", inline_comment[0])
        blank_line = environment._workflow_evidence_text(
            "on:\n\n  pull_request:\njobs:\n  x:\n    steps:\n"
            f"      - uses: gabalmighty/witchdog@{sha}\n")
        self.assertEqual("VERIFIED_PINNED", blank_line[0])
        uses_comment = environment._workflow_evidence_text(
            "on:\n  pull_request:\njobs:\n  x:\n    steps:\n"
            f"      - uses: actions/checkout@v4 # gabalmighty/witchdog@{sha}\n")
        self.assertEqual("FILENAME_ONLY", uses_comment[0])

    def test_workflow_parser_requires_exact_tokens(self):
        sha = "a" * 40
        trigger = "on:\n  pull_request:\njobs:\n  x:\n    steps:\n"
        for suffix in ("+evil", "%evil", "=evil", "@evil", "#evil", "-evil", ".evil"):
            with self.subTest(suffix=suffix):
                status, codes = environment._workflow_evidence_text(
                    trigger + f"      - uses: gabalmighty/witchdog@{sha}{suffix}\n")
                self.assertNotIn("pinned_action_sha_present", codes)
                self.assertEqual("PRESENT_UNPINNED", status)
        for label, text in (
                ("unspaced", f"on: pull_request#coverage\njobs:\n  x:\n    steps:\n"
                 f"      - uses: gabalmighty/witchdog@{sha}\n"),
                ("flow", f"on: [push]#pull_request\njobs:\n  x:\n    steps:\n"
                 f"      - uses: gabalmighty/witchdog@{sha}\n"),
                ("apostrophe", "on:\n  push:\n    branches: [don't]  # pull_request x\n"
                 f"jobs:\n  x:\n    steps:\n      - uses: gabalmighty/witchdog@{sha}\n"),
                ("branch-name", "on:\n  push:\n    branches: [pull_request]\n"
                 f"jobs:\n  x:\n    steps:\n      - uses: gabalmighty/witchdog@{sha}\n")):
            with self.subTest(label=label):
                status, codes = environment._workflow_evidence_text(text)
                self.assertNotIn("pull_request_trigger_present", codes)
                self.assertIn("pinned_action_sha_present", codes)
                self.assertEqual("PRESENT_UNPINNED", status)
                actions = " ".join(environment._pr_workflow_actions(
                    {"status": status, "evidence": codes}))
                self.assertIn("pull_request trigger was not verified", actions)
                self.assertNotIn("not verified as pinned", actions)

    def test_workflow_parser_depth_and_complete_uses_scalar(self):
        sha = "a" * 40
        pinned_step = f"      - uses: gabalmighty/witchdog@{sha}\n"
        nested_cases = [
            ("branch-list", "on:\n  push:\n    branches:\n      - pull_request\n"),
            ("dispatch-input-key",
             "on:\n  workflow_dispatch:\n    inputs:\n      pull_request:\n"
             "        description: note\n"),
            ("dispatch-option",
             "on:\n  workflow_dispatch:\n    inputs:\n      target:\n"
             "        options:\n          - pull_request\n"),
            ("quoted-text", "on:\n  workflow_dispatch:\n    inputs:\n"
             "      - 'pull_request event'\n"),
        ]
        for label, prefix in nested_cases:
            with self.subTest(label=label):
                status, codes = environment._workflow_evidence_text(
                    prefix + "jobs:\n  x:\n    steps:\n" + pinned_step)
                self.assertNotIn("pull_request_trigger_present", codes)
                self.assertIn("pinned_action_sha_present", codes)
                self.assertEqual("PRESENT_UNPINNED", status)
        controls = [
            "on:\n  - push\n  - pull_request\n",
            "on:\n- push\n- pull_request\n",
        ]
        for prefix in controls:
            status, codes = environment._workflow_evidence_text(
                prefix + "jobs:\n  x:\n    steps:\n" + pinned_step)
            self.assertEqual("VERIFIED_PINNED", status)
            self.assertIn("pull_request_trigger_present", codes)
        invalid_uses = [
            f"      - uses: gabalmighty/witchdog@{sha} extra\n",
            f"      - uses: \"gabalmighty/witchdog@{sha} # not a comment\"\n",
            f"      - uses: \"gabalmighty/witchdog@{sha}\" extra\n",
        ]
        for line in invalid_uses:
            status, codes = environment._workflow_evidence_text(
                "on:\n  pull_request:\njobs:\n  x:\n    steps:\n" + line)
            self.assertNotIn("pinned_action_sha_present", codes)
            self.assertNotEqual("VERIFIED_PINNED", status)

    def test_final_status_uses_actual_accounting(self):
        clean = {"scan_error": None, "ran_scan": True, "scan_exit_code": 0,
                 "scan_status": "COLLECTED", "held_ids": [], "gapped_ids": [],
                 "gaps": []}
        self.assertEqual("ASSESSED", environment._final_status(clean))
        self.assertEqual(
            "PARTIAL",
            environment._final_status({**clean, "gapped_ids": ["x"]}))
        self.assertEqual(
            "PARTIAL",
            environment._final_status({**clean, "gaps": ["a gap"]}))
        self.assertEqual(
            "PARTIAL",
            environment._final_status({**clean, "held_ids": ["x"]}))
        self.assertEqual(
            "HELD",
            environment._final_status({**clean, "ran_scan": False}))
        self.assertEqual(
            "HELD",
            environment._final_status({**clean, "scan_error": "ValueError"}))

    def test_intelligence_without_snapshot_is_recommended_not_gapped(self):
        def fake_scan(scan_root, scan_output, max_repos, **kwargs):
            target = Path(scan_output)
            target.mkdir(parents=True, exist_ok=True)
            payload = {"status": "COLLECTED", "repos": [{}],
                       "host": {"system": "fixture"},
                       "kev_correlation": "NOT_INSPECTED"}
            (target / "scan.json").write_text(json.dumps(payload), encoding="utf-8")
            return 0

        with tempfile.TemporaryDirectory() as folder:
            doc = select({"VSCODE_PID": "1"}, {}, targets=("repository",))
            result = environment.run_execution(
                doc["capabilities"], root=Path(folder) / "approved",
                output_dir=Path(folder) / "out1",
                witchdog=SimpleNamespace(scan=fake_scan),
                approved_targets=("repository",))
            entry = by_id(doc["capabilities"], "intelligence_correlation")
            self.assertEqual("RECOMMENDED_NOT_EXECUTED", entry["execution_status"])
            self.assertNotIn("intelligence_correlation", result["gapped_ids"])
            self.assertEqual("ASSESSED", environment._final_status(result))
            doc = select({"VSCODE_PID": "1"}, {}, targets=("repository",))
            result = environment.run_execution(
                doc["capabilities"], root=Path(folder) / "approved",
                output_dir=Path(folder) / "out2",
                witchdog=SimpleNamespace(scan=fake_scan),
                dependency_db=Path(folder) / "snapshot.json",
                approved_targets=("repository",))
            entry = by_id(doc["capabilities"], "intelligence_correlation")
            self.assertEqual("EXECUTED_WITH_GAPS", entry["execution_status"])
            self.assertIn("intelligence_correlation", result["gapped_ids"])
            self.assertEqual("PARTIAL", environment._final_status(result))


if __name__ == "__main__":
    unittest.main()

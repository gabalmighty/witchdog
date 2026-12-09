import datetime
import importlib.util
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "dependencies"
DATABASE = FIXTURES / "advisories.json"
TODAY = datetime.date(2026, 12, 2)


def load(module):
    spec = importlib.util.spec_from_file_location(module, ROOT / "tools" / (module + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


matcher = load("dependency_match")
witchdog = load("witchdog")


class DependencyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.audit = matcher.Audit(DATABASE, TODAY)

    def write(self, name, content):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def report_for(self, files):
        self.audit.inspect(self.repo, "fixture", files)
        return self.audit.report([])

    def test_npm_nested_hoisted_and_direct_instances(self):
        name = "package-lock.json"
        shutil.copyfile(FIXTURES / "matched" / name, self.repo / name)
        report = self.report_for([name])
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "MATCHES")
        self.assertEqual(report["database"]["database_version"], "synthetic-test-1")
        self.assertEqual(report["database"]["age_days"], 12)
        self.assertEqual(report["runtime"], "NOT_INSPECTED")
        by_locator = {finding["lockfile_locator"]: finding for finding in report["findings"]}
        direct = by_locator["node_modules/witchdog-test-npm"]
        self.assertEqual(direct["dependency_path"], [name, "witchdog-test-npm@1.2.3"])
        self.assertEqual(by_locator["node_modules/test-runner/node_modules/witchdog-test-npm"]["dependency_path"],
                         [name, "test-runner@1.0.0", "witchdog-test-npm@1.2.3"])
        self.assertEqual(by_locator["node_modules/witchdog-test-hoisted"]["dependency_path"],
                         [name, "test-runner@1.0.0", "witchdog-test-hoisted@1.0.0"])
        self.assertEqual(direct["evidence_class"], "SOURCE_DECLARED")
        self.assertEqual(direct["advisory_id"], "WDG-TEST-NPM")
        self.assertEqual(direct["aliases"], ["CVE-2099-9999999"])
        self.assertEqual(direct["fixed_version"], "1.2.4")

    def test_patched_and_prerelease_are_not_exact_matches(self):
        name = "npm-shrinkwrap.json"
        shutil.copyfile(FIXTURES / "patched" / "package-lock.json", self.repo / name)
        report = self.report_for([name])
        self.assertEqual(report["status"], "NO_MATCHES")
        self.assertEqual(report["findings"], [])

    def test_other_formats_keep_record_paths_and_partial_coverage(self):
        checksum = "A" * 43 + "="
        self.write("go.sum",
                   f"example.invalid/witchdog-test-go v3.0.1+incompatible h1:{checksum}\n"
                   f"example.invalid/witchdog-test-go v3.0.1+incompatible/go.mod h1:{checksum}\n")
        self.write("requirements.txt",
                   "# Exact pins only\nWitchdog.Test_Python==2.1.0\nwitchdog-test-npm==1.2.3\n")
        self.write("uv.lock",
                   'version = 1\n[[package]]\nname = "witchdog-test-python"\nversion = "2.1.0"\n'
                   'source = { registry = "https://pypi.org/simple" }\n')
        self.write("poetry.lock",
                   '[[package]]\nname = "witchdog-test-python"\nversion = "2.1.0"\n'
                   '[metadata]\nlock-version = "2.1"\n')
        self.write("pnpm-lock.yaml",
                   "lockfileVersion: '9.0'\n\npackages:\n"
                   "  witchdog-test-npm@1.2.3:\n    resolution: {integrity: sha512-AAAA}\n"
                   "snapshots:\n  witchdog-test-npm@1.2.3: {}\n")
        self.write("yarn.lock",
                   '# yarn lockfile v1\n\nwitchdog-test-npm@^1.2.0, witchdog-test-npm@~1.2.3:\n'
                   '  version "1.2.3"\n'
                   '  resolved "https://registry.yarnpkg.com/witchdog-test-npm/-/witchdog-test-npm-1.2.3.tgz"\n')
        report = self.report_for([path.name for path in self.repo.iterdir()])
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(len(report["findings"]), 6)
        by_file = {finding["lockfile"]: finding for finding in report["findings"]}
        self.assertEqual(by_file["pnpm-lock.yaml"]["dependency_path"], ["pnpm-lock.yaml", "line:4"])
        self.assertEqual(by_file["requirements.txt"]["package"], "witchdog-test-python")
        self.assertEqual(by_file["go.sum"]["version"], "v3.0.1+incompatible")
        self.assertTrue(all(finding["path_kind"] == "lock_record" for finding in by_file.values()))

    def test_no_lockfile_and_index_failure_are_unknown(self):
        self.assertEqual(self.report_for([])["status"], "UNKNOWN")
        # Fixed pins in untracked files are outside the matcher scope.
        self.write("requirements.txt", "Witchdog_Test.Python==2.1.0\n")
        self.assertEqual(self.report_for([])["status"], "UNKNOWN")
        self.assertEqual(self.report_for(None)["status"], "UNKNOWN")
        self.assertEqual(self.audit.findings, [])

    def test_deleted_malformed_or_unsupported_lockfiles_are_unknown(self):
        self.write("package-lock.json", '{"lockfileVersion":3,"packages":{},"packages":{}}')
        self.write("poetry.lock", "unclosed = [")
        self.write("yarn.lock", "__metadata:\n  version: 8\n")
        self.write("Cargo.lock", "version = 4\n")
        report = self.report_for(["package-lock.json", "poetry.lock", "yarn.lock", "uv.lock", "Cargo.lock"])
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(len(report["repos"][0]["lockfiles"]), 5)
        self.assertTrue(all(lock["status"] == "UNKNOWN" for lock in report["repos"][0]["lockfiles"]))

    def test_non_registry_and_unpinned_records_do_not_match(self):
        self.write("package-lock.json", json.dumps({
            "lockfileVersion": 3, "packages": {
                "": {"dependencies": {"witchdog-test-npm": "npm:another-name@1.2.3"}},
                "node_modules/witchdog-test-npm": {"name": "another-name", "version": "1.2.3"},
            },
        }))
        self.write("uv.lock", 'version = 1\n[[package]]\nname = "witchdog-test-python"\nversion = "2.1.0"\n'
                   'source = { registry = "https://example.invalid/private" }\n')
        self.write("requirements.txt", "--index-url https://example.invalid/private\nwitchdog-test-python==2.1.0\n")
        self.write("go.sum", "example.invalid/witchdog-test-go v3.0.1+incompatible/go.mod h1:" + "A" * 43 + "=\n")
        report = self.report_for(["package-lock.json", "uv.lock", "requirements.txt", "go.sum"])
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(report["findings"], [])
        self.assertNotIn("example.invalid/private", json.dumps(report))

    def test_snapshot_unavailable_future_invalid_or_out_of_date(self):
        missing = self.repo / "none.json"
        malformed = self.write("malformed.json", '{"schema_version":1,"note":"untrusted text"}')
        for path in (None, missing, malformed):
            with self.subTest(path=path):
                metadata, index = matcher.load_snapshot(path, TODAY)
                self.assertEqual(metadata["status"], "UNKNOWN")
                self.assertNotIn("untrusted text", str(metadata))
                self.assertFalse(index)
        self.assertEqual(matcher.load_snapshot(DATABASE, TODAY.replace(month=11))[0]["status"], "UNKNOWN")
        self.assertEqual(matcher.load_snapshot(DATABASE, TODAY.replace(day=20))[0]["status"], "CURRENT")
        self.audit = matcher.Audit(DATABASE, TODAY.replace(day=21))
        shutil.copyfile(FIXTURES / "matched" / "package-lock.json", self.repo / "package-lock.json")
        report = self.report_for(["package-lock.json"])
        self.assertEqual(report["status"], "STALE")
        self.assertEqual(report["database"]["age_days"], 31)
        self.assertEqual(len(report["findings"]), 3)

    def test_snapshot_rejects_ranges_and_duplicates(self):
        raw = json.loads(DATABASE.read_text(encoding="utf-8"))
        raw["advisories"][0]["affected_versions"] = [">=1.2.3"]
        path = self.write("advisories.json", json.dumps(raw))
        self.assertEqual(matcher.load_snapshot(path, TODAY)[0]["status"], "UNKNOWN")
        raw["advisories"][0]["affected_versions"] = ["1.2.3", "1.2.3"]
        self.write("advisories.json", json.dumps(raw))
        self.assertEqual(matcher.load_snapshot(path, TODAY)[0]["status"], "UNKNOWN")

    def test_path_and_size_limits(self):
        name = "package-lock.json"
        self.write(name, " " * 1_025)
        with mock.patch.object(matcher, "MAX_BYTES", 1_024):
            result = self.report_for([name, "../requirements.txt"])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("Lockfile path outside supported scope", result["repos"][0]["coverage_gaps"])

    def test_lockfile_in_reparse_directory_is_not_read(self):
        parent = self.repo / "linked"
        path = self.write("linked/requirements.txt", "Witchdog_Test.Python==2.1.0\n")
        reparse = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        original = Path.lstat
        with mock.patch.object(Path, "lstat", autospec=True,
                               side_effect=lambda p: reparse if p == parent else original(p)) as lstat:
            report = self.report_for(["linked/requirements.txt"])
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["findings"], [])
        self.assertNotIn(mock.call(path), lstat.call_args_list)

    def test_finding_budget_preserves_partial_status(self):
        shutil.copyfile(FIXTURES / "matched" / "package-lock.json", self.repo / "package-lock.json")
        with mock.patch.object(matcher, "MAX_FINDINGS", 1):
            report = self.report_for(["package-lock.json"])
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(len(report["findings"]), 1)
        self.assertIn("Finding count limit exceeded", report["repos"][0]["coverage_gaps"])

    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_scan_cli_writes_contract_and_resets_it_without_database(self):
        commands = [["init", "-q", "--template="], ["add", "--", "package-lock.json"]]
        shutil.copyfile(FIXTURES / "matched" / "package-lock.json", self.repo / "package-lock.json")
        for command in commands:
            subprocess.run(["git", *command], cwd=self.repo, capture_output=True, check=True)
        report_parent = tempfile.TemporaryDirectory()
        self.addCleanup(report_parent.cleanup)
        output = Path(report_parent.name) / "report"
        positional_output = output.with_name("positional")
        cli = ["witchdog.py", "scan", "--root", str(self.repo), "--output", str(output)]
        now = datetime.datetime.combine(TODAY, datetime.time(), datetime.timezone.utc)
        with (mock.patch.object(matcher.datetime, "datetime", wraps=datetime.datetime) as clock,
              mock.patch.object(witchdog, "host", return_value={"system": "Fixture", "release": "1"}),
              mock.patch.object(witchdog, "intel_status", return_value={
                  "status": "CURRENT", "signature_status": "VERIFIED",
                  "source": "BUNDLED", "updated_utc": "2026-12-02T00:00:00+00:00",
                  "issued_utc": None, "age_hours": 1.0, "advisories": 0,
                  "kev": 0, "zero_wire": 0, "manifest_sha256": None,
                  "epss_scores": None, "npm_ranges": None, "reason": ""}),
              mock.patch.object(sys, "argv", cli + ["--dependency-db", str(DATABASE)])):
            clock.now.return_value = now
            self.assertEqual(witchdog.main(), 0)
            self.assertEqual(witchdog.scan(self.repo, positional_output, 25, DATABASE), 0)
        result = json.loads((output / "dependencies.json").read_text(encoding="utf-8"))
        self.assertEqual(len(result["findings"]), 3)
        self.assertEqual(result["status"], "MATCHES")
        self.assertEqual(json.loads((positional_output / "dependencies.json").read_text("utf-8")), result)
        second_output = output.with_name("report-no-database")
        with mock.patch.object(sys, "argv", cli[:-1] + [str(second_output)]):
            self.assertEqual(witchdog.main(), 0)
        result = json.loads((second_output / "dependencies.json").read_text(encoding="utf-8"))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["findings"], [])
        scan = json.loads((second_output / "scan.json").read_text(encoding="utf-8"))
        controls = {finding["control"]: finding["status"] for finding in scan["repos"][0]["findings"]}
        self.assertEqual(controls["B02"], "UNKNOWN")

"""Offline source-scanner fixtures. Configuration and application files are data."""
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("witchdog", ROOT / "tools" / "witchdog.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

WORKFLOW = ".github/workflows/check.yml"
COMPOSE = "deploy/compose.dev.yaml"
KUBE = "ops/app.yaml"
PYTHON = "app.py"

POSITIVE = {
    WORKFLOW: """on: [pull_request_target]
permissions: write-all
jobs:
  checks:
    permissions: {contents: write}
    steps:
      - uses: owner/action@v2
      - run: |
          echo "fixture"
          echo "${{ github.event.pull_request.title }}"
  called:
    uses: owner/repo/.github/workflows/call.yml@main
""",
    COMPOSE: r"""services:
  app:
    privileged: true
    network_mode: host
    volumes:
      - ./example:/app:ro
      - 'C:\fixture:/data'
      - type: bind
        source: ./somewhere
        target: /tmp/demo
    ports:
      - "8001:9229"
      - target: 5005
        published: "12345"
        host_ip: "0.0.0.0"
""",
    KUBE: """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostNetwork: true
      containers:
      - name: example
        securityContext: {privileged: true}
        ports:
        - containerPort: 5678
          hostPort: 32001
      volumes:
      - name: fixture
        hostPath: {path: /example}
---
apiVersion: v1
kind: List
items:
- kind: Service
  apiVersion: v1
  spec:
    type: NodePort
    ports: [{port: 80, targetPort: 9229, nodePort: 30929}]
---
apiVersion: v1
kind: Pod
spec:
  initContainers:
    - name: example
      ports:
        - containerPort: 8080
          hostPort: 9222
---
apiVersion: v1
kind: Secret
metadata:
  name: payments-secret
data:
  password: cGFzc3dvcmQtZml4dHVyZQ==
""",
    PYTHON: """import pickle as p
from yaml import unsafe_load as parse

def sample(data):
    return p.loads(data), parse(data)
""",
}

NEGATIVE = {
    WORKFLOW: """on: {pull_request: {}}
permissions: {contents: read, issues: write}
jobs:
  checks:
    permissions: read-all
    env:
      TITLE: ${{ github.event.pull_request.title }}
    steps:
      - uses: owner/action@0123456789abcdef0123456789abcdef01234567
      - uses: ./.github/actions/local
      - run: |
          echo "$TITLE"
          echo "${{ github.event_name }}"
          echo "pull_request_target"
          echo "uses: owner/action@v1"
""",
    COMPOSE: """services:
  app:
    privileged: false
    network_mode: bridge
    labels:
      privileged: true
    volumes: ["db:/app", "/anonymous"]
    expose: ["9229"]
    ports:
      - "8080:8080"
      - "[::1]:9229:9229"
      - {target: 5005, published: "5005", host_ip: "127.0.0.1"}
volumes:
  db: {}
""",
    KUBE: """apiVersion: v1
kind: Pod
metadata:
  annotations:
    hostNetwork: true
spec:
  hostNetwork: false
  containers:
    - name: example
      securityContext:
        privileged: false
      ports:
        - containerPort: 5678
        - {containerPort: 9229, hostPort: 9229, hostIP: "127.0.0.1"}
  volumes: [{name: scratch, emptyDir: {}}]
---
apiVersion: v1
kind: Service
spec:
  externalIPs: []
  type: ClusterIP
  ports: [{port: 9229}]
---
apiVersion: v1
kind: Secret
stringData: {password: ""}
""",
    PYTHON: """import json
import pickle
from yaml import safe_load

def sample(data):
    return json.loads(data), safe_load(data), pickle.dumps(data)
""",
}

EXPECTED = {
    WORKFLOW: {
        ("F04", 1), ("F04-PERMISSIONS", 2), ("F04-PERMISSIONS", 5),
        ("F04-ACTION-PIN", 7), ("F04-RUN-INPUT", 10), ("F04-ACTION-PIN", 12),
    },
    COMPOSE: {
        ("C07-PRIVILEGED", 3), ("C07-HOST-NETWORK", 4), ("G03-HOST-MOUNT", 6),
        ("G03-HOST-MOUNT", 7), ("G03-HOST-MOUNT", 8), ("G08-DEBUG-PORT", 12),
        ("G08-DEBUG-PORT", 13),
    },
    KUBE: {
        ("C07-HOST-NETWORK", 6), ("C07-PRIVILEGED", 9), ("G08-DEBUG-PORT", 11),
        ("G03-HOST-MOUNT", 15), ("G08-DEBUG-PORT", 24), ("G08-DEBUG-PORT", 33),
        ("F09-KUBE-SECRET", 40),
    },
    PYTHON: {("D09-PY-PICKLE", 5), ("D09-PY-YAML", 5)},
}


@unittest.skipUnless(shutil.which("git"), "Git CLI required for source tests")
class SourceControlTests(unittest.TestCase):
    def repo_with_files(self, folder, sources):
        root = Path(folder)
        repo = root / "app"
        subprocess.run(["git", "init", "-q", "--template=", str(repo)], check=True, capture_output=True)
        for name, contents in sources.items():
            path = repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--", *sources],
                       check=True, capture_output=True)
        return root, repo

    def test_fixture_matrix_has_positive_and_negative_evidence(self):
        rules = {rule for expected in EXPECTED.values() for rule, _ in expected}
        with tempfile.TemporaryDirectory() as folder:
            root, repo = self.repo_with_files(folder, POSITIVE)
            result = mod.inspect(repo, root, source_sast=True)
        expected = {(rule, f"{path}:{line}") for path, items in EXPECTED.items() for rule, line in items}
        actual = {(item["control"], item["evidence"]) for item in result["findings"] if item["control"] in rules}
        self.assertEqual(actual, expected)
        self.assertEqual(result["source_config"]["status"], "TESTED")
        self.assertEqual(result["source_sast"]["status"], "TESTED")
        self.assertTrue(all(item["status"] == "WARN" and item["evidence_class"] == "SOURCE_DECLARED"
                            for item in result["findings"] if item["control"] in rules))
        for literal in ("owner/action", "fixture:/data", "pull_request.title", "p.loads(data)",
                        "cGFzc3dvcmQtZml4dHVyZQ=="):
            self.assertNotIn(literal, json.dumps(result))

        with tempfile.TemporaryDirectory() as folder:
            root, repo = self.repo_with_files(folder, NEGATIVE)
            result = mod.inspect(repo, root, source_sast=True)
        self.assertEqual(result["source_config"]["status"], "TESTED")
        self.assertEqual(result["source_sast"]["status"], "TESTED")
        false_positives = {item["control"] + ":" + item["evidence"].rsplit(":", 1)[0]
                           for item in result["findings"] if item["control"] in rules}
        opportunities = sum(len({rule for rule, _ in items}) for items in EXPECTED.values())
        print(f"Source fixture false-positive rate: {len(false_positives)}/{opportunities} "
              f"({len(false_positives) / opportunities:.0%}) negative rule/file pairs")
        self.assertEqual(false_positives, set())

    def test_optional_sast_unknown_when_disabled_missing_or_unable_to_parse(self):
        with tempfile.TemporaryDirectory() as folder:
            root, repo = self.repo_with_files(folder, {PYTHON: "not valid python\n"})
            self.assertEqual(mod.inspect(repo, root)["source_sast"]["status"], "UNKNOWN")
            result = mod.inspect(repo, root, source_sast=True)
            self.assertEqual(result["source_sast"]["status"], "UNKNOWN")
            self.assertIn(("D09-SAST", "UNKNOWN", "app.py:1"), {
                (item["control"], item["status"], item["evidence"]) for item in result["findings"]
            })
            load = mod.trusted_module

            def without_sast(name):
                if name == "source_sast":
                    raise FileNotFoundError
                return load(name)

            with mock.patch.object(mod, "trusted_module", side_effect=without_sast):
                result = mod.inspect(repo, root, source_sast=True)
                self.assertEqual(result["source_sast"]["status"], "UNKNOWN")
                self.assertEqual(result["source_sast"]["files_checked"], 0)

    def test_cli_reports_versions_without_executing_source(self):
        with tempfile.TemporaryDirectory() as folder:
            source = "raise RuntimeError('DO_NOT_EXECUTE')\n" + POSITIVE[PYTHON]
            root, _ = self.repo_with_files(folder, {PYTHON: source})
            output = root / "private"
            arguments = ["witchdog.py", "scan", "--root", str(root), "--output", str(output), "--source-sast"]
            with mock.patch.object(mod.sys, "argv", arguments), mock.patch.object(mod, "host", return_value={
                "system": "test", "release": "test"
            }), redirect_stdout(StringIO()):
                self.assertEqual(mod.main(), 0)
            report = (output / "report.md").read_text(encoding="utf-8")
            self.assertIn("D09-SAST: **TESTED**", report)
            self.assertIn("Engine: witchdog-python-ast/1; rule set: 1", report)
            self.assertIn("app.py:6", report)
            self.assertNotIn("DO_NOT_EXECUTE", report)

    def test_unsupported_config_and_limits_remain_unknown(self):
        with tempfile.TemporaryDirectory() as folder:
            root, repo = self.repo_with_files(folder, {
                COMPOSE: "services: &base\n  app:\n    privileged: true\n",
                KUBE: "# " + "x" * mod.SOURCE_FILE_LIMIT,
                WORKFLOW: "on: [pull_request]\n",
            })
            result = mod.inspect(repo, root)
            with self.assertRaises(OSError):
                mod.bounded_source(repo.resolve(), "../outside.yml", mod.SOURCE_FILE_LIMIT)
        self.assertEqual(result["source_config"]["status"], "UNKNOWN")
        actual = {(item["control"], item["status"], item["evidence"]) for item in result["findings"]}
        self.assertIn(("SOURCE-CONFIG", "UNKNOWN", f"{COMPOSE}:1"), actual)
        self.assertIn(("SOURCE-CONFIG", "UNKNOWN", KUBE), actual)
        self.assertNotIn(" &base", json.dumps(result))

    def test_dockerfile_checks_every_from_image_without_running_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = root / "example-app"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
            docker = "\n".join([
                "FROM --platform=$BUILDPLATFORM golang:1.24 AS build",
                "FROM alpine@sha256:" + "a" * 64 + " AS runtime",
                "FROM $BASE_IMAGE AS final",
                "FROM scratch",
                "FROM busybox@sha256:shortvalue",
                "# FROM nginx:latest",
                "",
            ])
            (repo / "Dockerfile").write_text(docker, encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "Dockerfile"],
                           check=True, capture_output=True)
            result = mod.inspect(repo, root)
            f06 = [x for x in result["findings"] if x["control"] == "F06"]
            self.assertEqual([x["status"] for x in f06],
                             ["WARN", "PASS", "UNKNOWN", "N/A", "WARN"])
            self.assertEqual([x["evidence"] for x in f06],
                             ["Dockerfile:" + str(i) for i in (1, 2, 3, 4, 5)])
            self.assertTrue(all(x["evidence_class"] == "SOURCE_DECLARED" for x in f06))
            self.assertTrue(all("running image UNKNOWN" in x["reason"] for x in f06))

    def test_docker_aliases_continuations_and_heredocs_preserve_from_locations(self):
        with tempfile.TemporaryDirectory() as folder:
            name = "build/service.Dockerfile"
            docker = "\n".join([
                "# escape=`",
                "FROM --platform=$BUILDPLATFORM `",
                "  alpine@sha256:" + "f" * 64 + " AS Build",
                "RUN <<'MARKER'",
                "FROM not-a-docker-instruction:latest",
                "MARKER",
                "FROM BUILD AS final",
                "RUN echo ``",
                "FROM missing AS another",
            ])
            root, repo = self.repo_with_files(folder, {name: docker})
            f06 = [x for x in mod.inspect(repo, root)["findings"] if x["control"] == "F06"]
        self.assertEqual([(x["evidence"], x["status"]) for x in f06],
                         [(f"{name}:2", "PASS"), (f"{name}:7", "N/A"), (f"{name}:9", "WARN")])

    def test_no_sensitive_filenames_is_unknown_not_full_secret_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = root / "clean-app"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
            (repo / "README.md").write_text("# Synthetic clean repo\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"],
                           check=True, capture_output=True)
            result = mod.inspect(repo, root)
            e01 = [x for x in result["findings"] if x["control"] == "E01"]
            self.assertEqual(len(e01), 1)
            self.assertEqual(e01[0]["status"], "UNKNOWN")
            self.assertIn("history", e01[0]["reason"])
            self.assertNotIn("PASS", [x["status"] for x in e01])

    def test_tracked_sensitive_file_is_flagged_without_reading_content(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            repo = root / "config-app"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
            (repo / ".env").write_text("NOT_A_SECRET=DO_NOT_STORE_12345\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", ".env"], check=True, capture_output=True)
            result = mod.inspect(repo, root)
            e01 = [x for x in result["findings"] if x["control"] == "E01"]
            self.assertEqual(len(e01), 1)
            self.assertEqual(e01[0]["status"], "WARN")
            self.assertNotIn("DO_NOT_STORE_12345", json.dumps(result))


if __name__ == "__main__":
    unittest.main()

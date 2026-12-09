import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def load(module):
    spec = importlib.util.spec_from_file_location(module, ROOT / "tools" / (module + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

witchdog = load("witchdog")
sys.path.insert(0, str(ROOT / "tools"))
import intel_sync as intel
import validate_intel as validator
sys.path.pop(0)
RSS = b"""<?xml version="1.0"?><rss><channel><item><title>Vulnerability note</title>
<link>https://radar.cloudflare.com/security/zero-wire/test</link>
<guid>test-one</guid><pubDate>Thu, 19 Nov 2026 00:00:00 GMT</pubDate>
<description>Safe text</description></item></channel></rss>"""
KEV = json.dumps({"count": 1, "vulnerabilities": [{"cveID": "CVE-2026-12345",
 "dateAdded": "2026-11-19", "dueDate": "2026-12-10", "vulnerabilityName": "Test CVE",
 "shortDescription": "test description"}]}).encode()

class ScannerTests(unittest.TestCase):
    def test_host_disclosure(self):
        guard = mock.Mock()
        guard.scan_home.return_value = {"status": "UNKNOWN"}
        with (mock.patch.object(witchdog, "developer_guard_module", return_value=guard),
              mock.patch.object(witchdog.platform, "system", return_value="Windows"),
              mock.patch.object(witchdog.platform, "release", return_value="fixture"),
              mock.patch.object(witchdog.platform, "machine", return_value="fixture"),
              mock.patch.object(witchdog.shutil, "which", return_value=None)):
            h = witchdog.host()
        self.assertIn("system", h)
        self.assertEqual(h["running_services"], "NOT_INSPECTED")
        self.assertNotIn("hostname", h)
    def test_root_and_multi_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            for name in ("one", "two"):
                (root / name / ".git").mkdir(parents=True)
            repos, gaps = witchdog.discover(root)
            self.assertEqual({p.name for p in repos}, {"one", "two"})
            self.assertEqual(gaps, [])
            with self.assertRaises(ValueError):
                witchdog.discover(Path(root.anchor))
    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_findings_do_not_include_secret_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "work"
            repo = root / "app"
            repo.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
            (repo / ".env").write_text("FAKE_TEST_KEY=not-a-real-secret\n")
            (repo / "package.json").write_text(json.dumps({"scripts":{
                "dev":"vite --host 0.0.0.0", "postinstall":"echo safe"}}))
            (repo / "Dockerfile").write_text("FROM nginx:1.27-alpine\n")
            subprocess.run(["git", "-C", str(repo), "add", ".env", "package.json", "Dockerfile"],
                           capture_output=True, check=True)
            r = witchdog.inspect(repo, root)
            statuses = {(x["control"], x["status"]) for x in r["findings"]}
            self.assertIn(("E01", "WARN"), statuses)
            self.assertIn(("A06", "WARN"), statuses)
            self.assertIn(("F02", "WARN"), statuses)
            self.assertIn(("F06", "WARN"), statuses)
            self.assertIn(("A03", "UNKNOWN"), statuses)
            evidence = {row["control"]: row["evidence_class"] for row in r["findings"]}
            self.assertEqual((evidence["F06"], evidence["A02"], evidence["A03"]),
                             ("SOURCE_DECLARED", "UNKNOWN", "UNKNOWN"))
            self.assertNotIn("not-a-real-secret", json.dumps(r))
    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_wwwroot_backup_filename_warns_e03(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "work"
            repo = root / "portal"
            backup = repo / "wwwroot" / "backups"
            backup.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
            (backup / "customer.bak").write_text("fixture backup bytes\n")
            (repo / "wwwroot" / "index.html").write_text("<html>fixture</html>\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
            result = witchdog.inspect(repo, root)
            e03 = [x for x in result["findings"] if x["control"] == "E03"]
            self.assertEqual(len(e03), 1)
            self.assertEqual(e03[0]["status"], "WARN")
            self.assertIn("wwwroot/backups/customer.bak", e03[0]["evidence"])
    def test_feed_parsing(self):
        self.assertEqual(len(intel.parse_zero_wire(RSS)), 1)
        self.assertEqual(intel.parse_kev(KEV)[0]["cve"], "CVE-2026-12345")
        with self.assertRaises(ValueError):
            intel.parse_zero_wire(b"<!DOCTYPE a><rss/>")
    def test_zero_wire_official_feed_and_legacy_fallback(self):
        self.assertEqual(intel.ZERO_WIRE,
                         "https://radar.cloudflare.com/zero-wire/feed")
        with mock.patch.object(intel, "fetch",
                               side_effect=[ValueError("Redirect rejected"), RSS]) as mocked:
            self.assertEqual(intel.fetch_zero_wire(), RSS)
            self.assertEqual(mocked.call_args_list, [
                mock.call(intel.ZERO_WIRE), mock.call(intel.ZERO_WIRE_LEGACY)
            ])

    def test_atom_feed_supported_without_external_requests(self):
        atom = b'''<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>Test security note</title>
            <id>urn:witchdog:test</id>
            <link href="https://radar.cloudflare.com/zero-wire/test" />
            <updated>2026-11-20T00:00:00Z</updated>
            <summary>Test summary</summary>
          </entry>
        </feed>'''
        parsed = intel.parse_zero_wire(atom)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["source"], "cloudflare-zero-wire")

    def test_agent_allowlist_only_contains_exact_local_scan_commands(self):
        config = json.loads((ROOT / "opencode.jsonc").read_text(encoding="utf-8"))
        self.assertEqual(config["default_agent"], "witchdog")
        rules = config["agents"]["witchdog"]["permissions"]
        self.assertIn({"action": "shell", "resource": "*", "effect": "ask"}, rules)
        scanner_rules = [x for x in rules if x["action"] == "shell"
                         and "tools/witchdog.py scan" in x["resource"]]
        self.assertEqual(len(scanner_rules), 3)
        self.assertTrue(all(x["effect"] == "allow" for x in scanner_rules))
        self.assertIn({"action": "read", "resource": "*.env*", "effect": "deny"}, rules)
    def test_cisa_mirror_fallback(self):
        http_error = urllib.error.HTTPError(intel.CISA_KEV, 403, "Access denied", None, None)
        with mock.patch.object(intel, "fetch", side_effect=[http_error, KEV]) as fetch_mock:
            self.assertEqual(intel.fetch_kev(), KEV)
            self.assertEqual(fetch_mock.call_args_list, [
                mock.call(intel.CISA_KEV), mock.call(intel.CISA_KEV_MIRROR)
            ])
    def test_feed_validation(self):
        obj = intel.build(RSS, KEV)
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "data.json"
            f.write_text(json.dumps(obj))
            self.assertEqual(validator.validate(f), 2)
            obj["advisories"][0]["url"] = "http://127.0.0.1/private"
            f.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):
                validator.validate(f)

if __name__ == "__main__":
    unittest.main()

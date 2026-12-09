"""Scanner intel freshness and signature reporting tests."""
import datetime
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import intel_bundle as bundle
import intel_sync as intel
import npm_advisories as npm_module

sys.path.pop(0)


def load_witchdog():
    spec = importlib.util.spec_from_file_location(
        "witchdog_intel_status", ROOT / "tools/witchdog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RSS = b"""<?xml version="1.0"?><rss><channel><item><title>Note</title>
<link>https://radar.cloudflare.com/security/zero-wire/test</link>
<guid>test-one</guid><pubDate>Thu, 19 Nov 2026 00:00:00 GMT</pubDate>
<description>Safe fixture text</description></item></channel></rss>"""
KEV = json.dumps({"count": 1, "vulnerabilities": [{
    "cveID": "CVE-2026-12345", "dateAdded": "2026-11-19",
    "dueDate": "2026-12-10", "vulnerabilityName": "Fixture CVE",
    "vendorProject": "Fixture", "product": "Fixture",
    "requiredAction": "Patch", "shortDescription": "Fixture"}]}).encode()

SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = bundle.pubkey_from_seed(SEED).hex()
NOW = datetime.datetime(2026, 12, 10, 12, 0, 0, tzinfo=datetime.timezone.utc)


def make_bundle(folder, updated=None, tamper=False):
    if updated is None:
        updated = (datetime.datetime.now(datetime.timezone.utc)
                   - datetime.timedelta(hours=1)).replace(
                       microsecond=0).isoformat()
    folder = Path(folder)
    (folder / "campaigns").mkdir(parents=True, exist_ok=True)
    document = intel.build(RSS, KEV)
    document["updated_utc"] = updated
    latest = (json.dumps(document, sort_keys=True) + "\n").encode()
    npm_raw = (ROOT / "data/intel/npm-advisories.json").read_bytes()
    campaign = (ROOT / "data/intel/campaigns/developer-supply-chain-2026.json").read_bytes()
    files = {
        "data/intel/latest.json": latest,
        "data/intel/npm-advisories.json": npm_raw,
        "data/intel/campaigns/developer-supply-chain-2026.json": campaign,
    }
    rows = document["advisories"]
    counts = {
        "advisories": len(rows),
        "kev": sum(1 for r in rows if r["source"] == "cisa-kev"),
        "zero_wire": sum(1 for r in rows if r["source"] == "cloudflare-zero-wire"),
        "epss_scores": 0, "npm_ranges": 1,
    }
    # Manifest counters must match the real npm snapshot active range count.
    _, _, npm_rows = npm_module.validate(json.loads(npm_raw.decode()))
    counts["npm_ranges"] = sum(1 for r in npm_rows if r["withdrawn"] is None)
    manifest = bundle.build_manifest(files, updated, counts)
    (folder / "latest.json").write_bytes(b"tampered\n" if tamper else latest)
    (folder / "npm-advisories.json").write_bytes(npm_raw)
    (folder / "campaigns/developer-supply-chain-2026.json").write_bytes(campaign)
    (folder / "bundle-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    (folder / "bundle-manifest.sig").write_text(
        bundle.sign_manifest(SEED, manifest) + "\n")
    return folder


class IntelStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.witchdog = load_witchdog()

    def test_current_verified_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = make_bundle(Path(tmp) / "intel",
                                 updated="2026-12-10T06:00:00+00:00")
            result = self.witchdog.intel_status(
                folder, now=NOW, public_hex=PUBLIC)
            self.assertEqual(result["status"], "CURRENT")
            self.assertEqual(result["signature_status"], "VERIFIED")
            self.assertEqual(result["advisories"], 2)
            self.assertEqual(result["source"], "EXPLICIT")

    def test_stale_and_tampered_bundles(self):
        with tempfile.TemporaryDirectory() as tmp:
            stale = make_bundle(Path(tmp) / "stale", updated="2026-12-01T06:00:00+00:00")
            result = self.witchdog.intel_status(stale, now=NOW, public_hex=PUBLIC)
            self.assertEqual(result["status"], "STALE")
            bad = make_bundle(Path(tmp) / "bad", tamper=True,
                              updated="2026-12-10T06:00:00+00:00")
            result = self.witchdog.intel_status(bad, now=NOW, public_hex=PUBLIC)
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertEqual(result["signature_status"], "INVALID")

    def test_missing_bundle_is_unknown(self):
        result = self.witchdog.intel_status(
            Path("definitely-missing-intel-dir"), now=NOW)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["source"], "NONE")

    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_scan_reports_intel_and_enforces_optional_limit(self):
        witchdog = self.witchdog
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "work"
            repo = root / "app"
            repo.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True,
                           capture_output=True)
            (repo / "package.json").write_text('{"name": "fixture"}\n')
            subprocess.run(["git", "-C", str(repo), "add", "package.json"],
                           check=True, capture_output=True)
            bundle_dir = make_bundle(Path(tmp) / "intel")
            out = Path(tmp) / "out"
            code = witchdog.scan(root, out, 25, intel_dir=bundle_dir,
                                 intel_max_age_hours=720, intel_public_hex=PUBLIC)
            self.assertEqual(code, 0)
            document = json.loads((out / "scan.json").read_text())
            self.assertEqual(document["intel"]["signature_status"], "VERIFIED")
            self.assertIn("Intel snapshot:", (out / "report.md").read_text())
            strict_out = Path(tmp) / "out-strict"
            code = witchdog.scan(root, strict_out, 25, intel_dir=bundle_dir,
                                 intel_max_age_hours=0.001, intel_public_hex=PUBLIC)
            self.assertEqual(code, 2)
            strict_doc = json.loads((strict_out / "scan.json").read_text())
            self.assertTrue(any("freshness limit" in gap
                                  for gap in strict_doc["coverage_gaps"]))


if __name__ == "__main__":
    unittest.main()

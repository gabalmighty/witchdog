"""Endpoint intel updater tests (offline bundle fixtures)."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import intel_bundle as bundle
import intel_update as updater
import npm_advisories as npm_module
import validate_campaign as campaign_validator
import validate_intel as intel_validator

sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = bundle.pubkey_from_seed(SEED).hex()


def make_source(folder, issued, tamper_latest=False):
    """Build a signed repo-layout bundle from the real current intel files."""
    source = Path(folder)
    (source / "campaigns").mkdir(parents=True)
    latest = (ROOT / "data/intel/latest.json").read_bytes()
    npm = (ROOT / "data/intel/npm-advisories.json")
    if not npm.is_file():
        raise unittest.SkipTest("npm snapshot fixture not generated yet")
    npm_raw = npm.read_bytes()
    campaign = (ROOT / "data/intel/campaigns/developer-supply-chain-2026.json").read_bytes()
    files = {
        "data/intel/latest.json": latest,
        "data/intel/npm-advisories.json": npm_raw,
        "data/intel/campaigns/developer-supply-chain-2026.json": campaign,
    }
    # Build directly with counts validated from the real documents.
    rows = intel_validator.validate_document(
        json.loads(latest.decode()), complete=True)
    _, _, npm_rows = npm_module.validate(
        json.loads(npm_raw.decode()))
    counts = {
        "advisories": len(rows),
        "kev": sum(1 for r in rows if r["source"] == "cisa-kev"),
        "zero_wire": sum(1 for r in rows if r["source"] == "cloudflare-zero-wire"),
        "epss_scores": 0,
        "npm_ranges": sum(1 for r in npm_rows if r["withdrawn"] is None),
    }
    manifest = bundle.build_manifest(files, issued, counts)
    signature = bundle.sign_manifest(SEED, manifest)
    (source / "latest.json").write_bytes(b"tampered\n" if tamper_latest else latest)
    (source / "npm-advisories.json").write_bytes(npm_raw)
    (source / "campaigns/developer-supply-chain-2026.json").write_bytes(campaign)
    (source / "bundle-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    (source / "bundle-manifest.sig").write_text(signature + "\n")
    campaign_validator.validate(
        source / "campaigns/developer-supply-chain-2026.json")
    return source


class UpdaterTests(unittest.TestCase):
    def test_offline_install_then_current_then_rollback_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = make_source(
                Path(tmp) / "src", "2026-12-10T00:00:00+00:00")
            out = Path(tmp) / "intel"
            result = updater.update(out, source=source, public_hex=PUBLIC)
            self.assertEqual(result["status"], "UPDATED")
            self.assertTrue((out / "latest.json").is_file())
            again = updater.update(out, source=source, public_hex=PUBLIC)
            self.assertEqual(again["status"], "CURRENT")
            older = make_source(
                Path(tmp) / "src-old", "2026-12-09T00:00:00+00:00")
            with self.assertRaises(ValueError):
                updater.update(out, source=older, public_hex=PUBLIC)
            self.assertEqual(
                json.loads((out / "bundle-manifest.json").read_text())["issued_utc"],
                "2026-12-10T00:00:00+00:00")

    def test_tampered_bundle_rejected_and_previous_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = make_source(
                Path(tmp) / "src", "2026-12-10T00:00:00+00:00")
            out = Path(tmp) / "intel"
            updater.update(out, source=source, public_hex=PUBLIC)
            bad = make_source(Path(tmp) / "src-bad",
                              "2026-12-11T00:00:00+00:00", tamper_latest=True)
            with self.assertRaises(ValueError):
                updater.update(out, source=bad, public_hex=PUBLIC)
            self.assertEqual(
                (out / "latest.json").read_bytes(),
                (ROOT / "data/intel/latest.json").read_bytes())


if __name__ == "__main__":
    unittest.main()

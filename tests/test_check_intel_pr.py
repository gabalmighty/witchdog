"""Offline verification of signed bot bundle pull request Git objects."""
import functools
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_intel_pr as proposal
import intel_bundle as bundle
import intel_sync as intel
import npm_advisories as npm_module

sys.path.pop(0)

SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = bundle.pubkey_from_seed(SEED).hex()
RSS = b"""<?xml version="1.0"?><rss><channel><item><title>Note</title>
<link>https://radar.cloudflare.com/security/zero-wire/test</link>
<guid>test-one</guid><pubDate>Thu, 19 Nov 2026 00:00:00 GMT</pubDate>
<description>Safe fixture text</description></item></channel></rss>"""
KEV = json.dumps({"count": 1, "vulnerabilities": [{
    "cveID": "CVE-2026-12345", "dateAdded": "2026-11-19",
    "dueDate": "2026-12-10", "vulnerabilityName": "Fixture CVE",
    "vendorProject": "Fixture", "product": "Fixture",
    "requiredAction": "Patch", "shortDescription": "Fixture"}]}).encode()
SNAPSHOT_DOC = intel.build(RSS, KEV)
SNAPSHOT_DOC["updated_utc"] = "2026-12-10T00:00:00+00:00"
SNAPSHOT = (json.dumps(SNAPSHOT_DOC, sort_keys=True) + "\n").encode()
NPM_RAW = (ROOT / "data/intel/npm-advisories.json").read_bytes()
CAMPAIGN_RAW = (
    ROOT / "data/intel/campaigns/developer-supply-chain-2026.json").read_bytes()
DIGEST = hashlib.sha256(SNAPSHOT).hexdigest()


def bundle_files():
    files = {
        proposal.LATEST_PATH: SNAPSHOT,
        proposal.NPM_PATH: NPM_RAW,
        proposal.CAMPAIGN_PATH: CAMPAIGN_RAW,
    }
    _, _, npm_rows = npm_module.validate(json.loads(NPM_RAW.decode()))
    rows = SNAPSHOT_DOC["advisories"]
    counts = {
        "advisories": len(rows),
        "kev": sum(1 for r in rows if r["source"] == "cisa-kev"),
        "zero_wire": sum(1 for r in rows if r["source"] == "cloudflare-zero-wire"),
        "epss_scores": 0,
        "npm_ranges": sum(1 for r in npm_rows if r["withdrawn"] is None),
    }
    manifest = bundle.build_manifest(files, "2026-12-10T00:00:00+00:00", counts)
    manifest_raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    signature = (bundle.sign_manifest(SEED, manifest) + "\n").encode()
    return files, manifest_raw, signature


@unittest.skipUnless(shutil.which("git"), "Git required")
class ProposalTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.repo = Path(folder)
        self.git = functools.partial(subprocess.check_output, cwd=self.repo)
        self.git(["git", "init", "--quiet", "--template="])
        self.git(["git", "config", "core.autocrlf", "false"])
        self.git(["git", "config", "user.name", "Witch Dog fixture"])
        self.git(["git", "config", "user.email", "fixture@example.invalid"])
        base_files = {
            proposal.LATEST_PATH: b"old snapshot\n",
            proposal.NPM_PATH: b"old npm snapshot\n",
            proposal.MANIFEST_PATH: b"old manifest\n",
            proposal.SIGNATURE_PATH: b"old signature\n",
            # The campaign catalog is already correct on the base commit,
            # mirroring a normal data PR where it does not change.
            proposal.CAMPAIGN_PATH: CAMPAIGN_RAW,
        }
        for path, raw in base_files.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        self.git(["git", "add", "."])
        self.base = self.commit()
        files, manifest_raw, signature = bundle_files()
        self.manifest_raw = manifest_raw
        for path, raw in files.items():
            (self.repo / path).write_bytes(raw)
        (self.repo / proposal.MANIFEST_PATH).write_bytes(manifest_raw)
        (self.repo / proposal.SIGNATURE_PATH).write_bytes(signature)
        self.git(["git", "add", "."])
        self.enterContext(patch.object(proposal.subprocess, "check_output", self.git))

    def commit(self):
        self.git(["git", "commit", "--quiet", "--no-gpg-sign", "-m", "fixture"])
        return self.git(["git", "rev-parse", "HEAD"]).decode("ascii").strip()

    def verify(self, base, head):
        return proposal.verify(base, head, DIGEST, public_hex=PUBLIC)

    def test_exact_bundle_commit_passes(self):
        self.verify(self.base, self.commit())

    def test_unchanged_snapshot_reissue_passes(self):
        # Base already carries the snapshot bytes. The proposal changes
        # only npm/manifest/signature. Verification must still read the
        # unchanged latest blob from the head tree and digest-check it.
        self.git(["git", "reset", "--hard", "HEAD"])
        (self.repo / proposal.LATEST_PATH).write_bytes(SNAPSHOT)
        self.git(["git", "add", proposal.LATEST_PATH])
        base2 = self.commit()
        files, manifest_raw, signature = bundle_files()
        for path in (proposal.NPM_PATH,):
            (self.repo / path).write_bytes(files[path])
        (self.repo / proposal.MANIFEST_PATH).write_bytes(manifest_raw)
        (self.repo / proposal.SIGNATURE_PATH).write_bytes(signature)
        self.git(["git", "add", proposal.NPM_PATH, proposal.MANIFEST_PATH,
                  proposal.SIGNATURE_PATH])
        self.verify(base2, self.commit())

    def test_extra_file_is_rejected(self):
        (self.repo / "extra.txt").write_bytes(b"not a data-only change")
        self.git(["git", "add", "."])
        with self.assertRaisesRegex(ValueError, "signed intel bundle files"):
            self.verify(self.base, self.commit())

    def test_executable_file_is_rejected(self):
        self.git(["git", "update-index", "--chmod=+x", proposal.LATEST_PATH])
        with self.assertRaisesRegex(ValueError, "non-executable"):
            self.verify(self.base, self.commit())

    def test_wrong_snapshot_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "differs from"):
            proposal.verify(self.base, self.commit(), "0" * 64, public_hex=PUBLIC)

    def test_wrong_parent_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "single commit"):
            proposal.verify("0" * 40, self.commit(), DIGEST, public_hex=PUBLIC)

    def test_ref_arguments_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid commit SHA"):
            proposal.verify(self.base, "HEAD", DIGEST, public_hex=PUBLIC)

    def test_tampered_manifest_rejected(self):
        manifest = json.loads(self.manifest_raw.decode())
        manifest["counts"]["kev"] += 1
        (self.repo / proposal.MANIFEST_PATH).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        self.git(["git", "add", proposal.MANIFEST_PATH])
        with self.assertRaisesRegex(ValueError, "signature"):
            self.verify(self.base, self.commit())


if __name__ == "__main__":
    unittest.main()

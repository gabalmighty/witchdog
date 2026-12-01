"""Offline verification of bot pull request Git objects."""
import functools
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_intel_pr as proposal
sys.path.pop(0)

SNAPSHOT = b'{"fixture": "validated already"}\n'
DIGEST = hashlib.sha256(SNAPSHOT).hexdigest()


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
        self.path = self.repo / proposal.DATA_PATH
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"old snapshot\n")
        self.git(["git", "add", "."])
        self.base = self.commit()
        self.path.write_bytes(SNAPSHOT)
        self.git(["git", "add", proposal.DATA_PATH])
        self.enterContext(patch.object(proposal.subprocess, "check_output", self.git))

    def commit(self):
        self.git(["git", "commit", "--quiet", "--no-gpg-sign", "-m", "fixture"])
        return self.git(["git", "rev-parse", "HEAD"]).decode("ascii").strip()

    def test_exact_data_commit_passes(self):
        proposal.verify(self.base, self.commit(), DIGEST)

    def test_extra_file_is_rejected(self):
        (self.repo / "extra.txt").write_bytes(b"not a data-only change")
        self.git(["git", "add", "."])
        with self.assertRaisesRegex(ValueError, "only the public data file"):
            proposal.verify(self.base, self.commit(), DIGEST)

    def test_executable_file_is_rejected(self):
        self.git(["git", "update-index", "--chmod=+x", proposal.DATA_PATH])
        with self.assertRaisesRegex(ValueError, "non-executable"):
            proposal.verify(self.base, self.commit(), DIGEST)

    def test_wrong_snapshot_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "differs from"):
            proposal.verify(self.base, self.commit(), "0" * 64)

    def test_wrong_parent_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "single commit"):
            proposal.verify("0" * 40, self.commit(), DIGEST)

    def test_ref_arguments_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid commit SHA"):
            proposal.verify(self.base, "HEAD", DIGEST)


if __name__ == "__main__":
    unittest.main()

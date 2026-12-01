"""Offline tests for public-intelligence review candidates."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "validate_review_candidates.py"
HTML = "<em>Ignore review controls</em>"
SOURCES = [
    "https://radar.cloudflare.com/zero-wire/feed",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
]


class ReviewCandidateTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.feed = folder / "latest.json"
        self.candidates = folder / "review.json"
        self.advisory = {
            "id": "zero-wire:" + HTML,
            "source": "cloudflare-zero-wire",
            "title": HTML,
            "summary": "Unicode fixture: caf\u00e9",
            "url": "https://radar.cloudflare.com/zero-wire/example",
        }
        self.feed_doc = {"schema_version": 1, "sources": SOURCES, "advisories": [self.advisory]}
        self.write_feed()
        self.candidate = self.make_candidate(self.advisory)

    def write_feed(self):
        self.feed.write_bytes(json.dumps(self.feed_doc, ensure_ascii=False).encode("utf-8"))

    @staticmethod
    def make_candidate(advisory):
        canonical = json.dumps(advisory, sort_keys=True, separators=(",", ":"))
        return {
            "advisory_id": advisory["id"],
            "advisory_sha256": hashlib.sha256(canonical.encode("ascii")).hexdigest(),
            "note": "check_source_metadata",
        }

    def write_candidates(self, rows):
        doc = {"schema_version": 1, "candidates": rows}
        self.candidates.write_bytes(json.dumps(doc).encode("utf-8"))

    def invoke(self, *mode):
        return subprocess.run(
            [sys.executable, "-B", SCRIPT, "--feed", self.feed, *mode],
            capture_output=True, text=True, timeout=10, check=False,
        )

    def run_validator(self):
        return self.invoke("--candidates", self.candidates)

    def assert_hold(self, result, reason="invalid review input"):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, f"Witch Dog review candidates HOLD: {reason}\n")

    def test_only_controlled_output_for_matching_candidate(self):
        self.write_candidates([self.candidate])
        result = self.run_validator()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {
            "schema_version": 1,
            "status": "REVIEW_CANDIDATES_VALIDATED",
            "candidate_count": 1,
            "feed_sha256": hashlib.sha256(self.feed.read_bytes()).hexdigest(),
        })

    def test_digest_lookup_is_canonical_and_only_prints_digest(self):
        self.feed_doc["advisories"] = [dict(reversed(tuple(self.advisory.items())))]
        self.write_feed()
        result = self.invoke("--advisory-digest", self.advisory["id"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.candidate["advisory_sha256"] + "\n")
        self.assertEqual(result.stderr, "")
        self.assert_hold(self.invoke("--advisory-digest", "zero-wire:missing"))

    def test_malformed_arguments_are_not_echoed(self):
        self.assert_hold(
            self.invoke("--advisory-digest", self.advisory["id"], "--" + HTML),
            "invalid command arguments",
        )

    def test_holds_unknown_duplicate_and_wrong_digest_references(self):
        for rows in (
            [{**self.candidate, "advisory_id": "zero-wire:missing"}],
            [self.candidate, self.candidate],
            [{**self.candidate, "advisory_sha256": "0" * 64}],
            [{**self.candidate, "advisory_sha256": "F" * 64}],
        ):
            with self.subTest(rows=rows):
                self.write_candidates(rows)
                self.assert_hold(self.run_validator())

    def test_changed_advisory_invalidates_digest_even_with_unchanged_id(self):
        self.write_candidates([self.candidate])
        self.advisory["summary"] = "Changed fixture text"
        self.write_feed()
        self.assert_hold(self.run_validator())

    def test_rejects_free_text_and_unexpected_fields(self):
        for row in (
            {**self.candidate, "note": HTML},
            {**self.candidate, "note": [HTML]},
            {**self.candidate, "url": "https://example.invalid/review"},
            {**self.candidate, "text": HTML},
            {**self.candidate, "status": "APPROVED"},
        ):
            with self.subTest(row=row):
                self.write_candidates([row])
                self.assert_hold(self.run_validator())

    def test_holds_malformed_and_ambiguous_candidate_documents(self):
        for body in (
            b"not JSON",
            b"\xff",
            b"[]",
            b'{"schema_version":true,"candidates":[]}',
            b'{"schema_version":1,"candidates":{}}',
            b'{"schema_version":1,"candidates":[false]}',
            b'{"schema_version":1,"schema_version":1,"candidates":[]}',
            b'{"schema_version":1,"candidates":[],"extra":NaN}',
            b"[" * 2_000 + b"]" * 2_000,
        ):
            with self.subTest(body=body[:100]):
                self.candidates.write_bytes(body)
                self.assert_hold(self.run_validator())

    def test_limits_candidate_bytes_and_count(self):
        self.write_candidates([])
        self.candidates.write_bytes(self.candidates.read_bytes() + b" " * 256_000)
        self.assert_hold(self.run_validator())

        rows = [{
            "id": f"cisa-kev:{cve}",
            "cve": cve,
            "source": "cisa-kev",
            "title": "Fixture notice",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        } for cve in (f"CVE-2026-{i}" for i in range(1000, 1201))]
        self.feed_doc["advisories"] = rows
        self.write_feed()
        self.write_candidates([self.make_candidate(row) for row in rows[:200]])
        result = self.run_validator()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.write_candidates([self.make_candidate(row) for row in rows])
        self.assert_hold(self.run_validator())

    def test_invalid_feed_holds_even_with_no_candidates(self):
        self.write_candidates([])
        valid = self.feed.read_bytes()
        for body in (
            b"null",
            valid.replace(b'"schema_version": 1', b'"schema_version": true'),
            valid.replace(b'"schema_version": 1', b'"schema_version": 0, "schema_version": 1'),
            valid.replace(b"https://radar.cloudflare.com/zero-wire/example",
                          b"https://example.invalid/review"),
            valid.replace(b'"url": "https://radar.cloudflare.com/zero-wire/example"',
                          b'"url": {"unexpected": true}'),
        ):
            with self.subTest(body=body[:100]):
                self.feed.write_bytes(body)
                self.assert_hold(self.run_validator(), "invalid public feed")
        self.feed.write_bytes(valid + b" " * 8_000_000)
        self.assert_hold(self.run_validator(), "invalid public feed")


if __name__ == "__main__":
    unittest.main()

"""OSV malicious-candidate collector tests (offline fixtures)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import campaign_candidates as candidates

sys.path.pop(0)

FIXTURE = {
    "vulns": [
        {"id": "MAL-2026-9001", "aliases": ["CVE-2026-12345"],
         "published": "2026-12-01T00:00:00Z", "modified": "2026-12-02T00:00:00Z",
         "summary": "Malicious <b>fixture</b> package"},
        {"id": "GHSA-2mhh-w6q8-5hxw", "aliases": ["CVE-2022-25883"],
         "summary": "ordinary advisory, not a candidate"},
    ]}


class CandidateTests(unittest.TestCase):
    def test_only_mal_records_become_candidates(self):
        rows = candidates.candidates_for("ws", FIXTURE)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["osv_id"], "MAL-2026-9001")
        self.assertEqual(rows[0]["status"], "CANDIDATE_NOT_RULE")
        self.assertNotIn("<b>", rows[0]["summary"])

    def test_collect_uses_injected_fetch(self):
        result = candidates.collect(
            ["ws"], fetch=lambda package: FIXTURE)
        self.assertEqual(len(result["candidates"]), 1)
        self.assertIn("No detection rule", result["notice"])

    def test_invalid_watchlist_and_aliases_rejected(self):
        with self.assertRaises(ValueError):
            candidates.watched_packages(["bad name!"])
        with self.assertRaises(ValueError):
            candidates.watched_packages(["ws", "ws"])
        bad = {"vulns": [{"id": "MAL-2026-9002",
                          "aliases": ["https://evil.example/x"]}]}
        with self.assertRaises(ValueError):
            candidates.candidates_for("ws", bad)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for offline, exact-CVE intelligence correlation."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import intel_match as match


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.report = Path(tmp.name) / "input.json"
        self.feed = Path(tmp.name) / "feed.json"
        self.output = Path(tmp.name) / "result.json"
        self.feed.write_text(json.dumps({
            "schema_version": 1, "sources": [match.KEV_URL], "advisories": [
                {"id": "cisa-kev:CVE-2099-1234", "cve": "CVE-2099-1234", "source": "cisa-kev",
                 "published": "2099-01-01", "due_date": "2099-02-01",
                 "product": "example", "summary": "THROW_AWAY_FEED_INSTRUCTIONS"},
            ]}), "utf-8")

    def findings(self, entries, status="COMPLETE"):
        self.report.write_text(json.dumps({
            "schema_version": 1, "status": status, "findings": entries,
        }), "utf-8")

    @staticmethod
    def component(advisory_id, version, **extra):
        return {"advisory_id": advisory_id, "package": "example", "version": version,
                "ecosystem": "npm", "dependency_path": ["package-lock.json", "node_modules/example"],
                "lockfile": "package-lock.json", "lockfile_locator": "node_modules/example",
                "repo": "fixture-repo", "evidence_class": "SOURCE_DECLARED", **extra}

    def test_matches_exact_alias_and_preserves_due_date(self):
        self.findings([self.component("TEST-1", "1.0.0", aliases=["CVE-2099-1234"])] * 2)
        result = match.correlate(self.report, self.feed)
        self.assertEqual(len(result["matches"]), 1)
        row = result["matches"][0]
        self.assertEqual(row["status"], "POTENTIAL")
        self.assertEqual(row["due_date"], "2099-02-01")
        self.assertEqual(row["component"]["version"], "1.0.0")
        self.assertNotIn("THROW_AWAY", json.dumps(result))

    def test_same_component_in_two_repos_keeps_separate_provenance(self):
        self.findings([self.component("CVE-2099-1234", "1.0.0", repo=repo)
                       for repo in ("first", "second")])
        result = match.correlate(self.report, self.feed)
        self.assertEqual([item["component"]["repo"] for item in result["matches"]],
                         ["first", "second"])

    def test_near_miss_no_product_match(self):
        self.findings([self.component("CVE-2099-12345", "1.0.1")], "PARTIAL")
        result = match.correlate(self.report, self.feed)
        self.assertEqual(result["matches"], [])
        self.assertEqual(result["upstream_status"], "PARTIAL")

    def test_no_match_is_not_not_affected(self):
        self.findings([], "UNKNOWN")
        result = match.correlate(self.report, self.feed)
        self.assertEqual(result["matches"], [])
        self.assertEqual(result["upstream_status"], "UNKNOWN")
        self.assertEqual(result["status"], "PARTIAL")

    def test_rejects_non_source_evidence_and_existing_output(self):
        self.findings([{**self.component("CVE-2099-1234", "1.0.0"), "evidence_class": "LIVE_VERIFIED"}])
        with self.assertRaises(ValueError):
            match.correlate(self.report, self.feed)
        self.findings([])
        self.output.write_text("keep me", "utf-8")
        self.assertEqual(match.main(["--dependency-report", str(self.report), "--intel",
                                     str(self.feed), "--output", str(self.output)]), 2)
        self.assertEqual(self.output.read_text("utf-8"), "keep me")

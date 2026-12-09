"""Regression for the reviewed ws advisory and fail-closed offline matching."""

import datetime as dt
import email.message
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import npm_advisories as npm
sys.path.pop(0)

CVE = "CVE-2026-140009"
GHSA = "GHSA-37g9-w4hg-h9qr"
NOW = dt.datetime(2026, 12, 2, 15, tzinfo=dt.timezone.utc)


def advisory():
    # Metadata from https://github.com/advisories/GHSA-37g9-w4hg-h9qr.
    ranges = [
        ("< 5.2.8", "5.2.8"), (">= 6.0.0, < 6.2.7", "6.2.7"),
        (">= 7.0.0, < 7.5.14", "7.5.14"), (">= 8.0.0, < 8.23.0", "8.23.0"),
    ]
    return {"type": "reviewed", "ghsa_id": GHSA, "cve_id": CVE, "severity": "high",
            "updated_at": "2026-12-01T18:12:49Z", "withdrawn_at": None,
            "vulnerabilities": [
                {"package": {"ecosystem": "npm", "name": "ws"},
                 "vulnerable_version_range": range_, "first_patched_version": fix}
                for range_, fix in ranges
            ]}


def snapshot(rows=None):
    return {"schema_version": 1, "source": npm.API, "collected_at": "2026-12-02T12:00:00Z",
            "packages": ["ws"], "advisories": npm.normalize(advisory(), "ws", withdrawn=False) if rows is None else rows}


def lock(version, *, nested=False):
    installed = {"": {"dependencies": {"relay" if nested else "ws": "*"}}, "node_modules/ws": {"version": version}}
    if nested:
        installed["node_modules/relay"] = {"version": "1.0.0", "dependencies": {"ws": "*"}}
    return json.dumps({"lockfileVersion": 3, "packages": installed})


class NpmAdvisoryTests(unittest.TestCase):
    def test_all_reported_ws_branch_boundaries(self):
        for affected, fixed in (("5.2.7", "5.2.8"), ("6.2.6", "6.2.7"),
                                ("7.5.13", "7.5.14"), ("8.22.2", "8.23.0")):
            with self.subTest(affected=affected):
                report = npm.check_lock(snapshot(), lock(affected, nested=True), NOW)
                self.assertEqual(report["status"], "MATCHES")
                finding, = report["findings"]
                self.assertEqual((finding["cve"], finding["ghsa"], finding["fixed"]), (CVE, GHSA, fixed))
                self.assertEqual(finding["relationship"], "transitive")
                self.assertEqual(finding["evidence_class"], "SOURCE_DECLARED")
                self.assertEqual(report["runtime"], "NOT_INSPECTED")
                self.assertEqual(npm.check_lock(snapshot(), lock(fixed), NOW)["status"], "NO_MATCHES_IN_WATCHLIST")

    def test_unsupported_ranges_and_prereleases_do_not_clear(self):
        a = npm.check_lock(snapshot(), lock("8.23.0-rc.1"), NOW)
        rows = [{**snapshot()["advisories"][0], "range": "^8.0.0 || ~7.5.0"}]
        b = npm.check_lock(snapshot(rows), lock("8.22.2"), NOW)
        for report in (a, b):
            self.assertEqual(report["status"], "PARTIAL")
            self.assertEqual(report["unsupported_advisories"], [GHSA])

    def test_build_metadata_range_and_direct_relationship(self):
        report = npm.check_lock(snapshot(), lock("8.22.2+build"), NOW)
        self.assertEqual(report["findings"][0]["relationship"], "direct")

    def test_withdrawal_never_counts_as_active_match(self):
        rows = [{**row, "withdrawn": "2026-12-01T19:00:00Z"} for row in snapshot()["advisories"]]
        result = npm.check_lock(snapshot(rows), lock("8.22.2"), NOW)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["status"], "NO_MATCHES_IN_WATCHLIST")

    def test_report_is_stale_after_36_hours(self):
        report = npm.check_lock(snapshot(), lock("8.22.2"), NOW + dt.timedelta(days=2))
        self.assertEqual(report["status"], "STALE")
        self.assertEqual(len(report["findings"]), 1)

    def test_collection_follows_only_fixed_api_and_preserves_withdrawals(self):
        withdrawn = {**advisory(), "withdrawn_at": "2026-12-01T19:00:00Z", "ghsa_id": "GHSA-aaaa-bbbb-cccc"}
        with patch.object(npm, "now_utc", return_value=NOW), patch.object(npm, "fetch", side_effect=[
            ([advisory()], '<https://other.invalid>; rel="next"'), ([], ""), ([withdrawn], ""),
        ]) as fetch:
            result = npm.collect(["ws"])
        self.assertEqual(len(result["advisories"]), 8)
        for call in fetch.call_args_list:
            self.assertTrue(call.args[0].startswith(npm.API + "?"))
        self.assertIn("page=2", fetch.call_args_list[1].args[0])
        self.assertIn("is_withdrawn=true", fetch.call_args_list[2].args[0])

    def test_fetch_retries_rate_limit_and_sends_token_only_to_advisory_api(self):
        class Response:
            headers = {"Link": ""}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit=-1):
                return b"[]"

        class Opener:
            def __init__(self, outcomes):
                self.outcomes = list(outcomes)
                self.requests = []

            def open(self, request, timeout=None):
                self.requests.append(request)
                outcome = self.outcomes.pop(0)
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome

        def rate_limited():
            headers = email.message.Message()
            headers["Retry-After"] = "1"
            return HTTPError(npm.API, 403, "Forbidden", headers, None)

        opener = Opener([rate_limited(), rate_limited(), Response()])
        with patch.dict(os.environ, {"GITHUB_TOKEN": "test-token-value"}), \
                patch.object(npm, "build_opener", return_value=opener), \
                patch.object(npm.time, "sleep", lambda delay: None):
            data, _ = npm.fetch(npm.API + "?ecosystem=npm")
        self.assertEqual(data, [])
        self.assertEqual(len(opener.requests), 3)
        for request in opener.requests:
            self.assertEqual(request.get_header("Authorization"), "Bearer test-token-value")

        opener = Opener([Response()])
        with patch.dict(os.environ, {"GITHUB_TOKEN": "test-token-value"}), \
                patch.object(npm, "build_opener", return_value=opener):
            npm.fetch("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/x.json")
        self.assertIsNone(opener.requests[0].get_header("Authorization"))

    def test_fetch_non_retryable_http_status_fails_with_status(self):
        class Opener:
            calls = 0

            def open(self, request, timeout=None):
                self.calls += 1
                raise HTTPError(request.full_url, 404, "Not Found", email.message.Message(), None)

        opener = Opener()
        with patch.object(npm, "build_opener", return_value=opener), \
                patch.object(npm.time, "sleep", lambda delay: None):
            with self.assertRaisesRegex(ValueError, "HTTP 404"):
                npm.fetch(npm.API + "?ecosystem=npm")
        self.assertEqual(opener.calls, 1)

    def test_pagination_bound_holds_and_duplicate_rows_are_rejected(self):
        with patch.object(npm, "fetch", return_value=([advisory()], 'rel="next"')):
            with self.assertRaisesRegex(ValueError, "pagination"):
                npm.collect(["ws"])
        rows = snapshot()["advisories"]
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            npm.validate(snapshot(rows + rows[:1]))

    def test_exact_cve_lookup_validates_identity_and_links_canonical_ghsa(self):
        record = {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED"},
                  "containers": {"cna": {"title": "Memory exhaustion"}}}
        with patch.object(npm, "fetch", side_effect=[(record, ""), ([advisory()], "")]) as fetch:
            result = npm.lookup(CVE)
        self.assertIn("/2026/140xxx/" + CVE + ".json", fetch.call_args_list[0].args[0])
        self.assertIn("cve_id=" + CVE, fetch.call_args_list[1].args[0])
        self.assertEqual(result["reviewed_advisories"], ["https://github.com/advisories/" + GHSA])
        with patch.object(npm, "fetch") as fetch, self.assertRaises(ValueError):
            npm.lookup(CVE + "/other")
        fetch.assert_not_called()

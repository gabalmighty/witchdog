"""FIRST EPSS collector parser and schema tests."""
import gzip
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import epss_sync

sys.path.pop(0)

CSV = (
    "# EPSS fixture\n"
    "cve,epss,percentile,date\n"
    "CVE-2021-44228,0.97573,0.99993,2026-12-09\n"
    "CVE-2099-00001,0.10000,0.50000,2026-12-09\n"
    "CVE-2017-0144,0.90000,0.99000,2026-12-09\n")


class EpssTests(unittest.TestCase):
    def test_parse_keeps_only_wanted_and_sorts(self):
        rows = epss_sync.parse_epss_lines(
            io.StringIO(CSV).readlines(), {"CVE-2021-44228", "CVE-2017-0144"})
        self.assertEqual([row["cve"] for row in rows],
                         ["CVE-2017-0144", "CVE-2021-44228"])
        self.assertEqual(rows[1]["epss"], "0.97573")

    def test_mirror_three_column_format_uses_comment_date(self):
        mirror = (
            "#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z\n"
            "cve,epss,percentile\n"
            "CVE-2021-44228,0.97573,0.99993\n")
        rows = epss_sync.parse_epss_lines(
            io.StringIO(mirror).readlines(), {"CVE-2021-44228"})
        self.assertEqual(rows[0]["date"], "2026-12-09")
        self.assertEqual(rows[0]["epss"], "0.97573")
        with self.assertRaises(ValueError):
            epss_sync.parse_epss_lines(
                io.StringIO("cve,epss,percentile\n"
                            "CVE-2021-44228,0.1,0.5\n").readlines(),
                {"CVE-2021-44228"})

    def test_parse_gzip_fixture(self):
        rows = epss_sync.parse_epss_gzip(
            gzip.compress(CSV.encode()), {"CVE-2021-44228"})
        self.assertEqual(len(rows), 1)

    def test_conflict_and_bad_score_rejected(self):
        duplicate = CSV + "CVE-2021-44228,0.10000,0.50000,2026-12-09\n"
        with self.assertRaises(ValueError):
            epss_sync.parse_epss_lines(io.StringIO(duplicate).readlines(),
                                       {"CVE-2021-44228"})
        bad = CSV.replace("0.97573", "1.50000")
        with self.assertRaises(ValueError):
            epss_sync.parse_epss_lines(io.StringIO(bad).readlines(),
                                       {"CVE-2021-44228"})

    def test_empty_document_is_valid_and_writable(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest import mock
        document = epss_sync.empty_document()
        self.assertEqual(epss_sync.validate_document(document), [])
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "epss.json"
            with mock.patch.object(epss_sync, "fetch_scores",
                                   side_effect=ValueError("sources unavailable")):
                code = epss_sync.main([
                    "collect", "--latest",
                    str(Path(__file__).resolve().parents[1]
                        / "data/intel/latest.json"),
                    "--output", str(output), "--empty-on-failure"])
            self.assertEqual(code, 0)
            written = json.loads(output.read_text())
            self.assertEqual(written["scores"], [])

    def test_redirect_policy_allowlists_only_https_storage_hosts(self):
        self.assertTrue(epss_sync._redirect_allowed(
            "https://epss.cyberinformational.org/api/v1/file.csv.gz"))
        self.assertTrue(epss_sync._redirect_allowed(
            "https://storage.googleapis.com/bucket/file.csv.gz"))
        self.assertTrue(epss_sync._redirect_allowed(
            "https://epss.empiricalsecurity.com/epss_scores-2026-12-09.csv.gz"))
        self.assertFalse(epss_sync._redirect_allowed(
            "https://evil.example/file.csv.gz"))
        self.assertFalse(epss_sync._redirect_allowed(
            "http://epss.cyberinformational.org/file.csv.gz"))

    def test_fetch_error_detail_names_underlying_failure(self):
        from unittest import mock
        with mock.patch.object(epss_sync, "_fetch_one",
                               side_effect=ValueError("Unexpected EPSS redirect")):
            with self.assertRaisesRegex(ValueError, "EPSS sources unavailable"):
                epss_sync.fetch_scores({"CVE-2021-44228"})

    def test_fetch_error_detail_names_url_error_reason(self):
        import socket
        import urllib.error
        from unittest import mock
        failure = urllib.error.URLError(socket.gaierror("name resolution failed"))
        with mock.patch.object(epss_sync, "_fetch_one", side_effect=failure):
            with self.assertRaisesRegex(ValueError, r"URLError reason=gaierror"):
                epss_sync.fetch_scores({"CVE-2021-44228"})

    def test_document_round_trip_and_tamper(self):
        document = {
            "schema_version": 1,
            "source": epss_sync.EPSS_URL,
            "collected_at": "2026-12-10T00:00:00Z",
            "scores": [{"cve": "CVE-2021-44228", "epss": "0.97573",
                        "percentile": "0.99993", "date": "2026-12-09"}],
        }
        self.assertEqual(len(epss_sync.validate_document(document)), 1)
        document["scores"][0]["epss"] = "not-a-score"
        with self.assertRaises(ValueError):
            epss_sync.validate_document(document)


if __name__ == "__main__":
    unittest.main()

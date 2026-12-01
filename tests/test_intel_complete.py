"""Offline tests for complete CISA KEV retention and schema limits."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import intel_sync as intel
import validate_intel as validator
sys.path.pop(0)


RSS = b"""<rss><channel><item><title>Example notice</title>
<link>https://radar.cloudflare.com/zero-wire/example</link>
<guid>example-one</guid></item></channel></rss>"""


def row(index):
    return {
        "cveID": "CVE-2026-" + str(10000 + index),
        "vulnerabilityName": "Example testing vulnerability",
        "dateAdded": "2026-11-20",
        "dueDate": "2026-12-11",
        "vendorProject": "Fixture vendor",
        "product": "Fixture product",
        "requiredAction": "Patch in an isolated fixture.",
        "shortDescription": "Synthetic, not a real advisory.",
    }


def feed(count):
    return json.dumps({"count": count, "vulnerabilities": [row(i) for i in range(count)]}).encode("utf-8")


class KeVCompletenessTests(unittest.TestCase):
    def test_every_kev_is_retained_not_only_recent_seventy_five(self):
        result = intel.parse_kev(feed(81))
        self.assertEqual(len(result), 81)
        self.assertEqual(len({x["cve"] for x in result}), 81)
        self.assertEqual(result[0]["due_date"], "2026-12-11")
        self.assertEqual(result[0]["vendor"], "Fixture vendor")
        self.assertEqual(result[0]["product"], "Fixture product")
        self.assertEqual(result[0]["source_kind"], "KNOWN_EXPLOITED")

    def test_build_and_validation_accept_complete_catalog(self):
        doc = intel.build(RSS, feed(81))
        self.assertEqual(len(doc["advisories"]), 82)
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "latest.json"
            p.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(validator.validate(p), 82)

    def test_oversized_kev_holds_instead_of_truncating(self):
        with self.assertRaisesRegex(ValueError, "complete-catalog safety"):
            intel.parse_kev(feed(intel.MAX_KEV_ITEMS + 1))

    def test_malformed_entry_holds_instead_of_silent_drop(self):
        malformed = json.dumps({
            "count": 2, "vulnerabilities": [row(0), {"cveID": "UNKNOWN"}]
        }).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "refuse partial catalog"):
            intel.parse_kev(malformed)

    def test_declared_count_and_unique_cves_are_required(self):
        for count in (None, True, 2):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "count"):
                intel.parse_kev(json.dumps({"count": count, "vulnerabilities": [row(0)]}).encode())
        duplicate = {"count": 2, "vulnerabilities": [row(0), row(0)]}
        with self.assertRaisesRegex(ValueError, "Duplicate CISA KEV"):
            intel.parse_kev(json.dumps(duplicate).encode())

    def test_required_dates_and_text_are_validated_before_normalization(self):
        for field, value in (("dateAdded", None), ("dueDate", "2026-02-30"),
                             ("vulnerabilityName", ""), ("vendorProject", {"name": "Fixture"})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                malformed = {"count": 1, "vulnerabilities": [{**row(0), field: value}]}
                intel.parse_kev(json.dumps(malformed).encode())

    def test_mismatched_cve_id_or_invalid_due_date_is_rejected(self):
        doc = intel.build(RSS, feed(2))
        kev = next(x for x in doc["advisories"] if x["source"] == "cisa-kev")
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "latest.json"
            kev["id"] = "cisa-kev:CVE-2026-99999"
            p.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "CVE or ID"):
                validator.validate(p)
            kev["id"] = "cisa-kev:" + kev["cve"]
            kev["due_date"] = "today!"
            p.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "KEV date"):
                validator.validate(p)

    def test_sources_must_use_verified_public_feeds(self):
        doc = intel.build(RSS, feed(1))
        doc["sources"][0] = "https://unknown.example/feeds"
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "latest.json"
            p.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "sources"):
                validator.validate(p)

    def test_non_kev_published_rss_date_does_not_require_iso(self):
        rss = b"""<rss><channel><item><title>Example notice</title>
        <link>https://radar.cloudflare.com/zero-wire/example</link>
        <pubDate>Fri, 20 Nov 2026 00:00:00 GMT</pubDate>
        </item></channel></rss>"""
        doc = intel.build(rss, feed(1))
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "latest.json"
            p.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(validator.validate(p), 2)

    def test_non_utf8_xml_and_ambiguous_json_hold(self):
        for encoding in ("utf-16", "utf-16-le"):
            with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                intel.parse_zero_wire(RSS.decode().encode(encoding))
        with self.assertRaisesRegex(ValueError, "Duplicate JSON field"):
            intel.parse_kev(feed(1).replace(b'"count": 1', b'"count": 0, "count": 1'))


class SnapshotValidationTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder) / "latest.json"
        self.doc = intel.build(RSS, feed(1))

    def test_checked_in_snapshot(self):
        self.assertGreater(validator.validate(ROOT / "data" / "intel" / "latest.json"), 0)

    def test_snapshot_rejects_ambiguous_json_and_extension_fields(self):
        data = json.dumps(self.doc)
        for payload in (
            data.replace('"schema_version": 1', '"schema_version": 0, "schema_version": 1'),
            data.replace('"schema_version": 1', '"schema_version": 1, "extra": NaN'),
            json.dumps({**self.doc, "extra": "fixture"}),
            json.dumps({**self.doc, "updated_utc": "2026-02-30T00:00:00+00:00"}),
        ):
            with self.subTest(payload=payload[:50]), self.assertRaises(ValueError):
                self.path.write_text(payload, encoding="utf-8")
                validator.validate(self.path)

    def test_advisory_fields_are_bound_to_their_source(self):
        kev, news = self.doc["advisories"]
        for rows in (
            [{**kev, "url": news["url"]}, news],
            [kev, {**news, "url": kev["url"]}],
            [kev, {**news, "url": "https://radar.cloudflare.com:443/zero-wire/example"}],
            [kev, {**news, "source_kind": "KNOWN_EXPLOITED"}],
            [kev, {**news, "id": "unbound"}],
            [kev, {**news, "cve": kev["cve"]}],
            [kev, {**news, "published": []}],
            [kev],
            [kev, *({**news, "id": f"zero-wire:item-{i}"} for i in range(intel.MAX_ITEMS + 1))],
        ):
            with self.subTest(row_count=len(rows)), self.assertRaises(ValueError):
                self.path.write_text(json.dumps({**self.doc, "advisories": rows}), encoding="utf-8")
                validator.validate(self.path)


class ProposalTimestampTests(unittest.TestCase):
    def test_identical_proposed_data_produces_identical_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "latest.json"
            previous = Path(folder) / "previous.json"
            existing = intel.build(RSS, feed(1))
            existing["updated_utc"] = "2026-11-29T07:53:55+00:00"
            previous.write_bytes((json.dumps(existing, ensure_ascii=False, sort_keys=True,
                                             indent=2) + "\n").encode("utf-8"))
            p.write_text("{}", encoding="utf-8")
            with patch.object(intel, "fetch_zero_wire", return_value=RSS), \
                    patch.object(intel, "fetch_kev", return_value=feed(1)):
                self.assertEqual(intel.sync(p, previous), 0)
                self.assertEqual(p.read_bytes(), previous.read_bytes())

    def test_changed_data_or_invalid_timestamp_cannot_preserve_timestamp(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "previous.json"
            existing = intel.build(RSS, feed(1))
            existing["updated_utc"] = "2026-11-29T07:53:55+00:00"
            p.write_text(json.dumps(existing), encoding="utf-8")
            self.assertIsNone(intel.prior_timestamp(p, intel.build(RSS, feed(2))))
            existing["updated_utc"] = "2026-13-29T07:53:55+00:00"
            p.write_text(json.dumps(existing), encoding="utf-8")
            self.assertIsNone(intel.prior_timestamp(p, intel.build(RSS, feed(1))))


class SnapshotPublicationTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "latest.json"
        prior = intel.build(RSS, feed(1))
        prior["updated_utc"] = "2026-11-29T07:53:55+00:00"
        self.prior = json.dumps(prior).encode("utf-8")
        self.path.write_bytes(self.prior)

    def test_unchanged_snapshot_is_preserved_but_invalid_metadata_is_repaired(self):
        with patch.object(intel, "fetch_zero_wire", return_value=RSS), \
                patch.object(intel, "fetch_kev", return_value=feed(1)):
            self.assertEqual(intel.sync(self.path), 0)
            self.assertEqual(self.path.read_bytes(), self.prior)
            self.path.write_bytes(self.prior.replace(b'"updated_utc"', b'"unexpected"'))
            self.assertEqual(intel.sync(self.path), 0)
        self.assertEqual(validator.validate(self.path), 2)
        self.assertIn("updated_utc", json.loads(self.path.read_bytes()))

    def test_invalid_feed_exits_hold_and_preserves_the_snapshot(self):
        item = RSS.removeprefix(b"<rss><channel>").removesuffix(b"</channel></rss>")
        duplicate = b"<rss><channel>" + item * 2 + b"</channel></rss>"
        with patch.object(intel, "fetch_zero_wire", return_value=duplicate), \
                patch.object(intel, "fetch_kev", return_value=feed(1)), \
                patch.object(sys, "argv", ["intel_sync", "--out", str(self.path)]), \
                patch("builtins.print") as log:
            self.assertEqual(intel.main(), 2)
            self.assertIn("preserving last good file", log.call_args.args[0])
        self.assertEqual(self.path.read_bytes(), self.prior)
        self.assertEqual(list(self.folder.iterdir()), [self.path])

    def test_failed_replace_preserves_snapshot_and_removes_staged_file(self):
        with patch.object(intel, "fetch_zero_wire", return_value=RSS), \
                patch.object(intel, "fetch_kev", return_value=feed(2)), \
                patch.object(Path, "replace", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                intel.sync(self.path)
        self.assertEqual(self.path.read_bytes(), self.prior)
        self.assertEqual(list(self.folder.iterdir()), [self.path])


if __name__ == "__main__":
    unittest.main()

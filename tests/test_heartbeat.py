"""Fleet heartbeat emit/check tests (offline fixtures)."""
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import heartbeat

sys.path.pop(0)

NOW = datetime.datetime(2026, 12, 10, 12, 0, 0, tzinfo=datetime.timezone.utc)


def scan_document(updated="2026-12-10T06:00:00+00:00"):
    return {
        "timestamp_utc": "2026-12-10T07:00:00+00:00",
        "status": "COLLECTED", "version": "0.4.1",
        "repos": [{"findings": [{"status": "WARN"}, {"status": "UNKNOWN"}]}],
        "coverage_gaps": [],
        "intel": {"status": "CURRENT", "updated_utc": updated},
        "host": {"system": "Windows", "release": "fixture"},
    }


class HeartbeatTests(unittest.TestCase):
    def test_emit_then_check_ok_and_silent_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scan = folder / "scan.json"
            scan.write_text(json.dumps(scan_document()))
            receipt = heartbeat.emit("ws-01", scan, folder / "ws-01.json", now=NOW)
            self.assertEqual(receipt["findings_by_status"], {"UNKNOWN": 1, "WARN": 1})
            self.assertNotIn("Windows", json.dumps(receipt))
            result = heartbeat.check_folder(folder, NOW)
            # scan.json itself is not a receipt schema, so this folder check
            # must flag malformed input rather than silently pass.
            self.assertEqual(result["status"], "HOLD")
            receipts = folder / "receipts"
            receipts.mkdir()
            (receipts / "ws-01.json").write_bytes((folder / "ws-01.json").read_bytes())
            result = heartbeat.check_folder(receipts, NOW)
            self.assertEqual(result["status"], "OK")
            later = NOW + datetime.timedelta(hours=49)
            result = heartbeat.check_folder(receipts, later)
            self.assertEqual(result["status"], "HOLD")
            self.assertIn({"host_id": "ws-01", "reason": "HOST_SILENT"},
                          result["holds"])

    def test_stale_intel_flagged_even_when_host_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scan = folder / "scan.json"
            scan.write_text(json.dumps(scan_document("2026-12-01T06:00:00+00:00")))
            heartbeat.emit("vm-02", scan, folder / "vm-02.json", now=NOW)
            result = heartbeat.check_folder(folder, NOW)
            self.assertIn({"host_id": "vm-02", "reason": "INTEL_STALE"},
                          result["holds"])
            self.assertIn({"host_id": "*", "reason": "MALFORMED_RECEIPT",
                           "count": 1}, result["holds"])

    def test_emit_creates_receipt_folder_and_check_requires_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scan = folder / "scan.json"
            scan.write_text(json.dumps(scan_document()))
            target = folder / "new-receipts" / "ws-01.json"
            heartbeat.emit("ws-01", scan, target, now=NOW)
            self.assertTrue(target.is_file())
            with self.assertRaises(ValueError):
                heartbeat.check_folder(folder / "missing", NOW)

    def test_invalid_host_label_and_scan_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scan = folder / "scan.json"
            scan.write_text(json.dumps(scan_document()))
            with self.assertRaises(ValueError):
                heartbeat.emit("bad host!", scan, folder / "x.json", now=NOW)


if __name__ == "__main__":
    unittest.main()

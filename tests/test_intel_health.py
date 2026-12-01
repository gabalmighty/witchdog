"""Test the schedule watchdog without network requests."""
import datetime as dt
import http.client
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import intel_health as health
sys.path.pop(0)
NOW = dt.datetime(2026, 11, 20, 2, 45, tzinfo=dt.timezone.utc)


def run_item(when, status="completed", result="success", event="schedule"):
    return {
        "path": health.WORKFLOW, "head_branch": "main",
        "event": event, "status": status, "conclusion": result,
        "created_at": when, "html_url": "https://github.com/gabalmighty/witchdog/actions/runs/123",
    }


class ScheduleHealthTests(unittest.TestCase):
    def test_no_intelligence_schedule_is_hold(self):
        result = health.audit_runs({"workflow_runs": [
            {"name": "Witch Dog quality", "event": "push"}
        ]}, NOW)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reason"], "NO_SCHEDULE_RUNS")

    def test_recent_success(self):
        result = health.audit_runs({
            "workflow_runs": [run_item("2026-11-20T00:23:00Z")]
        }, NOW)
        self.assertEqual(result["status"], "OK")
        self.assertAlmostEqual(result["age_hours"], 2.37, delta=0.03)

    def test_stale_success_is_hold(self):
        result = health.audit_runs({
            "workflow_runs": [run_item("2026-11-19T00:23:00Z")]
        }, NOW)
        self.assertEqual(result["reason"], "SCHEDULE_SUCCESS_STALE")

    def test_latest_failed_run_is_hold_even_if_older_one_passed(self):
        result = health.audit_runs({
            "workflow_runs": [
                run_item("2026-11-20T00:23:00Z", result="failure"),
                run_item("2026-11-19T12:23:00Z"),
            ]
        }, NOW)
        self.assertEqual(result["reason"], "LATEST_SCHEDULE_RUN_FAILED")

    def test_pending_run_uses_recent_success_unless_a_tied_run_failed(self):
        timestamp = "2026-11-20T00:23:00Z"
        runs = [
            run_item(timestamp, status="queued", result=None),
            run_item("2026-11-19T12:23:00Z"),
        ]
        self.assertEqual(health.audit_runs({"workflow_runs": runs}, NOW)["status"], "OK")
        runs.append(run_item(timestamp, result="failure"))
        self.assertEqual(health.audit_runs({"workflow_runs": runs}, NOW)["reason"],
                         "LATEST_SCHEDULE_RUN_FAILED")

    def test_malformed_run_cannot_be_hidden_by_recent_success(self):
        newest = run_item("2026-11-20T00:23:00Z")
        older = run_item("2026-11-19T12:23:00Z")
        for malformed in (
            None,
            {**newest, "event": None},
            {**newest, "status": "unexpected"},
            {**newest, "conclusion": None},
            {**newest, "status": "queued", "conclusion": "success"},
        ):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                health.audit_runs({"workflow_runs": [older, malformed]}, NOW)

    def test_ambiguous_response_exits_hold(self):
        with mock.patch.object(health.urllib.request, "urlopen") as open_url, \
                mock.patch("builtins.print") as log:
            response = open_url.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"workflow_runs": null, "workflow_runs": []}'
            self.assertEqual(health.main([]), 2)
            self.assertEqual(log.call_args.args[0], '{"status": "HOLD", "reason": "ValueError"}')

    def test_incomplete_http_response_exits_hold(self):
        with mock.patch.object(health, "fetch", side_effect=http.client.IncompleteRead(b"fixture")), \
                mock.patch("builtins.print") as log:
            self.assertEqual(health.main([]), 2)
            self.assertEqual(log.call_args.args[0], '{"status": "HOLD", "reason": "IncompleteRead"}')

    def test_only_manual_success_is_not_schedule_success(self):
        result = health.audit_runs({
            "workflow_runs": [
                run_item("2026-11-20T00:23:00Z", event="workflow_dispatch")
            ]
        }, NOW)
        self.assertEqual(result["reason"], "NO_SCHEDULE_RUNS")

    def test_wrong_workflow_or_branch_does_not_mask_missed_run(self):
        run = run_item("2026-11-20T00:23:00Z")
        result = health.audit_runs({"workflow_runs": [
            {**run, "path": ".github/workflows/other.yml"},
            {**run, "head_branch": "dev"},
        ]}, NOW)
        self.assertEqual(result["reason"], "NO_SCHEDULE_RUNS")

    def test_offsets_are_sorted_by_actual_time(self):
        result = health.audit_runs({"workflow_runs": [
            run_item("2026-11-20T01:23:00+02:00"),
            run_item("2026-11-20T00:23:00Z", result="failure"),
        ]}, NOW)
        self.assertEqual(result["reason"], "LATEST_SCHEDULE_RUN_FAILED")

    def test_future_and_unzoned_dates_fail_closed(self):
        for timestamp in ("2026-11-20T03:00:00Z", "2026-11-20T02:00:00"):
            with self.subTest(timestamp=timestamp), self.assertRaises(ValueError):
                health.audit_runs({"workflow_runs": [run_item(timestamp)]}, NOW)

    def test_test_alert_returns_two_without_fetching(self):
        with mock.patch.object(health, "fetch") as fetch, mock.patch("builtins.print") as log:
            self.assertEqual(health.main(["--test-alert"]), 2)
            fetch.assert_not_called()
            self.assertIn("OPERATOR_ALERT_TEST", log.call_args.args[0])


if __name__ == "__main__":
    unittest.main()

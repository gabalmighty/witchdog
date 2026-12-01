"""Test the schedule watchdog without network requests."""
import datetime as dt
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "intel_health", ROOT / "tools" / "intel_health.py"
)
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)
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

"""Intel freshness SLA alert tests (offline GitHub fixtures)."""
import datetime
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import intel_alert

sys.path.pop(0)

NOW = datetime.datetime(2026, 12, 10, 12, 0, 0, tzinfo=datetime.timezone.utc)


def run(created, conclusion="success"):
    return {
        "path": ".github/workflows/intelligence.yml", "head_branch": "main",
        "event": "schedule", "status": "completed", "conclusion": conclusion,
        "created_at": created,
        "html_url": "https://github.com/gabalmighty/witchdog/actions/runs/1",
    }


def bot_pr(created):
    return {
        "state": "open", "created_at": created,
        "head": {"ref": "bot/public-intel-refresh",
                 "repo": {"full_name": "gabalmighty/witchdog"}},
        "base": {"ref": "main"},
    }


class AlertTests(unittest.TestCase):
    def test_fresh_schedule_and_young_pr_is_ok(self):
        result = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z")]},
            [bot_pr("2026-12-10T10:00:00Z")], NOW)
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["bot_pr_age_hours"], 2.0)

    def test_failed_schedule_pages(self):
        result = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z", "failure")]},
            [], NOW)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("SCHEDULE_LATEST_SCHEDULE_RUN_FAILED", result["reasons"])

    def test_stale_bot_pr_pages(self):
        result = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z")]},
            [bot_pr("2026-12-10T02:00:00Z")], NOW)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("BOT_PR_STALE", result["reasons"])

    def test_fresh_bundle_downgrades_schedule_only_failure_to_warning(self):
        result = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z", "failure")]},
            [], NOW, bundle_age_hours=2.0)
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["reasons"], [])
        self.assertIn("SCHEDULE_LATEST_SCHEDULE_RUN_FAILED", result["warnings"])
        self.assertEqual(result["bundle_age_hours"], 2.0)

    def test_stale_bundle_keeps_schedule_failure_as_hold(self):
        result = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z", "failure")]},
            [], NOW, bundle_age_hours=30.0)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("BUNDLE_STALE", result["reasons"])
        self.assertIn("SCHEDULE_LATEST_SCHEDULE_RUN_FAILED", result["reasons"])

    def test_future_and_unknown_bundle_are_hold(self):
        future = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z")]},
            [], NOW, bundle_age_hours=-1.0)
        self.assertIn("BUNDLE_FUTURE", future["reasons"])
        unknown = intel_alert.audit_alert(
            {"workflow_runs": [run("2026-12-10T08:00:00Z")]},
            [], NOW, bundle_age_hours=float("inf"))
        self.assertEqual(unknown["status"], "HOLD")
        self.assertIn("BUNDLE_UNKNOWN", unknown["reasons"])
        self.assertIsNone(unknown["bundle_age_hours"])

    def test_unexpected_pr_scope_rejected(self):
        pr = bot_pr("2026-12-10T10:00:00Z")
        pr["head"]["ref"] = "evil-branch"
        with self.assertRaises(ValueError):
            intel_alert.audit_prs([pr], NOW)


if __name__ == "__main__":
    unittest.main()

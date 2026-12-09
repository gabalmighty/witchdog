"""Offline tests for the plan and coverage ledger."""
import contextlib
import datetime as dt
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))
spec = importlib.util.spec_from_file_location("agent_plan", TOOLS / "agent_plan.py")
planner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planner)


def scope(mode="passive"):
    return {
        "schema_version": 1,
        "engagement": {
            "id": "WD-TEST-001", "authorized": True,
            "approval_ref": "SEC-TEST-001", "owner_contact": "a@example.invalid",
            "expires_utc": (
                dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
            ).isoformat(),
        },
        "target": "https://test.example.invalid",
        "environment": "lab",
        "synthetic_data_only": True,
        "egress_allowlist_enforced": True,
        "mode": mode,
        "active_testing_approved": mode == "active",
        "snapshot_restore_verified": mode == "active",
        "safe_stateful_routes_approved": mode == "active",
        "full_origin_scope_approved": False,
        "allowed_prefixes": ["/wd-test/"],
        "forbidden_prefixes": ["/wd-test/delete"],
        "seed_paths": ["/wd-test/health"],
        "limits": {"max_duration_minutes": 6, "delay_ms": 1500},
        "role_token_env": {}, "authz_cases": [],
    }


class PlanTests(unittest.TestCase):
    def test_plan_is_not_a_scan_and_has_held_stages(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / "scope.json"
            conf.write_text(json.dumps(scope()), encoding="utf-8")
            out = Path(folder) / "out"
            plan = planner.init(conf, out)
            self.assertEqual(plan["assurance"], "PLAN_NOT_EXECUTION")
            self.assertEqual(plan["budgets"]["requests_executed"], 0)
            self.assertEqual(
                {task["id"]: task["status"] for task in plan["intents"]}["test-authz"],
                "HOLD",
            )
            self.assertEqual(
                {task["id"]: task["status"] for task in plan["intents"]}["check-injection"],
                "HOLD",
            )
            self.assertEqual(len(json.loads((out / "coverage.json").read_text())[
                "untested_areas"]), 7)
            with self.assertRaises(ValueError):
                planner.init(conf, out)

    def test_active_scope_only_makes_plan_ready(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / "scope.json"
            conf.write_text(json.dumps(scope("active")), encoding="utf-8")
            out = Path(folder) / "out"
            plan = planner.init(conf, out)
            task = next(t for t in plan["intents"] if t["id"] == "check-injection")
            self.assertEqual(task["status"], "READY")
            self.assertEqual(plan["budgets"]["requests_executed"], 0)

    def test_finding_and_negative_result_require_proof(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / "scope.json"
            conf.write_text(json.dumps(scope()), encoding="utf-8")
            out = Path(folder) / "out"
            planner.init(conf, out)
            with self.assertRaises(ValueError):
                planner.record(out, "/wd-test/health", "injection",
                               "NO_ISSUE_FOUND", evidence_path=None)
            with self.assertRaises(ValueError):
                planner.record(out, "/wd-test/delete", "injection",
                               "NEEDS_FOLLOWUP", evidence_path=None)
            proof = Path(folder) / "synthetic.txt"
            proof.write_text("approved synthetic case", encoding="utf-8")
            result = planner.record(
                out, "/wd-test/health", "injection", "NO_ISSUE_FOUND",
                evidence_path=proof,
            )
            self.assertEqual(result["outcome"], "NO_ISSUE_FOUND")
            data = json.loads((out / "coverage.json").read_text("utf-8"))
            self.assertNotIn("injection", data["untested_areas"])
            self.assertIn("authorization", data["untested_areas"])
            self.assertEqual(result["verification"],
                             "EVIDENCE_RECORDED_NOT_INDEPENDENTLY_VERIFIED")

    def test_outcome_without_reason_is_not_allowed(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / "scope.json"
            conf.write_text(json.dumps(scope()), encoding="utf-8")
            out = Path(folder) / "out"
            planner.init(conf, out)
            with self.assertRaises(ValueError):
                planner.record(out, "/wd-test/health", "transport",
                               "RULED_OUT", evidence_path=None)
            with self.assertRaises(ValueError):
                planner.record(out, "/wd-test/health", "transport",
                               "EXHAUSTED", evidence_path=None)
            result = planner.record(
                out, "/wd-test/health", "transport", "EXHAUSTED",
                evidence_path=None, reason="Request budget spent, no resolution")
            self.assertEqual(result["outcome"], "EXHAUSTED")


class LedgerVerificationTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.scope_file = folder / "scope.json"
        self.scope_file.write_text(json.dumps(scope()), encoding="utf-8")
        self.out = folder / "out"
        planner.init(self.scope_file, self.out)
        self.plan_file = self.out / "plan.json"
        self.ledger_file = self.out / "coverage.json"
        self.evidence = folder / "synthetic.txt"
        self.evidence.write_text("synthetic observation", encoding="utf-8")

    def record(self, area, outcome, *, evidence=None, reason="", surface="/wd-test/health"):
        planner.record(self.out, surface, area, outcome, evidence_path=evidence, reason=reason)

    def test_findings_stay_open_and_unverified_outcomes_stay_unknown(self):
        self.record("authorization", "FINDING_REPORTED", evidence=self.evidence)
        self.record("authorization", "NO_ISSUE_FOUND", evidence=self.evidence)
        self.record("authorization", "RULED_OUT", reason="Legacy note without evidence")
        self.record("transport", "NO_ISSUE_FOUND", evidence=self.evidence)
        self.record("data_protection", "NOT_APPLICABLE", reason="Scope note")
        self.record("deployment", "NEEDS_FOLLOWUP")
        self.record("deployment", "EXHAUSTED", reason="Attempt budget spent")

        result = planner.verify(self.scope_file, self.out, (self.evidence,))
        self.assertEqual(result["status"], "LEDGER_CHECKED_UNVERIFIED")
        expected = dict.fromkeys(planner.AREAS, "UNKNOWN")
        expected["authorization"] = "OPEN_CANDIDATE"
        self.assertEqual(result["area_status"], expected)
        self.assertEqual(result["matched_evidence_references"], 1)

        self.evidence.write_text("changed synthetic observation", encoding="utf-8")
        result = planner.verify(self.scope_file, self.out, (self.evidence,))
        self.assertEqual(result["evidence_references"], 1)
        self.assertEqual(result["matched_evidence_references"], 0)
        self.assertEqual(result["area_status"], expected)

    def test_duplicate_bytes_and_records_do_not_increase_counts(self):
        duplicate = self.evidence.with_name("duplicate.txt")
        duplicate.write_bytes(self.evidence.read_bytes())
        self.record("transport", "NO_ISSUE_FOUND", evidence=self.evidence)
        self.record("transport", "NO_ISSUE_FOUND", evidence=duplicate, reason="Another note")
        self.record("transport", "NO_ISSUE_FOUND", evidence=duplicate, surface="/wd-test/other")
        result = planner.verify(self.scope_file, self.out, (self.evidence, duplicate))
        self.assertEqual(result["unique_records"], 2)
        self.assertEqual(result["evidence_references"], 1)
        self.assertEqual(result["matched_evidence_references"], 1)

    def test_same_engagement_id_does_not_replace_original_scope(self):
        changed_scope = scope()
        changed_scope["engagement"]["approval_ref"] = "SEC-TEST-002"
        self.scope_file.write_text(json.dumps(changed_scope), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "does not match the supplied engagement"):
            planner.verify(self.scope_file, self.out)

    def test_changed_plan_is_rejected_even_with_updated_ledger_digest(self):
        plan = json.loads(self.plan_file.read_bytes())
        plan["authorized_prefixes"] = ["/"]
        plan_data = json.dumps(plan).encode("utf-8")
        self.plan_file.write_bytes(plan_data)
        ledger = json.loads(self.ledger_file.read_bytes())
        ledger["plan_sha256"] = hashlib.sha256(plan_data).hexdigest()
        self.ledger_file.write_text(json.dumps(ledger), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "does not match the supplied engagement"):
            planner.verify(self.scope_file, self.out)

    def test_ledger_must_match_the_exact_plan_bytes(self):
        self.plan_file.write_bytes(self.plan_file.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "plan digest mismatch"):
            planner.verify(self.scope_file, self.out)

    def test_rejects_invalid_coverage_records(self):
        self.record("transport", "NO_ISSUE_FOUND", evidence=self.evidence)
        old_ledger = self.ledger_file.read_bytes()
        for field, value, error in (
            ("surface", "/other", "outside the supplied engagement"),
            ("surface", "/wd-test/delete", "outside the supplied engagement"),
            ("evidence_sha256", None, "needs an evidence digest"),
            ("evidence_sha256", "fake", "Invalid evidence digest"),
            ("verification", "LIVE_VERIFIED", "verification claim"),
        ):
            with self.subTest(field=field, value=value):
                ledger = json.loads(old_ledger)
                ledger["entries"][0][field] = value
                self.ledger_file.write_text(json.dumps(ledger), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, error):
                    planner.verify(self.scope_file, self.out)

    def test_duplicate_json_keys_hold_without_printing_private_data(self):
        self.ledger_file.write_text('{"entries":[],"entries":[]}', encoding="utf-8")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(planner.main([
                "verify", "--scope", str(self.scope_file), "--out", str(self.out),
            ]), 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(json.loads(stderr.getvalue()), {"status": "HOLD", "reason": "ValueError"})

    def test_cli_leaves_no_artifacts_and_outputs_only_status_and_counts(self):
        self.record("transport", "FINDING_REPORTED", evidence=self.evidence,
                    reason="Private synthetic review note")
        before = {file.name: file.read_bytes() for file in self.out.iterdir()}
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(planner.main([
                "verify", "--scope", str(self.scope_file), "--out", str(self.out),
                "--evidence", str(self.evidence),
            ]), 0)
        after = {file.name: file.read_bytes() for file in self.out.iterdir()}
        self.assertEqual(after, before)
        summary = json.loads(stdout.getvalue())
        self.assertEqual(set(summary), {
            "status", "area_status", "unique_records", "evidence_references",
            "matched_evidence_references",
        })
        self.assertEqual(summary["area_status"]["transport"], "OPEN_CANDIDATE")


if __name__ == "__main__":
    unittest.main()

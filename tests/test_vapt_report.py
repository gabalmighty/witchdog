"""Evidence assembly tests: no fabricated complete-VAPT claim or raw data release."""
import datetime as dt
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

vapt = load("vapt")
reporter = load("vapt_report")

def sample_scope():
    return {
        "schema_version": 1,
        "engagement": {
            "id": "WD-REPORT-01", "approval_ref": "SEC-REPORT-01",
            "owner_contact": "owner@example.invalid", "authorized": True,
            "expires_utc": (dt.datetime.now(dt.timezone.utc) +
                            dt.timedelta(days=1)).isoformat(),
        },
        "target": "https://vapt-staging.example.invalid",
        "environment": "staging", "synthetic_data_only": True,
        "egress_allowlist_enforced": True, "mode": "active",
        "active_testing_approved": True,
        "snapshot_restore_verified": True, "safe_stateful_routes_approved": True,
        "full_origin_scope_approved": False,
        "allowed_prefixes": ["/test/"], "forbidden_prefixes": [],
        "seed_paths": ["/test/health"], "limits": {"max_duration_minutes": 6,
                                                "delay_ms": 1500},
        "role_token_env": {}, "authz_cases": [],
    }


def role_scope():
    doc = sample_scope()
    doc["role_token_env"] = {"employee": "WITCHDOG_EMPLOYEE_TOKEN"}
    doc["authz_cases"] = [{
        "id": "synthetic-role", "path": "/test/health", "method": "GET", "synthetic_fixture": True,
        "expected": {"anonymous": [403], "employee": [200]},
    }]
    return doc


def role_doc(digest, rows, **fields):
    return {
        "schema_version": 1, "tool": "witchdog-synthetic-authz", "engagement_id": "WD-REPORT-01",
        "source_scope_sha256": digest, "mode": "CONTROLLED_UAT", "environment": "staging",
        "status": "COMPLETED_WITH_EXPECTED_STATUSES", "results": rows, "total_attempted": len(rows), **fields,
    }


def role_row(role="anonymous", observed=403, **fields):
    return {
        "case_id": "synthetic-role", "method": "GET", "path": "/test/health",
        "role": role, "expected": [403] if role == "anonymous" else [200],
        "observed_status": observed, "evidence_class": "UNKNOWN" if observed is None else "REMOTE_OBSERVED",
        "verdict": "MATCH_EXPECTATION", **fields,
    }


class ReportTests(unittest.TestCase):
    def test_no_tool_run_cannot_claim_vapt_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(json.dumps(sample_scope()))
            out = Path(tmp) / "output"
            vapt.create_plan(path, out)
            result = reporter.produce(path, out)
            self.assertEqual(result["assurance"], "SCOPED_VAPT_PARTIAL")
            self.assertEqual(result["stages"]["zap"], "NOT_RUN")
            self.assertEqual(result["stages"]["manual_vapt"], "NOT_ATTESTED")
            self.assertGreaterEqual(len(result["untested_high_impact"]), 6)
            self.assertIn("SCOPED_VAPT_PARTIAL", (out / "vapt-assessment.md").read_text())
    def test_sanitized_alerts_and_status_mismatch_are_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps(role_scope()))
            out = Path(tmp) / "out"
            manifest = vapt.create_plan(scope, out)
            digest = vapt.load_scope(scope)[2]
            zap = {"source_digest": digest, "alerts": [
                {"plugin_id": "40012", "name": "Potential Cross Site Scripting",
                 "risk": "High", "confidence": "Medium", "instances": [
                     {"evidence": "SECRET_BODY_THAT_MUST_NOT_LEAK"}]}
            ]}
            (out / "zap-sanitized.json").write_text(json.dumps(zap))
            auth = role_doc(digest, [role_row(observed=200, raw_cookie="PRIVATE_SESSION_DO_NOT_LEAK")])
            (out / "authz-status-matrix.json").write_text(json.dumps(auth))
            result = reporter.produce(scope, out)
            text = (out / "vapt-assessment.md").read_text()
            self.assertEqual(result["stages"]["zap"], "EXTERNAL_UNVERIFIED")
            self.assertEqual(result["zap_execution_attribution"], "EXTERNAL_UNVERIFIED")
            self.assertEqual(result["dynamic_scanner_candidates"], 1)
            self.assertEqual(result["synthetic_authz_unexpected_statuses"], 1)
            self.assertEqual(result["stages"]["synthetic_authz"], "PARTIAL")
            self.assertIn("1/2", text)
            self.assertIn("ZAP rule 40012", text)
            self.assertNotIn("Potential Cross Site Scripting", text)
            self.assertNotIn("SECRET_BODY_THAT_MUST_NOT_LEAK", text)
            self.assertNotIn("PRIVATE_SESSION_DO_NOT_LEAK", text)
            self.assertEqual(result["findings"][0]["status"],
                             "CANDIDATE_NEEDS_INDEPENDENT_VALIDATION")
    def test_runner_recorded_warning_is_not_a_clean_vapt_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scope_file = folder / 'scope.json'
            scope_file.write_text(json.dumps(sample_scope()))
            out = folder / 'out'
            manifest = vapt.create_plan(scope_file, out)
            raw = {'site': [{'@name': 'https://vapt-staging.example.invalid',
                             'alerts': []}]}
            report_file = out / 'zap-raw-private.json'
            report_file.write_text(json.dumps(raw), encoding='utf-8')
            manifest['execution_state'] = 'COMPLETE_WITH_WARNINGS'
            manifest['execution_path'] = 'WITCHDOG_RUNNER'
            manifest['exit_code'] = 2
            manifest['precheck_exit_code'] = 0
            vapt.write_private(out, 'manifest.json', json.dumps(manifest) + '\n')
            receipt = {
                'schema_version': 1, 'execution_path': 'WITCHDOG_RUNNER',
                'engagement_id': manifest['engagement_id'],
                'scope_sha256': manifest['scope_sha256'],
                'plan_sha256': manifest['plan_sha256'],
                'report_sha256': vapt.sha256(report_file.read_bytes()),
                'precheck_exit_code': 0, 'autorun_exit_code': 2,
            }
            vapt.write_private(out, 'runner-receipt.json', json.dumps(receipt))
            normalized = vapt.normalize_zap(scope_file, out)
            self.assertEqual(normalized['execution_attribution'], 'RUNNER_RECORDED')
            result = reporter.produce(scope_file, out)
            self.assertEqual(result['stages']['zap'], 'EXECUTED_WITH_WARNINGS')
            self.assertEqual(result['assurance'], 'SCOPED_VAPT_PARTIAL')
            summary = out / 'zap-sanitized.json'
            tampered = {**normalized, 'alerts': [{'name': 'INJECTED_UNVERIFIED_ALERT'}]}
            summary.write_text(json.dumps(tampered), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'no longer matches'):
                reporter.produce(scope_file, out)
            self.assertEqual(json.loads(summary.read_text('utf-8')), tampered)
            summary.write_text(json.dumps(normalized), encoding='utf-8')
            vapt.write_private(out, 'runner-receipt.json', '[]')
            with self.assertRaisesRegex(ValueError, 'RECEIPT_MANIFEST_MISMATCH'):
                reporter.produce(scope_file, out)
            (out / 'runner-receipt.json').unlink()
            with self.assertRaisesRegex(ValueError, 'no longer matches'):
                reporter.produce(scope_file, out)

    def test_runner_summary_flags_alone_never_mark_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scope_file = folder / 'scope.json'
            scope_file.write_text(json.dumps(sample_scope()))
            out = folder / 'out'
            manifest = vapt.create_plan(scope_file, out)
            manifest['execution_state'] = 'COMPLETE'
            vapt.write_private(out, 'manifest.json', json.dumps(manifest))
            vapt.write_private(out, 'zap-sanitized.json', json.dumps({
                'source_digest': manifest['scope_sha256'], 'alerts': [],
                'execution_attribution': 'RUNNER_RECORDED',
                'integrity_status': 'WITCHDOG_RUNNER_RECEIPT_MATCHED',
            }))
            with self.assertRaises(ValueError):
                reporter.produce(scope_file, out)
            self.assertFalse((out / 'vapt-assessment.json').exists())
    def test_wrong_baseline_origin_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(json.dumps(sample_scope()))
            out = Path(tmp) / "out"
            vapt.create_plan(path, out)
            (out / "report.json").write_text(json.dumps({
                "origin": "https://different-client.example.invalid",
                "state": "OBSERVED"
            }))
            with self.assertRaises(ValueError):
                reporter.produce(path, out)

    def test_wrong_scope_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(json.dumps(sample_scope()))
            out = Path(tmp) / "out"
            vapt.create_plan(path, out)
            (out / "zap-sanitized.json").write_text(
                json.dumps({"source_digest": "wrong", "alerts": []}))
            with self.assertRaises(ValueError):
                reporter.produce(path, out)

    def test_prior_critical_remains_open_after_clean_status_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_file = Path(tmp) / "scope.json"
            scope_file.write_text(json.dumps(role_scope()))
            out = Path(tmp) / "out"
            manifest = vapt.create_plan(scope_file, out)
            digest = manifest["scope_sha256"]
            vapt.write_private(out, "prior-open-findings.json", json.dumps({
                "schema_version": 1, "engagement_id": manifest["engagement_id"], "scope_sha256": digest,
                "open_findings": [{"id": "F-123", "severity": "CRITICAL"}],
            }))
            vapt.write_private(out, "authz-status-matrix.json", json.dumps(role_doc(
                digest, [role_row(), role_row(role="employee", observed=200)])))
            result = reporter.produce(scope_file, out)
            self.assertEqual(result["prior_open_findings"], [
                {"id": "F-123", "severity": "CRITICAL", "status": "OPEN_PENDING_INDEPENDENT_RETEST"},
            ])
            self.assertEqual(result["assurance"], "SCOPED_VAPT_PARTIAL")
            self.assertEqual(result["stages"]["synthetic_authz"], "EXPECTED_STATUSES_RECORDED")
            self.assertIn("F-123 (CRITICAL)", (out / "vapt-assessment.md").read_text("utf-8"))

    def test_empty_duplicate_foreign_and_unknown_role_evidence(self):
        scope = vapt.validate_scope(role_scope())
        empty = reporter.authz_evidence(scope, "fixture", role_doc("fixture", []))
        self.assertEqual(empty, ("PARTIAL", [], 0, 2))
        unknown = reporter.authz_evidence(scope, "fixture", role_doc("fixture", [
            role_row(), role_row(role="employee", observed=None),
        ]))
        self.assertEqual(unknown, ("PARTIAL", [], 1, 2))
        for rows in ([role_row(), role_row()], [role_row(role="unapproved")],
                     [role_row(path="/test/other")], [role_row(observed=True)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                reporter.authz_evidence(scope, "fixture", role_doc("fixture", rows))
        with self.assertRaises(ValueError):
            reporter.authz_evidence(scope, "fixture", role_doc("other-scope", []))

    def test_baseline_requires_contract_and_in_scope_root(self):
        observed = {
            "schema_version": 1, "tool": "witchdog-web-baseline", "mode": "BASELINE",
            "authorized": True, "assurance": "NOT_A_VAPT", "state": "OBSERVED",
            "request_count": 1, "network_attempts": 1, "redirects_followed": 0,
            "status_code": 200, "evidence_class": "REMOTE_OBSERVED", "findings": [], "limitations": ["Fixture"],
            "origin": "https://vapt-staging.example.invalid",
        }
        with tempfile.TemporaryDirectory() as tmp:
            scope_file = Path(tmp) / "scope.json"
            out = Path(tmp) / "out"
            out.mkdir()
            scope_file.write_text(json.dumps(sample_scope()), encoding="utf-8")
            vapt.write_private(out, "report.json", json.dumps(observed))
            with self.assertRaisesRegex(ValueError, "outside"):
                reporter.produce(scope_file, out)
            doc = sample_scope()
            doc["allowed_prefixes"] = ["/"]
            doc["full_origin_scope_approved"] = True
            scope_file.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(reporter.produce(scope_file, out)["stages"]["baseline"], "IMPORTED_OBSERVATION")
            vapt.write_private(out, "report.json", json.dumps({"origin": observed["origin"], "state": "OBSERVED"}))
            with self.assertRaisesRegex(ValueError, "schema"):
                reporter.produce(scope_file, out)

    def test_rejects_foreign_scope_duplicates_and_embedded_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            register = Path(tmp) / "prior-open-findings.json"
            entry = {"id": "F-42", "severity": "HIGH"}
            for scope_hash, rows in [
                ("foreign", [entry]), ("current", [entry, entry]),
                ("current", [{**entry, "details": "PRIVATE_BODY_DO_NOT_READ"}]),
                ("current", [{**entry, "status": "CLOSED"}]),
            ]:
                with self.subTest(rows=rows, scope_hash=scope_hash):
                    register.write_text(json.dumps({
                        "schema_version": 1, "engagement_id": "fixture", "scope_sha256": scope_hash,
                        "open_findings": rows,
                    }), "utf-8")
                    with self.assertRaises(ValueError):
                        reporter.carry_forward(register, "fixture", "current")

if __name__ == "__main__":
    unittest.main()

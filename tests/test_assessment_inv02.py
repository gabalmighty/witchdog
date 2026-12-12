"""WDG-INV-02 assessment integration: profiles, manifests, receipt drafts."""
import copy
import hashlib
import importlib.util
import io
import json
import shutil
import contextlib
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def load(name, folder):
    spec = importlib.util.spec_from_file_location(name, folder / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assessment = load("assessment", TOOLS)
fixtures = load("test_assessment", ROOT / "tests")
investigate_doc = fixtures.investigate_doc
fill_root = fixtures.fill_root
receipt_dict = fixtures.receipt_dict
sha_of = fixtures.sha_of


def scan_doc(findings=0, status="COLLECTED", gaps=None, revision="UNKNOWN", omitted=0):
    repo = {
        "repo": "fixture",
        "source_revision": revision,
        "coverage_gaps": gaps or [],
        "findings": [{"control": "F06", "status": "WARN", "evidence": f"f{i}",
                      "reason": "r", "evidence_class": "SOURCE_DECLARED"} for i in range(findings)],
        "collection": {"truncated": omitted > 0, "omitted": omitted},
    }
    return {"status": status, "repos": [repo]}


class ProfileTests(unittest.TestCase):
    def test_repository_developer_profile_is_source_only(self):
        profile = assessment.required_controls_for("repository", "developer")
        self.assertIn("D04", profile["required_control_ids"])
        self.assertEqual([], profile["runtime_control_ids"])
        self.assertFalse(profile["role_uncertain"])

    def test_repository_production_profile_splits_runtime(self):
        profile = assessment.required_controls_for("repository", "production")
        self.assertIn("A03", profile["runtime_control_ids"])
        self.assertIn("E01", profile["source_control_ids"])
        self.assertIn("A03", profile["required_control_ids"])
        self.assertIn("runtime", profile["note"])

    def test_host_and_web_profiles_exist(self):
        self.assertIn("A02", assessment.required_controls_for("host", "production")["required_control_ids"])
        self.assertIn("D08", assessment.required_controls_for("web_application", "production")["required_control_ids"])
        self.assertIn("F04", assessment.required_controls_for("pull_request", "ci_cd")["required_control_ids"])

    def test_unknown_role_keeps_uncertainty(self):
        profile = assessment.required_controls_for("repository", "unknown")
        self.assertTrue(profile["role_uncertain"])
        self.assertEqual("UNKNOWN", profile["workload_role"])

    def test_invalid_target_kind_held(self):
        with self.assertRaises(assessment.AssessmentError) as caught:
            assessment.required_controls_for("database", "developer")
        self.assertEqual("INVALID_TARGET_KIND", caught.exception.code)


class DeriveManifestTests(unittest.TestCase):
    def test_derived_manifest_binds_revision_and_candidates(self):
        manifest = assessment.derive_scanner_manifest(scan_doc(3), "synthetic-1")
        self.assertEqual(["SCAN-0001", "SCAN-0002", "SCAN-0003"], manifest["candidate_ids"])
        self.assertEqual("COMPLETE", manifest["status"])
        self.assertFalse(manifest["truncated"])

    def test_revision_mismatch_held(self):
        with self.assertRaises(assessment.AssessmentError) as caught:
            assessment.derive_scanner_manifest(scan_doc(1, revision="other-9"), "synthetic-1")
        self.assertEqual("SCANNER_REVISION_MISMATCH", caught.exception.code)

    def test_gaps_and_large_inventory_truncate_honestly(self):
        manifest = assessment.derive_scanner_manifest(
            scan_doc(250, gaps=["Budget exhausted"], omitted=12), "synthetic-1")
        self.assertEqual("PARTIAL", manifest["status"])
        self.assertTrue(manifest["truncated"])
        self.assertEqual(200, len(manifest["candidate_ids"]))
        self.assertEqual(50 + 12, manifest["omitted_candidates"])
        self.assertEqual(250, manifest["total_candidates"])

    def test_derived_manifest_validates_in_assessment(self):
        doc = investigate_doc("clean-app", clean=True)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "evidence"
            fill_root(root, "clean-app")
            manifest = assessment.derive_scanner_manifest(
                scan_doc(0), "synthetic-clean-1")
            manifest_path = root / "scan.json"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8", newline="\n")
            digest = sha_of(manifest_path)
            for entry in doc["evidence"]:
                if entry["id"] == "EV-SCAN":
                    entry["sha256"] = digest
            doc["collection"]["scanner_sha256"] = digest
            result = assessment.validate(copy.deepcopy(doc), root)
            self.assertEqual("VERIFIED", result["evidence_integrity"]["status"])

    def test_cli_derive_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            folder_path = Path(folder)
            scan_path = folder_path / "scan.json"
            scan_path.write_text(json.dumps(scan_doc(1)), encoding="utf-8")
            out = folder_path / "manifest.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = assessment.main([
                    "--derive-manifest", str(scan_path),
                    "--source-revision", "synthetic-1", "--out", str(out)])
            self.assertEqual(0, code)
            self.assertTrue(out.is_file())
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = assessment.main([
                    "--derive-manifest", str(scan_path),
                    "--source-revision", "synthetic-1", "--out", str(out)])
            self.assertEqual(2, code)
            self.assertIn("OUTPUT_EXISTS", stderr.getvalue())


class ReceiptDraftTests(unittest.TestCase):
    def test_draft_attests_nothing_until_operator_completes_it(self):
        doc = investigate_doc("clean-app", clean=True)
        with tempfile.TemporaryDirectory() as folder:
            folder_path = Path(folder)
            root = folder_path / "evidence"
            fill_root(root, "clean-app")
            assessment_path = folder_path / "assessment.json"
            assessment_path.write_text(json.dumps(doc), encoding="utf-8")
            draft_path = folder_path / "receipt-draft.json"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                code = assessment.main([
                    "--assessment", str(assessment_path), "--evidence-root", str(root),
                    "--prepare-receipt", "--out", str(draft_path)])
            self.assertEqual(0, code, stderr.getvalue())
            draft = json.loads(draft_path.read_text(encoding="utf-8"))
            self.assertEqual("DRAFT_NOT_ATTESTED", draft["decision"])
            with self.assertRaises(assessment.AssessmentError) as caught:
                assessment.validate(copy.deepcopy(doc), root, draft_path)
            self.assertEqual("RECEIPT_NOT_ATTESTED", caught.exception.code)
            # The operator completes the draft outside agent control.
            draft["attestor_ref"] = "operator:synthetic-test-operator"
            draft["decision"] = "ATTESTED"
            signed = folder_path / "receipt.json"
            signed.write_text(json.dumps(draft), encoding="utf-8")
            result = assessment.validate(copy.deepcopy(doc), root, signed)
            self.assertTrue(result["agentic_completion_criteria_met"])

    def test_draft_inside_evidence_root_refused(self):
        doc = investigate_doc("clean-app", clean=True)
        with tempfile.TemporaryDirectory() as folder:
            folder_path = Path(folder)
            root = folder_path / "evidence"
            fill_root(root, "clean-app")
            assessment_path = folder_path / "assessment.json"
            assessment_path.write_text(json.dumps(doc), encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = assessment.main([
                    "--assessment", str(assessment_path), "--evidence-root", str(root),
                    "--prepare-receipt", "--out", str(root / "receipt-draft.json")])
            self.assertEqual(2, code)
            self.assertIn("RECEIPT_INSIDE_EVIDENCE_ROOT", stderr.getvalue())


class IntegrityClassificationTests(unittest.TestCase):
    def test_missing_digest_root_check_is_not_verified(self):
        doc = investigate_doc("clean-app", clean=True)
        doc["evidence"].append({
            "id": "EV-EXTRA", "kind": "SOURCE", "ref": "app.py",
            "sha256": None, "privacy": "PUBLIC_SYNTHETIC"})
        result = assessment.validate(copy.deepcopy(doc), Path(fixtures.FIXTURES) / "clean-app")
        self.assertEqual("DIGESTS_INCOMPLETE", result["evidence_integrity"]["status"])
        self.assertEqual(1, result["evidence_integrity"]["missing_digests"])
        self.assertIn("EVIDENCE_WITHOUT_DIGEST", result["completion"]["blocking_reasons"])
        self.assertIn("REFERENCES_ONLY", result["assurance"])

    def test_missing_digest_references_only_counts(self):
        doc = investigate_doc("clean-app", clean=True)
        doc["evidence"][0]["sha256"] = None
        result = assessment.validate(copy.deepcopy(doc))
        self.assertEqual("REFERENCES_ONLY", result["evidence_integrity"]["status"])
        self.assertEqual(1, result["evidence_integrity"]["missing_digests"])


class ReviewRegressionProfileTests(unittest.TestCase):
    def test_recorded_role_binds_required_profile(self):
        doc = investigate_doc("clean-app", clean=True)
        doc["collection"]["workload_role"] = "production"
        with self.assertRaises(assessment.AssessmentError) as caught:
            assessment.validate(copy.deepcopy(doc))
        self.assertEqual("REQUIRED_COVERAGE_PROFILE_MISMATCH", caught.exception.code)

    def test_garbage_role_rejected(self):
        with self.assertRaises(assessment.AssessmentError) as caught:
            assessment.required_controls_for("repository", "banana")
        self.assertEqual("INVALID_WORKLOAD_ROLE", caught.exception.code)

    def test_bound_developer_profile_can_qualify(self):
        doc = investigate_doc("clean-app", clean=True)
        profile = assessment.required_controls_for("repository", "developer")
        doc["collection"]["workload_role"] = "DEVELOPER"
        doc["collection"]["required_control_ids"] = list(profile["required_control_ids"])
        have = {entry["control_id"] for entry in doc["coverage"]}
        for control in profile["required_control_ids"]:
            if control not in have:
                doc["coverage"].append({
                    "id": f"COV-{control}", "control_id": control,
                    "surface": f"profile-{control}", "area": "supply_chain",
                    "status": "TESTED", "evidence_refs": ["EV-SRC"], "reason": ""})
        with tempfile.TemporaryDirectory() as folder:
            folder_path = Path(folder)
            root = folder_path / "evidence"
            fill_root(root, "clean-app")
            receipt = fixtures.write_receipt(doc, folder_path / "receipt.json")
            result = assessment.validate(copy.deepcopy(doc), root, receipt)
            self.assertTrue(result["agentic_completion_criteria_met"])
            self.assertTrue(result["counts"]["coverage_profile_bound"])

    def test_runtime_control_needs_runtime_evidence(self):
        doc = investigate_doc("clean-app", clean=True)
        doc["coverage"].append({
            "id": "COV-A03", "control_id": "A03", "surface": "deployed artifact",
            "area": "deployment", "status": "TESTED",
            "evidence_refs": ["EV-SRC"], "reason": ""})
        result = assessment.validate(copy.deepcopy(doc))
        self.assertIn("RUNTIME_CONTROL_WITHOUT_RUNTIME_EVIDENCE",
                      result["completion"]["blocking_reasons"])

    def test_uncertain_recorded_role_blocks_complete(self):
        doc = investigate_doc("clean-app", clean=True)
        profile = assessment.required_controls_for("repository", "mixed")
        doc["collection"]["workload_role"] = "MIXED"
        doc["collection"]["required_control_ids"] = list(profile["required_control_ids"])
        have = {entry["control_id"] for entry in doc["coverage"]}
        for control in profile["required_control_ids"]:
            if control not in have:
                doc["coverage"].append({
                    "id": f"COV-{control}", "control_id": control,
                    "surface": f"profile-{control}", "area": "supply_chain",
                    "status": "UNKNOWN", "evidence_refs": [],
                    "reason": "Uncertain role keeps this open."})
        result = assessment.validate(copy.deepcopy(doc))
        self.assertIn("COVERAGE_PROFILE_ROLE_UNCERTAIN",
                      result["completion"]["blocking_reasons"])

    def test_baseline_missing_digest_blocks(self):
        doc = fixtures.baseline_doc()
        doc["evidence"][0]["sha256"] = None
        result = assessment.validate(copy.deepcopy(doc))
        self.assertIn("EVIDENCE_WITHOUT_DIGEST",
                      result["completion"]["blocking_reasons"])
        self.assertFalse(result["completion"]["criteria_met"])


class ReviewRegressionManifestTests(unittest.TestCase):
    def test_truncated_manifest_must_match_collection(self):
        doc = investigate_doc("clean-app", clean=True)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "evidence"
            fill_root(root, "clean-app")
            manifest = assessment.derive_scanner_manifest(
                scan_doc(0, omitted=7), "synthetic-clean-1")
            self.assertTrue(manifest["truncated"])
            manifest_path = root / "scan.json"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8", newline="\n")
            digest = sha_of(manifest_path)
            for entry in doc["evidence"]:
                if entry["id"] == "EV-SCAN":
                    entry["sha256"] = digest
            doc["collection"]["scanner_sha256"] = digest
            # Status agrees (PARTIAL) but truncation was laundered to False.
            doc["collection"]["scanner_status"] = "PARTIAL"
            with self.assertRaises(assessment.AssessmentError) as caught:
                assessment.validate(copy.deepcopy(doc), root)
            self.assertEqual("SCANNER_MANIFEST_INCONSISTENT", caught.exception.code)

    def test_provenance_findings_are_candidates(self):
        doc = scan_doc(0)
        doc["repos"][0]["git_provenance"] = {
            "status": "SUSPECTED",
            "findings": [{"control": "M02"}, {"control": "M02"}]}
        manifest = assessment.derive_scanner_manifest(doc, "synthetic-1")
        self.assertEqual(2, manifest["total_candidates"])
        self.assertEqual(2, manifest["git_provenance_candidates"])

    def test_missing_collection_block_derives_partial(self):
        doc = scan_doc(1)
        del doc["repos"][0]["collection"]
        manifest = assessment.derive_scanner_manifest(doc, "synthetic-1")
        self.assertTrue(manifest["truncated"])
        self.assertEqual("PARTIAL", manifest["status"])


if __name__ == "__main__":
    unittest.main()

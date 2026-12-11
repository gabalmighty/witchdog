#!/usr/bin/env python3
"""Validate a Witch Dog assessment record. Deterministic, offline, stdlib only.

This tool checks structure, evidence references, and completion claims.
It does not prove an investigation happened. It grants no authority.
It never edits the assessment or any raw scan artifact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

VERSION = "1"
MAX_ASSESSMENT_BYTES = 262_144
MAX_EVIDENCE_BYTES = 1_000_000
MAX_ITEMS = 200

MODES = {"BASELINE", "INVESTIGATE", "DEEP_AUDIT", "VERIFIED_RETEST"}
STATUSES = {"COMPLETE", "PARTIAL", "UNKNOWN", "HELD"}
PUBLICATIONS = {"PRIVATE", "PUBLIC_SYNTHETIC"}
TARGET_KINDS = {"repository", "host", "web_application", "pull_request"}
PHASE_NAMES = ("collection", "investigation", "verification", "final_assessment")
PHASE_STATUSES = {"COMPLETE", "PARTIAL", "UNKNOWN", "HELD", "NOT_PERFORMED"}
APP_STATUSES = {"COMPLETE", "PARTIAL", "UNKNOWN", "NOT_APPLICABLE"}
AREAS = {
    "transport", "authentication", "authorization", "injection",
    "business_logic", "data_protection", "secrets_and_privacy",
    "deployment", "supply_chain",
}
COVERAGE_STATUSES = {"TESTED", "NOT_APPLICABLE", "DEFERRED", "UNKNOWN"}
ORIGINS = {
    "DETERMINISTIC_SCANNER", "AGENT_INVESTIGATION", "VERIFIER",
    "RETEST", "OPERATOR",
}
DISPOSITIONS = {"CONFIRMED", "CANDIDATE", "REFUTED", "UNKNOWN"}
CONFIDENCES = {"LOW", "MEDIUM", "HIGH"}
ACTOR_ROLES = {"COLLECTOR", "INVESTIGATOR", "VERIFIER"}
OUTCOMES = {"SUPPORTED", "NOT_SUPPORTED", "INCONCLUSIVE"}
EVIDENCE_KINDS = {"SOURCE", "SCANNER", "RUNTIME", "TEST", "DOCUMENT"}
PRIVACY = {"PUBLIC_SYNTHETIC", "PRIVATE_LOCAL"}
RETEST_OUTCOMES = {"REMEDIATED_VERIFIED", "STILL_PRESENT", "INCONCLUSIVE"}
DEEP_REQUIRED_AREAS = {
    "authentication", "authorization", "data_protection", "secrets_and_privacy",
}
AGENTIC_MODES = {"INVESTIGATE", "DEEP_AUDIT", "VERIFIED_RETEST"}
COMPLETION_KINDS = {
    "BASELINE": "BASELINE_ONLY",
    "INVESTIGATE": "AGENTIC_INVESTIGATION",
    "DEEP_AUDIT": "DEEP_AUDIT",
    "VERIFIED_RETEST": "VERIFIED_RETEST",
}

TOP_KEYS = {
    "schema_version", "assessment_id", "mode", "status", "publication",
    "target", "scope", "phases", "application_model", "coverage",
    "findings", "investigation", "budgets", "runner", "limitations",
    "evidence", "retest",
}
RUNNER_ATTESTATIONS = {"UNVERIFIED", "OPERATOR_RECORDED"}
REQUIRED_TOP = TOP_KEYS - {"retest"}

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret)\b\s*[:=]\s*\"[^\"]{4,}\""),
    re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret)\b\s*[:=]\s*'[^']{4,}'"),
]
PLACEHOLDER_WORDS = ("example-placeholder", "not-a-real", "replace-me", "change-me")


class AssessmentError(ValueError):
    """Deterministic validation failure with a stable, value-free code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def fail(code: str):
    raise AssessmentError(code)


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        fail("DUPLICATE_JSON_KEY")
    return obj


def read_bounded(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        fail("FILE_MISSING_OR_LINKED")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        fail("FILE_EMPTY_OR_OVERSIZED")
    return data


def check_keys(obj, allowed, required, code="INVALID_OBJECT"):
    if not isinstance(obj, dict):
        fail(code)
    if set(obj) - allowed:
        fail("UNKNOWN_FIELD")
    if required - set(obj):
        fail("MISSING_FIELD")


def has_control_chars(value: str) -> bool:
    bad = {chr(c) for c in range(32)}
    bad.update(chr(c) for c in (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E))
    bad.update(chr(c) for c in (0x2066, 0x2067, 0x2068, 0x2069))
    return any(char in bad for char in value)


def short_str(value, limit):
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        fail("INVALID_STRING")
    if has_control_chars(value):
        fail("INVALID_STRING")
    return value


def opt_reason(value):
    if not isinstance(value, str) or len(value) > 300 or has_control_chars(value):
        fail("INVALID_REASON")
    return value


def str_list(value, limit=300, allow_empty=True, max_items=MAX_ITEMS):
    if not isinstance(value, list) or len(value) > max_items:
        fail("INVALID_LIST")
    if not allow_empty and not value:
        fail("EMPTY_LIST")
    for item in value:
        short_str(item, limit)
    return value


def int_field(value):
    if type(value) is not int or value < 0:
        fail("INVALID_INTEGER")
    return value


def enum_field(value, allowed):
    if not isinstance(value, str) or value not in allowed:
        fail("INVALID_ENUM")
    return value


def ref_list(value, index):
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        fail("INVALID_EVIDENCE_REFS")
    for ref in value:
        if not isinstance(ref, str):
            fail("INVALID_EVIDENCE_REFS")
    if len(set(value)) != len(value):
        fail("DUPLICATE_EVIDENCE_REF")
    for ref in value:
        if ref not in index:
            fail("UNRESOLVED_EVIDENCE_REF")
    return value


def all_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from all_strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from all_strings(item)


def scan_for_secrets(doc):
    for text in all_strings(doc):
        for pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                lowered = match.group(0).lower()
                if any(word in lowered for word in PLACEHOLDER_WORDS):
                    continue
                fail("SECRET_PATTERN")


def evidence_ref_file(ref: str) -> str:
    match = re.fullmatch(r"(.+):([0-9]{1,6})", ref)
    return match.group(1) if match else ref


def check_evidence_ref_text(ref: str, publication: str):
    short_str(ref, 300)
    if ref.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", ref):
        fail("INVALID_EVIDENCE_REF")
    parts = re.split(r"[/\\]", evidence_ref_file(ref))
    if "\\" in ref or ".." in parts or "" in parts:
        fail("INVALID_EVIDENCE_REF")
    if publication == "PUBLIC_SYNTHETIC" and ".witchdog" in parts:
        fail("PRIVATE_PATH_IN_PUBLIC")
    if re.fullmatch(r"[0-9a-f]{64}", ref):
        fail("INVALID_EVIDENCE_REF")


def load_evidence(doc) -> dict:
    raw = doc.get("evidence")
    if not isinstance(raw, list) or not raw or len(raw) > 500:
        fail("INVALID_EVIDENCE_INDEX")
    publication = doc.get("publication")
    index = {}
    for entry in raw:
        check_keys(entry, {"id", "kind", "ref", "sha256", "privacy"},
                   {"id", "kind", "ref", "sha256", "privacy"})
        eid = short_str(entry["id"], 40)
        if eid in index:
            fail("DUPLICATE_EVIDENCE_ID")
        enum_field(entry.get("kind"), EVIDENCE_KINDS)
        enum_field(entry.get("privacy"), PRIVACY)
        check_evidence_ref_text(entry["ref"], publication if publication in PUBLICATIONS else "PRIVATE")
        digest = entry.get("sha256")
        if digest is not None and not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
            fail("INVALID_EVIDENCE_DIGEST")
        if publication == "PUBLIC_SYNTHETIC" and entry["privacy"] == "PRIVATE_LOCAL":
            fail("PRIVATE_EVIDENCE_IN_PUBLIC")
        index[eid] = entry
    return index


def check_evidence_root(index: dict, root: Path):
    if root.is_symlink() or not root.is_dir():
        fail("EVIDENCE_ROOT_MISSING")
    base = root.resolve()
    for entry in index.values():
        rel = evidence_ref_file(entry["ref"])
        target = (base / rel).resolve()
        if base not in target.parents and target != base:
            fail("EVIDENCE_REF_ESCAPE")
        data = read_bounded(target, MAX_EVIDENCE_BYTES)
        # Replacement decoding keeps ASCII secret patterns visible in binary files.
        scan_for_secrets(data.decode("utf-8", errors="replace"))
        if entry.get("sha256") is not None:
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                fail("EVIDENCE_DIGEST_MISMATCH")


def check_model_list(entries, index, field):
    """field is label or statement."""
    if not isinstance(entries, list) or len(entries) > MAX_ITEMS:
        fail("INVALID_APPLICATION_MODEL")
    text_key = "label" if field == "label" else "statement"
    seen = set()
    for entry in entries:
        check_keys(entry, {"id", "label", "statement", "evidence_refs"},
                   {"id", text_key, "evidence_refs"})
        # Enforce the exact key set per entry shape.
        expected = {"id", text_key, "evidence_refs"}
        if set(entry) != expected:
            fail("INVALID_APPLICATION_MODEL")
        eid = short_str(entry["id"], 40)
        if eid in seen:
            fail("DUPLICATE_MODEL_ID")
        seen.add(eid)
        short_str(entry[text_key], 300 if field == "statement" else 200)
        ref_list(entry["evidence_refs"], index)


def validate(doc, evidence_root: Path | None = None) -> dict:
    if not isinstance(doc, dict):
        fail("DOCUMENT_NOT_OBJECT")
    check_keys(doc, TOP_KEYS, REQUIRED_TOP)
    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        fail("WRONG_SCHEMA_VERSION")
    short_str(doc.get("assessment_id"), 64)
    mode = enum_field(doc.get("mode"), MODES)
    status = enum_field(doc.get("status"), STATUSES)
    publication = enum_field(doc.get("publication"), PUBLICATIONS)
    scan_for_secrets(doc)

    index = load_evidence(doc)
    if evidence_root is not None:
        check_evidence_root(index, evidence_root)

    target = doc["target"]
    check_keys(target, {"kind", "reference", "source_revision"},
               {"kind", "reference", "source_revision"})
    enum_field(target.get("kind"), TARGET_KINDS)
    short_str(target.get("reference"), 256)
    short_str(target.get("source_revision"), 128)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", target["source_revision"]):
        fail("INVALID_SOURCE_REVISION")

    scope = doc["scope"]
    check_keys(scope, {"approved_by_ref", "assets", "excluded"},
               {"approved_by_ref", "assets", "excluded"})
    short_str(scope.get("approved_by_ref"), 128)
    str_list(scope.get("assets"), allow_empty=False)
    str_list(scope.get("excluded"))

    phases = doc["phases"]
    check_keys(phases, set(PHASE_NAMES), set(PHASE_NAMES))
    for name in PHASE_NAMES:
        phase = phases[name]
        check_keys(phase, {"status", "evidence_refs"}, {"status", "evidence_refs"})
        enum_field(phase.get("status"), PHASE_STATUSES)
        refs = ref_list(phase.get("evidence_refs"), index)
        if phase["status"] == "COMPLETE" and not refs:
            fail("COMPLETE_PHASE_WITHOUT_EVIDENCE")

    model = doc["application_model"]
    check_keys(
        model,
        {"status", "assets", "actors", "trust_boundaries",
         "sensitive_operations", "invariants"},
        {"status", "assets", "actors", "trust_boundaries",
         "sensitive_operations", "invariants"},
    )
    enum_field(model.get("status"), APP_STATUSES)
    check_model_list(model["assets"], index, "label")
    check_model_list(model["actors"], index, "label")
    check_model_list(model["trust_boundaries"], index, "label")
    check_model_list(model["sensitive_operations"], index, "label")
    check_model_list(model["invariants"], index, "statement")
    if model["status"] == "COMPLETE":
        for key in ("assets", "actors", "trust_boundaries",
                    "sensitive_operations", "invariants"):
            if not model[key]:
                fail("INCOMPLETE_APPLICATION_MODEL")
            for entry in model[key]:
                if not entry["evidence_refs"]:
                    fail("MODEL_ENTRY_WITHOUT_EVIDENCE")

    coverage = doc["coverage"]
    if not isinstance(coverage, list) or len(coverage) > MAX_ITEMS:
        fail("INVALID_COVERAGE")
    seen_coverage = set()
    seen_surface_area = set()
    for entry in coverage:
        check_keys(entry, {"id", "control_id", "surface", "area", "status", "evidence_refs", "reason"},
                   {"id", "control_id", "surface", "area", "status", "evidence_refs", "reason"})
        cid = short_str(entry["id"], 40)
        if cid in seen_coverage:
            fail("DUPLICATE_COVERAGE_ID")
        seen_coverage.add(cid)
        if not re.fullmatch(r"[A-Z][A-Z0-9-]{1,31}", short_str(entry["control_id"], 32)):
            fail("INVALID_CONTROL_ID")
        short_str(entry["surface"], 200)
        enum_field(entry.get("area"), AREAS)
        enum_field(entry.get("status"), COVERAGE_STATUSES)
        opt_reason(entry["reason"])
        refs = ref_list(entry["evidence_refs"], index)
        key = (entry["surface"], entry["area"])
        if key in seen_surface_area:
            fail("DUPLICATE_COVERAGE_SURFACE")
        seen_surface_area.add(key)
        if entry["status"] == "TESTED" and not refs:
            fail("TESTED_WITHOUT_EVIDENCE")
        if entry["status"] in ("NOT_APPLICABLE", "DEFERRED", "UNKNOWN") and not entry["reason"]:
            fail("COVERAGE_REASON_MISSING")

    findings = doc["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_ITEMS:
        fail("INVALID_FINDINGS")
    finding_ids = set()
    for finding in findings:
        check_keys(
            finding,
            {"id", "control_id", "title", "discovery_origin", "source_revision",
             "evidence_refs", "prerequisites", "confidence", "disposition",
             "mitigating_controls"},
            {"id", "control_id", "title", "discovery_origin", "source_revision",
             "evidence_refs", "prerequisites", "confidence", "disposition",
             "mitigating_controls"},
        )
        fid = short_str(finding["id"], 40)
        if fid in finding_ids:
            fail("DUPLICATE_FINDING_ID")
        finding_ids.add(fid)
        if not re.fullmatch(r"[A-Z][A-Z0-9-]{1,31}", short_str(finding["control_id"], 32)):
            fail("INVALID_CONTROL_ID")
        short_str(finding["title"], 200)
        enum_field(finding.get("discovery_origin"), ORIGINS)
        short_str(finding.get("source_revision"), 128)
        if not re.fullmatch(r"[A-Za-z0-9._-]+", finding["source_revision"]):
            fail("INVALID_SOURCE_REVISION")
        enum_field(finding.get("confidence"), CONFIDENCES)
        enum_field(finding.get("disposition"), DISPOSITIONS)
        refs = ref_list(finding["evidence_refs"], index)
        prerequisites = str_list(finding["prerequisites"])
        controls = finding["mitigating_controls"]
        if not isinstance(controls, list) or len(controls) > 20:
            fail("INVALID_MITIGATING_CONTROLS")
        for control in controls:
            check_keys(control, {"summary", "evidence_refs"},
                       {"summary", "evidence_refs"})
            short_str(control["summary"], 300)
            mrefs = ref_list(control["evidence_refs"], index)
            if not mrefs:
                fail("MITIGATING_CONTROL_WITHOUT_EVIDENCE")
            mkinds = {index[r]["kind"] for r in mrefs}
            if mkinds & {"DOCUMENT", "SCANNER"} and not mkinds & {"SOURCE", "TEST", "RUNTIME"}:
                fail("MITIGATING_CONTROL_WITHOUT_GROUNDED_EVIDENCE")
        if finding["disposition"] in ("CONFIRMED", "CANDIDATE", "REFUTED"):
            if not refs:
                fail("FINDING_WITHOUT_EVIDENCE")
            if not prerequisites:
                fail("FINDING_WITHOUT_PREREQUISITES")
        if finding["disposition"] == "CONFIRMED":
            if finding["confidence"] == "LOW":
                fail("CONFIRMED_WITH_LOW_CONFIDENCE")
            kinds = {index[r]["kind"] for r in refs}
            if finding["discovery_origin"] == "DETERMINISTIC_SCANNER" and kinds == {"SCANNER"}:
                fail("SCANNER_CONFIRMED_WITHOUT_INDEPENDENT_EVIDENCE")
            if not kinds & {"TEST", "RUNTIME"}:
                fail("CONFIRMED_WITHOUT_TEST_OR_RUNTIME_EVIDENCE")
        if finding["disposition"] == "REFUTED" and not controls:
            fail("REFUTED_WITHOUT_MITIGATING_CONTROL")

    records = doc["investigation"]
    if not isinstance(records, list) or len(records) > MAX_ITEMS:
        fail("INVALID_INVESTIGATION")
    record_ids = set()
    challenged = set()
    for record in records:
        check_keys(
            record,
            {"id", "actor_role", "origin", "summary", "evidence_refs",
             "outcome", "challenged_finding_ids"},
            {"id", "actor_role", "origin", "summary", "evidence_refs",
             "outcome", "challenged_finding_ids"},
        )
        rid = short_str(record["id"], 40)
        if rid in record_ids:
            fail("DUPLICATE_INVESTIGATION_ID")
        record_ids.add(rid)
        enum_field(record.get("actor_role"), ACTOR_ROLES)
        enum_field(record.get("origin"), ORIGINS)
        short_str(record["summary"], 300)
        enum_field(record.get("outcome"), OUTCOMES)
        if not ref_list(record["evidence_refs"], index):
            fail("INVESTIGATION_WITHOUT_EVIDENCE")
        targets = record["challenged_finding_ids"]
        if not isinstance(targets, list) or len(targets) > MAX_ITEMS:
            fail("INVALID_CHALLENGED_LIST")
        if any(not isinstance(item, str) for item in targets):
            fail("INVALID_CHALLENGED_LIST")
        if len(set(targets)) != len(targets):
            fail("DUPLICATE_CHALLENGED")
        for target_id in targets:
            if target_id not in finding_ids:
                fail("CHALLENGED_FINDING_MISSING")
            challenged.add(target_id)

    budgets = doc["budgets"]
    check_keys(budgets, {"time_minutes", "model_calls", "requests", "exhausted", "exhausted_reason"},
               {"time_minutes", "model_calls", "requests", "exhausted", "exhausted_reason"})
    for key in ("time_minutes", "model_calls", "requests"):
        int_field(budgets[key])
    if type(budgets["exhausted"]) is not bool:
        fail("INVALID_BUDGETS")
    opt_reason(budgets["exhausted_reason"])
    if budgets["exhausted"] and not budgets["exhausted_reason"]:
        fail("EXHAUSTED_WITHOUT_REASON")

    runner = doc["runner"]
    check_keys(runner, {"model", "tool_version", "attestation"},
               {"model", "tool_version", "attestation"})
    short_str(runner["model"], 128)
    short_str(runner["tool_version"], 64)
    enum_field(runner.get("attestation"), RUNNER_ATTESTATIONS)

    str_list(doc["limitations"], allow_empty=False)

    retest = doc.get("retest")
    if mode == "VERIFIED_RETEST" and status == "COMPLETE" and retest is None:
        fail("RETEST_BLOCK_MISSING")
    if mode != "VERIFIED_RETEST" and retest is not None:
        fail("RETEST_BLOCK_WRONG_MODE")
    if retest is not None:
        check_keys(retest, {"prior_assessment_id", "prior_finding_ids", "results"},
                   {"prior_assessment_id", "prior_finding_ids", "results"})
        short_str(retest["prior_assessment_id"], 64)
        if retest["prior_assessment_id"] == doc["assessment_id"]:
            fail("RETEST_PRIOR_IS_SELF")
        prior_ids = str_list(retest["prior_finding_ids"])
        if len(set(prior_ids)) != len(prior_ids):
            fail("DUPLICATE_RETEST_PRIOR")
        results = retest["results"]
        if not isinstance(results, list) or len(results) > MAX_ITEMS:
            fail("INVALID_RETEST_RESULTS")
        seen = set()
        for result in results:
            check_keys(result, {"finding_id", "outcome", "evidence_refs"},
                       {"finding_id", "outcome", "evidence_refs"})
            short_str(result["finding_id"], 40)
            if result["finding_id"] in seen:
                fail("DUPLICATE_RETEST_RESULT")
            seen.add(result["finding_id"])
            enum_field(result.get("outcome"), RETEST_OUTCOMES)
            refs = ref_list(result["evidence_refs"], index)
            if not refs:
                fail("RETEST_WITHOUT_EVIDENCE")
            if result["outcome"] == "REMEDIATED_VERIFIED":
                kinds = {index[r]["kind"] for r in refs}
                if not kinds & {"RUNTIME", "TEST"}:
                    fail("RETEST_FIXED_WITHOUT_RUNTIME_EVIDENCE")
        if not seen <= set(prior_ids):
            fail("RETEST_FINDING_NOT_IN_PRIOR")
        if mode == "VERIFIED_RETEST" and status == "COMPLETE":
            if not prior_ids:
                fail("RETEST_PRIOR_MISSING")
            if seen != set(prior_ids):
                fail("RETEST_RESULT_MISSING")

    check_completion(doc, mode, status, phases, model, coverage, findings,
                       records, challenged, retest, publication, index,
                       evidence_root)

    unknown_coverage = sum(
        1 for item in coverage if item["status"] in ("UNKNOWN", "DEFERRED"))
    by_disposition = {}
    for finding in findings:
        by_disposition[finding["disposition"]] = (
            by_disposition.get(finding["disposition"], 0) + 1)
    qualified = bool(mode in AGENTIC_MODES and status == "COMPLETE")
    return {
        "status": "VALID",
        "mode": mode,
        "assessment_status": status,
        "agentic_completion_criteria_met": qualified,
        "completion_kind": COMPLETION_KINDS[mode],
        "assurance": "SCHEMA_VALIDATED_NOT_INDEPENDENT_PROOF",
        "authority_granted": False,
        "counts": {
            "findings": len(findings),
            "coverage": len(coverage),
            "unknown_coverage": unknown_coverage,
            "evidence": len(index),
            "investigation_records": len(records),
            "findings_by_disposition": by_disposition,
        },
    }


def check_completion(doc, mode, status, phases, model, coverage, findings,
                     records, challenged, retest, publication, index,
                     evidence_root):
    if status != "COMPLETE":
        # BASELINE/PARTIAL records stay valid. They never qualify as agentic.
        if mode == "BASELINE" and doc["investigation"]:
            fail("BASELINE_WITH_INVESTIGATION_RECORDS")
        if mode == "BASELINE" and any(
                f["discovery_origin"] != "DETERMINISTIC_SCANNER" for f in findings):
            fail("BASELINE_WITH_AGENT_FINDING")
        return
    if doc["budgets"]["exhausted"]:
        fail("COMPLETE_WITH_EXHAUSTED_BUDGET")
    if doc["budgets"]["exhausted_reason"]:
        fail("COMPLETE_WITH_BUDGET_REASON")
    if any(item["status"] in ("UNKNOWN", "DEFERRED") for item in coverage):
        fail("COMPLETE_WITH_OPEN_COVERAGE")
    if any(r["outcome"] == "INCONCLUSIVE" for r in records):
        fail("COMPLETE_WITH_INCONCLUSIVE_INVESTIGATION")
    if any(f["disposition"] == "UNKNOWN" for f in findings):
        fail("COMPLETE_WITH_UNKNOWN_FINDING")

    if mode == "BASELINE":
        if phases["collection"]["status"] != "COMPLETE":
            fail("BASELINE_COLLECTION_INCOMPLETE")
        if phases["investigation"]["status"] != "NOT_PERFORMED":
            fail("BASELINE_INVESTIGATION_NOT_PERFORMED_EXPECTED")
        if phases["verification"]["status"] != "NOT_PERFORMED":
            fail("BASELINE_VERIFICATION_NOT_PERFORMED_EXPECTED")
        if phases["final_assessment"]["status"] not in ("COMPLETE", "NOT_PERFORMED"):
            fail("BASELINE_FINAL_ASSESSMENT_INCOMPLETE")
        if doc["investigation"]:
            fail("BASELINE_WITH_INVESTIGATION_RECORDS")
        if any(f["discovery_origin"] != "DETERMINISTIC_SCANNER" for f in findings):
            fail("BASELINE_WITH_AGENT_FINDING")
        if not any(item["status"] == "TESTED" for item in coverage):
            fail("BASELINE_WITHOUT_TESTED_COVERAGE")
        return

    # Agentic modes from here.
    if any(f["disposition"] == "CANDIDATE" for f in findings):
        fail("AGENTIC_COMPLETE_WITH_OPEN_CANDIDATE")
    for name in PHASE_NAMES:
        if phases[name]["status"] != "COMPLETE":
            fail("AGENTIC_PHASE_INCOMPLETE")
    investigation_kinds = {
        index[r]["kind"] for r in phases["investigation"]["evidence_refs"]}
    if investigation_kinds == {"SCANNER"}:
        fail("INVESTIGATION_WITH_SCANNER_ONLY_EVIDENCE")
    verification_kinds = {
        index[r]["kind"] for r in phases["verification"]["evidence_refs"]}
    if not verification_kinds & {"TEST", "RUNTIME"}:
        fail("VERIFICATION_WITHOUT_TEST_EVIDENCE")
    if model["status"] != "COMPLETE":
        fail("AGENTIC_APPLICATION_MODEL_INCOMPLETE")
    if not any(item["status"] == "TESTED" for item in coverage):
        fail("AGENTIC_WITHOUT_TESTED_COVERAGE")
    tested_areas = {
        item["area"] for item in coverage if item["status"] == "TESTED"
    }
    if len(tested_areas) < 3:
        fail("AGENTIC_COVERAGE_TOO_NARROW")
    qualifying_challenged = set()
    for record in records:
        if (record["actor_role"] in ("INVESTIGATOR", "VERIFIER")
                and record["origin"] in ("AGENT_INVESTIGATION", "VERIFIER", "RETEST")
                and record["outcome"] in ("SUPPORTED", "NOT_SUPPORTED")):
            qualifying_challenged.update(record["challenged_finding_ids"])
    verifier_challenged = set()
    for record in records:
        if (record["actor_role"] == "VERIFIER"
                and record["origin"] != "DETERMINISTIC_SCANNER"
                and record["outcome"] == "SUPPORTED"):
            verifier_challenged.update(record["challenged_finding_ids"])
    for finding in findings:
        if (finding["disposition"] == "CONFIRMED"
                and finding["id"] not in verifier_challenged):
            fail("CONFIRMED_WITHOUT_VERIFIER_RECORD")
    investigators = [
        r for r in records
        if r["actor_role"] == "INVESTIGATOR" and r["origin"] == "AGENT_INVESTIGATION"
    ]
    if not investigators:
        fail("AGENTIC_WITHOUT_INVESTIGATOR_RECORD")
    for finding in findings:
        if finding["discovery_origin"] == "DETERMINISTIC_SCANNER":
            if finding["id"] not in qualifying_challenged:
                fail("SCANNER_FINDING_NOT_CHALLENGED")

    if mode == "DEEP_AUDIT":
        verifiers = [
            r for r in records
            if r["actor_role"] == "VERIFIER" and r["origin"] == "VERIFIER"
        ]
        if not verifiers:
            fail("DEEP_AUDIT_WITHOUT_VERIFIER_RECORD")
        covered = {
            item["area"] for item in coverage if item["status"] == "TESTED"
        }
        if DEEP_REQUIRED_AREAS - covered:
            fail("DEEP_AUDIT_REQUIRED_COVERAGE_MISSING")

    if mode == "VERIFIED_RETEST":
        if retest is None:
            fail("RETEST_BLOCK_MISSING")
        if any(r["outcome"] == "INCONCLUSIVE" for r in retest["results"]):
            fail("RETEST_INCONCLUSIVE")
        if not any(r["origin"] == "RETEST" for r in records):
            fail("RETEST_WITHOUT_RETEST_RECORD")

    if evidence_root is None:
        fail("COMPLETE_WITHOUT_EVIDENCE_ROOT")
    if any(entry.get("sha256") is None for entry in index.values()):
        fail("EVIDENCE_WITHOUT_DIGEST")


def bad_constant(_value):
    fail("INVALID_JSON_CONSTANT")


def validate_file(path: Path, evidence_root: Path | None = None) -> dict:
    data = read_bounded(path, MAX_ASSESSMENT_BYTES)
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys,
                         parse_constant=bad_constant)
    except AssessmentError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        fail("INVALID_JSON")
    return validate(doc, evidence_root)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a Witch Dog assessment record (no authority granted)")
    parser.add_argument("--assessment", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--require-agentic", action="store_true",
                        help="Fail unless the record qualifies as a completed agentic assessment")
    args = parser.parse_args(argv)
    try:
        result = validate_file(args.assessment, args.evidence_root)
        if args.require_agentic and not result["agentic_completion_criteria_met"]:
            fail("AGENTIC_QUALIFICATION_REQUIRED")
        print(json.dumps(result, sort_keys=True))
        return 0
    except AssessmentError as exc:
        print(json.dumps({"status": "HOLD", "reason": exc.code}), file=sys.stderr)
        return 2
    except (OSError, TypeError, RecursionError):
        print(json.dumps({"status": "HOLD", "reason": "INVALID_INPUT"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

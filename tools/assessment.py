#!/usr/bin/env python3
"""Validate a Witch Dog assessment record. Deterministic, offline, stdlib only.

This tool reports four separate axes and never merges them into one claim:
structural validity, evidence-file integrity, investigation receipt status,
and operator-attested qualification. It does not prove an investigation
happened. It grants no authority. It never edits the assessment or any raw
scan artifact. Schema v2 is the qualifiable revision. A v1 record can be
structurally valid, but it is limited to structural validity for agentic
completion.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

VERSION = "2"
SUPPORTED_SCHEMA_VERSIONS = {1, 2}
MAX_ASSESSMENT_BYTES = 262_144
MAX_EVIDENCE_BYTES = 1_000_000
MAX_EVIDENCE_TOTAL_BYTES = 5_000_000
MAX_EVIDENCE_FILES = 200
MAX_RECEIPT_BYTES = 65_536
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
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VERIFICATION_LEVELS = {
    "SOURCE_VERIFIED", "CONDITIONAL", "TEST_VERIFIED", "RUNTIME_VERIFIED",
}
PROVENANCES = {
    "AGENT_INVESTIGATION", "HUMAN_ASSISTED", "DETERMINISTIC_ONLY", "UNKNOWN",
}
SCANNER_STATUSES = {"COMPLETE", "PARTIAL", "FAILED", "UNKNOWN", "NOT_PERFORMED"}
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
LEVEL_KINDS = {
    "SOURCE_VERIFIED": {"SOURCE"},
    "TEST_VERIFIED": {"TEST"},
    "RUNTIME_VERIFIED": {"RUNTIME"},
    "CONDITIONAL": {"SOURCE", "TEST", "RUNTIME"},
}

# Required coverage profiles by target kind and workload role.
# Source controls support source-level conclusions. Runtime controls need
# runtime or executed-test evidence. They block COMPLETE, not source review.
COVERAGE_PROFILES = {
    ("repository", "DEVELOPER"): {
        "required_control_ids": ["B02", "B08", "D01", "D04", "D09", "D18", "D19", "E01", "F01", "F02"],
        "source_control_ids": ["B02", "B08", "D01", "D04", "D09", "D18", "D19", "E01", "F01", "F02"],
        "runtime_control_ids": [],
    },
    ("repository", "CI_CD"): {
        "required_control_ids": ["A07", "B02", "B08", "D09", "E01", "F01", "F02", "F04"],
        "source_control_ids": ["B02", "B08", "D09", "E01", "F01", "F02", "F04"],
        "runtime_control_ids": ["A07"],
    },
    ("repository", "DEPLOYMENT"): {
        "required_control_ids": ["A03", "B02", "E01", "F01", "F06"],
        "source_control_ids": ["B02", "E01", "F01"],
        "runtime_control_ids": ["A03", "F06"],
    },
    ("repository", "PRODUCTION"): {
        "required_control_ids": ["A03", "A06", "B02", "E01", "F01", "F06"],
        "source_control_ids": ["B02", "E01", "F01"],
        "runtime_control_ids": ["A03", "A06", "F06"],
    },
    ("host", "DEVELOPER"): {
        "required_control_ids": ["A01", "A07", "C01", "C05", "C06", "F02", "M01", "M02"],
        "source_control_ids": ["F02", "M01", "M02"],
        "runtime_control_ids": ["A01", "A07", "C01", "C05", "C06"],
    },
    ("host", "PRODUCTION"): {
        "required_control_ids": ["A01", "A02", "A03", "A05", "A07", "C01", "C05", "C08"],
        "source_control_ids": [],
        "runtime_control_ids": ["A01", "A02", "A03", "A05", "A07", "C01", "C05", "C08"],
    },
    ("host", "DEPLOYMENT"): {
        "required_control_ids": ["A01", "A02", "A03", "A07", "C01", "C05", "C08"],
        "source_control_ids": [],
        "runtime_control_ids": ["A01", "A02", "A03", "A07", "C01", "C05", "C08"],
    },
    ("host", "CI_CD"): {
        "required_control_ids": ["A01", "A07", "C01", "C06", "F04"],
        "source_control_ids": ["F04"],
        "runtime_control_ids": ["A01", "A07", "C01", "C06"],
    },
    ("web_application", "DEVELOPER"): {
        "required_control_ids": ["A02", "D01", "D04", "D08", "D09", "E04"],
        "source_control_ids": ["D01", "D04", "D08", "D09"],
        "runtime_control_ids": ["A02", "E04"],
    },
    ("web_application", "PRODUCTION"): {
        "required_control_ids": ["A02", "D01", "D04", "D08", "D09", "E04"],
        "source_control_ids": ["D01", "D04", "D08", "D09"],
        "runtime_control_ids": ["A02", "E04"],
    },
    ("pull_request", "DEVELOPER"): {
        "required_control_ids": ["B02", "D09", "E01", "F02", "F04", "F05"],
        "source_control_ids": ["B02", "D09", "E01", "F02", "F04", "F05"],
        "runtime_control_ids": [],
    },
    ("pull_request", "CI_CD"): {
        "required_control_ids": ["B02", "D09", "E01", "F02", "F04", "F05"],
        "source_control_ids": ["B02", "D09", "E01", "F02", "F04", "F05"],
        "runtime_control_ids": [],
    },
}

ROLE_ALIASES = {
    "developer": "DEVELOPER", "dev": "DEVELOPER",
    "ci": "CI_CD", "ci_cd": "CI_CD", "ci/cd": "CI_CD",
    "deployment": "DEPLOYMENT", "deployed": "DEPLOYMENT",
    "production": "PRODUCTION", "prod": "PRODUCTION",
    "mixed": "MIXED", "unknown": "UNKNOWN",
}


def required_controls_for(target_kind, workload_role=None):
    """Return the coverage profile for one target kind and workload role.

    MIXED and UNKNOWN roles preserve uncertainty. They use the widest
    source profile for the target kind. Their status stays visible in the
    assessment record. Profiles name controls only. Evidence decides status.
    """
    raw_role = str(workload_role).strip().casefold() if workload_role else "unknown"
    if raw_role not in ROLE_ALIASES:
        fail("INVALID_WORKLOAD_ROLE")
    role = ROLE_ALIASES[raw_role]
    kind = str(target_kind or "")
    if kind not in TARGET_KINDS:
        fail("INVALID_TARGET_KIND")
    key = (kind, role)
    profile = COVERAGE_PROFILES.get(key)
    uncertain = role in ("MIXED", "UNKNOWN")
    if profile is None:
        # No exact profile. Use the widest union for this kind, visibly
        # uncertain. A silent single-role fallback would overclaim.
        uncertain = True
        union = {"required_control_ids": set(), "source_control_ids": set(),
                 "runtime_control_ids": set()}
        for (profile_kind, _role), candidate in COVERAGE_PROFILES.items():
            if profile_kind != kind:
                continue
            for field in union:
                union[field].update(candidate[field])
        profile = {field: sorted(values) for field, values in union.items()}
    return {
        "target_kind": kind,
        "workload_role": role,
        "required_control_ids": list(profile["required_control_ids"]),
        "source_control_ids": list(profile["source_control_ids"]),
        "runtime_control_ids": list(profile["runtime_control_ids"]),
        "role_uncertain": uncertain,
        "note": "Source review and runtime verification are separate. "
                "Runtime controls need runtime or test evidence for COMPLETE.",
    }

TOP_KEYS_V1 = {
    "schema_version", "assessment_id", "mode", "status", "publication",
    "target", "scope", "phases", "application_model", "coverage",
    "findings", "investigation", "budgets", "runner", "limitations",
    "evidence", "retest",
}
TOP_KEYS_V2 = TOP_KEYS_V1 | {"collection"}
REQUIRED_TOP_V1 = TOP_KEYS_V1 - {"retest"}
RUNNER_ATTESTATIONS = {"UNVERIFIED", "OPERATOR_RECORDED"}
FINDING_KEYS_V1 = {
    "id", "control_id", "title", "discovery_origin", "source_revision",
    "evidence_refs", "prerequisites", "confidence", "disposition",
    "mitigating_controls",
}
FINDING_KEYS_V2_EXTRA = {
    "severity", "verification_level", "expected_behavior", "observed_behavior",
    "impact", "remediation", "regression_criteria", "scanner_candidate_id",
}
FINDING_KEYS_V2 = FINDING_KEYS_V1 | FINDING_KEYS_V2_EXTRA
COLLECTION_KEYS = {
    "scanner_evidence_id", "scanner_sha256", "scanner_status", "candidate_ids",
    "candidate_dispositions", "required_control_ids", "truncated",
    "truncation_reason",
}
# Optional in v2 for compatibility. New records should record the role.
OPTIONAL_COLLECTION_KEYS = {"workload_role"}
RECEIPT_KEYS = {
    "receipt_version", "assessment_id", "target_reference", "source_revision",
    "scanner_sha256", "collection_sha256", "evidence_digest", "attestor_ref",
    "decision", "assessment_sha256",
}
SENSITIVE_NAME = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]*)?|\.npmrc|id_rsa|id_ed25519|[^/]*\.(?:pem|p12|pfx|key))(?=/|$)",
    re.I,
)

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

_boundary = None
_boundary_failed = False


class AssessmentError(ValueError):
    """Deterministic validation failure with a stable, value-free code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def fail(code: str):
    raise AssessmentError(code)


def load_boundary():
    """Load the sibling scan boundary by file location, or fail closed."""
    global _boundary, _boundary_failed
    if _boundary is not None or _boundary_failed:
        return _boundary
    path = Path(__file__).resolve().with_name("scan_boundary.py")
    try:
        spec = importlib.util.spec_from_file_location("_witchdog_scan_boundary", path)
        if spec is None or spec.loader is None:
            raise ValueError("unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _boundary = module
    except Exception:
        _boundary_failed = True
        _boundary = None
    return _boundary


def boundary():
    module = load_boundary()
    if module is None:
        fail("BOUNDARY_UNAVAILABLE")
    return module


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        fail("DUPLICATE_JSON_KEY")
    return obj


def bad_constant(_value):
    fail("INVALID_JSON_CONSTANT")


def read_bounded(path: Path, limit: int) -> bytes:
    return _read_with_boundary(path, limit, "FILE_MISSING_OR_LINKED",
                               "FILE_MISSING_OR_LINKED")


def _read_with_boundary(path: Path, limit: int, missing: str, unsafe: str) -> bytes:
    module = boundary()
    try:
        target = module.local_path(Path(os.path.abspath(path)))
        module.directory_chain(target.parent)
        data = module.regular_file(target, limit)
    except FileNotFoundError:
        fail(missing)
    except (ValueError, OSError, RuntimeError):
        fail(unsafe)
    if len(data) == 0:
        fail("FILE_EMPTY_OR_OVERSIZED")
    if len(data) > limit:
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
    # A regex scan is a tripwire, not proof that no secret is present.
    for text in all_strings(doc):
        for pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                lowered = match.group(0).lower()
                if any(word in lowered for word in PLACEHOLDER_WORDS):
                    continue
                fail("SECRET_PATTERN")


def split_evidence_ref(ref: str):
    """Return (file part, line number or None) for a portable ref."""
    if not isinstance(ref, str) or ref.count(":") > 1:
        fail("INVALID_EVIDENCE_REF")
    if ":" not in ref:
        return ref, None
    file_part, line_part = ref.split(":")
    if (not line_part.isdigit() or len(line_part) > 6
            or (len(line_part) > 1 and line_part.startswith("0"))):
        fail("INVALID_EVIDENCE_REF")
    line = int(line_part)
    if line < 1:
        fail("INVALID_EVIDENCE_REF")
    return file_part, line


def evidence_ref_file(ref: str) -> str:
    return split_evidence_ref(ref)[0]


def _portable_part(part: str) -> bool:
    if not part or part in (".", "..") or not part.isprintable():
        return False
    if part != part.strip() or part.endswith("."):
        return False
    module = load_boundary()
    if module is not None:
        return module.portable_component(part)
    return not any(char in part for char in '<>:"|?*')


def check_evidence_ref_text(ref: str, publication: str):
    short_str(ref, 300)
    if ref.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", ref):
        fail("INVALID_EVIDENCE_REF")
    file_part, _line = split_evidence_ref(ref)
    if "\\" in ref:
        fail("INVALID_EVIDENCE_REF")
    parts = file_part.split("/")
    if any(not _portable_part(part) for part in parts):
        fail("INVALID_EVIDENCE_REF")
    if any(part.casefold() == ".git" for part in parts):
        fail("INVALID_EVIDENCE_REF")
    if SENSITIVE_NAME.search(file_part):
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


def _parse_json_bytes(data: bytes, code: str):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        fail(code)
    try:
        return json.loads(text, object_pairs_hook=unique_keys,
                          parse_constant=bad_constant)
    except AssessmentError:
        raise
    except (json.JSONDecodeError, RecursionError):
        fail(code)


def _check_test_receipt(entry, data: bytes, revision: str):
    doc = _parse_json_bytes(data, "EVIDENCE_KIND_MISMATCH")
    if not isinstance(doc, dict):
        fail("EVIDENCE_KIND_MISMATCH")
    if entry["kind"] == "TEST":
        if doc.get("receipt_kind") != "TEST_EXECUTION":
            fail("EVIDENCE_KIND_MISMATCH")
        check_keys(doc, {"receipt_kind", "source_revision", "outcome", "assertions"},
                   {"receipt_kind", "source_revision", "outcome", "assertions"})
        if doc.get("source_revision") != revision:
            fail("REVISION_MISMATCH")
        if doc.get("outcome") != "PASS":
            fail("TEST_RECEIPT_NOT_PASS")
        assertions = doc["assertions"]
        if not isinstance(assertions, list) or not assertions or len(assertions) > MAX_ITEMS:
            fail("TEST_RECEIPT_NOT_PASS")
        seen = set()
        for item in assertions:
            check_keys(item, {"name", "result"}, {"name", "result"})
            name = short_str(item["name"], 128)
            if name in seen:
                fail("TEST_RECEIPT_NOT_PASS")
            seen.add(name)
            if item["result"] != "PASS":
                fail("TEST_RECEIPT_NOT_PASS")
    else:
        if doc.get("receipt_kind") != "RUNTIME_OBSERVATION":
            fail("EVIDENCE_KIND_MISMATCH")
        check_keys(doc, {"receipt_kind", "source_revision", "outcome", "summary"},
                   {"receipt_kind", "source_revision", "outcome", "summary"})
        if doc.get("source_revision") != revision:
            fail("REVISION_MISMATCH")
        if doc.get("outcome") not in ("PASS", "OBSERVED"):
            fail("RUNTIME_RECEIPT_NOT_PASS")
        short_str(doc["summary"], 300)


def _check_scanner_manifest(data: bytes, collection, revision: str):
    doc = _parse_json_bytes(data, "SCANNER_MANIFEST_INVALID")
    if not isinstance(doc, dict):
        fail("SCANNER_MANIFEST_INVALID")
    candidates = doc.get("candidate_ids")
    if not isinstance(candidates, list) or len(candidates) > MAX_ITEMS:
        fail("SCANNER_MANIFEST_INVALID")
    if any(not isinstance(item, str) for item in candidates):
        fail("SCANNER_MANIFEST_INVALID")
    if len(set(candidates)) != len(candidates):
        fail("SCANNER_MANIFEST_INVALID")
    if doc.get("source_revision") != revision:
        fail("SCANNER_REVISION_MISMATCH")
    if doc.get("status") != collection["scanner_status"]:
        fail("SCANNER_STATUS_MISMATCH")
    if set(candidates) != set(collection["candidate_ids"]):
        fail("SCANNER_CANDIDATE_MISMATCH")
    # Cross-check truncation fields when the derived manifest carries them.
    # A COMPLETE manifest never carries omissions, gaps, or truncation.
    truncated = doc.get("truncated")
    omitted = doc.get("omitted_candidates")
    total = doc.get("total_candidates")
    gaps = doc.get("coverage_gaps")
    if truncated is not None and type(truncated) is not bool:
        fail("SCANNER_MANIFEST_INVALID")
    if omitted is not None and (type(omitted) is not int or omitted < 0):
        fail("SCANNER_MANIFEST_INVALID")
    if total is not None and (type(total) is not int or total < len(candidates)):
        fail("SCANNER_MANIFEST_INVALID")
    honestly_truncated = bool(truncated) or bool(omitted) or (
        type(total) is int and total != len(candidates))
    if honestly_truncated and not collection["truncated"]:
        fail("SCANNER_MANIFEST_INCONSISTENT")
    if truncated is False and collection["truncated"]:
        fail("SCANNER_MANIFEST_INCONSISTENT")
    if doc.get("status") == "COMPLETE" and (
            honestly_truncated or (isinstance(gaps, list) and gaps)):
        fail("SCANNER_MANIFEST_INCONSISTENT")


def check_evidence_root(index: dict, root: Path, revision: str,
                        collection) -> dict:
    module = boundary()
    try:
        base = module.local_path(Path(root))
        module.directory_chain(base)
        module.require_directory(base)
    except FileNotFoundError:
        fail("EVIDENCE_ROOT_MISSING")
    except (ValueError, OSError, RuntimeError):
        fail("EVIDENCE_ROOT_UNSAFE")
    cache = {}
    total_bytes = 0
    for entry in index.values():
        rel, line = split_evidence_ref(entry["ref"])
        if rel not in cache:
            try:
                data = module.repo_file(base, rel, MAX_EVIDENCE_BYTES)
            except FileNotFoundError:
                fail("EVIDENCE_FILE_MISSING")
            except (ValueError, OSError, RuntimeError):
                fail("EVIDENCE_FILE_UNSAFE")
            if not data:
                fail("EVIDENCE_FILE_EMPTY")
            cache[rel] = data
            total_bytes += len(data)
            if total_bytes > MAX_EVIDENCE_TOTAL_BYTES:
                fail("EVIDENCE_TOTAL_OVERSIZED")
            if len(cache) > MAX_EVIDENCE_FILES:
                fail("EVIDENCE_TOO_MANY_FILES")
        data = cache[rel]
        # Replacement decoding keeps ASCII secret patterns visible in binary files.
        scan_for_secrets(data.decode("utf-8", errors="replace"))
        if entry.get("sha256") is not None:
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                fail("EVIDENCE_DIGEST_MISMATCH")
        if line is not None:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                fail("INVALID_LINE_REF")
            if line > len(text.splitlines()):
                fail("INVALID_LINE_REF")
    for entry in index.values():
        rel, _line = split_evidence_ref(entry["ref"])
        if entry["kind"] in ("TEST", "RUNTIME"):
            _check_test_receipt(entry, cache[rel], revision)
    if collection is not None:
        scanner_entry = index[collection["scanner_evidence_id"]]
        scanner_rel, _line = split_evidence_ref(scanner_entry["ref"])
        _check_scanner_manifest(cache[scanner_rel], collection, revision)
    missing = sum(1 for entry in index.values() if entry.get("sha256") is None)
    return {
        # Files were read and secret-checked. Without every digest, the
        # root check is not a verified digest binding.
        "status": "DIGESTS_INCOMPLETE" if missing else "VERIFIED",
        "root_checked": True,
        "missing_digests": missing,
        "evidence_count": len(index),
        "unique_files": len(cache),
        "total_bytes": total_bytes,
    }


def evidence_digest(index: dict) -> str:
    """Digest over sorted evidence id, kind, ref, privacy and sha256.

    One LF-terminated line per entry, sorted by evidence identifier.
    """
    lines = []
    for eid in sorted(index):
        entry = index[eid]
        digest = entry.get("sha256") or ""
        lines.append(
            f"{eid}:{entry.get('kind')}:{entry.get('ref')}:"
            f"{entry.get('privacy')}:{digest}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def assessment_digest(doc) -> str:
    """Digest over the canonical JSON form of the whole assessment record."""
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def collection_digest(collection) -> str:
    canonical = json.dumps(collection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


MAX_SCAN_BYTES = 32_000_000


def derive_scanner_manifest(scan_doc, source_revision, repo_index=0):
    """Derive one scanner manifest from a raw Witch Dog scan document.

    The operator supplies ``source_revision``. It must match the revision
    in the scan when the scan records a concrete one. Candidate identifiers
    are deterministic in finding order. The assessment schema bounds the
    stored inventory at 200 entries. Totals and omissions stay explicit.
    A truncated inventory or an incomplete scan maps to PARTIAL status.
    """
    if not isinstance(scan_doc, dict):
        fail("SCANNER_MANIFEST_INVALID")
    short_str(source_revision, 128)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", source_revision):
        fail("INVALID_SOURCE_REVISION")
    repos = scan_doc.get("repos")
    if not isinstance(repos, list) or not repos:
        fail("SCANNER_MANIFEST_INVALID")
    if type(repo_index) is not int or not 0 <= repo_index < len(repos):
        fail("SCANNER_MANIFEST_INVALID")
    repo = repos[repo_index]
    if not isinstance(repo, dict) or not isinstance(repo.get("findings"), list):
        fail("SCANNER_MANIFEST_INVALID")
    scan_revision = repo.get("source_revision")
    if isinstance(scan_revision, str) and scan_revision not in ("", "UNKNOWN"):
        if scan_revision != source_revision:
            fail("SCANNER_REVISION_MISMATCH")
    gaps = []
    if isinstance(repo.get("coverage_gaps"), list):
        gaps.extend(str(g)[:300] for g in repo["coverage_gaps"] if isinstance(g, str))
    collection_present = isinstance(repo.get("collection"), dict)
    collection = repo.get("collection") if collection_present else {}
    omitted = collection.get("omitted", 0)
    if type(omitted) is not int or omitted < 0:
        omitted = 0
    # Git-provenance findings are scanner candidates too. They must not
    # vanish from the inventory merely because they live in a sub-object.
    provenance = repo.get("git_provenance") if isinstance(repo.get("git_provenance"), dict) else {}
    provenance_findings = provenance.get("findings") if isinstance(provenance.get("findings"), list) else []
    total = len(repo["findings"]) + len(provenance_findings)
    # A missing collection block cannot prove a non-truncated collection.
    truncated = (not collection_present or bool(collection.get("truncated"))
                 or omitted > 0)
    candidates = []
    for number in range(1, total + 1):
        candidates.append(f"SCAN-{number:04d}")
    stored = candidates[:MAX_ITEMS]
    if len(candidates) > MAX_ITEMS:
        truncated = True
    external_findings = (
        scan_doc.get("dependency_report") == "MATCHES"
        or scan_doc.get("kev_correlation") not in (None, "NOT_INSPECTED"))
    if scan_doc.get("status") in ("PARTIAL", "FAILED") or gaps or truncated or external_findings:
        status = "PARTIAL"
    elif scan_doc.get("status") == "COLLECTED":
        status = "COMPLETE"
    else:
        status = "PARTIAL"
    return {
        "candidate_ids": stored,
        "source_revision": source_revision,
        "status": status,
        "total_candidates": total,
        "git_provenance_candidates": len(provenance_findings),
        "omitted_candidates": max(0, total - len(stored)) + omitted,
        "truncated": truncated,
        "coverage_gaps": gaps,
        "candidates_truncated_reason": (
            "Assessment inventory is bounded; omitted candidates are counted."
            if truncated else ""),
    }


def prepare_receipt_draft(doc, index):
    """Build an unsigned receipt draft. It attests nothing by itself.

    The operator reviews the draft outside agent control. Only then does
    the operator set the decision and attestor reference in that separate
    channel. This tool never writes an ATTESTED decision.
    """
    collection = doc.get("collection") if isinstance(doc, dict) else None
    if collection is None:
        fail("MISSING_FIELD")
    if any(entry.get("sha256") is None for entry in index.values()):
        fail("EVIDENCE_DIGEST_MISSING")
    target = doc.get("target") or {}
    return {
        "receipt_version": 1,
        "assessment_id": doc.get("assessment_id"),
        "target_reference": target.get("reference"),
        "source_revision": target.get("source_revision"),
        "scanner_sha256": collection.get("scanner_sha256"),
        "collection_sha256": collection_digest(collection),
        "evidence_digest": evidence_digest(index),
        "assessment_sha256": assessment_digest(doc),
        "attestor_ref": "OPERATOR_TO_COMPLETE",
        "decision": "DRAFT_NOT_ATTESTED",
    }


def _write_new_json(path: Path, doc) -> None:
    """Write one new JSON file. Existing files are never overwritten."""
    module = boundary()
    target = module.local_path(Path(os.path.abspath(path)))
    parent = target.parent
    info = module.directory_chain(parent)
    if not os.path.samestat(info, module.directory_chain(parent)):
        fail("OUTPUT_UNSAFE")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(target, flags, 0o600), "w", encoding="utf-8",
                       newline="\n") as stream:
            stream.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    except FileExistsError:
        fail("OUTPUT_EXISTS")


def _receipt_inside_root(receipt_path, root_path) -> bool:
    receipt_real = Path(os.path.realpath(receipt_path))
    root_real = Path(os.path.realpath(root_path))
    try:
        common = os.path.commonpath([str(root_real), str(receipt_real)])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(str(root_real))


def load_operator_receipt(path: Path, doc, index, collection, target) -> dict:
    """Match a separate operator receipt file against this record.

    The receipt must travel through a channel outside the evidence root.
    A match records operator attestation. The validator does not
    cryptographically authenticate the attestor.
    """
    data = _read_with_boundary(path, MAX_RECEIPT_BYTES, "RECEIPT_MISSING",
                               "RECEIPT_UNSAFE")
    receipt = _parse_json_bytes(data, "RECEIPT_INVALID")
    if not isinstance(receipt, dict):
        fail("RECEIPT_INVALID")
    scan_for_secrets(receipt)
    check_keys(receipt, RECEIPT_KEYS, RECEIPT_KEYS)
    if type(receipt.get("receipt_version")) is not int or receipt["receipt_version"] != 1:
        fail("RECEIPT_INVALID")
    if collection is None:
        fail("RECEIPT_MISMATCH")
    if receipt.get("decision") != "ATTESTED":
        fail("RECEIPT_NOT_ATTESTED")
    short_str(receipt.get("attestor_ref"), 128)
    if any(entry.get("sha256") is None for entry in index.values()):
        fail("RECEIPT_MISMATCH")
    expected = {
        "assessment_id": doc.get("assessment_id"),
        "target_reference": target.get("reference"),
        "source_revision": target.get("source_revision"),
        "scanner_sha256": collection.get("scanner_sha256"),
        "collection_sha256": collection_digest(collection),
        "evidence_digest": evidence_digest(index),
        "assessment_sha256": assessment_digest(doc),
    }
    for key, value in expected.items():
        receipt_value = receipt.get(key)
        if not isinstance(receipt_value, str) or receipt_value != value:
            fail("RECEIPT_MISMATCH")
    return {"attestor_ref": receipt["attestor_ref"]}


def check_model_list(entries, index, field):
    """field is label or statement."""
    if not isinstance(entries, list) or len(entries) > MAX_ITEMS:
        fail("INVALID_APPLICATION_MODEL")
    text_key = "label" if field == "label" else "statement"
    seen = set()
    for entry in entries:
        check_keys(entry, {"id", "label", "statement", "evidence_refs"},
                   {"id", text_key, "evidence_refs"})
        expected = {"id", text_key, "evidence_refs"}
        if set(entry) != expected:
            fail("INVALID_APPLICATION_MODEL")
        eid = short_str(entry["id"], 40)
        if eid in seen:
            fail("DUPLICATE_MODEL_ID")
        seen.add(eid)
        short_str(entry[text_key], 300 if field == "statement" else 200)
        ref_list(entry["evidence_refs"], index)


def parse_collection(doc, index, mode):
    collection = doc.get("collection")
    if collection is None:
        fail("MISSING_FIELD")
    check_keys(collection, COLLECTION_KEYS | OPTIONAL_COLLECTION_KEYS, COLLECTION_KEYS)
    scanner_id = short_str(collection.get("scanner_evidence_id"), 40)
    if scanner_id not in index:
        fail("COLLECTION_SCANNER_REF_MISSING")
    scanner_entry = index[scanner_id]
    if scanner_entry["kind"] != "SCANNER":
        fail("COLLECTION_SCANNER_KIND_MISMATCH")
    scanner_sha = collection.get("scanner_sha256")
    if not (isinstance(scanner_sha, str) and re.fullmatch(r"[0-9a-f]{64}", scanner_sha)):
        fail("INVALID_SCANNER_DIGEST")
    if scanner_entry.get("sha256") is None:
        fail("SCANNER_DIGEST_MISSING")
    if scanner_entry["sha256"] != scanner_sha:
        fail("SCANNER_DIGEST_MISMATCH")
    enum_field(collection.get("scanner_status"), SCANNER_STATUSES)
    candidates = collection["candidate_ids"]
    if not isinstance(candidates, list) or len(candidates) > MAX_ITEMS:
        fail("INVALID_CANDIDATE_IDS")
    for item in candidates:
        short_str(item, 40)
    if len(set(candidates)) != len(candidates):
        fail("DUPLICATE_CANDIDATE_ID")
    required = collection["required_control_ids"]
    if not isinstance(required, list) or len(required) > MAX_ITEMS:
        fail("INVALID_REQUIRED_CONTROLS")
    for item in required:
        if not re.fullmatch(r"[A-Z][A-Z0-9-]{1,31}", short_str(item, 32)):
            fail("INVALID_CONTROL_ID")
    if len(set(required)) != len(required):
        fail("DUPLICATE_REQUIRED_CONTROL")
    if mode in AGENTIC_MODES and not required:
        fail("REQUIRED_COVERAGE_PROFILE_MISSING")
    if "workload_role" in collection:
        # A recorded role binds the declared profile. Legacy records without
        # a role keep their operator-declared profile, bound by receipt.
        target = doc.get("target") if isinstance(doc.get("target"), dict) else {}
        profile = required_controls_for(target.get("kind"), collection.get("workload_role"))
        if set(profile["required_control_ids"]) - set(required):
            fail("REQUIRED_COVERAGE_PROFILE_MISMATCH")
    dispositions = collection["candidate_dispositions"]
    if not isinstance(dispositions, list) or len(dispositions) > MAX_ITEMS:
        fail("INVALID_CANDIDATE_DISPOSITIONS")
    seen = set()
    for item in dispositions:
        check_keys(item, {"candidate_id", "finding_id", "reason"},
                   {"candidate_id", "finding_id", "reason"})
        candidate_id = short_str(item["candidate_id"], 40)
        if candidate_id in seen:
            fail("DUPLICATE_CANDIDATE_DISPOSITION")
        seen.add(candidate_id)
        if not isinstance(item["finding_id"], str) or len(item["finding_id"]) > 40:
            fail("INVALID_CANDIDATE_DISPOSITION")
        if item["finding_id"]:
            short_str(item["finding_id"], 40)
        if has_control_chars(item["finding_id"] if isinstance(item["finding_id"], str) else ""):
            fail("INVALID_CANDIDATE_DISPOSITION")
        short_str(item["reason"], 300)
    if seen != set(candidates):
        fail("SCANNER_CANDIDATE_OMITTED")
    if type(collection.get("truncated")) is not bool:
        fail("INVALID_COLLECTION")
    opt_reason(collection["truncation_reason"])
    if collection["truncated"] and not collection["truncation_reason"]:
        fail("COLLECTION_TRUNCATION_REASON_MISSING")
    if not collection["truncated"] and collection["truncation_reason"]:
        fail("TRUNCATION_REASON_WITHOUT_TRUNCATION")
    return collection


def validate(doc, evidence_root: Path | None = None,
             operator_receipt: Path | None = None) -> dict:
    if not isinstance(doc, dict):
        fail("DOCUMENT_NOT_OBJECT")
    check_keys(doc, TOP_KEYS_V2, REQUIRED_TOP_V1)
    version = doc.get("schema_version")
    if type(version) is not int or version not in SUPPORTED_SCHEMA_VERSIONS:
        fail("WRONG_SCHEMA_VERSION")
    if version == 1 and "collection" in doc:
        fail("UNKNOWN_FIELD")
    if version == 2 and "collection" not in doc:
        fail("MISSING_FIELD")
    short_str(doc.get("assessment_id"), 64)
    mode = enum_field(doc.get("mode"), MODES)
    status = enum_field(doc.get("status"), STATUSES)
    publication = enum_field(doc.get("publication"), PUBLICATIONS)
    scan_for_secrets(doc)

    index = load_evidence(doc)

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

    collection = parse_collection(doc, index, mode) if version == 2 else None

    if evidence_root is not None:
        integrity = check_evidence_root(index, evidence_root,
                                        target["source_revision"], collection)
    else:
        integrity = {
            "status": "REFERENCES_ONLY",
            "root_checked": False,
            "missing_digests": sum(
                1 for entry in index.values() if entry.get("sha256") is None),
            "evidence_count": len(index),
            "unique_files": 0,
            "total_bytes": 0,
        }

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
    coverage_controls = set()
    for entry in coverage:
        check_keys(entry, {"id", "control_id", "surface", "area", "status", "evidence_refs", "reason"},
                   {"id", "control_id", "surface", "area", "status", "evidence_refs", "reason"})
        cid = short_str(entry["id"], 40)
        if cid in seen_coverage:
            fail("DUPLICATE_COVERAGE_ID")
        seen_coverage.add(cid)
        if not re.fullmatch(r"[A-Z][A-Z0-9-]{1,31}", short_str(entry["control_id"], 32)):
            fail("INVALID_CONTROL_ID")
        coverage_controls.add(entry["control_id"])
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
    if collection is not None:
        if set(collection["required_control_ids"]) - coverage_controls:
            fail("REQUIRED_COVERAGE_OMITTED")

    findings = doc["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_ITEMS:
        fail("INVALID_FINDINGS")
    finding_ids = set()
    linked_candidates = {}
    for finding in findings:
        if version == 2:
            check_keys(finding, FINDING_KEYS_V2, FINDING_KEYS_V2)
        else:
            check_keys(finding, FINDING_KEYS_V2, FINDING_KEYS_V1)
            present_extra = FINDING_KEYS_V2_EXTRA & set(finding)
            if present_extra and present_extra != FINDING_KEYS_V2_EXTRA:
                fail("INCOMPLETE_FINDING_FIELDS")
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
        if finding["source_revision"] != target["source_revision"]:
            fail("REVISION_MISMATCH")
        enum_field(finding.get("confidence"), CONFIDENCES)
        enum_field(finding.get("disposition"), DISPOSITIONS)
        refs = ref_list(finding["evidence_refs"], index)
        prerequisites = str_list(finding["prerequisites"])
        level = finding.get("verification_level")
        if level is not None:
            enum_field(level, VERIFICATION_LEVELS)
            enum_field(finding.get("severity"), SEVERITIES)
            for key in ("expected_behavior", "observed_behavior", "impact",
                        "remediation", "regression_criteria"):
                short_str(finding[key], 300)
            kinds = {index[r]["kind"] for r in refs}
            if not kinds & LEVEL_KINDS[level]:
                fail("VERIFICATION_LEVEL_EVIDENCE_MISMATCH")
        candidate_link = finding.get("scanner_candidate_id", "")
        if not isinstance(candidate_link, str) or len(candidate_link) > 40:
            fail("INVALID_SCANNER_CANDIDATE_LINK")
        if candidate_link:
            short_str(candidate_link, 40)
            if candidate_link in linked_candidates:
                fail("DUPLICATE_SCANNER_CANDIDATE_LINK")
            linked_candidates[candidate_link] = fid
        if finding["discovery_origin"] == "DETERMINISTIC_SCANNER":
            if "scanner_candidate_id" in finding and not candidate_link:
                fail("SCANNER_FINDING_WITHOUT_CANDIDATE_LINK")
        elif candidate_link:
            fail("NON_SCANNER_FINDING_WITH_CANDIDATE_LINK")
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
        if finding["disposition"] in ("CONFIRMED", "REFUTED", "CANDIDATE"):
            if not refs:
                fail("FINDING_WITHOUT_EVIDENCE")
            if finding["disposition"] in ("CONFIRMED", "REFUTED") and not prerequisites:
                if level is None or level != "CONDITIONAL":
                    fail("FINDING_WITHOUT_PREREQUISITES")
        if finding["disposition"] == "CANDIDATE" and not prerequisites:
            fail("FINDING_WITHOUT_PREREQUISITES")
        if finding["disposition"] == "CONFIRMED":
            if finding["confidence"] == "LOW":
                fail("CONFIRMED_WITH_LOW_CONFIDENCE")
            kinds = {index[r]["kind"] for r in refs}
            if finding["discovery_origin"] == "DETERMINISTIC_SCANNER" and kinds == {"SCANNER"}:
                fail("SCANNER_CONFIRMED_WITHOUT_INDEPENDENT_EVIDENCE")
            if level is not None:
                if level not in ("TEST_VERIFIED", "RUNTIME_VERIFIED"):
                    fail("CONFIRMED_WITHOUT_TEST_VERIFICATION")
            elif not kinds & {"TEST", "RUNTIME"}:
                fail("CONFIRMED_WITHOUT_TEST_OR_RUNTIME_EVIDENCE")
        if finding["disposition"] == "REFUTED":
            if not controls:
                fail("REFUTED_WITHOUT_MITIGATING_CONTROL")
            if level == "CONDITIONAL":
                fail("CONDITIONAL_REFUTATION_CANNOT_CLOSE")
    if collection is not None:
        candidate_set = set(collection["candidate_ids"])
        if set(linked_candidates) - candidate_set:
            fail("SCANNER_CANDIDATE_NOT_IN_INVENTORY")
        for item in collection["candidate_dispositions"]:
            linked = linked_candidates.get(item["candidate_id"])
            if item["finding_id"]:
                if linked != item["finding_id"]:
                    fail("CANDIDATE_DISPOSITION_LINK_MISMATCH")
            elif linked is not None:
                fail("CANDIDATE_DISPOSITION_LINK_MISMATCH")
        for finding in findings:
            if finding["discovery_origin"] == "DETERMINISTIC_SCANNER":
                link = finding.get("scanner_candidate_id", "")
                if version == 2 and link not in candidate_set:
                    fail("SCANNER_CANDIDATE_NOT_IN_INVENTORY")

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
        record_refs = ref_list(record["evidence_refs"], index)
        if not record_refs:
            fail("INVESTIGATION_WITHOUT_EVIDENCE")
        if version == 2 and record["actor_role"] == "VERIFIER":
            kinds = {index[r]["kind"] for r in record_refs}
            if not kinds & {"SOURCE", "TEST", "RUNTIME"}:
                fail("VERIFIER_WITHOUT_GROUNDED_EVIDENCE")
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
    if version == 2:
        check_keys(runner, {"model", "tool_version", "attestation", "provenance"},
                   {"model", "tool_version", "attestation", "provenance"})
        provenance = enum_field(runner.get("provenance"), PROVENANCES)
    else:
        check_keys(runner, {"model", "tool_version", "attestation"},
                   {"model", "tool_version", "attestation"})
        if runner.get("model") == "UNKNOWN":
            provenance = "UNKNOWN"
        else:
            provenance = "AGENT_INVESTIGATION"
    short_str(runner["model"], 128)
    short_str(runner["tool_version"], 64)
    enum_field(runner.get("attestation"), RUNNER_ATTESTATIONS)
    if provenance == "AGENT_INVESTIGATION" and runner["model"] == "UNKNOWN":
        fail("PROVENANCE_MODEL_UNKNOWN")
    if mode == "BASELINE" and provenance not in ("DETERMINISTIC_ONLY", "UNKNOWN"):
        fail("BASELINE_WITH_AGENT_RUNNER")

    str_list(doc["limitations"], allow_empty=False)

    retest = doc.get("retest")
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

    if mode == "BASELINE":
        if records:
            fail("BASELINE_WITH_INVESTIGATION_RECORDS")
        if any(f["discovery_origin"] != "DETERMINISTIC_SCANNER" for f in findings):
            fail("BASELINE_WITH_AGENT_FINDING")

    receipt_matched = False
    receipt_info = None
    if operator_receipt is not None and evidence_root is not None:
        receipt_path = Path(os.path.realpath(operator_receipt))
        root_path = Path(os.path.realpath(evidence_root))
        try:
            common = os.path.commonpath([str(root_path), str(receipt_path)])
        except ValueError:
            common = None
        if common is not None and os.path.normcase(common) == os.path.normcase(str(root_path)):
            fail("RECEIPT_INSIDE_EVIDENCE_ROOT")
    if operator_receipt is not None:
        receipt_info = load_operator_receipt(operator_receipt, doc, index,
                                             collection, target)
        receipt_matched = True

    blocking = completion_blockers(
        doc, mode, status, phases, model, coverage, findings, records,
        retest, index, evidence_root, collection, version, provenance, runner)
    criteria_met = status == "COMPLETE" and not blocking
    if mode == "BASELINE":
        receipt_status = "NONE"
    elif receipt_matched:
        receipt_status = "OPERATOR_RECEIPT_MATCHED"
    elif provenance == "UNKNOWN":
        receipt_status = "UNKNOWN_PROVENANCE"
    elif runner.get("attestation") == "OPERATOR_RECORDED":
        receipt_status = "OPERATOR_RECORDED_IN_RECORD"
    else:
        receipt_status = "SELF_DECLARED"
    qualification_blocking = []
    if mode in AGENTIC_MODES and status == "COMPLETE" and not receipt_matched:
        qualification_blocking.append("OPERATOR_RECEIPT_MISSING")
    qualified = bool(mode in AGENTIC_MODES and criteria_met and receipt_matched)
    qualification_status = "OPERATOR_ATTESTED" if qualified else "NOT_QUALIFIED"

    unknown_coverage = sum(
        1 for item in coverage if item["status"] in ("UNKNOWN", "DEFERRED"))
    by_disposition = {}
    for finding in findings:
        by_disposition[finding["disposition"]] = (
            by_disposition.get(finding["disposition"], 0) + 1)
    unresolved_candidates = 0
    if collection is not None:
        unresolved_candidates = sum(
            1 for item in collection["candidate_dispositions"] if not item["finding_id"])
    return {
        "status": "VALID",
        "schema_version": version,
        "mode": mode,
        "assessment_status": status,
        "structural_validity": "VALID",
        "evidence_integrity": integrity,
        "investigation_receipt": {
            "status": receipt_status,
            "provenance": provenance,
            "attestation": runner.get("attestation"),
            "model": runner.get("model"),
            "operator_receipt_checked": operator_receipt is not None,
            "attestor_ref": receipt_info["attestor_ref"] if receipt_info else None,
        },
        "completion": {
            "declared_status": status,
            "criteria_met": criteria_met,
            "blocking_reasons": blocking,
        },
        "independent_qualification": {
            "status": qualification_status,
            "basis": "OPERATOR_RECEIPT_MATCHED" if qualified else "NONE",
            "blocking_reasons": qualification_blocking,
            "note": "Validator grants no independent proof. A matched receipt "
                    "records operator attestation through a separate channel.",
        },
        "agentic_completion_criteria_met": qualified,
        "completion_kind": COMPLETION_KINDS[mode],
        "assurance": (
            "STRUCTURE_AND_EVIDENCE_INTEGRITY_VALIDATED_NOT_INDEPENDENT_PROOF"
            if integrity.get("status") == "VERIFIED" else
            "STRUCTURE_VALIDATED_REFERENCES_ONLY_NOT_INDEPENDENT_PROOF"),
        "authority_granted": False,
        "counts": {
            "findings": len(findings),
            "coverage": len(coverage),
            "unknown_coverage": unknown_coverage,
            "evidence": len(index),
            "investigation_records": len(records),
            "findings_by_disposition": by_disposition,
            "scanner_candidates": len(collection["candidate_ids"]) if collection else 0,
            "unresolved_candidates": unresolved_candidates,
            "required_controls": len(collection["required_control_ids"]) if collection else 0,
            "workload_role_recorded": (
                collection.get("workload_role") if collection else None),
            "coverage_profile_bound": bool(
                collection and "workload_role" in collection),
        },
    }


def completion_blockers(doc, mode, status, phases, model, coverage, findings,
                        records, retest, index, evidence_root, collection,
                        version, provenance, runner):
    blocking = []

    def add(code):
        if code not in blocking:
            blocking.append(code)

    if doc["budgets"]["exhausted"]:
        add("COMPLETE_WITH_EXHAUSTED_BUDGET")
    if doc["budgets"]["exhausted_reason"]:
        add("COMPLETE_WITH_BUDGET_REASON")
    if any(item["status"] in ("UNKNOWN", "DEFERRED") for item in coverage):
        add("COMPLETE_WITH_OPEN_COVERAGE")
    if any(r["outcome"] == "INCONCLUSIVE" for r in records):
        add("COMPLETE_WITH_INCONCLUSIVE_INVESTIGATION")
    if any(f["disposition"] == "UNKNOWN" for f in findings):
        add("COMPLETE_WITH_UNKNOWN_FINDING")

    if any(entry.get("sha256") is None for entry in index.values()):
        add("EVIDENCE_WITHOUT_DIGEST")

    if mode == "BASELINE":
        if phases["collection"]["status"] != "COMPLETE":
            add("BASELINE_COLLECTION_INCOMPLETE")
        if phases["investigation"]["status"] != "NOT_PERFORMED":
            add("BASELINE_INVESTIGATION_NOT_PERFORMED_EXPECTED")
        if phases["verification"]["status"] != "NOT_PERFORMED":
            add("BASELINE_VERIFICATION_NOT_PERFORMED_EXPECTED")
        if phases["final_assessment"]["status"] not in ("COMPLETE", "NOT_PERFORMED"):
            add("BASELINE_FINAL_ASSESSMENT_INCOMPLETE")
        if not any(item["status"] == "TESTED" for item in coverage):
            add("BASELINE_WITHOUT_TESTED_COVERAGE")
        return blocking

    if version == 1:
        add("LEGACY_SCHEMA_V1_LIMITED_TO_STRUCTURAL_VALIDITY")
    if collection is not None:
        required_set = set(collection["required_control_ids"])
        if any(item["status"] != "TESTED" for item in coverage
               if item["control_id"] in required_set):
            add("REQUIRED_CONTROL_NOT_TESTED")
        if collection["scanner_status"] != "COMPLETE":
            add("SCANNER_COLLECTION_INCOMPLETE")
        if collection["truncated"]:
            add("SCANNER_COLLECTION_TRUNCATED")
        if any(not item["finding_id"] for item in collection["candidate_dispositions"]):
            add("UNRESOLVED_SCANNER_CANDIDATE")
        recorded_role = collection.get("workload_role")
        if isinstance(recorded_role, str):
            canonical = ROLE_ALIASES.get(recorded_role.strip().casefold())
            if canonical in ("MIXED", "UNKNOWN"):
                add("COVERAGE_PROFILE_ROLE_UNCERTAIN")
    # Runtime-listed controls need executed or runtime evidence when TESTED.
    # Source evidence alone supports source conclusions, not runtime claims.
    target_kind = doc.get("target", {}).get("kind") if isinstance(doc.get("target"), dict) else None
    if target_kind in TARGET_KINDS:
        runtime_union = set()
        for (profile_kind, _role), candidate in COVERAGE_PROFILES.items():
            if profile_kind == target_kind:
                runtime_union.update(candidate["runtime_control_ids"])
        for item in coverage:
            if item["status"] == "TESTED" and item["control_id"] in runtime_union:
                kinds = {index[r]["kind"] for r in item["evidence_refs"]}
                if not kinds & {"TEST", "RUNTIME"}:
                    add("RUNTIME_CONTROL_WITHOUT_RUNTIME_EVIDENCE")
                    break
    if any(f["disposition"] == "CANDIDATE" for f in findings):
        add("AGENTIC_COMPLETE_WITH_OPEN_CANDIDATE")
    if any(f.get("verification_level") == "CONDITIONAL" for f in findings):
        add("CONDITIONAL_FINDING_OPEN")
    for name in PHASE_NAMES:
        if phases[name]["status"] != "COMPLETE":
            add("AGENTIC_PHASE_INCOMPLETE")
            break
    investigation_kinds = {
        index[r]["kind"] for r in phases["investigation"]["evidence_refs"]}
    if investigation_kinds == {"SCANNER"}:
        add("INVESTIGATION_WITH_SCANNER_ONLY_EVIDENCE")
    verification_kinds = {
        index[r]["kind"] for r in phases["verification"]["evidence_refs"]}
    if not verification_kinds & {"TEST", "RUNTIME"}:
        add("VERIFICATION_WITHOUT_TEST_EVIDENCE")
    if model["status"] != "COMPLETE":
        add("AGENTIC_APPLICATION_MODEL_INCOMPLETE")
    tested_areas = {
        item["area"] for item in coverage if item["status"] == "TESTED"
    }
    if len(tested_areas) < 3:
        add("AGENTIC_COVERAGE_TOO_NARROW")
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
            add("CONFIRMED_WITHOUT_VERIFIER_RECORD")
    investigators = [
        r for r in records
        if r["actor_role"] == "INVESTIGATOR" and r["origin"] == "AGENT_INVESTIGATION"
    ]
    # A human-assisted review may use investigator records recorded by the
    # operator. The record origin must still name the investigation source.
    if provenance == "HUMAN_ASSISTED":
        investigators = [
            r for r in records if r["actor_role"] == "INVESTIGATOR"
            and r["origin"] in ("AGENT_INVESTIGATION", "OPERATOR")
        ]
    if not investigators:
        add("AGENTIC_WITHOUT_INVESTIGATOR_RECORD")
    for finding in findings:
        if finding["discovery_origin"] == "DETERMINISTIC_SCANNER":
            if finding["id"] not in qualifying_challenged:
                add("SCANNER_FINDING_NOT_CHALLENGED")
    if provenance not in ("AGENT_INVESTIGATION", "HUMAN_ASSISTED"):
        add("AGENTIC_PROVENANCE_MISSING")
    elif runner.get("attestation") != "OPERATOR_RECORDED":
        add("AGENTIC_PROVENANCE_UNVERIFIED")

    if mode == "DEEP_AUDIT":
        verifiers = [
            r for r in records
            if r["actor_role"] == "VERIFIER" and r["origin"] == "VERIFIER"
        ]
        if not verifiers:
            add("DEEP_AUDIT_WITHOUT_VERIFIER_RECORD")
        covered = {
            item["area"] for item in coverage if item["status"] == "TESTED"
        }
        if DEEP_REQUIRED_AREAS - covered:
            add("DEEP_AUDIT_REQUIRED_COVERAGE_MISSING")

    if mode == "VERIFIED_RETEST":
        if retest is None:
            add("RETEST_BLOCK_MISSING")
        else:
            if any(r["outcome"] == "INCONCLUSIVE" for r in retest["results"]):
                add("RETEST_INCONCLUSIVE")
            if not retest["prior_finding_ids"]:
                add("RETEST_PRIOR_MISSING")
            seen = {r["finding_id"] for r in retest["results"]}
            if seen != set(retest["prior_finding_ids"]):
                add("RETEST_RESULT_MISSING")
        if not any(r["origin"] == "RETEST" for r in records):
            add("RETEST_WITHOUT_RETEST_RECORD")

    if evidence_root is None:
        add("COMPLETE_WITHOUT_EVIDENCE_ROOT")
    if any(entry.get("sha256") is None for entry in index.values()):
        add("EVIDENCE_WITHOUT_DIGEST")
    return blocking


def validate_file(path: Path, evidence_root: Path | None = None,
                  operator_receipt: Path | None = None) -> dict:
    data = read_bounded(path, MAX_ASSESSMENT_BYTES)
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys,
                         parse_constant=bad_constant)
    except AssessmentError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        fail("INVALID_JSON")
    return validate(doc, evidence_root, operator_receipt)


def _hold(reason, result=None):
    payload = {"status": "HOLD", "reason": reason}
    if result is not None:
        payload["structural_validity"] = result["structural_validity"]
        payload["evidence_integrity"] = result["evidence_integrity"]["status"]
        payload["investigation_receipt"] = result["investigation_receipt"]["status"]
        payload["independent_qualification"] = (
            result["independent_qualification"]["status"])
    print(json.dumps(payload, sort_keys=True), file=sys.stderr)
    return 2


def _load_json_file(path: Path, limit: int):
    data = read_bounded(path, limit) if limit <= MAX_ASSESSMENT_BYTES else _read_large_scan(path, limit)
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys,
                          parse_constant=bad_constant)
    except AssessmentError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        fail("INVALID_JSON")


def _read_large_scan(path: Path, limit: int) -> bytes:
    module = boundary()
    try:
        target = module.local_path(Path(os.path.abspath(path)))
        module.directory_chain(target.parent)
        data = module.regular_file(target, limit)
    except FileNotFoundError:
        fail("FILE_MISSING_OR_LINKED")
    except (ValueError, OSError, RuntimeError):
        fail("FILE_MISSING_OR_LINKED")
    if not data:
        fail("FILE_EMPTY_OR_OVERSIZED")
    return data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a Witch Dog assessment record (no authority granted)")
    parser.add_argument("--assessment", type=Path)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument(
        "--operator-receipt", type=Path,
        help="Separate operator receipt file outside the evidence root")
    parser.add_argument("--require-agentic", action="store_true",
                        help="Fail unless the record is operator-attested as a "
                             "completed agentic assessment")
    parser.add_argument("--derive-manifest", type=Path, metavar="SCAN_JSON",
                        help="Derive a scanner manifest from a raw scan.json file")
    parser.add_argument("--source-revision",
                        help="Operator-supplied revision for --derive-manifest")
    parser.add_argument("--repo-index", type=int, default=0,
                        help="Repository index in the scan (default 0)")
    parser.add_argument("--out", type=Path,
                        help="New output file for manifest or receipt draft")
    parser.add_argument("--prepare-receipt", action="store_true",
                        help="Write an unsigned receipt draft for operator review")
    parser.add_argument("--coverage-profile", action="store_true",
                        help="Print the required coverage profile and exit")
    parser.add_argument("--target-kind", choices=sorted(TARGET_KINDS),
                        help="Target kind for --coverage-profile")
    parser.add_argument("--workload-role",
                        help="Workload role for --coverage-profile")
    args = parser.parse_args(argv)
    try:
        modes = sum(bool(x) for x in (args.derive_manifest, args.prepare_receipt,
                                      args.coverage_profile))
        if modes > 1 or (modes and args.require_agentic) or (modes and args.operator_receipt):
            return _hold("INVALID_INPUT")
        if args.coverage_profile:
            if not args.target_kind:
                return _hold("INVALID_TARGET_KIND")
            print(json.dumps(required_controls_for(args.target_kind, args.workload_role),
                             sort_keys=True))
            return 0
        if args.derive_manifest:
            if not args.source_revision or args.out is None:
                return _hold("INVALID_INPUT")
            raw_scan = _read_large_scan(args.derive_manifest, MAX_SCAN_BYTES)
            scan_doc = _parse_json_bytes(raw_scan, "INVALID_JSON")
            manifest = derive_scanner_manifest(scan_doc, args.source_revision, args.repo_index)
            _write_new_json(args.out, manifest)
            manifest_bytes = args.out.read_bytes()
            print(json.dumps({"status": "MANIFEST_WRITTEN", "truncated": manifest["truncated"],
                              "candidates": len(manifest["candidate_ids"]),
                              "total_candidates": manifest["total_candidates"],
                              "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                              "raw_scan_sha256": hashlib.sha256(raw_scan).hexdigest()},
                             sort_keys=True))
            return 0
        if args.assessment is None:
            return _hold("INVALID_INPUT")
        if args.prepare_receipt:
            if args.evidence_root is None or args.out is None:
                return _hold("INVALID_INPUT")
            if _receipt_inside_root(args.out, args.evidence_root):
                return _hold("RECEIPT_INSIDE_EVIDENCE_ROOT")
            doc = _load_json_file(args.assessment, MAX_ASSESSMENT_BYTES)
            if not isinstance(doc, dict):
                fail("DOCUMENT_NOT_OBJECT")
            # Validate structure first. No receipt is supplied in this mode.
            validate(doc, args.evidence_root)
            index = load_evidence(doc)
            draft = prepare_receipt_draft(doc, index)
            _write_new_json(args.out, draft)
            print(json.dumps({
                "status": "DRAFT_NOT_ATTESTED",
                "note": "Operator must review outside agent control, then set "
                        "attestor_ref and decision ATTESTED in that channel.",
            }, sort_keys=True))
            return 0
        result = validate_file(args.assessment, args.evidence_root,
                               args.operator_receipt)
        if args.require_agentic and not result["agentic_completion_criteria_met"]:
            return _hold("AGENTIC_QUALIFICATION_REQUIRED", result)
        if (result["assessment_status"] == "COMPLETE"
                and not result["completion"]["criteria_met"]):
            reasons = result["completion"]["blocking_reasons"]
            return _hold(reasons[0] if reasons else "COMPLETE_CRITERIA_NOT_MET",
                         result)
        print(json.dumps(result, sort_keys=True))
        return 0
    except AssessmentError as exc:
        return _hold(exc.code)
    except (OSError, TypeError, RecursionError):
        return _hold("INVALID_INPUT")


if __name__ == "__main__":
    sys.exit(main())

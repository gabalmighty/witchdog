#!/usr/bin/env python3
"""Merge privacy-minimized VAPT stage results without overstating assurance."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

from vapt import load_scope, normalize_zap, private_output, write_private, safe

MAX_REPORT = 2_000_000
MAX_PRIOR_FINDINGS = 200
PRIOR_ID = re.compile(r"F-[A-Z0-9]{1,24}")
PRIOR_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
HIGH_IMPACT = [
    "authentication and account recovery",
    "role/object/tenant authorization",
    "session and CSRF",
    "injection and input validation",
    "file upload and SSRF",
    "business workflow and financial integrity",
    "data protection and privacy",
    "running deployment and exploit prerequisites",
]

def load_optional(path: Path) -> dict | None:
    if path.is_symlink():
        raise ValueError("Evidence file cannot be a symlink")
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_size > MAX_REPORT:
        raise ValueError("Evidence file missing regular-file integrity/size gate")
    data = json.loads(path.read_text("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Evidence must be a JSON object")
    return data


def carry_forward(path: Path, engagement_id: str, digest: str) -> tuple[str, list[dict]]:
    """Import only opaque IDs and risk; no scan result can close a prior finding."""
    register = load_optional(path)
    if register is None:
        return "NOT_REVIEWED_NO_PRIVATE_REGISTER", []
    if (set(register) != {"schema_version", "engagement_id", "scope_sha256", "open_findings"}
            or type(register["schema_version"]) is not int or register["schema_version"] != 1
            or register["engagement_id"] != engagement_id or register["scope_sha256"] != digest):
        raise ValueError("Prior-finding register does not match this engagement")
    rows = register["open_findings"]
    if not isinstance(rows, list) or len(rows) > MAX_PRIOR_FINDINGS:
        raise ValueError("Invalid prior-finding list")
    seen = set()
    kept = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "severity"}:
            raise ValueError("Invalid prior-finding entry")
        finding_id = row["id"]
        if (not isinstance(finding_id, str) or not PRIOR_ID.fullmatch(finding_id)
                or finding_id in seen or row["severity"] not in PRIOR_SEVERITIES):
            raise ValueError("Invalid or duplicate prior finding")
        seen.add(finding_id)
        kept.append({"id": finding_id, "severity": row["severity"],
                     "status": "OPEN_PENDING_INDEPENDENT_RETEST"})
    return "OPERATOR_REGISTER_IMPORTED_NOT_RETESTED", sorted(kept, key=lambda row: row["id"])

def produce(scope_file: Path, output: Path) -> dict:
    scope, _, digest = load_scope(scope_file)
    out = private_output(output)
    manifest = load_optional(out / "manifest.json")
    if manifest and (manifest.get("scope_sha256") != digest or
                     manifest.get("engagement_id") != scope["id"]):
        raise ValueError("Engagement/manifest digest conflict")
    if manifest:
        zap_plan = out / "zap-plan.yaml"
        if (not zap_plan.is_file() or
                manifest.get("plan_sha256") != hashlib.sha256(zap_plan.read_bytes()).hexdigest()):
            raise ValueError("ZAP plan changed after evidence approval")
    zap = load_optional(out / "zap-sanitized.json")
    authz = load_optional(out / "authz-status-matrix.json")
    baseline = load_optional(out / "report.json")
    if zap and zap.get("source_digest") != digest:
        raise ValueError("ZAP summary belongs to a different engagement")
    if authz and authz.get("source_scope_sha256") != digest:
        raise ValueError("Synthetic role evidence is for another engagement")
    if baseline and baseline.get("origin") != scope["target"]:
        raise ValueError("Baseline origin is from a different engagement")
    zap_attribution = (zap.get("execution_attribution", "EXTERNAL_UNVERIFIED")
                       if zap else "NOT_ATTESTED")
    runner_parity = False
    if zap_attribution == "RUNNER_RECORDED":
        # A stale or edited normalized file is not a runner receipt. Re-derive
        # from private input without overwriting the input or normalizing output.
        derived = normalize_zap(scope_file, out, persist=False)
        if derived["execution_attribution"] != "RUNNER_RECORDED" or derived != zap:
            raise ValueError("ZAP summary no longer matches private runner evidence")
        runner_parity = True
    state = manifest.get("execution_state", "NOT_RUN") if manifest else "NOT_RUN"
    if runner_parity and state == "COMPLETE":
        zap_stage = "EXECUTED"
    elif runner_parity and state == "COMPLETE_WITH_WARNINGS":
        zap_stage = "EXECUTED_WITH_WARNINGS"
    elif zap:
        zap_stage = "EXTERNAL_UNVERIFIED"
    elif state.startswith("HELD"):
        zap_stage = "HELD"
    elif state in ("STARTED", "PARTIAL", "COMPLETE", "COMPLETE_WITH_WARNINGS"):
        zap_stage = "PARTIAL"
    else:
        zap_stage = "NOT_RUN"
    stages = {
        "baseline": ("EXECUTED" if baseline and baseline.get("state") == "OBSERVED"
                     else "NOT_RUN"),
        "zap": zap_stage,
        "synthetic_authz": ("EXECUTED" if authz and
                            authz.get("status") == "COMPLETED_WITH_EXPECTED_STATUSES"
                            else "PARTIAL" if authz else "NOT_RUN"),
        "source_review": "NOT_ATTESTED",
        "manual_vapt": "NOT_ATTESTED",
        "running_deployment_retest": "NOT_ATTESTED",
    }
    results = authz.get("results", []) if authz else []
    suspects = [x for x in results if x.get("verdict") == "REVIEW_UNEXPECTED_RESPONSE"]
    alerts = zap.get("alerts", []) if zap else []
    register_status, prior_open = carry_forward(out / "prior-open-findings.json", scope["id"], digest)
    output_dict = {
        "schema_version": 1,
        "engagement_id": scope["id"], "scope_sha256": digest,
        "target": scope["target"], "mode": scope["mode"],
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "assurance": "SCOPED_VAPT_PARTIAL",
        "stages": stages,
        "dynamic_scanner_candidates": len(alerts),
        "zap_execution_attribution": zap_attribution,
        "zap_integrity_status": zap.get("integrity_status", "UNKNOWN") if zap else "NOT_RUN",
        "prior_audit_findings": register_status,
        "prior_open_findings": prior_open,
        "synthetic_authz_unexpected_statuses": len(suspects),
        "untested_high_impact": HIGH_IMPACT,
        "findings": [
            {"engine": "ZAP", "name": safe(a.get("name", "Unknown alert"), 130),
             "risk_label": safe(a.get("risk", "UNKNOWN"), 60),
             "status": "CANDIDATE_NEEDS_INDEPENDENT_VALIDATION"}
            for a in alerts[:100]
        ] + [
            {"engine": "SYNTHETIC_AUTHZ", "name": safe(x.get("case_id", "unknown"), 100),
             "risk_label": "REVIEW", "status": "STATUS_MISMATCH_REQUIRES_INDEPENDENT_VALIDATION"}
            for x in suspects[:100]
        ],
        "limitations": [
            "Coverage is scoped to approved paths and tools, not a full application assessment.",
            "No independent verification of ZAP alerts or authz mismatch is implied.",
            "Direct external -autorun runs are UNVERIFIED without a matching runner receipt and cannot be upgraded by editing a manifest.",
            "ZAP code 2 can represent a completed plan with warnings; root-cause review is still required.",
            "An app can retain historical Critical findings even if the new scan finds none.",
            "Raw private ZAP reports can contain sensitive response content; do not upload to LLM.",
            "External network guard, real synthetic data and recovery snapshots are operator attestations.",
            "No production deployment patch/closure can be established from this report.",
        ],
    }
    write_private(out, "vapt-assessment.json", json.dumps(output_dict, indent=2) + "\n")
    lines = [
        "# Witch Dog — scoped agentic VAPT assessment",
        "",
        "**Assurance: SCOPED_VAPT_PARTIAL. Not a complete professional penetration-test signoff.**",
        "",
        "- Engagement: " + safe(scope["id"]),
        "- Scope: " + safe(scope["target"]),
        "- Testing mode: " + safe(scope["mode"]),
        "- UTC: " + output_dict["generated_utc"],
        "",
        "## Executed stages",
        "",
        "| Stage | Status |",
        "|---|---|",
    ]
    for key, value in stages.items():
        lines.append("| " + safe(key) + " | " + safe(value) + " |")
    lines += [
        "", "## Evidence requiring review", "",
        "- ZAP execution attribution: " + safe(zap_attribution),
        "- Dynamic scanner alerts (unverified candidates): " + str(len(alerts)),
        "- Synthetic authorization status mismatches (unverified): " + str(len(suspects)),
        "", "| Engine | Candidate | Risk hint | Verification |",
        "|---|---|---|---|",
    ]
    for f in output_dict["findings"]:
        lines.append("| " + safe(f["engine"]) + " | " + safe(f["name"]) +
                     " | " + safe(f["risk_label"]) + " | " + safe(f["status"]) + " |")
    lines += ["", "## Historical findings", "", "- Register: " + register_status]
    lines += ["- " + row["id"] + " (" + row["severity"] + "): " + row["status"]
              for row in prior_open]
    lines += ["", "## Untested or unverified high-impact areas", ""]
    lines += ["- " + item + " — UNKNOWN without separate authorized evidence"
              for item in HIGH_IMPACT]
    lines += ["", "## Gatekeeper notes", ""]
    lines += ["- " + item for item in output_dict["limitations"]]
    lines += ["", "Prior independent findings must be carried forward privately until directly retested.",
              "Only the owner/qualified reviewer can sign off complete WSTG/ASVS verification.",
              ""]
    write_private(out, "vapt-assessment.md", "\n".join(lines))
    return output_dict

def main():
    p = argparse.ArgumentParser(description="Assemble privacy-minimized VAPT stage assessment")
    p.add_argument("--scope", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    try:
        result = produce(args.scope, args.output)
        print("Witch Dog scoped assessment written privately; candidates=" +
              str(len(result["findings"])) + "; assurance=" + result["assurance"])
        return 0
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print("Witch Dog report HOLD: " + safe(exc), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

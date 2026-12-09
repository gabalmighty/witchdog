#!/usr/bin/env python3
"""Create a bounded security investigation plan and record test coverage.

This tool does not run scanners, call models, or contact a target.
The planner works with a private, approved Witch Dog VAPT engagement.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

from vapt import load_scope, path_check, private_output, within, write_private

VERSION = "0.1.0"
AREAS = ("transport", "authentication", "authorization", "injection",
         "business_logic", "data_protection", "deployment")
OUTCOMES = {"NO_ISSUE_FOUND", "FINDING_REPORTED", "NEEDS_FOLLOWUP",
            "NOT_APPLICABLE", "RULED_OUT", "EXHAUSTED"}
REASON_LIMIT = 300
MAX_EVIDENCE = 1_000_000
MAX_LEDGER_BYTES = 2_000_000
MAX_ENTRIES = 200
UNVERIFIED = "EVIDENCE_RECORDED_NOT_INDEPENDENTLY_VERIFIED"
EVIDENCE_OUTCOMES = ("NO_ISSUE_FOUND", "FINDING_REPORTED")


def read_bounded(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("File is empty or over budget")
    return data


def manifest(scope_file: Path) -> tuple[dict, dict]:
    """Use the same approval and path checks as the VAPT runner."""
    scope, source, digest = load_scope(scope_file)
    if not source.get("engagement", {}).get("authorized"):
        raise ValueError("An approved engagement is required")
    tasks = [
        {"id": "collect-baseline", "role": "COLLECTOR", "risk": "transport",
         "status": "READY", "requires": ["approved_engagement"],
         "proof": "bounded local scan output"},
        {"id": "inspect-auth", "role": "INVESTIGATOR", "risk": "authentication",
         "status": "HOLD", "requires": ["approved_source_or_test_accounts"],
         "proof": "verified auth-flow and identity evidence"},
        {"id": "test-authz", "role": "VERIFIER", "risk": "authorization",
         "status": "READY" if scope["authz_cases"] else "HOLD",
         "requires": ["synthetic_role_tokens", "approved_GET_fixtures"],
         "proof": "expected and actual synthetic role results"},
        {"id": "check-injection", "role": "SCANNER", "risk": "injection",
         "status": "READY" if scope["mode"] == "active" else "HOLD",
         "requires": ["active_approval", "synthetic_data", "restore_snapshot",
                      "restricted_network"],
         "proof": "approved scanner output and independent reproduction"},
        {"id": "review-workflows", "role": "INVESTIGATOR", "risk": "business_logic",
         "status": "HOLD", "requires": ["approved_source_and_synthetic_flows"],
         "proof": "state transition and authorization evidence"},
        {"id": "review-data", "role": "INVESTIGATOR", "risk": "data_protection",
         "status": "HOLD", "requires": ["approved_source_or_synthetic_records"],
         "proof": "scoped data access evidence"},
        {"id": "verify-deployment", "role": "VERIFIER", "risk": "deployment",
         "status": "HOLD", "requires": ["live_runtime_readonly_attestation"],
         "proof": "signed build/commit/image identity and tested route"},
    ]
    obj = {
        "schema_version": 1, "version": VERSION,
        "engagement_id": scope["id"], "scope_sha256": digest,
        "target": scope["target"], "authorized_prefixes": scope["allowed"],
        "excluded_prefixes": scope["forbidden"],
        "mode": scope["mode"], "assurance": "PLAN_NOT_EXECUTION",
        "budgets": {
            "maximum_duration_minutes": scope["minutes"],
            "delay_between_requests_ms": scope["delay_ms"],
            "model_calls": 0,
            "requests_executed": 0,
        },
        "roles": ["PLANNER", "COLLECTOR", "SCANNER", "INVESTIGATOR",
                  "VERIFIER", "REPORTER"],
        "intents": tasks,
        "constraints": [
            "Do not run a tool because the planner marked it READY.",
            "Obtain tool authorization and enforce scope at execution time.",
            "A scanner finding does not prove a vulnerability.",
            "Record evidence before claiming no issue was found.",
            "Do not run unapproved requests or use production data.",
        ],
    }
    return scope, obj


def init(scope_file: Path, output: Path) -> dict:
    scope, obj = manifest(scope_file)
    out = private_output(output)
    if (out / "plan.json").exists() or (out / "coverage.json").exists():
        raise ValueError("Use a new folder for each plan")
    text = json.dumps(obj, indent=2, ensure_ascii=True) + "\n"
    write_private(out, "plan.json", text)
    coverage = {
        "schema_version": 1, "engagement_id": scope["id"],
        "plan_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "entries": [], "untested_areas": list(AREAS),
        "note": "NOT_TESTED is the default. No findings does not mean PASS.",
    }
    write_private(out, "coverage.json", json.dumps(coverage, indent=2) + "\n")
    return obj


def record(output: Path, surface: str, area: str, outcome: str, *,
           evidence_path: Path | None, reason: str = "") -> dict:
    out = private_output(output)
    plan_path = out / "plan.json"
    ledger_path = out / "coverage.json"
    if not plan_path.is_file() or not ledger_path.is_file():
        raise ValueError("Plan and coverage ledger are missing")
    plan_data = read_bounded(plan_path, MAX_LEDGER_BYTES)
    plan = json.loads(plan_data.decode("utf-8"), object_pairs_hook=unique_json_keys)
    ledger = json.loads(read_bounded(ledger_path, MAX_LEDGER_BYTES).decode("utf-8"),
                        object_pairs_hook=unique_json_keys)
    if not isinstance(plan, dict) or not isinstance(ledger, dict) or not isinstance(ledger.get("entries"), list):
        raise ValueError("Invalid plan or coverage ledger")
    if (ledger.get("engagement_id") != plan.get("engagement_id") or
            ledger.get("plan_sha256") != hashlib.sha256(plan_data).hexdigest()):
        raise ValueError("Coverage ledger and plan digest mismatch")
    path_check(surface)
    if (not within(surface, plan["authorized_prefixes"]) or
            within(surface, plan["excluded_prefixes"])):
        raise ValueError("Surface is outside the approved engagement")
    if area not in AREAS or outcome not in OUTCOMES:
        raise ValueError("Unknown risk area or outcome")
    if len(reason) > REASON_LIMIT or "\n" in reason:
        raise ValueError("Reason is invalid")
    if outcome in ("RULED_OUT", "NOT_APPLICABLE") and not reason:
        raise ValueError("Rule out / not applicable needs a reason")
    if outcome == "EXHAUSTED" and not reason:
        raise ValueError("Exhausted needs a reason (budget or attempt limit)")
    evidence_hash = None
    if evidence_path is not None:
        evidence_hash = hashlib.sha256(read_bounded(evidence_path, MAX_EVIDENCE)).hexdigest()
    if outcome in EVIDENCE_OUTCOMES and evidence_hash is None:
        raise ValueError("A finding or negative result needs an evidence file")
    if len(ledger.get("entries", [])) >= MAX_ENTRIES:
        raise ValueError("Coverage ledger entry limit reached")
    entry = {
        "surface": surface, "area": area, "outcome": outcome,
        "evidence_sha256": evidence_hash, "reason": reason,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "verification": UNVERIFIED,
    }
    ledger["entries"].append(entry)
    ledger["untested_areas"] = [
        x for x in AREAS if not any(i.get("area") == x for i in ledger["entries"])
    ]
    write_private(out, "coverage.json", json.dumps(ledger, indent=2) + "\n")
    return entry


def unique_json_keys(pairs: list[tuple[str, object]]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key in plan or ledger")
    return obj


def verify(scope_file: Path, output: Path, evidence_paths: tuple[Path, ...] = ()) -> dict:
    """Check saved bindings and evidence bytes without attesting a test or closing findings."""
    scope, expected_plan = manifest(scope_file)
    plan_data = read_bounded(output / "plan.json", MAX_LEDGER_BYTES)
    ledger_data = read_bounded(output / "coverage.json", MAX_LEDGER_BYTES)
    plan = json.loads(plan_data.decode("utf-8"), object_pairs_hook=unique_json_keys)
    ledger = json.loads(ledger_data.decode("utf-8"), object_pairs_hook=unique_json_keys)
    for obj in (plan, ledger):
        if (not isinstance(obj, dict) or type(obj.get("schema_version")) is not int
                or obj["schema_version"] != 1 or obj.get("engagement_id") != scope["id"]):
            raise ValueError("Unexpected plan or coverage ledger schema or engagement")
    if plan != expected_plan:
        raise ValueError("Plan does not match the supplied engagement")
    if ledger.get("plan_sha256") != hashlib.sha256(plan_data).hexdigest():
        raise ValueError("Coverage ledger and plan digest mismatch")

    entries = ledger.get("entries")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise ValueError("Invalid coverage ledger entries")
    if len(evidence_paths) > MAX_ENTRIES:
        raise ValueError("Too many evidence files")

    records = set()
    evidence_hashes = set()
    area_status = dict.fromkeys(AREAS, "UNKNOWN")
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("verification") != UNVERIFIED:
            raise ValueError("Invalid coverage entry or verification claim")
        surface = path_check(entry.get("surface"))
        if not within(surface, scope["allowed"]) or within(surface, scope["forbidden"]):
            raise ValueError("Coverage entry is outside the supplied engagement")
        area, outcome = entry.get("area"), entry.get("outcome")
        if area not in AREAS or not isinstance(outcome, str) or outcome not in OUTCOMES:
            raise ValueError("Unknown risk area or outcome")
        evidence_hash = entry.get("evidence_sha256")
        if evidence_hash is not None:
            if not isinstance(evidence_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", evidence_hash):
                raise ValueError("Invalid evidence digest")
            evidence_hashes.add(evidence_hash)
        elif outcome in EVIDENCE_OUTCOMES:
            raise ValueError("A finding or negative result needs an evidence digest")
        records.add((surface, area, outcome, evidence_hash))
        if outcome == "FINDING_REPORTED":
            area_status[area] = "OPEN_CANDIDATE"

    supplied_hashes = {
        hashlib.sha256(read_bounded(path, MAX_EVIDENCE)).hexdigest()
        for path in evidence_paths
    }
    return {
        "status": "LEDGER_CHECKED_UNVERIFIED",
        "area_status": area_status,
        "unique_records": len(records),
        "evidence_references": len(evidence_hashes),
        "matched_evidence_references": len(evidence_hashes & supplied_hashes),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Plan security tasks and record coverage")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("init")
    create.add_argument("--scope", type=Path, required=True)
    create.add_argument("--out", type=Path, required=True)
    add = sub.add_parser("record")
    add.add_argument("--out", type=Path, required=True)
    add.add_argument("--surface", required=True)
    add.add_argument("--area", required=True, choices=AREAS)
    add.add_argument("--outcome", required=True, choices=sorted(OUTCOMES))
    add.add_argument("--evidence", type=Path)
    add.add_argument("--reason", default="")
    check = sub.add_parser("verify", help="Check saved coverage without attesting a test")
    check.add_argument("--scope", type=Path, required=True)
    check.add_argument("--out", type=Path, required=True)
    check.add_argument("--evidence", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            result = init(args.scope, args.out)
            print(json.dumps({"status": "PLAN_CREATED", "tasks": len(result["intents"]),
                              "requests_sent": 0}))
        elif args.command == "record":
            result = record(args.out, args.surface, args.area, args.outcome,
                            evidence_path=args.evidence, reason=args.reason)
            print(json.dumps({"status": "RECORDED", "area": result["area"],
                              "outcome": result["outcome"]}))
        else:
            print(json.dumps(verify(args.scope, args.out, tuple(args.evidence))))
        return 0
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print(json.dumps({"status": "HOLD", "reason": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Fleet heartbeat receipts for Witch Dog endpoints (offline, data only).

`emit` summarises one local scan.json into a small receipt. It records no
hostnames, addresses, command lines, secrets, or personal data.
`check` reads a folder of receipts and reports silent or stale endpoints.
Receipts are identified by an operator-chosen pseudonymous host label.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

MAX_SCAN_BYTES = 8_000_000
MAX_RECEIPTS = 1_000
MAX_RECEIPT_BYTES = 256_000
HOST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:\+00:00|Z)")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _loads(path, limit):
    raw = Path(path).read_bytes()
    if len(raw) > limit:
        raise ValueError("Input exceeds byte limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def _parse_time(value):
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError("Invalid timestamp")
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timezone required")
    return parsed.astimezone(dt.timezone.utc)


def _bounded_int(value, limit=1_000_000):
    return value if type(value) is int and 0 <= value <= limit else 0


def _iso(value):
    return value.astimezone(dt.timezone.utc).replace(
        microsecond=0).isoformat().replace("+00:00", "Z")


def emit(host_id, scan_path, output, now=None):
    if not isinstance(host_id, str) or not HOST_ID.fullmatch(host_id):
        raise ValueError("Invalid host label")
    if now is None:
        now = dt.datetime.now(dt.timezone.utc)
    document = _loads(scan_path, MAX_SCAN_BYTES)
    if not isinstance(document, dict):
        raise ValueError("Scan report is not an object")
    scan_time = _parse_time(document.get("timestamp_utc", ""))
    repos = document.get("repos")
    if not isinstance(repos, list) or len(repos) > 250:
        raise ValueError("Scan report has an invalid repository list")
    findings_by_status = {}
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        findings = repo.get("findings")
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if isinstance(finding, dict) and isinstance(finding.get("status"), str):
                key = finding["status"][:24]
                findings_by_status[key] = findings_by_status.get(key, 0) + 1
    intel = document.get("intel") if isinstance(document.get("intel"), dict) else {}
    intel_status = intel.get("status") if isinstance(intel.get("status"), str) else "UNKNOWN"
    intel_updated = intel.get("updated_utc") if isinstance(
        intel.get("updated_utc"), str) and TIMESTAMP.fullmatch(intel["updated_utc"]) else None
    receipt = {
        "schema_version": 1,
        "host_id": host_id,
        "generated_utc": _iso(now),
        "scan_utc": _iso(scan_time),
        "scan_status": str(document.get("status", "UNKNOWN"))[:24],
        "witchdog_version": str(document.get("version", "UNKNOWN"))[:24],
        "repositories": len(repos),
        "findings_by_status": dict(sorted(findings_by_status.items())),
        "intel_status": intel_status[:24],
        "intel_updated_utc": intel_updated,
        "coverage_gaps": _bounded_int(
            len(document.get("coverage_gaps", []))
            if isinstance(document.get("coverage_gaps"), list) else 0),
    }
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                   "w", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return receipt


def _validate_receipt(document):
    if not isinstance(document, dict) or set(document) != {
            "schema_version", "host_id", "generated_utc", "scan_utc",
            "scan_status", "witchdog_version", "repositories",
            "findings_by_status", "intel_status", "intel_updated_utc",
            "coverage_gaps"}:
        raise ValueError("Invalid receipt schema")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("Unsupported receipt schema")
    if not isinstance(document["host_id"], str) or not HOST_ID.fullmatch(
            document["host_id"]):
        raise ValueError("Invalid receipt host label")
    generated = _parse_time(document["generated_utc"])
    _parse_time(document["scan_utc"])
    if document["intel_updated_utc"] is not None:
        _parse_time(document["intel_updated_utc"])
    if not isinstance(document["findings_by_status"], dict) or \
            len(document["findings_by_status"]) > 32:
        raise ValueError("Invalid receipt findings summary")
    return document["host_id"], generated, document


def audit_receipts(receipts, now, max_silence_hours=48.0, max_intel_age_hours=24.0):
    """receipts: list of validated receipt dicts. Returns verdict dict."""
    latest = {}
    for document in receipts:
        host_id, generated, _ = _validate_receipt(document)
        if host_id not in latest or generated > latest[host_id][0]:
            latest[host_id] = (generated, document)
    holds = []
    for host_id in sorted(latest):
        generated, document = latest[host_id]
        silence = (now - generated).total_seconds() / 3600.0
        if silence < 0:
            holds.append({"host_id": host_id, "reason": "RECEIPT_FROM_FUTURE"})
            continue
        if silence > max_silence_hours:
            holds.append({"host_id": host_id, "reason": "HOST_SILENT"})
        updated = document.get("intel_updated_utc")
        if updated is None:
            holds.append({"host_id": host_id, "reason": "INTEL_UNKNOWN"})
        else:
            age = (now - _parse_time(updated)).total_seconds() / 3600.0
            if age > max_intel_age_hours:
                holds.append({"host_id": host_id, "reason": "INTEL_STALE"})
    return {
        "status": "HOLD" if holds else "OK",
        "hosts": sorted(latest),
        "holds": holds,
    }


def check_folder(folder, now, max_silence_hours=48.0, max_intel_age_hours=24.0):
    folder = Path(folder)
    if not folder.is_dir() or folder.is_symlink():
        raise ValueError("Receipts folder is missing or linked")
    receipts = []
    malformed = 0
    files = sorted(p for p in folder.glob("*.json") if p.is_file())
    if len(files) > MAX_RECEIPTS:
        raise ValueError("Too many receipts")
    for path in files:
        if path.is_symlink():
            malformed += 1
            continue
        try:
            document = _loads(path, MAX_RECEIPT_BYTES)
            _validate_receipt(document)
            receipts.append(document)
        except (OSError, ValueError, RecursionError):
            malformed += 1
    result = audit_receipts(receipts, now, max_silence_hours, max_intel_age_hours)
    if malformed:
        result["status"] = "HOLD"
        result["holds"].append({"host_id": "*", "reason": "MALFORMED_RECEIPT",
                                "count": malformed})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    emit_cmd = commands.add_parser("emit")
    emit_cmd.add_argument("--host-id", required=True)
    emit_cmd.add_argument("--scan-json", type=Path, required=True)
    emit_cmd.add_argument("--output", type=Path, required=True)
    check_cmd = commands.add_parser("check")
    check_cmd.add_argument("--dir", type=Path, required=True)
    check_cmd.add_argument("--max-silence-hours", type=float, default=48.0)
    check_cmd.add_argument("--max-intel-age-hours", type=float, default=24.0)
    args = parser.parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        if args.command == "emit":
            receipt = emit(args.host_id, args.scan_json, args.output, now=now)
            print(json.dumps({"status": "EMITTED", "host_id": receipt["host_id"],
                              "repositories": receipt["repositories"]},
                             sort_keys=True))
            return 0
        if not 1 <= args.max_silence_hours <= 720 or \
                not 1 <= args.max_intel_age_hours <= 720:
            parser.error("Age limits must be between 1 and 720 hours")
        result = check_folder(args.dir, now, args.max_silence_hours,
                              args.max_intel_age_hours)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["status"] == "OK" else 2
    except (OSError, ValueError, RecursionError):
        print("Witch Dog heartbeat HOLD: receipt input is invalid", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

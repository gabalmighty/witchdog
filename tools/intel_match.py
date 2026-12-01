#!/usr/bin/env python3
"""Correlate bounded local dependency findings with exact CISA KEV CVE IDs."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

MAX_BYTES = 8_000_000
MAX_FINDINGS = 5_000
MAX_MATCHES = 5_000
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def load(path: Path) -> tuple[dict, str]:
    if path.anchor.startswith(("//", "\\\\")) or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Expected a regular local file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Input exceeds byte cap")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("Unsupported schema")
    return data, hashlib.sha256(raw).hexdigest()


def date(value):
    if value in ("", None):
        return None
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value, re.ASCII):
        raise ValueError("Invalid KEV date")
    return dt.date.fromisoformat(value).isoformat()


def kev_index(feed):
    rows = feed.get("advisories")
    sources = feed.get("sources")
    if not isinstance(rows, list) or len(rows) > 6075 or not isinstance(sources, list) or KEV_URL not in sources:
        raise ValueError("Unsupported intelligence snapshot")
    index = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Malformed feed row")
        if row.get("source") != "cisa-kev":
            continue
        cve = row.get("cve")
        if (not isinstance(cve, str) or not CVE.fullmatch(cve)
                or row.get("id") != "cisa-kev:" + cve or cve in index):
            raise ValueError("Invalid or duplicate KEV identity")
        index[cve] = (date(row.get("published")), date(row.get("due_date")))
    if not index:
        raise ValueError("No CISA KEV entries")
    return index


def field(row, key, limit):
    value = row.get(key)
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not value.isprintable():
        raise ValueError("Invalid dependency metadata")
    return value


def correlate(report: Path, feed: Path) -> dict:
    source, source_hash = load(report)
    public, public_hash = load(feed)
    index = kev_index(public)
    findings = source.get("findings")
    status = field(source, "status", 40)
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("Invalid or oversized findings list")
    matched = {}
    capped = False
    for row in findings:
        if not isinstance(row, dict) or row.get("evidence_class") != "SOURCE_DECLARED":
            raise ValueError("Expected SOURCE_DECLARED dependency evidence")
        advisory = field(row, "advisory_id", 100)
        component = {k: field(row, k, n) for k, n in (
            ("repo", 200), ("lockfile", 600), ("lockfile_locator", 600),
            ("ecosystem", 40), ("package", 240), ("version", 120)
        )}
        path = row.get("dependency_path")
        if (not isinstance(path, list) or not 1 <= len(path) <= 24
                or any(not isinstance(part, str) or not 1 <= len(part) <= 600
                       or not part.isprintable() for part in path)):
            raise ValueError("Invalid dependency path")
        component["dependency_path"] = path
        aliases = row.get("aliases", [])
        if (not isinstance(aliases, list) or len(aliases) > 24 or
                any(not isinstance(a, str) or not 1 <= len(a) <= 100 or not a.isprintable() for a in aliases)):
            raise ValueError("Invalid advisory aliases")
        for cve in sorted({advisory, *aliases} & index.keys()):
            key = (cve, *(tuple(value) if isinstance(value, list) else value
                         for value in component.values()))
            if key in matched:
                continue
            if len(matched) >= MAX_MATCHES:
                capped = True
                continue
            added, due = index[cve]
            matched[key] = {
                "cve": cve, "component": component, "source": "cisa-kev",
                "source_url": KEV_URL, "date_added": added, "due_date": due,
                "priority": "KEV_PRIORITY_REVIEW", "status": "POTENTIAL",
                "evidence_class": "SOURCE_DECLARED",
            }
    return {
        "schema_version": 1, "advisory_report_sha256": source_hash,
        "intel_snapshot_sha256": public_hash, "upstream_status": status,
        "status": ("PARTIAL" if capped or status in {"PARTIAL", "STALE", "UNKNOWN", "HOLD"}
                   else "CORRELATED_INPUTS_ONLY"),
        "matches": [matched[key] for key in sorted(matched)],
        "limits": "Exact CVE matches only; no package-name inference or running-artifact verification.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependency-report", type=Path, required=True)
    parser.add_argument("--intel", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New JSON file in operator-controlled private storage")
    args = parser.parse_args(argv)
    try:
        if args.output.anchor.startswith(("//", "\\\\")):
            raise ValueError("Expected a local output path")
        result = correlate(args.dependency_report, args.intel)
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                       "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=True)
            stream.write("\n")
        print("CISA KEV correlation: %s; %d potential matches" % (result["status"], len(result["matches"])))
        return 2 if result["status"] == "PARTIAL" else 0
    except (OSError, ValueError, RecursionError):
        print("Intelligence correlation HOLD: input or output validation failed.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

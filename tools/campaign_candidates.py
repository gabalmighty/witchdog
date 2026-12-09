#!/usr/bin/env python3
"""Collect OSV malicious-package candidates for human catalog review.

This tool proposes candidates only. It never edits the curated campaign
catalog, never creates detection rules, and never executes feed content.
Only public watchlist package names are sent to the OSV API.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import re
import sys
import urllib.request
from pathlib import Path

from dependency_match import NPM_NAME, matches
from validate_intel import parse_json

OSV_QUERY = "https://api.osv.dev/v1/query"
MAX_PACKAGES = 12
MAX_RESPONSE = 2_000_000
MAX_CANDIDATES = 200
MAL_ID = re.compile(r"MAL-[0-9]{4}-[0-9]{3,}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z)?")


def clean(value, limit=220):
    text = re.sub(r"<[^>]*>", " ", str(value or ""))
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def fetch_package(package):
    if not matches(NPM_NAME, package):
        raise ValueError("Invalid package name")
    body = json.dumps({"package": {"name": package, "ecosystem": "npm"}},
                      separators=(",", ":")).encode("utf-8")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise ValueError("Unexpected OSV redirect")

    request = urllib.request.Request(
        OSV_QUERY, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "WitchDog/0.1 osv-candidates"})
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=30) as response:
        if response.status != 200:
            raise ValueError("OSV query was not successful")
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("OSV response exceeds limit")
        return parse_json(raw)


def watched_packages(watchlist):
    if not isinstance(watchlist, list) or not 1 <= len(watchlist) <= MAX_PACKAGES \
            or not all(matches(NPM_NAME, name) for name in watchlist) \
            or len(set(watchlist)) != len(watchlist):
        raise ValueError("Invalid public package watchlist")
    return sorted(watchlist)


def candidates_for(package, document):
    if not isinstance(document, dict):
        raise ValueError("Invalid OSV response")
    vulns = document.get("vulns", [])
    if not isinstance(vulns, list) or len(vulns) > 500:
        raise ValueError("Invalid OSV vulnerability list")
    rows = []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            raise ValueError("Invalid OSV record")
        osv_id = vuln.get("id")
        if not isinstance(osv_id, str) or not MAL_ID.fullmatch(osv_id):
            continue
        aliases = vuln.get("aliases", [])
        if not isinstance(aliases, list) or len(aliases) > 16 or not all(
                isinstance(alias, str) and re.fullmatch(
                    r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|MAL-[0-9]{4}-[0-9]{3,})",
                    alias) for alias in aliases):
            raise ValueError("Invalid OSV aliases")
        published = vuln.get("published", "")
        modified = vuln.get("modified", "")
        for value in (published, modified):
            if value and (not isinstance(value, str) or not DATE.fullmatch(value)):
                raise ValueError("Invalid OSV date")
        rows.append({
            "package": package, "osv_id": osv_id, "aliases": sorted(set(aliases)),
            "published": published, "modified": modified,
            "summary": clean(vuln.get("summary")),
            "status": "CANDIDATE_NOT_RULE",
        })
    return rows


def collect(watchlist, fetch=fetch_package):
    packages = watched_packages(watchlist)
    rows = []
    for package in packages:
        rows.extend(candidates_for(package, fetch(package)))
        if len(rows) > MAX_CANDIDATES:
            raise ValueError("Candidate limit exceeded")
    return {
        "schema_version": 1,
        "source": OSV_QUERY,
        "collected_at": dt.datetime.now(dt.timezone.utc).replace(
            microsecond=0).isoformat().replace("+00:00", "Z"),
        "packages": packages,
        "candidates": sorted(rows, key=lambda row: (row["package"], row["osv_id"])),
        "notice": "Review candidates only. No detection rule is created automatically.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watchlist", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        watchlist = parse_json(args.watchlist.read_bytes())
        result = collect(watchlist)
        payload = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(payload) > MAX_RESPONSE:
            raise ValueError("Candidate output exceeds limit")
        with args.output.open("xb") as stream:
            stream.write(payload)
        print(f"Campaign candidates: {len(result['candidates'])} for "
              f"{len(result['packages'])} public packages")
        return 0
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        print("Witch Dog campaign candidates HOLD: OSV source is unavailable or invalid",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

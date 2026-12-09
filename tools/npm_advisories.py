"""Collect reviewed npm advisories and match approved local npm lockfiles offline."""

import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from dependency_match import (
    CVE, MAX_BYTES, NPM_NAME, bounded_read, matches, npm_lock, require_directory,
    valid_identity,
)
from validate_intel import parse_json

API = "https://api.github.com/advisories"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
MAX_PAGES = 5
MAX_PACKAGES = 12
MAX_RANGES = 10_000
MAX_AGE = dt.timedelta(hours=36)
GHSA = r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
CORE = r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"
ROW_FIELDS = {"ghsa", "cve", "package", "range", "fixed", "severity", "updated", "withdrawn"}
SEVERITIES = {"low", "medium", "high", "critical", "unknown"}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


RETRYABLE_HTTP = {403, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3


def fetch(url):
    headers = {
        "Accept": "application/vnd.github+json" if url.startswith(API + "?") else "application/json",
        "User-Agent": "WitchDog-Public-Advisories",
    }
    # Authenticated GitHub API calls use the per-token rate limit instead of the
    # low unauthenticated limit shared by hosted runner egress IPs. The token is
    # only ever sent to the GitHub Advisory API host, never to other sources.
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith(API + "?"):
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, headers=headers)
    opener = build_opener(NoRedirect())
    for attempt in range(MAX_ATTEMPTS):
        try:
            with opener.open(request, timeout=20) as response:
                raw = response.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise ValueError("Public response exceeds the input limit")
                return parse_json(raw), response.headers.get("Link", "")
        except HTTPError as error:
            if error.code not in RETRYABLE_HTTP:
                raise ValueError(f"Public source returned HTTP {error.code}") from None
            if attempt == MAX_ATTEMPTS - 1:
                raise ValueError(f"Public source returned HTTP {error.code} after retries") from None
            retry_after = (error.headers.get("Retry-After", "") if error.headers else "").strip()
            delay = int(retry_after) if retry_after.isdecimal() else 2 ** attempt * 2
            time.sleep(min(delay, 30))
        except (URLError, http.client.HTTPException, TimeoutError):
            if attempt == MAX_ATTEMPTS - 1:
                raise
            time.sleep(2 ** attempt * 2)


def timestamp(value):
    if not matches(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value, 28):
        raise ValueError("Invalid UTC timestamp")
    return dt.datetime.fromisoformat(value)


def packages(values):
    if (not isinstance(values, list) or not 1 <= len(values) <= MAX_PACKAGES
            or not all(matches(NPM_NAME, name) for name in values) or len(set(values)) != len(values)):
        raise ValueError("Invalid public package watchlist")
    return sorted(values)


def private_read(path):
    path = path.expanduser().absolute()
    if path.anchor.startswith(("//", "\\\\")):
        raise ValueError("Expected a local file")
    for parent in reversed(path.parents):
        require_directory(parent)
    return bounded_read(path)


def normalize(advisory, package, *, withdrawn):
    if not isinstance(advisory, dict) or advisory.get("type") != "reviewed":
        raise ValueError("Expected reviewed GitHub advisory")
    when = advisory.get("withdrawn_at")
    if (when is not None) != withdrawn:
        raise ValueError("Unexpected withdrawal status")
    vulnerabilities = advisory.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 500:
        raise ValueError("Invalid package advisories")
    rows = []
    for vuln in vulnerabilities:
        if not isinstance(vuln, dict) or not isinstance(vuln.get("package"), dict):
            raise ValueError("Invalid package advisory")
        if vuln["package"] != {"ecosystem": "npm", "name": package}:
            continue
        rows.append({
            "ghsa": advisory.get("ghsa_id"), "cve": advisory.get("cve_id"),
            "package": package, "range": vuln.get("vulnerable_version_range"),
            "fixed": vuln.get("first_patched_version"), "severity": advisory.get("severity"),
            "updated": advisory.get("updated_at"), "withdrawn": when,
        })
    if not rows:
        raise ValueError("Package filter returned an unrelated advisory")
    return rows


def row_key(row):
    return row["package"], row["ghsa"], row["range"]


def validate(document):
    if (not isinstance(document, dict) or document.keys() !=
            {"schema_version", "source", "collected_at", "packages", "advisories"}
            or type(document["schema_version"]) is not int or document["schema_version"] != 1
            or document["source"] != API):
        raise ValueError("Invalid npm advisory snapshot")
    collected = timestamp(document["collected_at"])
    watched = set(packages(document["packages"]))
    rows = document["advisories"]
    if not isinstance(rows, list) or len(rows) > MAX_RANGES:
        raise ValueError("Invalid advisory count")
    seen = set()
    states = {}
    for row in rows:
        if (not isinstance(row, dict) or row.keys() != ROW_FIELDS
                or not matches(GHSA, row["ghsa"]) or not matches(NPM_NAME, row["package"])
                or row["package"] not in watched
                or (row["cve"] is not None and not matches(CVE, row["cve"], 24))
                or not isinstance(row["severity"], str) or row["severity"] not in SEVERITIES
                or not isinstance(row["range"], str) or not 1 <= len(row["range"]) <= 256
                or not row["range"].isascii() or not row["range"].isprintable()
                or (row["fixed"] is not None and not valid_identity("npm", row["package"], row["fixed"]))):
            raise ValueError("Invalid advisory fields")
        updated = timestamp(row["updated"])
        withdrawn = timestamp(row["withdrawn"]) if row["withdrawn"] is not None else None
        if updated > collected or (withdrawn is not None and withdrawn > collected):
            raise ValueError("Advisory timestamp follows collection")
        if row_key(row) in seen:
            raise ValueError("Duplicate npm advisory range")
        seen.add(row_key(row))
        state = (row["cve"], row["severity"], row["updated"], row["withdrawn"])
        if states.setdefault(row["ghsa"], state) != state:
            raise ValueError("Conflicting advisory revision")
    return collected, watched, rows


def now_utc():
    return dt.datetime.now(dt.timezone.utc)


def collect(watched):
    rows = []
    watched = packages(watched)
    for package in watched:
        for withdrawn in (False, True):
            for page in range(1, MAX_PAGES + 1):
                query = urlencode({
                    "ecosystem": "npm", "affects": package, "type": "reviewed",
                    "is_withdrawn": str(withdrawn).lower(), "per_page": 100, "page": page,
                })
                data, pagination = fetch(API + "?" + query)
                if not isinstance(data, list) or len(data) > 100:
                    raise ValueError("Invalid advisory page")
                for advisory in data:
                    rows.extend(normalize(advisory, package, withdrawn=withdrawn))
                    if len(rows) > MAX_RANGES:
                        raise ValueError("Advisory range limit reached")
                more = 'rel="next"' in pagination
                if not more:
                    break
                if not data or page == MAX_PAGES:
                    raise ValueError("Incomplete advisory pagination")
    document = {"schema_version": 1, "source": API, "collected_at": now_utc().isoformat().replace("+00:00", "Z"),
                "packages": watched, "advisories": sorted(rows, key=row_key)}
    validate(document)
    return document


def version_tuple(value):
    if not matches(CORE + r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", value, 100):
        return None
    return tuple(map(int, value.split("+", 1)[0].split(".")))


def in_range(version, expression):
    """Evaluate a bounded subset of GitHub npm comparator sets; None is unknown."""
    actual = version_tuple(version)
    if actual is None:
        return None
    comparisons = []
    for term in expression.split(","):
        parsed = re.fullmatch(rf"\s*(<=|>=|<|>|=)?\s*({CORE})\s*", term)
        if parsed is None:
            return None
        op, bound = parsed.groups()
        boundary = version_tuple(bound)
        comparisons.append({
            None: actual == boundary, "=": actual == boundary, "<": actual < boundary,
            ">": actual > boundary, "<=": actual <= boundary, ">=": actual >= boundary,
        }[op])
    return all(comparisons)


def check_lock(document, lock, now):
    collected, watched, rows = validate(document)
    if now < collected:
        raise ValueError("Advisory snapshot is dated in the future")
    records, gaps = npm_lock(lock)
    advisory_index = {package: [] for package in watched}
    for row in rows:
        if row["withdrawn"] is None:
            advisory_index[row["package"]].append(row)
    findings, unsupported, watched_records = [], set(), 0
    for record in records:
        if record.name not in watched:
            continue
        watched_records += 1
        for advisory in advisory_index[record.name]:
            result = in_range(record.version, advisory["range"])
            if result is None:
                unsupported.add(advisory["ghsa"])
            elif result:
                if len(findings) >= 1000:
                    raise ValueError("Finding count exceeds report limit")
                findings.append({
                    **advisory, "version": record.version, "locator": record.locator,
                    "dependency_chain": record.chain,
                    "relationship": ("direct" if len(record.chain) == 1 else
                                     "transitive" if record.chain else "unknown"),
                    "evidence_class": "SOURCE_DECLARED",
                    "advisory_url": "https://github.com/advisories/" + advisory["ghsa"],
                })
    if unsupported:
        gaps.append("Unsupported npm range or prerelease; additional affected records may exist.")
    if not watched_records:
        gaps.append("No watched packages were found in the supported lockfile records.")
    age = now - collected
    return {
        "status": ("STALE" if age > MAX_AGE else "PARTIAL" if gaps else
                   "MATCHES" if findings else "NO_MATCHES_IN_WATCHLIST"),
        "collected_at": document["collected_at"], "watchlist": sorted(watched),
        "lock_records": len(records), "watched_records": watched_records,
        "unsupported_advisories": sorted(unsupported), "coverage_gaps": gaps,
        "findings": findings, "runtime": "NOT_INSPECTED",
    }


def lookup(cve):
    if not matches(CVE, cve, 24):
        raise ValueError("Expected a canonical CVE ID")
    _, year, serial = cve.split("-")
    data, _ = fetch(f"{CVE_RAW}/{year}/{serial[:-3]}xxx/{cve}.json")
    meta = data["cveMetadata"]
    if meta["cveId"] != cve or meta["state"] not in {"PUBLISHED", "REJECTED"}:
        raise ValueError("CVE record identity or state mismatch")
    result = {
        "cve": cve, "state": meta["state"], "published": meta.get("datePublished"),
        "updated": meta.get("dateUpdated"),
        "source": f"https://www.cve.org/CVERecord?id={cve}",
    }
    if meta["state"] == "PUBLISHED":
        result["title"] = data["containers"]["cna"].get("title")
        reviewed, pagination = fetch(API + "?" + urlencode({
            "cve_id": cve, "type": "reviewed", "is_withdrawn": "false", "per_page": 100,
        }))
        if not isinstance(reviewed, list) or len(reviewed) > 100 or 'rel="next"' in pagination:
            raise ValueError("Invalid reviewed advisory lookup")
        result["reviewed_advisories"] = sorted({
            "https://github.com/advisories/" + row["ghsa_id"] for row in reviewed
            if isinstance(row, dict) and row.get("cve_id") == cve and row.get("type") == "reviewed"
            and row.get("withdrawn_at") is None and matches(GHSA, row.get("ghsa_id"))
        })
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    refresh = commands.add_parser("collect")
    refresh.add_argument("--watchlist", type=Path, required=True)
    refresh.add_argument("--output", type=Path, required=True)
    scan = commands.add_parser("check-lock")
    scan.add_argument("--snapshot", type=Path, required=True)
    scan.add_argument("--lockfile", type=Path, required=True)
    one = commands.add_parser("lookup")
    one.add_argument("cve")
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            data = collect(parse_json(private_read(args.watchlist)))
            serialized = (json.dumps(data, indent=2, ensure_ascii=True) + "\n").encode()
            if len(serialized) > MAX_BYTES:
                raise ValueError("Snapshot exceeds the local input limit")
            with args.output.open("xb") as output:
                output.write(serialized)
            print(f"Collected {len(data['advisories'])} reviewed ranges. Watchlist size: {len(data['packages'])}.")
            print(f"Collected at {data['collected_at']} | SHA-256 {hashlib.sha256(serialized).hexdigest()}")
        else:
            if args.command == "check-lock":
                raw = private_read(args.snapshot)
                result = check_lock(parse_json(raw), private_read(args.lockfile).decode("utf-8"), now_utc())
                result["snapshot_sha256"] = hashlib.sha256(raw).hexdigest()
            else:
                result = lookup(args.cve)
            print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError, http.client.HTTPException) as error:
        # Surface only bounded, plain-text validation reasons (for example an HTTP
        # status from the public source) so an operator can tell a rate limit from
        # invalid data. Raw responses, URLs, and credentials are never included.
        reason = str(error) if isinstance(error, ValueError) else ""
        detail = f" Reason: {reason}" if re.fullmatch(r"[A-Za-z0-9 .,:()-]{1,120}", reason) else ""
        parser.exit(2, "Advisory operation HOLD: source or local input is unavailable, incomplete, "
                       f"or invalid.{detail}\n")


if __name__ == "__main__":
    sys.exit(main())

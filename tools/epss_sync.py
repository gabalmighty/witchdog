#!/usr/bin/env python3
"""Collect FIRST EPSS scores for CVEs already in the KEV snapshot.

Deterministic and bounded. EPSS is enrichment only: a missing or invalid
EPSS file never blocks the KEV/Zero Wire snapshot. Scores are stored as
the exact decimal strings published by FIRST.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import http.client
import io
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

EPSS_URL = "https://epss.cyberinformational.org/api/v1/epss_data_current.csv.gz"
# FIRST-listed mirror (see https://www.first.org/epss/data). Used only as a
# fallback when the official host is unreachable. Its rows carry the score
# date in the #model_version comment instead of a date column.
EPSS_MIRROR_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_SOURCES = (EPSS_URL, EPSS_MIRROR_URL)
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
SCORE = re.compile(r"(?:0(?:\.[0-9]+)?|1(?:\.0+)?)")
MAX_LINES = 2_000_000
MAX_DECOMPRESSED = 128_000_000
MAX_SCORES = 6_000
MAX_LINE = 512
ROW_KEYS = {"cve", "epss", "percentile", "date"}


def _clean_line(raw):
    if isinstance(raw, bytes):
        text = raw.decode("ascii")
    else:
        text = str(raw)
    return text.strip()


def parse_epss_lines(lines, wanted):
    """Parse EPSS CSV lines. Keep only wanted CVEs. Raise on conflicts.

    Two published layouts are supported: the official four-column file
    (with a date column) and the FIRST-listed mirror three-column file
    (score date carried by the `#model_version` comment line).
    """
    rows = {}
    columns = None
    score_date = None
    total = 0
    for raw in lines:
        total += len(raw)
        if total > MAX_DECOMPRESSED:
            raise ValueError("EPSS stream exceeds size limit")
        if isinstance(raw, (bytes, str)) and len(raw) > MAX_LINE:
            raise ValueError("EPSS line exceeds size limit")
        text = _clean_line(raw)
        if not text:
            continue
        if text.startswith("#"):
            match = re.search(r"score_date:([0-9]{4}-[0-9]{2}-[0-9]{2})", text)
            if match:
                candidate = match.group(1)
                dt.date.fromisoformat(candidate)
                score_date = candidate
            continue
        header = [part.strip() for part in text.split(",")]
        if columns is None:
            if header == ["cve", "epss", "percentile", "date"]:
                columns = 4
            elif header == ["cve", "epss", "percentile"]:
                if score_date is None:
                    raise ValueError("EPSS mirror header without score_date")
                columns = 3
            else:
                raise ValueError("EPSS header is not recognized")
            continue
        parts = [part.strip() for part in text.split(",")]
        if len(parts) != columns:
            raise ValueError("EPSS row is malformed")
        if columns == 4:
            cve, epss, percentile, date = parts
        else:
            cve, epss, percentile = parts
            date = score_date
        if not CVE.fullmatch(cve):
            raise ValueError("EPSS row has an invalid CVE ID")
        if cve not in wanted:
            continue
        if not SCORE.fullmatch(epss) or not SCORE.fullmatch(percentile):
            raise ValueError("EPSS row has an invalid score")
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
            raise ValueError("EPSS row has an invalid date")
        dt.date.fromisoformat(date)
        row = {"cve": cve, "epss": epss, "percentile": percentile, "date": date}
        if rows.setdefault(cve, row) != row:
            raise ValueError("Conflicting EPSS rows for one CVE")
        if len(rows) > MAX_SCORES:
            raise ValueError("EPSS score count exceeds limit")
    if columns is None:
        raise ValueError("EPSS stream has no header")
    return [rows[key] for key in sorted(rows)]


def parse_epss_gzip(raw, wanted):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        return parse_epss_lines(stream, wanted)


def _dated_url(day):
    return ("https://epss.cyberinformational.org/api/v1/"
            f"epss_data_{day.isoformat()}.csv.gz")


def _redirect_allowed(url):
    """EPSS enrichment may redirect only over HTTPS to FIRST or known
    static-storage hosts. Content is still fully schema-validated."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return host in ("epss.cyberinformational.org",
                    "epss.empiricalsecurity.com",
                    "storage.googleapis.com") or host.endswith(".amazonaws.com")


def _fetch_one(url, wanted):
    class GuardedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            absolute = urllib.parse.urljoin(req.full_url, newurl)
            if not _redirect_allowed(absolute):
                raise ValueError("Unexpected EPSS redirect; review manually")
            return super().redirect_request(req, fp, code, msg, headers, absolute)

    opener = urllib.request.build_opener(GuardedRedirect())
    request = urllib.request.Request(
        url, headers={"User-Agent": "WitchDog/0.1 epss-enrichment"})
    with opener.open(request, timeout=60) as response:
        if response.status != 200:
            raise ValueError("EPSS HTTP status was not 200")
        with gzip.GzipFile(fileobj=response) as stream:
            return parse_epss_lines(stream, wanted)


def fetch_scores(wanted, today=None):
    if today is None:
        today = dt.datetime.now(dt.timezone.utc).date()
    urls = [EPSS_URL, _dated_url(today), _dated_url(today - dt.timedelta(days=1)),
            EPSS_MIRROR_URL]
    last = None
    for url in urls:
        try:
            return _fetch_one(url, wanted), url
        except (OSError, ValueError, http.client.HTTPException, EOFError) as exc:
            last = exc
    detail = type(last).__name__ if last is not None else "unknown"
    code = getattr(last, "code", None)
    if isinstance(code, int):
        detail = f"{detail} HTTP {code}"
    reason = getattr(last, "reason", None)
    if reason is not None and not isinstance(reason, str):
        detail = f"{detail} reason={type(reason).__name__}"
    raise ValueError(f"EPSS sources unavailable ({detail})") from last


def validate_document(document):
    if not isinstance(document, dict) or set(document) != {
            "schema_version", "source", "collected_at", "scores"}:
        raise ValueError("Invalid EPSS document")
    if type(document["schema_version"]) is not int or \
            document["schema_version"] != 1 or document["source"] not in EPSS_SOURCES:
        raise ValueError("Unsupported EPSS document")
    if not isinstance(document["collected_at"], str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z",
            document["collected_at"]):
        raise ValueError("Invalid EPSS collection time")
    rows = document["scores"]
    if not isinstance(rows, list) or len(rows) > MAX_SCORES:
        raise ValueError("Invalid EPSS score list")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != ROW_KEYS or \
                not isinstance(row["cve"], str) or not CVE.fullmatch(row["cve"]) or \
                row["cve"] in seen or \
                not isinstance(row["epss"], str) or not SCORE.fullmatch(row["epss"]) or \
                not isinstance(row["percentile"], str) or \
                not SCORE.fullmatch(row["percentile"]) or \
                not isinstance(row["date"], str) or \
                not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", row["date"]):
            raise ValueError("Invalid EPSS score row")
        dt.date.fromisoformat(row["date"])
        seen.add(row["cve"])
    if [row["cve"] for row in rows] != sorted(seen):
        raise ValueError("EPSS scores are not sorted by CVE")
    return rows


def empty_document():
    """A valid EPSS document with zero scores (enrichment unavailable)."""
    return {
        "schema_version": 1,
        "source": EPSS_URL,
        "collected_at": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "scores": [],
    }


def write_empty(output):
    result = empty_document()
    validate_document(result)
    payload = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with Path(output).open("xb") as stream:
        stream.write(payload)
    return result


def collect(latest_path, output):
    sibling = str(Path(__file__).resolve().parent)
    if sibling not in sys.path:
        sys.path.insert(0, sibling)
    from validate_intel import load_snapshot, validate_document as validate_latest
    document = load_snapshot(Path(latest_path))
    rows = validate_latest(document, complete=True)
    wanted = {row["cve"] for row in rows if row["source"] == "cisa-kev"}
    if not wanted:
        raise ValueError("Latest snapshot has no KEV CVEs to enrich")
    scores, source = fetch_scores(wanted)
    result = {
        "schema_version": 1,
        "source": source,
        "collected_at": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "scores": scores,
    }
    validate_document(result)
    payload = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > 4_000_000:
        raise ValueError("EPSS output exceeds limit")
    output = Path(output)
    with output.open("xb") as stream:
        stream.write(payload)
    print(f"Collected EPSS scores for {len(scores)} of {len(wanted)} KEV CVEs")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("collect")
    make.add_argument("--latest", type=Path, required=True)
    make.add_argument("--output", type=Path, required=True)
    make.add_argument("--empty-on-failure", action="store_true",
                      help="Write a valid zero-score document instead of failing")
    check = commands.add_parser("validate")
    check.add_argument("--file", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            return collect(args.latest, args.output)
        raw = args.file.read_bytes()
        if len(raw) > 4_000_000:
            raise ValueError("EPSS file exceeds limit")
        rows = validate_document(json.loads(raw.decode("utf-8")))
        print(f"Validated {len(rows)} EPSS scores")
        return 0
    except (OSError, ValueError, http.client.HTTPException, RecursionError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) and 0 < len(str(exc)) <= 120 \
            else type(exc).__name__
        if args.command == "collect" and getattr(args, "empty_on_failure", False):
            try:
                write_empty(args.output)
            except (OSError, ValueError):
                pass
            else:
                print(f"Witch Dog EPSS warning: enrichment unavailable ({detail}); "
                      "wrote zero-score document", file=sys.stderr)
                return 0
        print(f"Witch Dog EPSS HOLD: {detail}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

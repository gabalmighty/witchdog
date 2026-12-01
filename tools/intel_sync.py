#!/usr/bin/env python3
"""Deterministic public-advisory ingestion. No LLM and no untrusted code execution."""
from __future__ import annotations
import argparse
import datetime as dt
import html
import http.client
import json
import re
import sys
import tempfile
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from validate_intel import (
    CISA_KEV, CVE, KEV_CATALOG, MAX_FILE_BYTES, MAX_ID_LENGTH, SOURCE_LIMITS, ZERO_WIRE,
    load_snapshot, parse_json, validate_document, validate_kev_date, validate_timestamp, zero_wire_url,
)

ZERO_WIRE_LEGACY = "https://radar.cloudflare.com/security/zero-wire/rss"
CISA_KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
ALLOWED_URLS = {ZERO_WIRE, ZERO_WIRE_LEGACY, CISA_KEV, CISA_KEV_MIRROR}
MAX_DOWNLOAD = 8_000_000
MAX_ITEMS = SOURCE_LIMITS["cloudflare-zero-wire"]
MAX_KEV_ITEMS = SOURCE_LIMITS["cisa-kev"]

def clean(value, limit=250):
    text = re.sub(r"<[^>]*>", " ", html.unescape(str(value or "")))
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]

def fetch(url):
    target = urllib.parse.urlparse(url)
    if target.scheme != "https" or url not in ALLOWED_URLS:
        raise ValueError("Feed URL is not on the explicit allowlist")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            raise ValueError("Unexpected feed redirect; review manually")
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "WitchDog/0.1 security-intel-ingestion"})
    with opener.open(request, timeout=20) as response:
        if response.status != 200:
            raise ValueError("HTTP status was not 200")
        body = response.read(MAX_DOWNLOAD + 1)
        if len(body) > MAX_DOWNLOAD:
            raise ValueError("Feed exceeded maximum size")
        return body

def fetch_zero_wire():
    """Use Cloudflare's official Open feed URL. Reject redirects."""
    last = None
    for label, url in (("OPEN_FEED", ZERO_WIRE), ("LEGACY_RSS", ZERO_WIRE_LEGACY)):
        try:
            payload = fetch(url)
            parse_zero_wire(payload)
            return payload
        except (ValueError, OSError, http.client.HTTPException, ET.ParseError) as exc:
            last = exc
            # Only trusted source names and exception classes reach CI logs.
            # Never echo untrusted feed contents or full redirect locations.
            print("Cloudflare Zero Wire " + label + " HOLD: " +
                  type(exc).__name__, file=sys.stderr)
    raise ValueError("ZERO_WIRE_FEEDS_UNAVAILABLE") from last


def fetch_kev():
    """Use the official CISA-maintained KEV GitHub mirror if cisa.gov blocks automated clients."""
    try:
        return fetch(CISA_KEV)
    except (OSError, http.client.HTTPException):
        print("CISA primary unavailable; attempting its official GitHub mirror", file=sys.stderr)
        return fetch(CISA_KEV_MIRROR)

def parse_zero_wire(raw):
    xml = raw.decode("utf-8-sig")
    upper = xml.upper()
    if "\x00" in xml or "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("XML document type/entities rejected")
    root = ET.fromstring(xml)
    items = []
    for entry in root.findall(".//item")[:MAX_ITEMS]:
        title = clean(entry.findtext("title"), 180)
        link = entry.findtext("link", "").strip()
        guid = clean(entry.findtext("guid"), 280)
        published = clean(entry.findtext("pubDate"), 90)
        summary = clean(entry.findtext("description"), 220)
        if not title or not zero_wire_url(link):
            continue
        items.append({"id": "zero-wire:" + (guid or link), "source": "cloudflare-zero-wire",
                      "title": title, "url": link, "published": published, "summary": summary,
                      "source_kind": "CURATED_NEWS_NOT_PATCH_AUTHORITY"})
    # Some feed clients use Atom. Preserve the same allowlist and size limits.
    if not items:
        for entry in root.findall(".//{*}entry")[:MAX_ITEMS]:
            title = clean(entry.findtext("{*}title"), 180)
            link_element = entry.find("{*}link")
            link = link_element.get("href", "").strip() if link_element is not None else ""
            guid = clean(entry.findtext("{*}id"), 280)
            published = clean(entry.findtext("{*}updated") or
                              entry.findtext("{*}published"), 90)
            summary = clean(entry.findtext("{*}summary") or
                            entry.findtext("{*}content"), 220)
            if not title or not zero_wire_url(link):
                continue
            items.append({
                "id": "zero-wire:" + (guid or link),
                "source": "cloudflare-zero-wire", "title": title,
                "url": link, "published": published, "summary": summary,
                "source_kind": "CURATED_NEWS_NOT_PATCH_AUTHORITY",
            })
    if not items:
        raise ValueError("Zero Wire feed returned no valid entries")
    return items

def parse_kev(raw):
    data = parse_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("CISA KEV response failed schema check")
    rows = data["vulnerabilities"]
    if len(rows) > MAX_KEV_ITEMS:
        raise ValueError("CISA KEV entries exceed the complete-catalog safety limit")
    count = data.get("count")
    if type(count) is not int or count != len(rows):
        raise ValueError("CISA KEV count does not match the catalog")
    if not rows:
        raise ValueError("CISA KEV response returned no CVEs")
    items = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Malformed CISA KEV entry; refuse partial catalog")
        cve = row.get("cveID", "")
        if (not isinstance(cve, str) or len(cve) > MAX_ID_LENGTH - len("cisa-kev:")
                or not CVE.fullmatch(cve)):
            raise ValueError("Invalid CISA KEV CVE ID; refuse partial catalog")
        if cve in seen:
            raise ValueError("Duplicate CISA KEV CVE ID; refuse partial catalog")
        seen.add(cve)
        published, due = row.get("dateAdded"), row.get("dueDate")
        validate_kev_date(published)
        validate_kev_date(due)
        details = {}
        for upstream, field, limit in (
            ("vulnerabilityName", "title", 180), ("vendorProject", "vendor", 120),
            ("product", "product", 120), ("requiredAction", "required_action", 220),
            ("shortDescription", "summary", 220),
        ):
            value = row.get(upstream, "")
            if not isinstance(value, str):
                raise ValueError("Invalid CISA KEV metadata; refuse partial catalog")
            details[field] = clean(value, limit)
        if not details["title"]:
            raise ValueError("Missing CISA KEV title; refuse partial catalog")
        items.append({"id": "cisa-kev:" + cve, "source": "cisa-kev", "cve": cve,
                      "url": KEV_CATALOG, "published": published, "due_date": due,
                      "source_kind": "KNOWN_EXPLOITED", **details})
    # Never silently truncate KEV. Older exploited CVEs still matter for assets.
    return sorted(items, key=lambda x: (x["published"], x["id"]), reverse=True)

def build(zero_wire, kev):
    all_items = parse_zero_wire(zero_wire) + parse_kev(kev)
    result = {"schema_version": 1, "sources": [ZERO_WIRE, CISA_KEV],
              "advisories": sorted(all_items, key=lambda x: (x["source"], x["id"]))}
    validate_document(result, complete=True)
    return result

def prior_timestamp(previous, result):
    """Reuse a timestamp only when a valid prior snapshot matches fresh feed data."""
    try:
        if previous is not None:
            prior = load_snapshot(previous)
            validate_document(prior, complete=True)
            stamp = prior.pop("updated_utc", None)
            if prior == result:
                return stamp
    except (OSError, ValueError, RecursionError):
        pass
    return None


def sync(output, previous=None):
    z = fetch_zero_wire()
    k = fetch_kev()
    result = build(z, k)
    kev_count = sum(x["source"] == "cisa-kev" for x in result["advisories"])
    if prior_timestamp(output, result) is not None:
        print("No intelligence changes")
        return 0
    result["updated_utc"] = (
        prior_timestamp(previous, result)
        or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    )
    validate_timestamp(result["updated_utc"])
    payload = (json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(payload) > MAX_FILE_BYTES:
        raise ValueError("Snapshot exceeded maximum size")
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(payload)
        tmp.replace(output)
        tmp = None
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    print("Updated %s with %d distinct public advisories (%d CISA KEV)" %
          (output, len(result["advisories"]), kev_count))
    return 0

def main():
    p = argparse.ArgumentParser(description="Fetch allowlisted Zero Wire RSS + CISA KEV JSON")
    p.add_argument("--out", type=Path, default=Path("data/intel/latest.json"))
    p.add_argument("--previous", type=Path, help="Prior proposal used only to preserve its timestamp")
    args = p.parse_args()
    try:
        return sync(args.out, args.previous)
    except (ValueError, ET.ParseError, OSError, http.client.HTTPException, RecursionError) as exc:
        print("Witch Dog intelligence HOLD: " + type(exc).__name__ + "; preserving last good file", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Validate public data before the privileged PR publication step."""
import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ZERO_WIRE = "https://radar.cloudflare.com/zero-wire/feed"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
MAX_FILE_BYTES = 8_000_000
SOURCE_LIMITS = {"cisa-kev": 6000, "cloudflare-zero-wire": 75}
MAX_ADVISORIES = sum(SOURCE_LIMITS.values())
MAX_ID_LENGTH = 600
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
COMMON_FIELDS = {"id", "source", "source_kind", "title", "url", "published", "summary"}
KEV_FIELDS = COMMON_FIELDS | {"cve", "vendor", "product", "required_action", "due_date"}
DOCUMENT_FIELDS = {"schema_version", "sources", "advisories"}


def unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON field")
        result[name] = value
    return result


def reject_constant(_value):
    raise ValueError("Invalid JSON constant")


def parse_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                      parse_constant=reject_constant)


def load_snapshot(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("File too large")
    return parse_json(raw)


def validate(path):
    return len(validate_document(load_snapshot(path), complete=True))


def zero_wire_url(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 500
            or not value.isascii() or not value.isprintable() or " " in value or "\\" in value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return (parsed.scheme == "https" and bool(parsed.path)
            and parsed.netloc in ("radar.cloudflare.com", "blog.cloudflare.com"))


def validate_kev_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("Invalid KEV date")
    try:
        dt.date.fromisoformat(value)
    except ValueError:
        raise ValueError("Invalid KEV date") from None


def validate_timestamp(value):
    if (not isinstance(value, str) or
            not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00", value)):
        raise ValueError("Invalid snapshot timestamp")
    dt.datetime.fromisoformat(value)


def text_field(value, limit, minimum=0):
    return (isinstance(value, str) and minimum <= len(value) <= limit
            and (not value or value.isprintable()))


def validate_document(obj, *, complete=False):
    """Validate advisory rows; publication requires a complete two-source snapshot."""
    if (not isinstance(obj, dict) or not DOCUMENT_FIELDS <= obj.keys()
            or obj.keys() - DOCUMENT_FIELDS - {"updated_utc"}):
        raise ValueError("Invalid schema")
    version = obj.get("schema_version")
    rows = obj.get("advisories")
    if (type(version) is not int or version != 1 or not isinstance(rows, list)
            or not 1 <= len(rows) <= MAX_ADVISORIES):
        raise ValueError("Invalid schema")
    if obj["sources"] != [ZERO_WIRE, CISA_KEV]:
        raise ValueError("Invalid sources")
    if "updated_utc" in obj:
        validate_timestamp(obj["updated_utc"])
    ids = set()
    counts = dict.fromkeys(SOURCE_LIMITS, 0)
    for item in rows:
        if not isinstance(item, dict):
            raise ValueError("Invalid row")
        source = item.get("source")
        if source not in ("cisa-kev", "cloudflare-zero-wire"):
            raise ValueError("Unknown source")
        counts[source] += 1
        if counts[source] > SOURCE_LIMITS[source]:
            raise ValueError("Too many advisories for source")
        is_kev = source == "cisa-kev"
        fields = KEV_FIELDS if is_kev else COMMON_FIELDS
        if item.keys() - fields or (complete and item.keys() != fields):
            raise ValueError("Invalid advisory fields")
        kind = "KNOWN_EXPLOITED" if is_kev else "CURATED_NEWS_NOT_PATCH_AUTHORITY"
        if item.get("source_kind", kind) != kind:
            raise ValueError("Invalid source kind")
        if not text_field(item.get("title"), 180, minimum=1):
            raise ValueError("Invalid title")
        if not text_field(item.get("summary", ""), 220):
            raise ValueError("Invalid summary")
        id_ = item.get("id")
        if not text_field(id_, MAX_ID_LENGTH, minimum=1) or id_ in ids:
            raise ValueError("Invalid ID")
        ids.add(id_)
        url = item.get("url")
        if is_kev:
            if url != KEV_CATALOG:
                raise ValueError("Invalid KEV catalog URL")
            cve = item.get("cve", "")
            if not isinstance(cve, str) or not CVE.fullmatch(cve) or id_ != "cisa-kev:" + cve:
                raise ValueError("Invalid CVE or ID binding")
            for field, limit in (("vendor", 120), ("product", 120), ("required_action", 220)):
                if not text_field(item.get(field, ""), limit):
                    raise ValueError("Invalid KEV metadata: " + field)
            for field in ("published", "due_date"):
                value = item.get(field, "")
                if complete or value != "":
                    validate_kev_date(value)
        else:
            if not zero_wire_url(url):
                raise ValueError("Invalid Zero Wire URL")
            if not id_.startswith("zero-wire:") or not id_[len("zero-wire:"):].strip():
                raise ValueError("Invalid Zero Wire ID binding")
            if not text_field(item.get("published", ""), 90):
                raise ValueError("Invalid Zero Wire publication date")
    if complete and not all(counts.values()):
        raise ValueError("Snapshot is missing an approved source")
    return rows

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--file", required=True, type=Path)
    args = p.parse_args()
    try:
        count = validate(args.file)
        print("Validated", count, "public advisories")
    except (OSError, ValueError, RecursionError):
        print("Witch Dog intelligence HOLD: failed schema validation", file=sys.stderr)
        raise SystemExit(2)

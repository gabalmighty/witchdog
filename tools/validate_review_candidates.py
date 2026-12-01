#!/usr/bin/env python3
"""Validate local public-intelligence review candidates."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from validate_intel import MAX_FILE_BYTES, MAX_ID_LENGTH, validate_document

MAX_CANDIDATE_BYTES = 256_000
MAX_CANDIDATES = 200
NOTE_TYPES = ("check_source_metadata", "check_vendor_guidance", "check_duplicate_coverage")


class ReviewArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Witch Dog review candidates HOLD: invalid command arguments\n")


def unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON field")
        result[name] = value
    return result


def reject_constant(_value):
    raise ValueError("Invalid JSON constant")


def read_json(path, limit):
    if path.anchor.startswith(("//", "\\\\")) or path.is_symlink() or not path.is_file():
        raise ValueError("Expected a local regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("File too large")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                     parse_constant=reject_constant)
    return doc, raw


def advisory_digest(advisory):
    canonical = json.dumps(advisory, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def load_feed(path):
    doc, raw = read_json(path, MAX_FILE_BYTES)
    return {row["id"]: row for row in validate_document(doc)}, hashlib.sha256(raw).hexdigest()


def validate_candidates(path, advisories):
    doc, _ = read_json(path, MAX_CANDIDATE_BYTES)
    if not isinstance(doc, dict) or set(doc) != {"schema_version", "candidates"}:
        raise ValueError("Invalid candidate document")
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise ValueError("Invalid candidate schema version")
    rows = doc["candidates"]
    if not isinstance(rows, list) or len(rows) > MAX_CANDIDATES:
        raise ValueError("Invalid candidate list")

    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"advisory_id", "advisory_sha256", "note"}:
            raise ValueError("Invalid candidate fields")
        advisory_id = row["advisory_id"]
        if not isinstance(advisory_id, str) or not 1 <= len(advisory_id) <= MAX_ID_LENGTH:
            raise ValueError("Invalid advisory ID")
        if advisory_id not in advisories or advisory_id in seen:
            raise ValueError("Unknown or duplicate candidate ID")
        seen.add(advisory_id)
        digest = row["advisory_sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid advisory digest")
        if row["note"] not in NOTE_TYPES:
            raise ValueError("Invalid review note")
        if digest != advisory_digest(advisories[advisory_id]):
            raise ValueError("Advisory digest mismatch")
    return len(rows)


def main():
    parser = ReviewArgumentParser(description=__doc__)
    parser.add_argument("--feed", required=True, type=Path, help="Local public feed snapshot")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--candidates", type=Path, help="Local review candidate file")
    mode.add_argument("--advisory-digest", metavar="ID", help="Print the digest for one advisory ID")
    args = parser.parse_args()

    try:
        advisories, feed_digest = load_feed(args.feed)
    except (OSError, ValueError, RecursionError):
        print("Witch Dog review candidates HOLD: invalid public feed", file=sys.stderr)
        return 2

    try:
        if args.advisory_digest is not None:
            print(advisory_digest(advisories[args.advisory_digest]))
        else:
            count = validate_candidates(args.candidates, advisories)
            print(json.dumps({
                "schema_version": 1,
                "status": "REVIEW_CANDIDATES_VALIDATED",
                "feed_sha256": feed_digest,
                "candidate_count": count,
            }, sort_keys=True))
    except (OSError, KeyError, ValueError, RecursionError):
        print("Witch Dog review candidates HOLD: invalid review input", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

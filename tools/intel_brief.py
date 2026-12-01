#!/usr/bin/env python3
"""Build a bounded daily brief from two validated public Git snapshots."""

import argparse
import datetime as dt
import json
import re
import subprocess
import sys

from validate_intel import MAX_FILE_BYTES, parse_json, validate_document

SNAPSHOT = "data/intel/latest.json"
SLOT = dt.time(1, 17, tzinfo=dt.timezone.utc)
SOURCES = ("cisa-kev", "cloudflare-zero-wire")
SHA = re.compile(r"[0-9a-f]{40}")
BRIEF_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")


def window(now):
    """Use fixed UTC cutoffs so a delayed daily run does not shift the window."""
    now = now.astimezone(dt.timezone.utc)
    end = dt.datetime.combine(now.date(), SLOT)
    if now < end:
        end -= dt.timedelta(days=1)
    return end - dt.timedelta(days=1), end


def git(*args):
    return subprocess.check_output(["git", *args], timeout=15)


def snapshot_at(cutoff):
    sha = git("rev-list", "--first-parent", "-1", f"--before={cutoff.isoformat()}", "HEAD").decode().strip()
    if not SHA.fullmatch(sha):
        raise ValueError("Missing main-branch history")
    blob = f"{sha}:{SNAPSHOT}"
    if int(git("cat-file", "-s", blob)) > MAX_FILE_BYTES:
        raise ValueError("Snapshot too large")
    return git("show", blob)


def compare(before, after):
    old, new = (
        {row["id"]: row for row in validate_document(doc, complete=True)}
        for doc in (before, after)
    )
    changes = {}
    for source in SOURCES:
        old_ids = {key for key, row in old.items() if row["source"] == source}
        new_ids = {key for key, row in new.items() if row["source"] == source}
        added = new_ids - old_ids
        counts = {
            "added": len(added),
            "updated": sum(old[key] != new[key] for key in old_ids & new_ids),
            "removed": len(old_ids - new_ids),
        }
        if source == "cisa-kev":
            ids = (new[key]["cve"] for key in sorted(added))
            counts["new_cves"] = [cve for cve in ids if BRIEF_CVE.fullmatch(cve)][:8]
        changes[source] = counts
    return changes


def brief(window_end, changes, *, synthetic=False):
    kev, wire = (changes[source] for source in SOURCES)
    choices = {}
    if kev["added"]:
        choices["kev"] = "New entries in the CISA Known Exploited Vulnerabilities catalog."
    if kev["updated"] or kev["removed"]:
        choices["catalog"] = "Existing CISA catalog entries changed."
    if any(wire.values()):
        choices["news"] = "Cloudflare Zero Wire changed. It is a news feed, not patch guidance."

    label = "Witch Dog Telegram test (synthetic data)" if synthetic else "Witch Dog daily public intelligence"
    lines = [label, f"Window ended: {window_end:%Y-%m-%d %H:%M} UTC"]
    if choices:
        for source_label, counts in (("CISA KEV", kev), ("Cloudflare Zero Wire", wire)):
            lines.append(
                f"{source_label}: {counts['added']} added, {counts['updated']} updated, "
                f"{counts['removed']} removed."
            )
        if kev["new_cves"]:
            lines.append("New KEV IDs (up to 8): " + ", ".join(kev["new_cves"]))
    else:
        lines.append("No changes between the two published snapshots.")
    return {"changes": changes, "choices": choices, "brief": "\n".join(lines)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synthetic", action="store_true")
    args = parser.parse_args(argv)
    start, end = window(dt.datetime.now(dt.timezone.utc))
    try:
        if args.synthetic:
            changes = {
                "cisa-kev": {"added": 1, "updated": 0, "removed": 0, "new_cves": []},
                "cloudflare-zero-wire": {"added": 1, "updated": 0, "removed": 0},
            }
        else:
            changes = compare(*(parse_json(snapshot_at(point)) for point in (start, end)))
        print(json.dumps(brief(end, changes, synthetic=args.synthetic), ensure_ascii=True))
        return 0
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError):
        print("Daily intelligence HOLD: published snapshots could not be compared.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

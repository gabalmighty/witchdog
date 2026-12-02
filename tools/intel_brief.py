#!/usr/bin/env python3
"""Build a bounded daily brief from two validated public Git snapshots."""

import argparse
import datetime as dt
import html
import json
import re
import subprocess
import sys
from urllib.parse import urlsplit

from validate_intel import KEV_CATALOG, MAX_FILE_BYTES, ZERO_WIRE, parse_json, validate_document

SNAPSHOT = "data/intel/latest.json"
SLOT = dt.time(1, 17, tzinfo=dt.timezone.utc)
SOURCES = ("cisa-kev", "cloudflare-zero-wire")
SHA = re.compile(r"[0-9a-f]{40}")
BRIEF_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
KEV_ALERT_FIELDS = ("vendor", "product", "due_date", "required_action")
MAX_SECTION_ITEMS = 3
MAX_DETAIL_UNITS = 2600
UTC = dt.timezone.utc
MANILA = dt.timezone(dt.timedelta(hours=8))


def window(now, *, latest=False):
    """Use fixed UTC cutoffs so a delayed daily run does not shift the window."""
    now = now.astimezone(UTC)
    if latest:
        end = now
    else:
        end = dt.datetime.combine(now.date(), SLOT)
        if now < end:
            end -= dt.timedelta(days=1)
    return end - dt.timedelta(days=1), end


def git(*args):
    return subprocess.check_output(["git", *args], timeout=15)


def snapshot_at(cutoff):
    sha = git("rev-list", "--first-parent", "-1", f"--before={cutoff.isoformat()}", "HEAD").decode().strip()
    return snapshot_for_commit(sha)


def snapshot_for_commit(sha):
    if not SHA.fullmatch(sha):
        raise ValueError("Missing main-branch history")
    blob = f"{sha}:{SNAPSHOT}"
    if int(git("cat-file", "-s", blob)) > MAX_FILE_BYTES:
        raise ValueError("Snapshot too large")
    return git("show", blob)


def compare(before, after, *, material_kev=False):
    old, new = (
        {row["id"]: row for row in validate_document(doc, complete=True)}
        for doc in (before, after)
    )
    changes, details = {}, {}
    for source in SOURCES:
        old_ids = {key for key, row in old.items() if row["source"] == source}
        new_ids = {key for key, row in new.items() if row["source"] == source}
        added = new_ids - old_ids
        updated = {key for key in old_ids & new_ids if old[key] != new[key]}
        if material_kev and source == "cisa-kev":
            updated = {key for key in updated
                       if any(old[key][field] != new[key][field] for field in KEV_ALERT_FIELDS)}
        counts = {
            "total": len(new_ids),
            "added": len(added),
            "updated": len(updated),
            "removed": len(old_ids - new_ids),
        }
        if source == "cisa-kev":
            ids = (new[key]["cve"] for key in sorted(added))
            counts["new_cves"] = [cve for cve in ids if BRIEF_CVE.fullmatch(cve)][:8]
        changes[source] = counts
        if source == "cisa-kev":
            def order(key):
                row = new[key]
                return (-dt.date.fromisoformat(row["published"]).toordinal(), row["due_date"], key)
        else:
            order = None
        details[source] = [
            (status, new[key]) for keys, status in ((added, "New"), (updated, "Updated"))
            for key in sorted(keys, key=order)
        ]
    return changes, details


def shortened(text, limit):
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def link(url, label):
    return f'<a href="{html.escape(url)}">{html.escape(label)}</a>'


def detail(source, status, row):
    if source == "cisa-kev":
        cve = row["cve"]
        if not BRIEF_CVE.fullmatch(cve):
            return None
        label = shortened(" ".join((row["vendor"], row["product"])), 62)
        cve_link = link("https://nvd.nist.gov/vuln/detail/" + cve, cve)
        product = " — " + html.escape(label) if label else ""
        return f"• {status}: {cve_link}{product}\n  CISA listed {row['published']} · CISA due {row['due_date']}"
    url = urlsplit(row["url"])._replace(query="", fragment="").geturl()
    title = shortened(row["title"], 95)
    return f"• {status}: {link(url, title)}"


def section(source, title, url, counts, candidates):
    lines = [
        f"<b>{link(url, title)}</b>",
        f"{counts['total']:,} in snapshot · {counts['added']} added · "
        f"{counts['updated']} updated · {counts['removed']} removed",
    ]
    remaining, shown = MAX_DETAIL_UNITS // len(SOURCES), 0
    for status, row in candidates:
        item = detail(source, status, row)
        if item is None:
            continue
        cost = len(item.encode("utf-16-le")) // 2 + 1
        if cost > remaining:
            continue
        lines.append(item)
        remaining -= cost
        shown += 1
        if shown == MAX_SECTION_ITEMS:
            break
    omitted = counts["added"] + counts["updated"] - shown
    if omitted:
        suffix = "entry" if omitted == 1 else "entries"
        lines.append(f"{omitted} more new or updated {suffix} in the snapshot comparison.")
    return "\n".join(lines)


def brief(window_start, window_end, changes, details, *, kev_only=False, published=None):
    kev, wire = (changes[source] for source in SOURCES)
    choices = {}
    if kev["added"]:
        choices["kev"] = "New entries in the CISA Known Exploited Vulnerabilities catalog."
    if kev["updated"] or (kev["removed"] and not kev_only):
        choices["catalog"] = "Existing CISA catalog entries changed."
    if not kev_only and any(wire[key] for key in ("added", "updated", "removed")):
        choices["news"] = "Cloudflare Zero Wire changed. It is a news feed, not patch guidance."

    start, end = (point.astimezone(MANILA) for point in (window_start, window_end))
    title = "Threat Intel Alert" if kev_only else "Public Threat Intelligence"
    scope = (f"Published main update · {link('https://github.com/gabalmighty/witchdog/commit/' + published, published[:12])}"
             if published else f"{start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} (Manila)")
    header = f"<b>Witch Dog | {title}</b>\n{scope}"
    if not choices:
        header += ("\n\nNo new or materially updated CISA KEV entries." if kev_only
                   else "\n\nNo changes between the two published snapshots.")
    body = [
        section("cisa-kev", "CISA Known Exploited Vulnerabilities", KEV_CATALOG, kev, details["cisa-kev"]),
    ]
    if kev_only:
        body.append("Check deployment exposure and vendor guidance. This alert does not establish a client finding.")
        changes = {"cisa-kev": kev}
    else:
        body.append(section("cloudflare-zero-wire", "Cloudflare Zero Wire", ZERO_WIRE.removesuffix("/feed"),
                            wire, details["cloudflare-zero-wire"]) + "\nNews and analysis, not patch guidance.")
    return {"model": {"changes": changes, "choices": choices},
            "header": header, "sections": body}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--latest", action="store_true", help="Compare the latest 24 hours of published data")
    parser.add_argument("--kev-only", action="store_true", help="Show new or materially updated KEV entries")
    parser.add_argument("--published", nargs=2, metavar=("BEFORE", "AFTER"), help="Compare a pushed main update")
    args = parser.parse_args(argv)
    start, end = window(dt.datetime.now(UTC), latest=args.latest)
    try:
        published = None
        if args.published:
            parent, published = args.published
            if (not all(SHA.fullmatch(sha) and sha != "0" * 40 for sha in (parent, published))
                    or published != git("rev-parse", "HEAD").decode().strip()):
                raise ValueError("Invalid published commit range")
            git("merge-base", "--is-ancestor", parent, published)
            before, after = map(snapshot_for_commit, (parent, published))
        else:
            before, after = map(snapshot_at, (start, end))
        kev_only = args.kev_only or published is not None
        changes, details = compare(parse_json(before), parse_json(after), material_kev=kev_only)
        print(json.dumps(brief(start, end, changes, details, kev_only=kev_only, published=published),
                         ensure_ascii=True))
        return 0
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError):
        print("Daily intelligence HOLD: published snapshots could not be compared.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

"""Build a defensive consulting brief from Witch Dog's public snapshot."""

import datetime as dt
from email.utils import parsedate_to_datetime
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

from intel_brief import MANILA, SNAPSHOT, link, shortened, snapshot_at
from validate_intel import load_snapshot, parse_json, validate_document

MAX_AGE = dt.timedelta(days=30)
EVENING_UTC = dt.time(10, tzinfo=dt.timezone.utc)

# These are review recommendations, not claims about affected clients or versions.
GUIDANCE = (
    (r"\bnginx\b",
     "Reverse proxies and ingress controllers can ship nginx separately from the host package.",
     "Ask for the running version or image digest for each public ingress. Compare it with the vendor advisory."),
    (r"\bphp\b|\bphp(?:after)?shell\b",
     "The PHP runtime serving web requests can differ from the CLI runtime used by administrators.",
     "Record the version used by each web pool and container. Verify the vendor fix and the rollout on running workloads."),
    (r"\bruby\b|\bruby2shell\b",
     "A fixed base image does not protect an app that still runs an older image.",
     "Ask for the deployed image digest and Ruby runtime version. Check whether all services and workers were rebuilt."),
    (r"\bjava\b|\bopenjdk\b|\bjava4shell\b",
     "Applications can bundle a Java runtime that is absent from the host package inventory.",
     "Inventory the runtime inside each deployed app or image. Compare vendor, version, and build with the advisory."),
    (r"\bopenssh\b|\bsshole\b",
     "Distribution backports can fix a package without changing its upstream version number.",
     "Record the distribution package revision and confirm the running SSH service uses it. Check the distribution bulletin."),
    (r"\bwordpress\b",
     "One managed site being current does not prove all client sites are current.",
     "Ask for an inventory of site versions and update status. Verify each affected release branch against WordPress guidance."),
    (r"\breact\b|\bnext\.js\b",
     "A deployment may use a different dependency version from the current repository manifest.",
     "Compare the deployed dependency inventory with the vendor advisory. Verify the fixed build is what production serves."),
    (r"\bcitrix\b|\bnetscaler\b",
     "Internet-facing appliances and standby nodes can have different firmware versions.",
     "Ask for inventory and firmware evidence for each node. Confirm applicability and remediation in the vendor bulletin."),
)
DEFAULT_GUIDANCE = (
    "Use the advisory as an inventory lead, not a finding that the client is affected.",
    "Identify the deployed product and version or build. Compare them with vendor scope and ask for rollout evidence.",
)


def guidance_for(title):
    return next(((why, check) for pattern, why, check in GUIDANCE if re.search(pattern, title, re.I)),
                DEFAULT_GUIDANCE)


def source_context(summary):
    """Return a complete excerpt, not a cut-off fix version or inferred claim."""
    # The snapshot normalizer may cut off the final sentence mid-word or mid-version.
    sentences = re.split(r"(?<=[.!?])\s+", " ".join(summary.split()))
    findings = [sentence for index, sentence in enumerate(sentences)
                if sentence.endswith((".", "!", "?"))
                and (index < len(sentences) - 1 or len(summary) < 220)
                and not re.match(r"^(?:Prioritize patching|Assess your exposure|Review trust settings|"
                                 r"Update affected systems)[.!?]$", sentence, re.I)]
    return next((sentence for sentence in findings if 30 <= len(sentence) <= 200), "")


def publication(value):
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return dt.datetime.combine(dt.date.fromisoformat(value), dt.time(), dt.timezone.utc)
        try:
            result = dt.datetime.fromisoformat(value)
        except ValueError:
            result = parsedate_to_datetime(value)
        return result.astimezone(dt.timezone.utc) if result.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def article_url(row):
    return urlsplit(row["url"])._replace(query="", fragment="").geturl()


def article_key(row):
    # Ignore publication-time edits and tracking URLs for duplicate suppression.
    normalized = (" ".join(row[field].split()) for field in ("title", "summary"))
    return article_url(row), *normalized


def evening_window(now):
    now = now.astimezone(dt.timezone.utc)
    end = dt.datetime.combine(now.date(), EVENING_UTC)
    if end > now:
        end -= dt.timedelta(days=1)
    return end - dt.timedelta(days=1), end


def reading_list(snapshot, now, *, prior=None, start=None):
    if (prior is None) != (start is None):
        raise ValueError("A scheduled brief needs both its previous snapshot and cutoff")
    previous = set() if prior is None else {
        article_key(row) for row in validate_document(prior, complete=True)
        if row["source"] == "cloudflare-zero-wire"
    }
    candidates = []
    for row in validate_document(snapshot, complete=True):
        if row["source"] != "cloudflare-zero-wire":
            continue
        published = publication(row["published"])
        if published is None or not dt.timedelta() <= now - published <= MAX_AGE:
            continue
        url = article_url(row)
        if len(url) <= 240 and article_key(row) not in previous:
            candidates.append((published, url, row["title"], row["summary"]))
    items, seen = {}, set()
    for published, url, title, summary in sorted(candidates, key=lambda row: (-row[0].timestamp(), *row[1:])):
        if url in seen:
            continue
        seen.add(url)
        why, check = guidance_for(title)
        items[f"n{len(items) + 1}"] = {
            "date": published.date().isoformat(), "title": shortened(title, 145), "url": url,
            "source_context": source_context(summary), "why": why, "check": check,
        }
        if len(items) == 6:
            break
    model = {
        "choices": list(items),
        "headlines": {key: {"date": row["date"], "title": row["title"]} for key, row in items.items()},
    }
    result = {"model": model, "items": items, "as_of": now.date().isoformat()}
    if start is not None:
        local_start, local_end = (point.astimezone(MANILA) for point in (start, now))
        result["window"] = f"{local_start:%Y-%m-%d %H:%M} to {local_end:%Y-%m-%d %H:%M} (Manila)"
    return result


def render(packet, choice, run_id):
    if not re.fullmatch(r"[0-9]{1,24}", run_id):
        raise ValueError("Invalid GitHub run ID")
    items = packet["items"]
    selected = choice in items
    ordered = ([choice] if selected else []) + [key for key in items if key != choice]
    scope = packet.get("window") or f"As of {packet['as_of']} UTC"
    lines = [
        "<b>Witch Dog | Security Consulting Brief</b>",
        f"Cloudflare Zero Wire snapshot · {html.escape(scope)}",
        "",
    ]
    if not items:
        lines.append("No new or updated articles worth including in this window." if "window" in packet else
                     "No eligible articles from the past 30 days in the published snapshot.")
    else:
        lines.append("<b>What to review with clients</b>")
        units = 0
        for index, key in enumerate(ordered[:3]):
            row = items[key]
            card = [
                f"<b>{index + 1}. {html.escape(row['title'])}</b>",
                f"{link(row['url'], 'Cloudflare source')} · {html.escape(row['date'])}",
            ]
            if row["source_context"]:
                card.append("<b>What was reported:</b> " + html.escape(row["source_context"]))
            card.extend(("<b>Why it matters:</b> " + html.escape(row["why"]),
                         "<b>Client check:</b> " + html.escape(row["check"])))
            block = "\n" + "\n".join(card)
            cost = len(block.encode("utf-16-le")) // 2 + 1
            if units + cost > 3200:
                lines.append("\nOther candidates omitted to keep the brief readable.")
                break
            units += cost
            lines.append(block)
    lines += ["", "Advisory leads, not client findings. Verify applicability with the vendor.",
              link(f"https://github.com/gabalmighty/witchdog/actions/runs/{run_id}", "View GitHub Actions run")]
    return "\n".join(lines)


def main():
    if sys.argv[1:] in (["collect"], ["collect", "--scheduled"]):
        now = dt.datetime.now(dt.timezone.utc)
        if sys.argv[2:] == ["--scheduled"]:
            start, end = evening_window(now)
            prior, current = (parse_json(snapshot_at(point)) for point in (start, end))
            result = reading_list(current, end, prior=prior, start=start)
        else:
            result = reading_list(load_snapshot(Path(SNAPSHOT)), now)
        print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    elif sys.argv[1:] == ["render"]:
        packet = json.loads(os.environ["NEWS_PACKET"])
        message = render(packet, os.environ["CHOICE"], os.environ["GITHUB_RUN_ID"])
        if not 1 <= len(message.encode("utf-16-le")) // 2 <= 3800:
            raise ValueError("Telegram message too large")
        Path(os.environ["RUNNER_TEMP"], "witchdog-bonsai-news.html").write_text(message, encoding="utf-8")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print("<p>" + message.replace("\n", "<br>") + "</p>", file=summary)
            if packet["items"] and os.environ["CHOICE"] not in packet["items"]:
                print("\nBonsai did not provide an accepted pick. Used publication order.", file=summary)
    else:
        raise SystemExit("Use collect or render.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        raise SystemExit("Could not prepare a validated cybersecurity reading list.") from None

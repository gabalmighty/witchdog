"""Build a bounded reading list from Witch Dog's validated public snapshot."""

import datetime as dt
from email.utils import parsedate_to_datetime
import html
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

from intel_brief import SNAPSHOT, link, shortened
from validate_intel import load_snapshot, validate_document

MAX_AGE = dt.timedelta(days=30)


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


def reading_list(snapshot, now):
    candidates = []
    for row in validate_document(snapshot, complete=True):
        if row["source"] != "cloudflare-zero-wire":
            continue
        published = publication(row["published"])
        if published is None or not dt.timedelta() <= now - published <= MAX_AGE:
            continue
        url = urlsplit(row["url"])._replace(query="", fragment="").geturl()
        if len(url) <= 240:
            candidates.append((published, url, shortened(row["title"], 145)))
    items, seen = {}, set()
    for published, url, title in sorted(candidates, key=lambda row: (-row[0].timestamp(), row[1], row[2])):
        if url in seen:
            continue
        seen.add(url)
        items[f"n{len(items) + 1}"] = {"date": published.date().isoformat(), "title": title, "url": url}
        if len(items) == 6:
            break
    model = {
        "choices": list(items),
        "headlines": {key: {"date": row["date"], "title": row["title"]} for key, row in items.items()},
    }
    return {"model": model, "items": items, "as_of": now.date().isoformat()}


def render(packet, choice, run_id):
    if not re.fullmatch(r"[0-9]{1,24}", run_id):
        raise ValueError("Invalid GitHub run ID")
    items = packet["items"]
    selected = choice in items
    ordered = ([choice] if selected else []) + [key for key in items if key != choice]
    lines = [
        "<b>Witch Dog | Cybersecurity Reading List</b>",
        f"Cloudflare Zero Wire · Published snapshot · {html.escape(packet['as_of'])} UTC",
        "",
    ]
    if not items:
        lines.append("No eligible articles from the past 30 days in the published snapshot.")
    else:
        lines.append("<b>Bonsai 2 27B pick + latest reads</b>" if selected else "<b>Latest reads by date</b>")
        units = 0
        for index, key in enumerate(ordered[:3]):
            row = items[key]
            label = "★ " if selected and index == 0 else "• "
            line = f"{label}{link(row['url'], row['title'])} — {html.escape(row['date'])}"
            units += len(line.encode("utf-16-le")) // 2 + 1
            if units > 3000:
                break
            lines.append(line)
    lines += ["", "For awareness. Check vendor guidance before taking action.",
              link(f"https://github.com/gabalmighty/witchdog/actions/runs/{run_id}", "View GitHub Actions run")]
    return "\n".join(lines)


def main():
    if sys.argv[1:] == ["collect"]:
        result = reading_list(load_snapshot(Path(SNAPSHOT)), dt.datetime.now(dt.timezone.utc))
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
    except (OSError, ValueError, RecursionError):
        raise SystemExit("Could not prepare a validated cybersecurity reading list.") from None

#!/usr/bin/env python3
"""Combined freshness SLA check for Witch Dog intelligence.

Checks two independent failure signals:
1. The scheduled feed workflow has a recent success (intel_health logic).
2. No validated data PR has been waiting unmerged beyond the SLA.

Exit 0 means fresh. Exit 2 (HOLD) means an operator alert should fire.
This tool sends nothing itself. Alert delivery belongs to the caller.
Fetch is read-only against fixed GitHub API hosts.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import sys
import urllib.request
from pathlib import Path

from intel_health import API_URL, audit_runs, fetch as fetch_runs_data
from validate_intel import parse_json

REPO = "gabalmighty/witchdog"
PRS_URL = (f"https://api.github.com/repos/{REPO}/pulls?state=open"
           "&head=gabalmighty%3Abot%2Fpublic-intel-refresh&per_page=10")
BOT_BRANCH = "bot/public-intel-refresh"
MAX_RESPONSE = 250_000


def _parse_time(value):
    if not isinstance(value, str):
        raise ValueError("Invalid GitHub timestamp")
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timezone required")
    return parsed


def audit_prs(data, now, max_age_hours=4.0):
    """Return (reasons, bot_pr_age_hours). Fixed reason codes only."""
    if not isinstance(data, list) or len(data) > 10:
        raise ValueError("Invalid pull request response")
    reasons = []
    ages = []
    for pr in data:
        if not isinstance(pr, dict):
            raise ValueError("Invalid pull request record")
        head = pr.get("head") or {}
        base = pr.get("base") or {}
        head_repo = (head.get("repo") or {}).get("full_name")
        if head.get("ref") != BOT_BRANCH or head_repo != REPO \
                or base.get("ref") != "main" or pr.get("state") != "open":
            raise ValueError("Unexpected pull request scope")
        created = _parse_time(pr.get("created_at"))
        age = (now - created).total_seconds() / 3600.0
        if age < 0:
            raise ValueError("Pull request date is in the future")
        ages.append(round(age, 2))
        if age > max_age_hours:
            reasons.append("BOT_PR_STALE")
    if len(data) > 1:
        reasons.append("MULTIPLE_BOT_PRS")
    return sorted(set(reasons)), (max(ages) if ages else None)


def audit_alert(runs_data, prs_data, now, max_age_hours=16.0, bot_pr_max_hours=4.0):
    schedule = audit_runs(runs_data, now, max_age_hours)
    reasons = []
    if schedule["status"] != "OK":
        reasons.append("SCHEDULE_" + str(schedule["reason"]))
    pr_reasons, bot_age = audit_prs(prs_data, now, bot_pr_max_hours)
    reasons.extend(pr_reasons)
    return {
        "status": "HOLD" if reasons else "OK",
        "reasons": sorted(set(reasons)),
        "last_schedule_success_utc": schedule.get("last_success_utc"),
        "schedule_age_hours": schedule.get("age_hours"),
        "bot_pr_age_hours": bot_age,
        "bot_pr_count": len(prs_data),
    }


def _fetch_json(url, limit=MAX_RESPONSE):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "WitchDog-Intel-Alert/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as result:
        raw = result.read(limit + 1)
        if result.status != 200 or len(raw) > limit:
            raise ValueError("Unexpected GitHub response")
        return parse_json(raw)


def fetch_prs():
    return _fetch_json(PRS_URL)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-age-hours", type=float, default=16.0)
    parser.add_argument("--bot-pr-max-age-hours", type=float, default=4.0)
    parser.add_argument("--output", type=Path,
                        help="Write the JSON verdict to this new/existing file")
    args = parser.parse_args(argv)
    if not 12 <= args.max_age_hours <= 168:
        parser.error("Age limit must be between 12 and 168 hours")
    if not 0.25 <= args.bot_pr_max_age_hours <= 48:
        parser.error("Bot PR age limit must be between 0.25 and 48 hours")
    try:
        result = audit_alert(
            fetch_runs_data(), fetch_prs(),
            dt.datetime.now(dt.timezone.utc),
            args.max_age_hours, args.bot_pr_max_age_hours)
    except (ValueError, OSError, http.client.HTTPException, OverflowError,
            RecursionError):
        result = {"status": "HOLD", "reasons": ["ALERT_CHECK_FAILED"],
                  "last_schedule_success_utc": None, "schedule_age_hours": None,
                  "bot_pr_age_hours": None, "bot_pr_count": None}
    text = json.dumps(result, sort_keys=True)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["status"] == "OK" else 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Check GitHub's scheduled intelligence runs. Use with an external CI monitor.

This tool checks schedule delivery, not intelligence content accuracy.
It does not change a repository or send notifications.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import re
import sys
import urllib.request

from validate_intel import parse_json

API_URL = (
    "https://api.github.com/repos/gabalmighty/witchdog/actions/workflows/intelligence.yml/runs"
    "?branch=main&event=schedule&per_page=10"
)
WORKFLOW = ".github/workflows/intelligence.yml"
RUN_URL = re.compile(r"https://github\.com/gabalmighty/witchdog/actions/runs/[0-9]+")
PENDING = ("requested", "waiting", "pending", "queued", "in_progress")
SCHEDULE_SCOPE = {"path": WORKFLOW, "head_branch": "main", "event": "schedule"}


def started_at(run: dict) -> dt.datetime:
    created = run.get("created_at")
    if not isinstance(created, str):
        raise ValueError("Invalid schedule timestamp")
    started = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
    if started.tzinfo is None:
        raise ValueError("Timezone required")
    return started


def audit_runs(data: dict, now: dt.datetime, max_age_hours: float = 16.0) -> dict:
    """Check recent scheduled success and reject malformed run data."""
    if not isinstance(data, dict) or not isinstance(data.get("workflow_runs"), list):
        raise ValueError("Invalid GitHub Actions response")
    runs = []
    for run in data["workflow_runs"]:
        if not isinstance(run, dict):
            raise ValueError("Invalid workflow run")
        if any(isinstance(run.get(key), str) and run[key] != value
               for key, value in SCHEDULE_SCOPE.items()):
            continue
        if any(run.get(key) != value for key, value in SCHEDULE_SCOPE.items()):
            raise ValueError("Invalid schedule scope")
        status, conclusion = run.get("status"), run.get("conclusion")
        if status == "completed":
            if not isinstance(conclusion, str) or not conclusion:
                raise ValueError("Invalid schedule conclusion")
        elif status not in PENDING or "conclusion" not in run or conclusion is not None:
            raise ValueError("Invalid pending schedule run")
        failed = status == "completed" and conclusion != "success"
        runs.append((started_at(run), failed, run))
    if not runs:
        return {
            "status": "HOLD", "reason": "NO_SCHEDULE_RUNS",
            "last_success_utc": None, "age_hours": None,
        }
    runs.sort(key=lambda item: (item[0], item[1]), reverse=True)
    if now.tzinfo is None or runs[0][0] > now:
        raise ValueError("Invalid monitor time or future schedule run")
    _, latest_failed, newest = runs[0]
    raw_url = newest.get("html_url")
    latest_url = raw_url if isinstance(raw_url, str) and RUN_URL.fullmatch(raw_url) else None
    if latest_failed:
        return {
            "status": "HOLD", "reason": "LATEST_SCHEDULE_RUN_FAILED",
            "latest_run": latest_url,
            "last_success_utc": None, "age_hours": None,
        }
    good = next(
        (started for started, _, r in runs
         if r.get("status") == "completed" and r.get("conclusion") == "success"),
        None,
    )
    if good is None:
        return {
            "status": "HOLD", "reason": "NO_SUCCESSFUL_SCHEDULE_RUN",
            "last_success_utc": None, "age_hours": None,
        }
    age = (now - good).total_seconds() / 3600.0
    return {
        "status": "OK" if 0 <= age <= max_age_hours else "HOLD",
        "reason": ("RECENT_SCHEDULE_SUCCESS" if 0 <= age <= max_age_hours
                   else "SCHEDULE_SUCCESS_STALE"),
        "last_success_utc": good.astimezone(dt.timezone.utc).isoformat(),
        "age_hours": round(age, 2),
        "latest_run": latest_url,
    }


def fetch() -> dict:
    request = urllib.request.Request(
        API_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "WitchDog-Intel-Health/0.1",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=15) as result:
        payload = result.read(250_001)
        if result.status != 200 or len(payload) > 250_000:
            raise ValueError("Unexpected GitHub response")
        return parse_json(payload)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Check scheduled intelligence runs")
    parser.add_argument("--max-age-hours", type=float, default=16.0)
    parser.add_argument("--test-alert", action="store_true",
                        help="Return an explicit synthetic HOLD (2) without network access")
    args = parser.parse_args(argv)
    if not 12 <= args.max_age_hours <= 168:
        parser.error("Age limit must be between 12 and 168 hours")
    if args.test_alert:
        print(json.dumps({"status": "HOLD", "reason": "OPERATOR_ALERT_TEST", "synthetic": True}))
        return 2
    try:
        result = audit_runs(
            fetch(), dt.datetime.now(dt.timezone.utc), args.max_age_hours
        )
        print(json.dumps(result, sort_keys=True))
        return 0 if result["status"] == "OK" else 2
    except (ValueError, OSError, http.client.HTTPException, OverflowError, RecursionError) as exc:
        print(json.dumps({"status": "HOLD", "reason": type(exc).__name__}))
        return 2


if __name__ == "__main__":
    sys.exit(main())

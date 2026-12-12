#!/usr/bin/env python3
"""Offline developer-supply-chain checks for approved local Git workspaces.

Never executes source, fetches Git remotes, reads .env/credentials, or contacts C2.
The catalog is reviewed local DATA. All matches are candidates, not malware proof.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
from pathlib import Path

VERSION = "0.1.0"
MAX_TEXT = 262144
MAX_LOCK = 4_000_000
MAX_RELEVANT = 120
MAX_FINDINGS = 70
CATALOG = Path(__file__).resolve().parents[1] / "data" / "intel" / "campaigns" / "developer-supply-chain-2026.json"
CONFIG_NAMES = (
    "vite.config.", "react-router.config.", "eslint.config.",
    "next.config.", "postcss.config.", "tailwind.config.",
    "webpack.config.", "babel.config.", "api.js",
)
FONT_SUFFIXES = (".ttf", ".woff", ".woff2", ".orc", ".eot")
KNOWN_HOME = (".npm-ws-runner.js", ".npm-ws.json", ".npm-ws.pid")
NODE_INIT = re.compile(r"\bnode(?:\.exe)?\s+(?:\./)?init\b", re.I)
FOLDEROPEN = re.compile(r"\bfolderOpen\b", re.I)
ENCODED_EVAL = re.compile(r"\b(?:atob|Buffer\.from)\s*\(", re.I)
EVAL = re.compile(r"\b(?:eval|Function)\s*\(", re.I)
REMOTE = re.compile(r"\b(?:fetch|node-fetch|https?\.request|axios)\b", re.I)
SCRIPT = re.compile(r"(?:\brequire\s*\(|\bmodule\.exports\b|\bprocess\.env\b|\beval\s*\()", re.I)
ENV_REINCLUDE = re.compile(r"^\s*!\s*/?\.env(?:\.[^#\s]+)?\s*(?:#.*)?$", re.I)
def load_boundary():
    path = Path(__file__).resolve().with_name("scan_boundary.py")
    spec = importlib.util.spec_from_file_location("_witchdog_scan_boundary", path)
    if spec is None or spec.loader is None:
        raise ValueError("Bundled scan boundary unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BOUNDARY = load_boundary()


def path_text(value: str) -> str:
    """Strip Markdown/control characters from evidence. No file contents."""
    return "".join(c if c.isprintable() and c not in ("|", chr(96))
                   else "_" for c in str(value).replace("\n", " ").replace("\r", " "))[:230]


def allowed_path(value: str) -> bool:
    return BOUNDARY.source_path(value) and len(value) <= 300 and value.count("/") < 9


def linked(info) -> bool:
    """Reject symbolic links and Windows reparse points, including junctions."""
    return BOUNDARY.linked(info)


def regular_file(repo: Path, name: str):
    """Check that a selected path is an ordinary file without reading it."""
    return allowed_path(name) and BOUNDARY.repo_regular_file(repo, name)


def bounded_bytes(repo: Path, name: str, max_bytes=MAX_TEXT) -> bytes | None:
    if not allowed_path(name):
        return None
    try:
        return BOUNDARY.repo_file(repo, name, max_bytes)
    except (OSError, ValueError):
        return None


def bounded_text(repo: Path, name: str, max_bytes=MAX_TEXT) -> str | None:
    raw = bounded_bytes(repo, name, max_bytes)
    return raw.decode("utf-8", "replace") if raw is not None else None


def finding(control: str, path: str, reason: str, *, risk="REVIEW",
            confidence="PATTERN_CANDIDATE", line: int | None = None) -> dict:
    evidence = path_text(path) + (":" + str(line) if line else "")
    return {
        "control": control, "status": "WARN", "evidence": evidence,
        "reason": reason, "evidence_class": "SOURCE_DECLARED",
        "risk_hint": risk, "confidence": confidence,
        "verification": "REQUIRES_INDEPENDENT_REVIEW",
    }


def catalog_versions() -> set[tuple[str, str]]:
    raw = CATALOG.read_bytes()
    if not 0 < len(raw) <= 20000:
        raise ValueError("Reviewed threat catalog exceeds size limit")
    document = json.loads(raw)
    if (not isinstance(document, dict) or document.get("schema_version") != 1
            or document.get("id") != "developer-supply-chain-2026"):
        raise ValueError("Unknown threat catalog")
    entries = document.get("npm_exact_releases")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 100:
        raise ValueError("Malformed npm threat release list")
    releases = set()
    for entry in entries:
        if (not isinstance(entry, dict) or
                not isinstance(entry.get("package"), str) or
                not isinstance(entry.get("version"), str) or
                len(entry["package"]) > 120 or len(entry["version"]) > 70):
            raise ValueError("Invalid threat release record")
        releases.add((entry["package"], entry["version"]))
    return releases


def locked_packages(raw: bytes) -> set[tuple[str, str]]:
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("Invalid package-lock JSON")
    found = set()
    entries = document.get("packages", {})
    if not isinstance(entries, dict) or len(entries) > 15000:
        raise ValueError("Too many npm lock entries")
    for raw_name, info in entries.items():
        if not isinstance(raw_name, str) or not isinstance(info, dict):
            continue
        if "node_modules/" not in raw_name:
            continue
        name = raw_name.rsplit("node_modules/", 1)[-1]
        if name and isinstance(info.get("version"), str):
            found.add((name, info["version"]))
    # V1 package-lock stores resolved versions in a dependency map.
    deps = document.get("dependencies", {})
    def visit(tree: dict, depth: int = 0) -> None:
        if depth > 6 or len(tree) > 15000:
            return
        for name, info in tree.items():
            if not isinstance(name, str) or not isinstance(info, dict):
                continue
            if isinstance(info.get("version"), str):
                found.add((name, info["version"]))
            nested = info.get("dependencies", {})
            if isinstance(nested, dict):
                visit(nested, depth + 1)
    if isinstance(deps, dict):
        visit(deps)
    return found


EDITOR_PATHS = (".vscode/tasks.json", ".vscode/settings.json")


def editor_findings(name: str, text: str) -> tuple[list[dict], str | None]:
    """Apply M02 to text from either a worktree or a local Git blob."""
    if name == EDITOR_PATHS[1]:
        if re.search(r'["\x27]task\.allowAutomaticTasks["\x27]\s*:\s*true', text):
            return [finding("M02", name, "Workspace explicitly enables automatic tasks; check task definitions")], None
        return [], None
    try:
        data = json.loads(text)
        tasks = data.get("tasks", []) if isinstance(data, dict) else None
        if not isinstance(tasks, list):
            return [], "VS Code tasks file has an invalid task list"
    except (ValueError, TypeError, RecursionError):
        if FOLDEROPEN.search(text):
            return [finding("M02", name, "Folder-open task present; JSONC needs independent review")], None
        return [], "VS Code tasks file could not be parsed"
    items = []
    for i, task in enumerate(tasks[:60], 1):
        if not isinstance(task, dict):
            continue
        options = task.get("runOptions", {})
        if not isinstance(options, dict) or options.get("runOn") != "folderOpen":
            continue
        presentation = task.get("presentation")
        concealed = (task.get("hide") is True or
                     isinstance(presentation, dict) and presentation.get("reveal") == "never")
        command = task.get("command")
        masquerade = isinstance(command, str) and bool(re.search(
            r"\bnode(?:\.exe)?\b.{0,150}\.(?:orc|ttf|woff2?|eot)\b", command, re.I))
        reason = ("Folder-open task executes automatically; hidden asset loader pattern needs review"
                  if concealed or masquerade else
                  "Folder-open task may execute code; inspect command and workspace trust")
        items.append(finding("M02", name + ":task" + str(i), reason,
                             risk="HIGH" if concealed and masquerade else "REVIEW"))
    return items, "VS Code task count exceeds the inspection cap" if len(tasks) > 60 else None


def _in_feature_scope(name: str, feature_paths) -> bool:
    if feature_paths is None:
        return True
    fold = os.name == "nt"
    candidate = name.casefold() if fold else name
    for feature in feature_paths or []:
        if feature in (".", ""):
            return True
        prefix = feature.rstrip("/")
        if fold:
            prefix = prefix.casefold()
        if candidate == prefix or candidate.startswith(prefix + "/"):
            return True
    return False


def scan_repo(repo: Path, tracked_files: list[str] | None, *, max_findings: int = MAX_FINDINGS,
              feature_paths=None) -> dict:
    """Inspect local worktree/index-backed names. No history or remote access.

    ``max_findings`` is this collector's own budget. Attempts past the budget
    are counted in ``omitted_findings``. They do not stop later checks here.
    ``feature_paths`` limits every read, including known root files.
    """
    if type(max_findings) is not int or not 1 <= max_findings <= 5000:
        raise ValueError("Developer guard finding budget outside supported range")
    finding_budget = max_findings
    repo = Path(repo)
    entries = {x for x in (tracked_files or [])
               if isinstance(x, str) and allowed_path(x) and not BOUNDARY.sensitive_path(x)
               and _in_feature_scope(x, feature_paths)}
    # Include only known high-signal files even if untracked and in scope.
    for name in ("package.json", "package-lock.json", ".gitignore",
                 ".vscode/tasks.json", ".vscode/settings.json", "init",
                 "temp_auto_push.bat", "config.bat"):
        if _in_feature_scope(name, feature_paths) and regular_file(repo, name):
            entries.add(name)
    findings = []
    checked = 0
    exclusions = [
        "Remote Git branches and Git history NOT_INSPECTED by the worktree guard",
        "Running processes, startup entries and unknown persistence NOT_INSPECTED",
        "Only selected local paths and npm lockfiles checked; clean result is NOT host clearance",
    ]
    gaps = []
    if tracked_files is None:
        gaps.append("Tracked-path inventory unavailable")
    omitted = 0
    attempted = 0

    def add_item(item):
        nonlocal omitted, attempted
        attempted += 1
        if any(x["control"] == item["control"] and
               x["evidence"] == item["evidence"] for x in findings):
            return
        if len(findings) >= finding_budget:
            omitted += 1
            return
        findings.append(item)

    def add(code, p, why, *, risk="REVIEW", conf="PATTERN_CANDIDATE", line=None):
        add_item(finding(code, p, why, risk=risk, confidence=conf, line=line))

    manifest = sorted(x for x in entries if x.rsplit("/", 1)[-1] == "package.json"
                      and "node_modules/" not in x)
    if len(manifest) > 25:
        gaps.append("Selected manifest count limit reached")
    for name in manifest[:25]:
        raw = bounded_text(repo, name)
        if raw is None:
            gaps.append("Unscanned or oversized package.json in selected scope")
            continue
        checked += 1
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError):
            gaps.append("Unable to parse a selected package.json")
            continue
        scripts = obj.get("scripts", {}) if isinstance(obj, dict) else None
        if not isinstance(scripts, dict):
            gaps.append("Invalid package script metadata")
            continue
        if len(scripts) > 100:
            gaps.append("Selected package script count limit reached")
        for k, v in list(scripts.items())[:100]:
            if isinstance(v, str) and NODE_INIT.search(v):
                add("M01", name + ":scripts." + str(k),
                    "Node startup script invokes local init loader; inspect file in isolation",
                    risk="HIGH")

    for name in EDITOR_PATHS:
        if not _in_feature_scope(name, feature_paths):
            continue
        text = bounded_text(repo, name)
        if text is None:
            if name in entries:
                gaps.append("Selected VS Code file was unavailable in the worktree")
            continue
        checked += 1
        items, gap = editor_findings(name, text)
        for item in items:
            add_item(item)
        if gap:
            gaps.append(gap)

    cfg = sorted(x for x in entries
                 if any(Path(x).name.lower().startswith(n) for n in CONFIG_NAMES)
                 and Path(x).suffix.lower() in (".ts", ".mts", ".js", ".mjs", ".cjs"))
    if len(cfg) > 45:
        gaps.append("Selected configuration count limit reached")
    for name in cfg[:45]:
        content = bounded_text(repo, name)
        if content is None:
            gaps.append("A relevant build or lint config was skipped")
            continue
        checked += 1
        if EVAL.search(content) and ENCODED_EVAL.search(content) and (
                "AUTH_API_KEY" in content or REMOTE.search(content)):
            add("M04", name, "Config decodes and executes dynamic content; verify provenance",
                risk="HIGH")
        elif EVAL.search(content) and REMOTE.search(content):
            add("M06", name, "Config has network and code-evaluation traits; inspect data flow",
                risk="REVIEW")
    ignore = bounded_text(repo, ".gitignore") if _in_feature_scope(
        ".gitignore", feature_paths) else None
    if ignore is None and ".gitignore" in entries:
        gaps.append("Selected Git ignore file was unavailable in the worktree")
    if ignore is not None:
        checked += 1
        for n, line in enumerate(ignore.splitlines(), 1):
            if ENV_REINCLUDE.match(line) and not re.search(
                    r"\.(?:example|sample|template|dist)\b", line, re.I):
                add("M05", ".gitignore", "Git ignore rules reinclude a private env file",
                    risk="HIGH", line=n)
                break

    font_paths = sorted(x for x in entries if
                        Path(x).suffix.lower() in FONT_SUFFIXES and
                        ("/fonts/" in "/" + x.lower() or x.lower().endswith(".orc")))
    if len(font_paths) > 35:
        gaps.append("Selected font asset count limit reached")
    for name in font_paths[:35]:
        raw = bounded_bytes(repo, name, max_bytes=160000)
        if raw is None:
            gaps.append("Oversized or missing font-like asset was not inspected")
            continue
        checked += 1
        recognized = (raw.startswith((b"wOFF", b"wOF2", b"OTTO", b"\x00\x01\x00\x00"))
                      or raw.startswith(b"ttcf"))
        if not recognized and SCRIPT.search(raw[:16000].decode("utf-8", "replace")):
            add("M03", name,
                "Font-like asset contains executable-source traits, not a known font header",
                risk="HIGH")
    for name in ("init", "temp_auto_push.bat"):
        if not _in_feature_scope(name, feature_paths):
            continue
        raw = bounded_bytes(repo, name)
        if raw is None:
            if name in entries:
                gaps.append("Selected loader path was unavailable in the worktree")
            continue
        checked += 1
        if name == "temp_auto_push.bat":
            add("M09", name, "Unusual automated Git push script; inspect provenance",
                risk="HIGH")
        elif SCRIPT.search(raw[:16000].decode("utf-8", "replace")):
            add("M01", name, "Root init file has source-code traits; check launch path",
                risk="REVIEW")

    lock_files = sorted(x for x in entries if x.rsplit("/", 1)[-1] == "package-lock.json")
    if len(lock_files) > 10:
        gaps.append("Selected npm lockfile count limit reached")
    checked_locks = 0
    try:
        releases = catalog_versions()
    except (OSError, ValueError, TypeError):
        releases = set()
        gaps.append("Reviewed malicious-package catalog unavailable; M08 UNKNOWN")
    if not lock_files:
        exclusions.append("No package-lock.json in local worktree; other lock formats NOT_INSPECTED")
    for name in lock_files[:10]:
        raw = bounded_bytes(repo, name, max_bytes=MAX_LOCK)
        if raw is None:
            gaps.append("npm lockfile skipped or over byte limit")
            continue
        checked += 1
        checked_locks += 1
        try:
            installed = locked_packages(raw)
        except (ValueError, TypeError, RecursionError):
            gaps.append("npm lockfile malformed; versions UNKNOWN")
            continue
        for pkg, version in sorted(installed & releases):
            add("M08", name + ":" + pkg,
                "Exact published malicious npm release " + pkg + "@" + version +
                " in lockfile; execution and installed artifact UNKNOWN", risk="HIGH",
                conf="PUBLISHED_VERSION_MATCH")
    if omitted:
        gaps.append("Finding limit reached; review is PARTIAL")
    return {
        "schema_version": 1, "version": VERSION,
        "status": "SUSPECTED" if findings else "UNKNOWN" if gaps else "NO_INDICATOR_IN_CHECKED_PATHS",
        "incomplete": bool(gaps),
        "findings_attempted": attempted, "omitted_findings": omitted,
        "finding_budget": finding_budget,
        "findings": [dict(item, provenance="WORKTREE") for item in findings],
        "checked_files": checked, "checked_npm_locks": checked_locks,
        "coverage_gaps": exclusions + sorted(set(gaps)), "network_requests": 0, "target_code_executed": False,
        "scope": "LOCAL_WORKTREE_AND_TRACKED_NAMES_ONLY",
    }


def scan_home(home: Path | None = None) -> dict:
    """Check known artifact filenames only. Never read their content."""
    base = Path.home() if home is None else Path(home)
    present = []
    gaps = False
    checked = 0
    try:
        base = BOUNDARY.local_path(base)
        BOUNDARY.directory_chain(base)
        folder = base / ".node_modules"
        try:
            BOUNDARY.require_directory(folder)
        except FileNotFoundError:
            checked = len(KNOWN_HOME)
        else:
            for name in KNOWN_HOME:
                try:
                    info = (folder / name).lstat()
                    if linked(info):
                        gaps = True
                        continue
                    if stat.S_ISREG(info.st_mode):
                        present.append(name)
                except FileNotFoundError:
                    pass
                except OSError:
                    gaps = True
                    continue
                checked += 1
    except (OSError, ValueError):
        return {
            "status": "UNKNOWN", "artifact_names": [], "paths_checked": 0,
            "evidence_class": "HOST_OBSERVED",
            "note": "Home artifact paths were linked, unavailable or not local.",
        }
    return {
        "status": "SUSPECTED" if present else "UNKNOWN" if gaps else "NOT_DETECTED_IN_CHECKED_PATHS",
        "artifact_names": present,
        "paths_checked": checked,
        "evidence_class": "HOST_OBSERVED",
        "note": ("Filename observations only; process, network and persistence "
                 "not tested; absence is NOT proof of a clean host."),
    }

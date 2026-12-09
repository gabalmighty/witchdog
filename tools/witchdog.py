#!/usr/bin/env python3
"""Witch Dog: read-only, bounded host and multi-Git-repository inventory."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path

VERSION = "0.5.0"
SOURCE_FILE_LIMIT = 262144
SOURCE_FILE_COUNT = 500
SOURCE_BYTES = 8 * 1024 * 1024
SKIP = {".git", ".witchdog", "node_modules", ".venv", "venv", ".next",
        "__pycache__", "dist", "build", "vendor", "target", ".terraform"}
EXAMPLE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)
DEV = re.compile(r"(?:--host(?:=|\s+)(?:0\.0\.0\.0|::)|(?:vite|react-router)\s+dev\s+--host(?:\s|$))", re.I)
PUBLIC = re.compile(r"(?:\.(?:sql|dump|bak|har|pem|key|p12|pfx)$|(?:^|[/_-])(?:backup|payroll|private|credential|export)(?:[/_.-]|$))", re.I)

def safe(s, limit=200):
    return "".join(c if c.isprintable() and c not in ("|", chr(96)) else "_"
                   for c in str(s)).replace("\r", " ").replace("\n", " ")[:limit]

def small(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 262144:
            return None
        return path.read_text("utf-8", errors="replace")
    except OSError:
        return None

def trusted_module(name):
    """Load only the trusted Witch Dog module, never a file in the target repo."""
    path = Path(__file__).resolve().with_name(name + ".py")
    # Script execution puts this directory on sys.path. Importlib-loaded
    # use (tests, embeddings) needs the same sibling-import support.
    tools_dir = str(path.parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    spec = importlib.util.spec_from_file_location("_witchdog_" + name, path)
    if spec is None or spec.loader is None:
        raise ValueError("Trusted Witch Dog module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BOUNDARY = trusted_module("scan_boundary")


def developer_guard_module():
    return trusted_module("developer_guard")


def dependency_audit(database):
    try:
        module = trusted_module("dependency_match")
    except (OSError, ValueError, ImportError):
        return None
    return module.Audit(database)


def _resolve_intel_dir(intel_dir=None):
    """Return (directory, kind). Never returns a target-repository path."""
    checkout = Path(__file__).resolve().parents[1]
    candidates = []
    if intel_dir is not None:
        candidates.append((Path(intel_dir), "EXPLICIT"))
    env_dir = os.getenv("WITCHDOG_INTEL_DIR")
    if env_dir:
        candidates.append((Path(env_dir), "ENV"))
    candidates.append((checkout / ".witchdog" / "intel", "INSTALLED_BUNDLE"))
    candidates.append((checkout / "data" / "intel", "BUNDLED"))
    for directory, kind in candidates:
        try:
            latest = directory / "latest.json"
            if latest.is_file() and not latest.is_symlink():
                return directory, kind
        except OSError:
            continue
        if kind == "EXPLICIT":
            # An explicit bundle path must never silently fall back.
            return None, "NONE"
    return None, "NONE"


_SIGNATURE_CACHE = {}


def _read_bounded_file(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Intel file is missing or linked")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise ValueError("Intel file exceeds size limit")
    return raw


def intel_status(intel_dir=None, now=None, public_hex=None):
    """Report local intel freshness. Pure local reads; no network access.

    Status is CURRENT at 24 hours or younger, STALE above that, and
    UNKNOWN when the snapshot is missing, invalid, or signature-invalid.
    Age alone never changes scan coverage unless the caller enforces a
    freshness limit; an invalid signature always blocks trust.
    """
    result = {
        "status": "UNKNOWN", "signature_status": "MISSING", "source": "NONE",
        "updated_utc": None, "issued_utc": None, "age_hours": None,
        "advisories": 0, "kev": 0, "zero_wire": 0,
        "manifest_sha256": None, "epss_scores": None, "npm_ranges": None,
        "reason": "",
    }
    directory, kind = _resolve_intel_dir(intel_dir)
    result["source"] = kind
    if directory is None:
        result["reason"] = "No local intel snapshot found"
        return result
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    try:
        validator = trusted_module("validate_intel")
        bundle = trusted_module("intel_bundle")
        limits = bundle.FILE_LIMITS
        snapshot = validator.load_snapshot(directory / "latest.json")
        rows = validator.validate_document(snapshot, complete=True)
        updated_raw = snapshot.get("updated_utc")
        if not isinstance(updated_raw, str):
            raise ValueError("Intel snapshot has no issue time")
        validator.validate_timestamp(updated_raw)
        updated = datetime.datetime.fromisoformat(updated_raw)
        age_hours = (now - updated).total_seconds() / 3600.0
        if age_hours < -1 / 12:
            raise ValueError("Intel snapshot is dated in the future")
        result.update({
            "updated_utc": updated_raw,
            "age_hours": round(age_hours, 2),
            "advisories": len(rows),
            "kev": sum(1 for row in rows if row["source"] == "cisa-kev"),
            "zero_wire": sum(1 for row in rows if row["source"] == "cloudflare-zero-wire"),
            "status": "CURRENT" if age_hours <= 24 else "STALE",
            "signature_status": "UNVERIFIED_BUNDLED",
        })
        manifest_path = directory / "bundle-manifest.json"
        if manifest_path.is_file() and not manifest_path.is_symlink():
            raw_manifest = _read_bounded_file(
                manifest_path, limits["data/intel/bundle-manifest.json"])
            manifest = bundle.validate_manifest(validator.parse_json(raw_manifest))
            result["issued_utc"] = manifest["issued_utc"]
            result["manifest_sha256"] = hashlib.sha256(raw_manifest).hexdigest()
            raw_sig = _read_bounded_file(
                directory / "bundle-manifest.sig", limits["data/intel/bundle-manifest.sig"])
            covered = {}
            for path in manifest["files"]:
                covered[path] = _read_bounded_file(
                    directory / Path(path).relative_to("data/intel"), limits[path])
            pinned = public_hex or bundle.PINNED_PUBLIC_KEY_HEX
            cache_key = (pinned, result["manifest_sha256"],
                         hashlib.sha256(raw_sig).hexdigest())
            if cache_key not in _SIGNATURE_CACHE:
                _SIGNATURE_CACHE[cache_key] = bool(pinned) and bundle.verify_manifest(
                    pinned, manifest, raw_sig.decode("ascii"))
            verified = _SIGNATURE_CACHE[cache_key] and \
                bundle.check_files(manifest, covered)
            result["signature_status"] = "VERIFIED" if verified else "INVALID"
            if not verified:
                result["status"] = "UNKNOWN"
                result["reason"] = "Intel bundle signature or digest check failed"
        epss_path = directory / "epss.json"
        if epss_path.is_file() and not epss_path.is_symlink():
            try:
                epss = trusted_module("epss_sync")
                result["epss_scores"] = len(epss.validate_document(validator.parse_json(
                    _read_bounded_file(epss_path, limits["data/intel/epss.json"]))))
            except (OSError, ValueError, RecursionError, ImportError):
                result["epss_scores"] = None
        npm_path = directory / "npm-advisories.json"
        if npm_path.is_file() and not npm_path.is_symlink():
            try:
                npm = trusted_module("npm_advisories")
                _, _, npm_rows = npm.validate(validator.parse_json(
                    _read_bounded_file(
                        npm_path, limits["data/intel/npm-advisories.json"])))
                result["npm_ranges"] = sum(
                    1 for row in npm_rows if row["withdrawn"] is None)
            except (OSError, ValueError, RecursionError, ImportError):
                result["npm_ranges"] = None
    except (OSError, ValueError, RecursionError, TypeError, ImportError):
        result.update({
            "status": "UNKNOWN", "signature_status": "INVALID",
            "reason": "Local intel snapshot is invalid",
            "advisories": 0, "kev": 0, "zero_wire": 0,
        })
    return result


def host(include_inventory=False):
    system = platform.system()
    hints = []
    if os.getenv("WSL_DISTRO_NAME") or "microsoft" in platform.release().lower():
        hints.append("WSL_HINT")
    if system == "Linux" and (Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()):
        hints.append("CONTAINER_HINT")
    if os.getenv("CI", "").lower() in ("true", "1"):
        hints.append("CI_HINT")
    if system == "Linux":
        for f in ("/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor"):
            value = small(Path(f))
            if value and re.search(r"hyper-v|virtual machine|kvm|qemu|vmware|xen", value, re.I):
                hints.append("VM_DMI_HINT")
                break
    tools = ["git", "python", "python3", "docker", "kubectl", "virsh", "qemu-img",
             "powershell", "pwsh", "opencode"]
    try:
        malware_artifacts = developer_guard_module().scan_home()
    except (OSError, ValueError, TypeError):
        malware_artifacts = {
            "status": "UNKNOWN", "artifact_names": [], "paths_checked": 0,
            "note": "Developer loader filename checks were unavailable",
        }
    metadata = {
        "evidence_class": "HOST_OBSERVED", "system": system,
        "release": safe(platform.release(), 70), "architecture": safe(platform.machine(), 50),
        "signals_not_proof": hints,
        "tools_present_not_authorized": {x: bool(shutil.which(x)) for x in tools},
        "running_services": "NOT_INSPECTED", "guests": "NOT_INSPECTED",
        "remote_hosts": "NOT_INSPECTED",
        "developer_loader_artifacts": malware_artifacts,
    }
    if include_inventory:
        inventory = trusted_module("host_inventory").collect(system)
        metadata["inventory"] = inventory
        service_row = next((row for row in inventory["checks"]
                            if row["area"] == "Windows services"), {})
        metadata["running_services"] = service_row.get("evidence_class", "UNKNOWN")
    return metadata

def discover(root, max_repos=25, depth_limit=4):
    if root == Path(root.anchor):
        raise ValueError("Choose an existing non-symlink directory, not a drive root")
    root_info = BOUNDARY.directory_chain(root)
    found, gaps, count = [], [], 0

    def gap(message):
        if message not in gaps:
            gaps.append(message)

    def unreadable(_):
        gap("A workspace directory could not be listed")

    for base, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=unreadable):
        count += 1
        here = Path(base)
        depth = len(here.relative_to(root).parts)
        if count > 15000:
            gap("Directory budget exhausted")
            break
        if ".git" in dirs or ".git" in files:
            if len(found) >= max_repos:
                gap("Repository budget exhausted")
                break
            found.append(here)
        eligible = []
        for name in sorted(dirs):
            if name.casefold() in SKIP:
                continue
            try:
                info = (here / name).lstat()
                if BOUNDARY.linked(info) or info.st_dev != root_info.st_dev:
                    gap("Linked or separately mounted workspace directories were not inspected")
                elif depth >= depth_limit:
                    gap("Repository discovery depth limit reached")
                else:
                    eligible.append(name)
            except OSError:
                gap("A workspace directory was unavailable")
        dirs[:] = eligible
    return found, gaps

def finding(items, code, status, evidence, why, *, line=None,
            evidence_class="SOURCE_DECLARED", provenance="WORKTREE"):
    if len(items) < 120:
        suffix = ":" + str(line) if line else ""
        items.append({"control": code, "status": status, "evidence": safe(evidence, 200 - len(suffix)) + suffix,
                      "reason": safe(why, 300), "evidence_class": evidence_class,
                      "provenance": provenance})


def bounded_source(repo, path, remaining, guard=None):
    guard = developer_guard_module() if guard is None else guard
    limit = min(SOURCE_FILE_LIMIT, remaining)
    raw = guard.bounded_bytes(repo, path, limit)
    if raw is None:
        raise OSError("Source file is unavailable, linked, or over the byte limit")
    return raw


def source_pass(repo, files, out, *, sast=False, guard=None):
    module_name = "source_sast" if sast else "source_config"
    control = "D09-SAST" if sast else "SOURCE-CONFIG"
    coverage = {"control": control, "status": "UNKNOWN", "files_checked": 0, "coverage_gaps": []}
    gaps = coverage["coverage_gaps"]
    if files is None:
        gaps.append("Git index unavailable")
        return coverage
    try:
        module = trusted_module(module_name)
    except (OSError, ValueError, ImportError, SyntaxError):
        gaps.append("Bundled scanner unavailable")
        return coverage
    if sast:
        coverage.update(engine=module.ENGINE_VERSION, rule_set=module.RULESET_VERSION)
    remaining, visited = SOURCE_BYTES, 0
    for path in dict.fromkeys(files):
        kind = "python" if sast else module.config_kind(path)
        if not kind or (sast and not path.lower().endswith(".py")):
            continue
        if visited >= SOURCE_FILE_COUNT or remaining <= 0:
            gaps.append("Source file or byte budget exhausted")
            break
        visited += 1
        try:
            source = bounded_source(repo, path, remaining, guard)
            remaining -= len(source)
            text = source.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            checks = module.findings(text) if sast else module.config_findings(text, kind)
            for rule, status, line, reason in checks:
                if status == "UNKNOWN" and "Some source checks were incomplete" not in gaps:
                    gaps.append("Some source checks were incomplete")
                if len(out) >= 120:
                    gaps.append("Finding budget reached")
                    return coverage
                finding(out, rule, status, path, reason, line=line)
            coverage["files_checked"] += 1
        except (OSError, UnicodeError, SyntaxError, ValueError, RuntimeError) as exc:
            if "Some source files could not be checked" not in gaps:
                gaps.append("Some source files could not be checked")
            line = exc.lineno if isinstance(exc, SyntaxError) else None
            finding(out, control, "UNKNOWN", path,
                    "Source input unavailable, invalid, unsupported or outside scan limits", line=line)
    if not gaps:
        coverage["status"] = "TESTED" if coverage["files_checked"] else ("UNKNOWN" if sast else "N/A")
        if sast and not coverage["files_checked"]:
            gaps.append("No tracked Python files")
    return coverage


def inspect(repo, root, *, dependencies=None, source_sast=False, include_git_provenance=False):
    developer = developer_guard_module()
    git_report = None
    if include_git_provenance:
        git_report, index_files = trusted_module("git_provenance").inspect(repo, developer, root)
    else:
        index_files = BOUNDARY.read_index(repo, root)
    files = [path for path in (index_files or []) if BOUNDARY.source_path(path)]
    content_paths = [path for path in files if not BOUNDARY.sensitive_path(path)]
    relative_repo = repo.relative_to(root)
    out = []
    coverage_gaps = []
    if index_files is None:
        coverage_gaps.append("Git index unavailable or unsupported")
    elif len(files) != len(index_files):
        coverage_gaps.append("Some Git paths were unsafe or unsupported")
    if git_report and any(record["status"] in ("UNKNOWN", "PARTIAL") for record in git_report["coverage"].values()):
        coverage_gaps.append("Offline Git provenance was incomplete")
    lock_status, matched = ("UNKNOWN", False) if dependencies is None else dependencies.inspect(
        repo, safe(relative_repo.as_posix()), content_paths if index_files is not None else None,
    )
    control_status = "STALE" if lock_status == "STALE" else "WARN" if matched else "UNKNOWN"
    for control in ("B02", "B08"):
        finding(out, control, control_status, "dependencies.json",
                f"Offline lockfile comparison: {lock_status}. Running-artifact checks not performed.",
                provenance="WORKTREE" if dependencies else "NOT_INSPECTED")
    if index_files is None:
        finding(out, "F01", "UNKNOWN", ".git", "Git index unavailable; source coverage incomplete",
                provenance="INDEX")
    else:
        sensitive = [p for p in files if BOUNDARY.sensitive_path(p) and not EXAMPLE.search(p)]
        for p in sensitive[:15]:
            finding(out, "E01", "WARN", p, "Tracked secret-like file name; value NOT read", provenance="INDEX")
        if not sensitive:
            finding(out, "E01", "UNKNOWN", "git ls-files",
                    "No secret-like tracked paths; secret contents, refs, history and CI artifacts NOT assessed",
                    provenance="INDEX")
    tracked_count = len(files)
    files = [path for path in content_paths if developer.allowed_path(path)]
    package_files = [p for p in files if p.rsplit("/", 1)[-1] == "package.json" and
                     len(Path(p).parts) <= 5 and "node_modules" not in p]
    if not package_files and developer.regular_file(repo, "package.json"):
        package_files = ["package.json"]
    locks = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
             "yarn.lock", "bun.lock", "bun.lockb")
    if len(package_files) > 25:
        coverage_gaps.append("Package manifest count limit reached")
    for p in package_files[:25]:
        raw = developer.bounded_text(repo, p)
        if raw is None:
            finding(out, "F02", "UNKNOWN", p, "Selected manifest unavailable or unsafe")
            coverage_gaps.append("Selected manifest unavailable, linked or over budget")
            continue
        try:
            pkg = json.loads(raw)
        except (ValueError, RecursionError):
            finding(out, "B02", "WARN", p, "Malformed package.json; vulnerability comparison unavailable")
            coverage_gaps.append("Selected manifests could not be parsed")
            continue
        scripts = pkg.get("scripts", {}) if isinstance(pkg, dict) else {}
        if isinstance(scripts, dict):
            if len(scripts) > 100:
                coverage_gaps.append("Package script count limit reached")
            for name, body in list(scripts.items())[:100]:
                if not isinstance(body, str):
                    continue
                if DEV.search(body):
                    finding(out, "A06", "WARN", p + ":scripts." + name,
                            "Potential all-interface dev server; live listener/reachability UNKNOWN")
                if name in ("preinstall", "install", "postinstall", "prepare"):
                    finding(out, "F02", "WARN", p + ":scripts." + name,
                            "Lifecycle execution path needs review; NOT executed")
        if not any(developer.regular_file(repo, (Path(p).parent / lock).as_posix()) for lock in locks):
            finding(out, "F01", "WARN", p, "No sibling lockfile found; may use workspace root lockfile")
    for p in files:
        if any(part in ("public", "wwwroot") for part in p.split("/")[:-1]) and PUBLIC.search(p):
            finding(out, "E03", "WARN", p, "Filename-only sensitive public file heuristic; no contents inspected")
    source_paths = content_paths if index_files is not None else None
    config_coverage = source_pass(repo, source_paths, out, guard=developer)
    sast_coverage = (source_pass(repo, source_paths, out, sast=True, guard=developer) if source_sast else {
        "control": "D09-SAST", "status": "UNKNOWN", "files_checked": 0,
        "coverage_gaps": ["Optional SAST was not enabled"],
    })
    if config_coverage["status"] == "UNKNOWN" or (source_sast and sast_coverage["status"] == "UNKNOWN"):
        coverage_gaps.append("Requested source configuration or static analysis was incomplete")
    if ".gitmodules" in files:
        finding(out, "F01", "WARN", ".gitmodules", "Verify gitlink, tracked branch and built artifact alignment",
                provenance="INDEX")
    try:
        guard = developer.scan_repo(repo, files if index_files is not None else None)
        for item in guard["findings"]:
            if len(out) < 120:
                out.append(item)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        guard = {
            "status": "UNKNOWN", "checked_files": 0, "checked_npm_locks": 0,
            "findings": [], "coverage_gaps": ["Developer guard could not run"],
            "scope": "NOT_INSPECTED",
        }
        finding(out, "M00", "UNKNOWN", "developer malware patterns",
                "Developer guard unavailable; no malware-clearance claim")
        coverage_gaps.append("Developer guard could not run")
    if guard.get("incomplete"):
        coverage_gaps.append("Selected developer-malware checks were incomplete")
    finding(out, "A03", "UNKNOWN", "source vs deployed runtime",
            "No authenticated deployed-image/commit/digest evidence was collected",
            evidence_class="UNKNOWN", provenance="NOT_INSPECTED")
    finding(out, "A02", "UNKNOWN", "listeners and network reachability",
            "Source review does not establish local binds or deployed network reachability",
            evidence_class="UNKNOWN", provenance="NOT_INSPECTED")
    if len(out) >= 120:
        coverage_gaps.append("Source finding count limit reached")
    evaluated = {guard["status"], git_report["status"] if git_report else "UNKNOWN"}
    malware_status = ("SUSPECTED" if "SUSPECTED" in evaluated else "UNKNOWN"
                      if "UNKNOWN" in evaluated else "NO_INDICATOR_IN_CHECKED_PATHS")
    return {"repo": safe(relative_repo), "tracked_count": tracked_count,
             "evidence_class": "SOURCE_DECLARED", "findings": out,
             "coverage_gaps": sorted(set(coverage_gaps)),
             "developer_malware_status": malware_status, "git_provenance": git_report,
            "source_config": config_coverage, "source_sast": sast_coverage,
            "developer_guard": {
                "status": guard["status"],
                "checked_files": guard["checked_files"],
                "checked_npm_locks": guard["checked_npm_locks"],
                "coverage_gaps": guard["coverage_gaps"],
                "scope": guard["scope"],
            }}

def report_md(doc):
    lines = ["# Witch Dog local audit", "",
             "> PRIVATE LOCAL REPORT. Do not publish client information in public Witch Dog issues.", "",
             "UTC: " + doc["timestamp_utc"], "",
             "Collection status: **" + safe(doc.get("status", "UNKNOWN")) + "**.",
             "Host: " + safe(doc["host"]["system"]) + " / " + safe(doc["host"]["release"]), "",
             "Known home loader artifacts: " +
             safe(doc["host"].get("developer_loader_artifacts", {}).get("status", "UNKNOWN")),
             ""]
    intel = doc.get("intel") or {}
    if intel:
        age = intel.get("age_hours")
        age_text = ("%s hours" % age) if isinstance(age, (int, float)) else "age unknown"
        lines.extend([
            "Intel snapshot: **" + safe(intel.get("status", "UNKNOWN")) +
            "** (signature " + safe(intel.get("signature_status", "MISSING")) +
            ", updated " + safe(intel.get("updated_utc") or "unknown") +
            ", " + age_text + ", " + safe(intel.get("advisories", 0)) +
            " advisories from " + safe(intel.get("source", "NONE")) + ").",
            ""])


    inventory = doc["host"].get("inventory")
    if inventory is None:
        lines.extend(["Local host inventory: **NOT INSPECTED**.", ""])
    else:
        lines.extend(["## Local host inventory", "", "Scope: current local host.", "",
                      "Inventory status: **" + inventory["status"] + "**.", ""])
        if "reason" in inventory:
            lines.extend([safe(inventory["reason"]), ""])
        for row in inventory["checks"]:
            if row["status"] == "UNKNOWN":
                result = safe(row["reason"])
            else:
                result = "`" + safe(json.dumps(row["metadata"]), 8000) + "`"
            lines.extend(["- **" + safe(row["area"]) + "** (" + safe(row["controls"]) + "): " +
                          row["evidence_class"] + ". `" + safe(row["source"]) + "`. " + result,
                          "  - Limit: " + safe(row["limit"])])
        lines.append("")
    lines.extend(["## Deployed runtime", "",
                  "**UNKNOWN**: No authenticated evidence of a deployed artifact was collected.",
                  "Guest virtual machines, containers, clusters and remote assets were not queried.",
                  ""])
    for gap in doc["coverage_gaps"]:
        lines.append("- Coverage gap: " + safe(gap))
    if "dependency_report" in doc:
        lines.append("- Offline lockfile comparison: **" + safe(doc["dependency_report"]) +
                     "**. See `dependencies.json` for evidence and coverage.")
    if "kev_correlation" in doc:
        lines.append("- CISA KEV correlation: **" + safe(doc["kev_correlation"]) +
                     "**. See `kev-correlation.json` when present; matches stay POTENTIAL.")
    for repo in doc["repos"]:
        lines.extend(["", "## `" + safe(repo["repo"]) + "`", ""])
        for gap in repo.get("coverage_gaps", []):
            lines.append("- Source coverage gap: " + safe(gap))
        if "developer_malware_status" in repo:
            lines.append("Developer-malware indicators: **" + repo["developer_malware_status"] + "**")
        for gap in repo.get("developer_guard", {}).get("coverage_gaps", []):
            lines.append("- Developer guard coverage gap: " + safe(gap))
        for key, label in (("source_config", "Source configuration"), ("source_sast", "D09-SAST")):
            coverage = repo.get(key, {})
            lines.append("- " + label + ": **" + safe(coverage.get("status", "UNKNOWN")) + "**")
            if "engine" in coverage:
                lines.append("  - Engine: " + safe(coverage["engine"]) +
                             "; rule set: " + safe(coverage["rule_set"]))
            for gap in coverage.get("coverage_gaps", []):
                lines.append("  - Coverage gap: " + safe(gap))
        lines.extend(["", "| Control | Status | Evidence class | Provenance | Evidence | Explanation |",
                      "|---|---|---|---|---|---|"])
        for item in repo["findings"]:
            lines.append("| " + item["control"] + " | " + item["status"] + " | " +
                         item["evidence_class"] + " | " + item.get("provenance", "WORKTREE") +
                         " | `" + safe(item["evidence"], 300) + "` | " +
                         safe(item["reason"], 300) + " |")
        if repo.get("git_provenance"):
            lines.extend(git_report_md(repo["git_provenance"]))
        elif "git_provenance" in repo:
            lines.extend(["", "Offline Git provenance: **NOT INSPECTED** (opt-in)."])
    lines += ["", "PASS covers only the narrow listed rule. Missing live evidence remains UNKNOWN.",
              "No secrets were intentionally read. No host configurations were changed.", ""]
    return "\n".join(lines)

def git_report_md(report):
    lines = ["", "### Offline Git provenance", "",
             "Evidence class: SOURCE_DECLARED. Live remote evidence: NOT INSPECTED.",
             "Git version: " + (report["git_version"] or "UNKNOWN"), ""]
    for source, coverage in report["coverage"].items():
        lines.append(f"- {source}: **{coverage['status']}**")
        for gap in sorted(set(coverage["gaps"])):
            lines.append("  - " + safe(gap))
    if report["tips"]:
        lines.extend(["", "| Provenance | Ref | Tip object ID | Object type | Status |",
                      "|---|---|---|---|---|"])
    for tip in report["tips"]:
        lines.append(f"| {tip['provenance']} | `{tip['ref']}` | `{tip['tip_id']}` | "
                     f"{tip['tip_type'] or 'UNKNOWN'} | {tip['status']} |")
    if report["findings"]:
        lines.extend(["", "| Control | Provenance | Ref or index stage | Blob ID | Risk | Evidence |",
                      "|---|---|---|---|---|---|"])
    for item in report["findings"]:
        location = item.get("ref") or "index stage " + str(item.get("index_stage"))
        lines.append(f"| {item['control']} | {item['provenance']} | `{location}` | "
                     f"`{item['object_id']}` | {item['risk_hint']} | `{item['evidence']}` |")
    if report["unreachable_objects"]:
        lines.extend(["", "Unreachable objects (metadata only):"])
    for item in report["unreachable_objects"]:
        lines.append(f"- {item['object_type']}: `{item['object_id']}`")
    return lines


def scan(root, output, max_repos, database=None, *, include_inventory=False, source_sast=False,
         include_git_provenance=False, intel_dir=None, intel_max_age_hours=None,
         intel_public_hex=None):
    host_only = root is None
    root = None if host_only else BOUNDARY.local_path(root)
    repos, gaps = ([], []) if host_only else discover(root, max_repos=max_repos)
    own_checkout = Path(__file__).resolve().parents[1]
    targets = [path for path in repos if path != own_checkout]
    output, output_info = BOUNDARY.new_output(output, targets)
    intel_directory, _intel_kind = _resolve_intel_dir(intel_dir)
    intel = intel_status(intel_dir, public_hex=intel_public_hex)
    if intel.get("signature_status") == "INVALID":
        gaps.append("Intel bundle signature is invalid; intel evidence is not trusted")
    elif intel_max_age_hours is not None and (
            intel.get("status") == "UNKNOWN" or intel.get("age_hours") is None
            or intel["age_hours"] > intel_max_age_hours):
        gaps.append("Intel snapshot exceeds the requested freshness limit")
    data = {"schema_version": 1, "version": VERSION,
             "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "scope": "CURRENT_LOCAL_HOST" if host_only else safe(root.name),
             "host": host(include_inventory), "intel": intel, "repos": [],
            "deployed_runtime": {"status": "UNKNOWN", "evidence_class": "UNKNOWN",
                                 "reason": "No authenticated deployed artifact evidence"},
            "coverage_gaps": gaps, "action": "READ_ONLY"}
    if not host_only and not targets:
        data["coverage_gaps"].append("No git roots found in authorized scan scope")
    if include_inventory and data["host"].get("inventory", {}).get("status") != "OBSERVED":
        gaps.append("Requested local host inventory was incomplete")
    if data["host"].get("developer_loader_artifacts", {}).get("status") == "UNKNOWN":
        gaps.append("Local developer-loader filename checks were incomplete")
    if not host_only:
        dependencies = dependency_audit(database)
        for path in targets:
            data["repos"].append(inspect(path, root, dependencies=dependencies, source_sast=source_sast,
                                         include_git_provenance=include_git_provenance))
        dependency_report = dependencies.report(gaps) if dependencies is not None else {
            "schema_version": 1, "matcher_version": None, "status": "UNKNOWN",
            "database": {"status": "UNKNOWN", "reason": "Offline lockfile matcher unavailable"},
            "repos": [], "findings": [], "coverage_gaps": list(gaps), "runtime": "NOT_INSPECTED",
        }
        if database is not None and dependency_report["status"] in ("UNKNOWN", "STALE", "PARTIAL"):
            gaps.append("Requested dependency comparison was incomplete or stale")
        dependency_report["timestamp_utc"] = data["timestamp_utc"]
        data["dependency_report"] = dependency_report["status"]
        BOUNDARY.write_new(output, output_info, "dependencies.json", json.dumps(dependency_report, indent=2) + "\n")
        data["kev_correlation"] = "NOT_INSPECTED"
        if database is not None and dependencies is not None and \
                intel_directory is not None and intel.get("status") in ("CURRENT", "STALE"):
            try:
                matcher = trusted_module("intel_match")
                correlation = matcher.correlate(
                    output / "dependencies.json", intel_directory / "latest.json")
                BOUNDARY.write_new(output, output_info, "kev-correlation.json",
                                   json.dumps(correlation, indent=2) + "\n")
                data["kev_correlation"] = correlation["status"]
                if correlation["status"] == "PARTIAL":
                    gaps.append("KEV correlation was partial")
            except (OSError, ValueError, RecursionError):
                gaps.append("KEV correlation unavailable")
    suspected = sum(repo.get("developer_malware_status") == "SUSPECTED" for repo in data["repos"])
    partial_repos = sum(bool(repo.get("coverage_gaps")) for repo in data["repos"])
    data["status"] = "PARTIAL" if gaps or partial_repos else "COLLECTED"
    BOUNDARY.write_new(output, output_info, "report.md", report_md(data))
    BOUNDARY.write_new(output, output_info, "scan.json", json.dumps(data, indent=2) + "\n")
    if host_only:
        print(f"Witch Dog host: local report written, {len(gaps)} coverage gaps")
    else:
        print(f"Witch Dog scan: {len(data['repos'])} repositories, {suspected} with suspected developer "
              f"indicators, {partial_repos} with incomplete source coverage, {len(gaps)} scan-wide gaps")
    return 2 if gaps or partial_repos else 0

def main():
    p = argparse.ArgumentParser(description="Read-only, bounded Witch Dog host/source inventory")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="action", required=True)
    s = sub.add_parser("scan", allow_abbrev=False)
    s.add_argument("--root", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    s.add_argument("--max-repos", type=int, default=25)
    s.add_argument("--host-inventory", action="store_true",
                   help="Opt in to read-only inventory of this approved local host")
    s.add_argument("--dependency-db", type=Path, help="Reviewed local exact-version advisory snapshot")
    s.add_argument("--source-sast", action="store_true",
                   help="Enable bundled offline Python static analysis")
    s.add_argument("--git-provenance", action="store_true",
                    help="Inspect locally cached Git tips, selected staged blobs and object reachability")
    s.add_argument("--intel-dir", type=Path,
                   help="Local signed intel bundle directory (default: installed bundle, then bundled snapshot)")
    s.add_argument("--intel-max-age-hours", type=float,
                   help="Treat intel older than this limit as a coverage gap")
    h = sub.add_parser("host", allow_abbrev=False, help="Report on this machine without repository discovery")
    h.add_argument("--output", type=Path, required=True)
    h.add_argument("--intel-dir", type=Path,
                   help="Local signed intel bundle directory (default: installed bundle, then bundled snapshot)")
    h.add_argument("--host-inventory", action="store_true",
                   help="Opt in to expanded Windows or Linux inventory")
    v = sub.add_parser("preflight", help="No VM is created")
    v.add_argument("--backend", choices=("hyperv", "libvirt"), required=True)
    v.add_argument("--job", type=Path, help="Local job metadata JSON")
    v.add_argument("--creation-record", type=Path, help="Local VM creation record JSON")
    v.add_argument("--cleanup-receipt", type=Path, help="Local VM cleanup receipt JSON")
    args = p.parse_args()
    if args.action == "preflight":
        from vm_preflight import preflight

        report = preflight(args.backend, args.job, args.creation_record, args.cleanup_receipt)
        print(json.dumps(report, indent=2))
        return 2
    try:
        if args.action == "host":
            return scan(None, args.output, 1, include_inventory=args.host_inventory,
                        intel_dir=args.intel_dir)
        if not 1 <= args.max_repos <= 250:
            p.error("--max-repos must be between 1 and 250")
        if args.intel_max_age_hours is not None and \
                not 0 < args.intel_max_age_hours <= 720:
            p.error("--intel-max-age-hours must be greater than 0 and at most 720")
        return scan(args.root, args.output, args.max_repos, include_inventory=args.host_inventory,
                    database=args.dependency_db, source_sast=args.source_sast,
                    include_git_provenance=args.git_provenance, intel_dir=args.intel_dir,
                    intel_max_age_hours=args.intel_max_age_hours)
    except FileExistsError:
        print("Witch Dog HOLD: Choose a new report folder.", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Witch Dog HOLD: Check local paths, permissions and report scope.", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

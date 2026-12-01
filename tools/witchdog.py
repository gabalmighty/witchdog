#!/usr/bin/env python3
"""Witch Dog: read-only, bounded host and multi-Git-repository inventory."""
import argparse
import datetime
import importlib.util
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

VERSION = "0.4.0"
SOURCE_FILE_LIMIT = 262144
SOURCE_FILE_COUNT = 500
SOURCE_BYTES = 8 * 1024 * 1024
TRACKED_LIMIT = 10000
SKIP = {".git", ".witchdog", "node_modules", ".venv", "venv", ".next",
        "__pycache__", "dist", "build", "vendor", "target", ".terraform"}
SECRET = re.compile(r"(^|/)(\.env(?:\.[^/]*)?|\.npmrc|id_rsa|id_ed25519|[^/]*\.(?:pem|p12|pfx|key))$", re.I)
EXAMPLE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)
DEV = re.compile(r"(?:--host(?:=|\s+)(?:0\.0\.0\.0|::)|(?:vite|react-router)\s+dev\s+--host(?:\s|$))", re.I)
PUBLIC = re.compile(r"(?:\.(?:sql|dump|har|pem|key|p12|pfx)$|(?:^|[/_-])(?:backup|payroll|private|credential|export)(?:[/_.-]|$))", re.I)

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
    spec = importlib.util.spec_from_file_location("_witchdog_" + name, path)
    if spec is None or spec.loader is None:
        raise ValueError("Trusted Witch Dog module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def developer_guard_module():
    return trusted_module("developer_guard")


def dependency_audit(database):
    try:
        module = trusted_module("dependency_match")
    except (OSError, ValueError, ImportError):
        return None
    return module.Audit(database)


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
    if root.is_symlink() or not root.is_dir() or root == Path(root.anchor):
        raise ValueError("Choose an existing non-symlink directory, not a drive root")
    found, gaps, count = [], [], 0
    for base, dirs, files in os.walk(root, topdown=True, followlinks=False):
        count += 1
        here = Path(base)
        depth = len(here.relative_to(root).parts)
        if count > 15000:
            gaps.append("Directory budget exhausted")
            break
        if ".git" in dirs or ".git" in files:
            found.append(here)
            if len(found) >= max_repos:
                gaps.append("Repository budget exhausted")
                break
        eligible = []
        for name in dirs:
            if name in SKIP or depth >= depth_limit:
                continue
            try:
                info = (here / name).lstat()
                if (not stat.S_ISLNK(info.st_mode) and
                        not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    eligible.append(name)
            except OSError:
                if "A workspace directory was unavailable" not in gaps:
                    gaps.append("A workspace directory was unavailable")
        dirs[:] = sorted(eligible)
    return found, gaps

def tracked(repo):
    if not shutil.which("git"):
        return None
    try:
        res = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(repo), "ls-files", "-z"],
                             cwd=repo, capture_output=True, timeout=12, check=False)
        if res.returncode or len(res.stdout) > 2_000_000:
            return None
        return [b.decode("utf-8", errors="replace")
                 for b in res.stdout.split(b"\0") if b][:TRACKED_LIMIT]
    except (OSError, subprocess.TimeoutExpired):
        return None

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
    if len(files) >= TRACKED_LIMIT:
        gaps.append("Tracked path limit reached")
    repo = repo.resolve()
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
        index_files = tracked(repo)
    files = index_files or []
    relative_repo = repo.relative_to(root)
    out = []
    lock_status, matched = ("UNKNOWN", False) if dependencies is None else dependencies.inspect(
        repo, safe(relative_repo.as_posix()), index_files,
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
        sensitive = [p for p in files if SECRET.search(p) and not EXAMPLE.search(p)]
        for p in sensitive[:15]:
            finding(out, "E01", "FAIL", p, "Tracked secret-like file name; value NOT read", provenance="INDEX")
        if not sensitive:
            finding(out, "E01", "UNKNOWN", "git ls-files",
                    "No secret-like tracked paths; secret contents, refs, history and CI artifacts NOT assessed",
                    provenance="INDEX")
    tracked_count = len(files)
    files = [path for path in files if developer.allowed_path(path)]
    package_files = [p for p in files if p.endswith("package.json") and
                     len(Path(p).parts) <= 5 and "node_modules" not in p]
    if not package_files and developer.regular_file(repo, "package.json"):
        package_files = ["package.json"]
    locks = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
             "yarn.lock", "bun.lock", "bun.lockb")
    for p in package_files[:25]:
        raw = developer.bounded_text(repo, p)
        try:
            pkg = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            finding(out, "B02", "WARN", p, "Malformed package.json; vulnerability comparison unavailable")
            continue
        scripts = pkg.get("scripts", {}) if isinstance(pkg, dict) else {}
        if isinstance(scripts, dict):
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
        if p.startswith("public/") and PUBLIC.search(p):
            finding(out, "E03", "WARN", p, "Filename-only sensitive public file heuristic; no contents inspected")
    config_coverage = source_pass(repo, index_files, out, guard=developer)
    sast_coverage = (source_pass(repo, index_files, out, sast=True, guard=developer) if source_sast else {
        "control": "D09-SAST", "status": "UNKNOWN", "files_checked": 0,
        "coverage_gaps": ["Optional SAST was not enabled"],
    })
    if ".gitmodules" in files:
        finding(out, "F01", "WARN", ".gitmodules", "Verify gitlink, tracked branch and built artifact alignment",
                provenance="INDEX")
    try:
        guard = developer.scan_repo(repo, files)
        for item in guard["findings"]:
            if len(out) < 120:
                out.append(item)
    except (OSError, ValueError, TypeError, KeyError):
        guard = {
            "status": "UNKNOWN", "checked_files": 0, "checked_npm_locks": 0,
            "findings": [], "coverage_gaps": ["Developer guard could not run"],
            "scope": "NOT_INSPECTED",
        }
        finding(out, "M00", "UNKNOWN", "developer malware patterns",
                "Developer guard unavailable; no malware-clearance claim")
    finding(out, "A03", "UNKNOWN", "source vs deployed runtime",
            "No authenticated deployed-image/commit/digest evidence was collected",
            evidence_class="UNKNOWN", provenance="NOT_INSPECTED")
    finding(out, "A02", "UNKNOWN", "listeners and network reachability",
            "Source review does not establish local binds or deployed network reachability",
            evidence_class="UNKNOWN", provenance="NOT_INSPECTED")
    evaluated = {guard["status"], git_report["status"] if git_report else "UNKNOWN"}
    malware_status = ("SUSPECTED" if "SUSPECTED" in evaluated else "UNKNOWN"
                      if "UNKNOWN" in evaluated else "NO_INDICATOR_IN_CHECKED_PATHS")
    return {"repo": safe(relative_repo), "tracked_count": tracked_count,
             "evidence_class": "SOURCE_DECLARED", "findings": out,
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
             "Host: " + safe(doc["host"]["system"]) + " / " + safe(doc["host"]["release"]), "",
             "Known home loader artifacts: " +
             safe(doc["host"].get("developer_loader_artifacts", {}).get("status", "UNKNOWN")),
             ""]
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
    for repo in doc["repos"]:
        lines.extend(["", "## " + repo["repo"], ""])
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
                         " | " + item["evidence"] + " | " +
                         item["reason"] + " |")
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
         include_git_provenance=False):
    root = root.expanduser()
    if root.anchor.startswith(("//", "\\\\")):
        raise ValueError("Choose a local workspace path")
    root = root.resolve(strict=True)
    if root.anchor.startswith(("//", "\\\\")):
        raise ValueError("Choose a local workspace path")
    repos, gaps = discover(root, max_repos=max_repos)
    data = {"schema_version": 1, "version": VERSION,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "scope": safe(root.name), "host": host(include_inventory), "repos": [],
            "deployed_runtime": {"status": "UNKNOWN", "evidence_class": "UNKNOWN",
                                 "reason": "No authenticated deployed artifact evidence"},
            "coverage_gaps": gaps, "action": "READ_ONLY"}
    if not repos:
        data["coverage_gaps"].append("No git roots found in authorized scan scope")
    dependencies = dependency_audit(database)
    for path in repos:
        if path.resolve() != Path(__file__).resolve().parents[1]:
            data["repos"].append(inspect(path, root, dependencies=dependencies, source_sast=source_sast,
                                         include_git_provenance=include_git_provenance))
    dependency_report = dependencies.report(gaps) if dependencies is not None else {
        "schema_version": 1, "matcher_version": None, "status": "UNKNOWN",
        "database": {"status": "UNKNOWN", "reason": "Offline lockfile matcher unavailable"},
        "repos": [], "findings": [], "coverage_gaps": list(gaps), "runtime": "NOT_INSPECTED",
    }
    dependency_report["timestamp_utc"] = data["timestamp_utc"]
    data["dependency_report"] = dependency_report["status"]
    output = output.expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    (output / "scan.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (output / "dependencies.json").write_text(json.dumps(dependency_report, indent=2) + "\n", encoding="utf-8")
    (output / "report.md").write_text(report_md(data), encoding="utf-8")
    suspected = sum(repo.get("developer_malware_status") == "SUSPECTED" for repo in data["repos"])
    print(f"Witch Dog scan: {len(data['repos'])} repositories, {suspected} with suspected developer "
          f"indicators, {len(gaps)} discovery gaps; {output}")
    return 2 if data["coverage_gaps"] else 0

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
    if not 1 <= args.max_repos <= 250:
        p.error("--max-repos must be between 1 and 250")
    try:
        return scan(args.root, args.output, args.max_repos, include_inventory=args.host_inventory,
                    database=args.dependency_db, source_sast=args.source_sast,
                    include_git_provenance=args.git_provenance)
    except (OSError, ValueError) as exc:
        print("Witch Dog HOLD: " + safe(exc), file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

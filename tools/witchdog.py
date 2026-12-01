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
import sys
from pathlib import Path

VERSION = "0.3.1"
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

def bundled_module(name):
    """Load only modules in the trusted Witch Dog checkout."""
    path = Path(__file__).resolve().with_name(name + ".py")
    spec = importlib.util.spec_from_file_location("_witchdog_" + name, path)
    if spec is None or spec.loader is None:
        raise ValueError("Bundled scanner module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BOUNDARY = bundled_module("scan_boundary")


def developer_guard_module():
    return bundled_module("developer_guard")


def dependency_audit(database):
    try:
        module = bundled_module("dependency_match")
    except (OSError, ImportError, ValueError):
        return None
    return module.Audit(database)


def host():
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
    return {
        "evidence_class": "HOST_OBSERVED", "system": system,
        "release": safe(platform.release(), 70), "architecture": safe(platform.machine(), 50),
        "signals_not_proof": hints,
        "tools_present_not_authorized": {x: bool(shutil.which(x)) for x in tools},
        "running_services": "NOT_INSPECTED", "guests": "NOT_INSPECTED",
        "remote_hosts": "NOT_INSPECTED",
        "developer_loader_artifacts": malware_artifacts,
    }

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

def read_source(repo, path):
    try:
        return BOUNDARY.repo_file(repo, path, 262144).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def finding(items, code, status, evidence, why):
    if len(items) < 120:
        items.append({"control": code, "status": status, "evidence": safe(evidence),
                      "reason": safe(why, 300), "evidence_class": "SOURCE_DECLARED"})

def inspect(repo, root, *, dependencies=None):
    index_files = BOUNDARY.read_index(repo, root)
    files = [path for path in (index_files or []) if BOUNDARY.source_path(path)]
    relative_repo = repo.relative_to(root)
    out = []
    coverage_gaps = []
    if index_files is None:
        coverage_gaps.append("Git index unavailable or unsupported")
    elif len(files) != len(index_files):
        coverage_gaps.append("Some Git paths were unsafe or unsupported")
    lock_status, matched = ("UNKNOWN", False) if dependencies is None else dependencies.inspect(
        repo, safe(relative_repo.as_posix()), index_files,
    )
    control_status = "STALE" if lock_status == "STALE" else "WARN" if matched else "UNKNOWN"
    for control in ("B02", "B08"):
        finding(out, control, control_status, "dependencies.json",
                f"Offline lockfile comparison: {lock_status}. Running-artifact checks not performed.")
    if index_files is None:
        finding(out, "F01", "UNKNOWN", ".git", "Git index unavailable; source coverage incomplete")
    else:
        sensitive = [p for p in files if SECRET.search(p) and not EXAMPLE.search(p)]
        for p in sensitive[:15]:
            finding(out, "E01", "WARN", p, "Tracked secret-like file name; value NOT read")
        if not sensitive:
            finding(out, "E01", "UNKNOWN", "git ls-files",
                    "No secret-like tracked paths; contents, history, branch heads and CI artifacts NOT assessed")
    package_files = [p for p in files if p.rsplit("/", 1)[-1] == "package.json" and
                     len(Path(p).parts) <= 5 and "node_modules" not in p]
    if not package_files and os.path.lexists(repo / "package.json"):
        package_files = ["package.json"]
    locks = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
             "yarn.lock", "bun.lock", "bun.lockb")
    if len(package_files) > 25:
        coverage_gaps.append("Package manifest count limit reached")
    for p in package_files[:25]:
        raw = read_source(repo, p)
        if raw is None:
            finding(out, "F02", "UNKNOWN", p, "Selected manifest unavailable or unsafe")
            coverage_gaps.append("Selected source file unavailable, linked or over budget")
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
        # This is filename evidence. Never follow lockfile links for this rule.
        if not any(BOUNDARY.repo_regular_file(repo, (Path(p).parent / name).as_posix()) for name in locks):
            finding(out, "F01", "WARN", p, "No sibling lockfile found; may use workspace root lockfile")
    config_count = 0
    for p in files:
        if p.startswith("public/") and PUBLIC.search(p):
            finding(out, "E03", "WARN", p, "Filename-only sensitive public file heuristic; no contents inspected")
        workflow = p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml"))
        dockerfile = Path(p).name.lower().startswith("dockerfile")
        if workflow or dockerfile:
            config_count += 1
            if config_count > 500:
                coverage_gaps.append("Configuration file count limit reached")
                continue
        if workflow:
            raw = read_source(repo, p)
            if raw is None:
                coverage_gaps.append("Selected source file unavailable, linked or over budget")
            if raw and "pull_request_target" in raw:
                finding(out, "F04", "WARN", p, "Review privileged CI event and untrusted inputs")
        if dockerfile:
            raw = read_source(repo, p)
            if raw is None:
                coverage_gaps.append("Selected source file unavailable, linked or over budget")
            if raw:
                for n, line in enumerate(raw.splitlines(), 1):
                    match = re.match(r"^\s*FROM\s+(.+?)(?:\s+#.*)?$", line, re.I)
                    if not match:
                        continue
                    parts = match.group(1).split()
                    i = 0
                    while i < len(parts) and parts[i].startswith("--"):
                        if parts[i].lower() == "--platform":
                            i += 2
                        else:
                            i += 1
                    image = parts[i] if i < len(parts) else ""
                    if not image or "$" in image or image.startswith("--"):
                        status, reason = ("UNKNOWN",
                            "Dynamic/invalid Docker base image; resolved digest and running image UNKNOWN")
                    elif image.lower() == "scratch":
                        status, reason = ("N/A",
                            "Docker scratch base has no registry digest; running image UNKNOWN")
                    elif re.search(r"@sha256:[a-f0-9]{64}$", image, re.I):
                        status, reason = ("PASS",
                            "Image reference has a SHA-256 digest; source declaration only; running image UNKNOWN")
                    else:
                        status, reason = ("WARN",
                            "Base image lacks a valid SHA-256 digest; source declaration only; running image UNKNOWN")
                    finding(out, "F06", status, p + ":" + str(n), reason)
    if ".gitmodules" in files:
        finding(out, "F01", "WARN", ".gitmodules", "Verify gitlink, tracked branch and built artifact alignment")
    try:
        guard = developer_guard_module().scan_repo(repo, files if index_files is not None else None)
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
    finding(out, "A03", "UNKNOWN", "source vs deployed runtime",
            "No authenticated deployed-image/commit/digest evidence was collected")
    finding(out, "A02", "UNKNOWN", "listeners and network reachability",
            "Live service and network probes are not part of this baseline scanner")
    if len(out) >= 120:
        coverage_gaps.append("Source finding count limit reached")
    return {"repo": safe(relative_repo), "tracked_count": len(files),
             "evidence_class": "SOURCE_DECLARED", "findings": out,
             "coverage_gaps": sorted(set(coverage_gaps)),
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
             "Running services, guest VMs and remote assets: **NOT INSPECTED**.",
             "Known home loader artifacts: " +
             safe(doc["host"].get("developer_loader_artifacts", {}).get("status", "UNKNOWN")),
             ""]
    for gap in doc["coverage_gaps"]:
        lines.append("- Coverage gap: " + safe(gap))
    if "dependency_report" in doc:
        lines.append("- Offline lockfile comparison: **" + safe(doc["dependency_report"]) +
                     "**. See `dependencies.json` for evidence and coverage.")
    for repo in doc["repos"]:
        lines.extend(["", "## `" + repo["repo"] + "`", ""])
        for gap in repo.get("coverage_gaps", []):
            lines.append("- Source coverage gap: " + safe(gap))
        for gap in repo.get("developer_guard", {}).get("coverage_gaps", []):
            lines.append("- Developer guard coverage gap: " + safe(gap))
        lines.extend(["", "| Control | Status | Evidence | Explanation |", "|---|---|---|---|"])
        for item in repo["findings"]:
            lines.append("| " + item["control"] + " | " + item["status"] + " | " +
                         "`" + safe(item["evidence"], 300) + "` | " + safe(item["reason"], 300) + " |")
    lines += ["", "PASS covers only the narrow listed rule. Missing live evidence remains UNKNOWN.",
              "No secrets were intentionally read. No host configurations were changed.", ""]
    return "\n".join(lines)

def scan(root, output, max_repos, database=None):
    root = BOUNDARY.local_path(root)
    repos, gaps = discover(root, max_repos=max_repos)
    own_checkout = Path(__file__).resolve().parents[1]
    targets = [path for path in repos if path != own_checkout]
    output, output_info = BOUNDARY.new_output(output, targets)
    data = {"schema_version": 1, "version": VERSION,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "scope": safe(root.name), "host": host(), "repos": [],
            "coverage_gaps": gaps, "action": "READ_ONLY"}
    if not targets:
        data["coverage_gaps"].append("No git roots found in authorized scan scope")
    dependencies = dependency_audit(database)
    for path in targets:
        data["repos"].append(inspect(path, root, dependencies=dependencies))
    dependency_report = dependencies.report(gaps) if dependencies is not None else {
        "schema_version": 1, "matcher_version": None, "status": "UNKNOWN",
        "database": {"status": "UNKNOWN", "reason": "Offline lockfile matcher unavailable"},
        "repos": [], "findings": [], "coverage_gaps": list(gaps), "runtime": "NOT_INSPECTED",
    }
    dependency_report["timestamp_utc"] = data["timestamp_utc"]
    data["dependency_report"] = dependency_report["status"]
    BOUNDARY.write_new(output, output_info, "dependencies.json", json.dumps(dependency_report, indent=2) + "\n")
    BOUNDARY.write_new(output, output_info, "report.md", report_md(data))
    BOUNDARY.write_new(output, output_info, "scan.json", json.dumps(data, indent=2) + "\n")
    partial_repos = sum(bool(repo["coverage_gaps"]) for repo in data["repos"])
    print("Witch Dog scan: %d repositories, %d with incomplete source coverage, %d discovery gaps" %
          (len(data["repos"]), partial_repos, len(gaps)))
    return 2 if gaps or partial_repos else 0

def main():
    p = argparse.ArgumentParser(description="Read-only, bounded Witch Dog host/source inventory")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="action", required=True)
    s = sub.add_parser("scan", allow_abbrev=False)
    s.add_argument("--root", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    s.add_argument("--max-repos", type=int, default=25)
    s.add_argument("--dependency-db", type=Path, help="Reviewed local exact-version advisory snapshot")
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
        return scan(args.root, args.output, args.max_repos, args.dependency_db)
    except FileExistsError:
        print("Witch Dog HOLD: Choose a new report folder.", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Witch Dog HOLD: Check local paths, permissions and report scope.", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

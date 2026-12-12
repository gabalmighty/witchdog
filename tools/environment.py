#!/usr/bin/env python3
"""Environment-aware Witch Dog entry point. Read-only classification and selection.

Machine type and workload role are separate classifications. Each carries
evidence codes and a confidence value. No environment value is recorded.
A URL grants no permission. A detected role grants no permission. Execution
needs the explicit ``--authorized`` flag and an approved local root or host
scope. This tool installs nothing and changes no CI configuration.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import re
import sys
from pathlib import Path

VERSION = "0.1.0"

MACHINE_TYPES = {"PHYSICAL", "VM", "CONTAINER", "WSL", "UNKNOWN"}
WORKLOAD_ROLES = {"DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION", "MIXED", "UNKNOWN"}
TARGET_KINDS = {"repository", "host", "web_application", "pull_request"}

CI_ENV = (
    "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CIRCLECI",
    "TEAMCITY_VERSION", "TF_BUILD", "CODEBUILD_BUILD_ID", "DRONE",
    "AZURE_HTTP_USER_AGENT", "BITBUCKET_BUILD_NUMBER",
)
DEVELOPER_ENV = (
    "VSCODE_PID", "VSCODE_CWD", "CODESPACES", "GITPOD_WORKSPACE_ID",
    "REMOTE_CONTAINERS",
)
PRODUCTION_ENV = ("APP_ENV", "ENVIRONMENT", "NODE_ENV", "FLASK_ENV", "WITCHDOG_ENV")
VM_WORDS = re.compile(r"hyper-v|virtual machine|kvm|qemu|vmware|xen|virtualbox", re.I)

# Compact registry of existing components. Sentinel has no implementation
# in this checkout. Its status stays PLANNED until source proves otherwise.
CAPABILITIES = [
    {
        "id": "host_baseline", "name": "Host baseline",
        "tools": ["tools/witchdog.py host"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["host", "repository"],
        "permissions": ["read local operating-system metadata"],
        "limitations": "Hints are not proof. Services and guests stay not inspected.",
        "actions": ["Run the host baseline inside the approved scope."],
    },
    {
        "id": "developer_malware", "name": "Developer malware indicators",
        "tools": ["tools/developer_guard.py via tools/witchdog.py scan"],
        "roles": ["DEVELOPER", "CI_CD"],
        "targets": ["repository", "host"],
        "permissions": ["read approved local paths and known home filenames"],
        "limitations": "Filename and pattern checks only. No host clearance claim.",
        "actions": ["Run with the approved repository scan."],
    },
    {
        "id": "source_review", "name": "Source review",
        "tools": ["tools/witchdog.py scan", "tools/source_config.py"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["repository"],
        "permissions": ["read approved repository paths"],
        "limitations": "Source declarations only. Deployed runtime stays UNKNOWN.",
        "actions": ["Run the deterministic repository scan first."],
    },
    {
        "id": "git_provenance", "name": "Offline Git provenance",
        "tools": ["tools/git_provenance.py"],
        "roles": ["DEVELOPER", "CI_CD"],
        "targets": ["repository"],
        "permissions": ["read approved local Git metadata"],
        "limitations": "Cached refs only. Live remote evidence is not inspected.",
        "actions": ["Enable only with explicit operator approval for Git metadata."],
    },
    {
        "id": "secret_filename", "name": "Secret filename check",
        "tools": ["tools/witchdog.py scan"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["repository"],
        "permissions": ["read tracked path names only"],
        "limitations": "Filenames only. Secret values and history are not read.",
        "actions": ["Run with the approved repository scan."],
    },
    {
        "id": "secret_content_scan", "name": "Secret content scan",
        "tools": ["tools/secret_scan.py"],
        "roles": ["DEVELOPER", "CI_CD"],
        "targets": ["repository"],
        "permissions": ["approved isolated copy", "private output folder"],
        "limitations": "Opt-in only. Evidence stays in private storage.",
        "actions": ["Recommend an isolated-copy run for separate approval."],
    },
    {
        "id": "dependency_match", "name": "Offline dependency matching",
        "tools": ["tools/dependency_match.py", "tools/witchdog.py scan --dependency-db"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["repository"],
        "permissions": ["approved local lockfiles", "reviewed local advisory snapshot"],
        "limitations": "Exact-version offline matches only. Runtime artifacts not tested.",
        "actions": ["Supply a reviewed local snapshot path for separate approval."],
    },
    {
        "id": "intelligence_correlation", "name": "Intelligence correlation",
        "tools": ["tools/intel_bundle.py", "tools/intel_match.py"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["repository"],
        "permissions": ["local signed intel bundle"],
        "limitations": "Correlation stays potential until independently verified.",
        "actions": ["Update signed intel data only, then correlate offline."],
    },
    {
        "id": "source_sast", "name": "Bundled Python static analysis",
        "tools": ["tools/source_sast.py"],
        "roles": ["DEVELOPER", "CI_CD"],
        "targets": ["repository"],
        "permissions": ["read approved Python source as data"],
        "limitations": "Static rules only. Target code never executes.",
        "actions": ["Enable with the approved repository scan."],
    },
    {
        "id": "pr_review", "name": "Pull request review",
        "tools": ["tools/pr_review.py", "examples/witchdog-github-review.yml"],
        "roles": ["DEVELOPER", "CI_CD"],
        "targets": ["pull_request", "repository"],
        "permissions": ["approved pull request refs", "separate approval to publish comments"],
        "limitations": "Changed lines only. Not a full repository scan or merge gate.",
        "actions": ["Recommend the pinned review workflow for separate approval."],
    },
    {
        "id": "web_baseline", "name": "Web baseline",
        "tools": ["tools/web_baseline.py"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["web_application"],
        "permissions": ["documented authorization for the exact origin"],
        "limitations": "One approved request. No authentication or logic testing.",
        "actions": ["Recommend only with a separately approved exact origin."],
    },
    {
        "id": "vapt_planning", "name": "VAPT planning and preflight",
        "tools": ["tools/agent_plan.py", "tools/vapt.py", "tools/vapt_authz.py"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["web_application", "repository"],
        "permissions": ["approved private engagement record"],
        "limitations": "Planning is not execution. Active tests need separate gates.",
        "actions": ["Recommend a private engagement for separate approval."],
    },
    {
        "id": "sentinel", "name": "Sentinel",
        "tools": [],
        "roles": [],
        "targets": [],
        "permissions": ["future separate approval"],
        "limitations": "Future capability. No implementation exists in this checkout.",
        "actions": ["None until a reviewed implementation exists."],
    },
]

AVAILABILITY_FILES = {
    "host_baseline": ["witchdog.py"],
    "developer_malware": ["witchdog.py", "developer_guard.py"],
    "source_review": ["witchdog.py", "source_config.py"],
    "git_provenance": ["git_provenance.py"],
    "secret_filename": ["witchdog.py"],
    "secret_content_scan": ["secret_scan.py"],
    "dependency_match": ["dependency_match.py"],
    "intelligence_correlation": ["intel_bundle.py", "intel_match.py"],
    "source_sast": ["source_sast.py"],
    "pr_review": ["pr_review.py"],
    "web_baseline": ["web_baseline.py"],
    "vapt_planning": ["agent_plan.py", "vapt.py", "vapt_authz.py"],
    "sentinel": [],
}

OPERATOR_HINTS = {
    "developer_workflow": "developer",
    "ci_workflow": "ci",
    "deployed_service": "deployment",
    "production": "production",
}


def _small_text(path: Path, limit=1024):
    try:
        info = path.lstat()
    except OSError:
        return None
    import stat as _stat

    if _stat.S_ISLNK(info.st_mode) or not _stat.S_ISREG(info.st_mode):
        return None
    if info.st_size > limit:
        return None
    try:
        return path.read_text("utf-8", errors="replace")
    except OSError:
        return None


def live_signals(environ=None, operator_hints=None):
    """Collect presence-only signals. Values never enter the result."""
    env = os.environ if environ is None else environ
    machine = {"wsl": False, "container": False, "vm": False, "physical": False}
    machine_evidence = []
    workload = {"developer": False, "ci": False, "deployment": False, "production": False}
    workload_evidence = []

    def present(*names):
        return [name for name in names if env.get(name)]

    if env.get("WSL_DISTRO_NAME"):
        machine["wsl"] = True
        machine_evidence.append("env:WSL_DISTRO_NAME_present")
    if platform.system() == "Linux":
        release = _small_text(Path("/proc/sys/kernel/osrelease"))
        if release and "microsoft" in release.lower():
            machine["wsl"] = True
            machine_evidence.append("file:kernel_release_microsoft_hint")
        for marker in ("/.dockerenv", "/run/.containerenv"):
            if os.path.lexists(marker):
                machine["container"] = True
                machine_evidence.append(f"file:{marker}_present")
        virt = _small_text(Path("/run/systemd/virtualization"))
        if virt and virt.strip().casefold() not in ("", "none"):
            machine["vm"] = True
            machine_evidence.append("file:systemd_virtualization_hint")
        dmi_values = []
        for name in ("product_name", "sys_vendor"):
            value = _small_text(Path("/sys/class/dmi/id") / name)
            if value:
                dmi_values.append(value)
        if any(VM_WORDS.search(v) for v in dmi_values):
            machine["vm"] = True
            machine_evidence.append("dmi:vm_keyword_hint")
        elif dmi_values and any(
                v.strip().casefold() not in ("", "none", "to be filled by o.e.m.", "default string")
                for v in dmi_values):
            machine["physical"] = True
            machine_evidence.append("dmi:product_present_no_vm_keyword")

    if env.get("KUBERNETES_SERVICE_HOST"):
        machine["container"] = True
        machine_evidence.append("env:KUBERNETES_SERVICE_HOST_present")
        workload["deployment"] = True
        workload_evidence.append("env:KUBERNETES_SERVICE_HOST_present")
    for name in present(*CI_ENV):
        workload["ci"] = True
        workload_evidence.append(f"env:{name}_present")
        break
    if str(env.get("CI", "")).strip().lower() in ("true", "1", "yes"):
        workload["ci"] = True
        workload_evidence.append("env:CI_true_present")
    for name in present(*DEVELOPER_ENV):
        workload["developer"] = True
        workload_evidence.append(f"env:{name}_present")
        break
    if env.get("INVOCATION_ID") and env.get("JOURNAL_STREAM"):
        workload["deployment"] = True
        workload_evidence.append("env:systemd_service_present")
    for name in PRODUCTION_ENV:
        if str(env.get(name, "")).strip().casefold() == "production":
            workload["production"] = True
            workload_evidence.append(f"env:{name}_is_production")
            break
    workload_value = str(env.get("WITCHDOG_WORKLOAD", "")).strip().casefold()
    role_map = {"developer": "developer", "ci": "ci", "ci_cd": "ci",
                "deployment": "deployment", "production": "production"}
    if workload_value in role_map:
        workload[role_map[workload_value]] = True
        workload_evidence.append("env:WITCHDOG_WORKLOAD_present")

    operator = {}
    for key, value in (operator_hints or {}).items():
        if key in OPERATOR_HINTS and value is True:
            category = OPERATOR_HINTS[key]
            workload[category] = True
            operator[category] = True
            workload_evidence.append(f"operator_signal:{key}")
        elif key == "machine_vm" and value is True:
            machine["vm"] = True
            operator["vm"] = True
            machine_evidence.append("operator_signal:machine_vm")
        elif key == "machine_container" and value is True:
            machine["container"] = True
            operator["container"] = True
            machine_evidence.append("operator_signal:machine_container")
        elif key == "machine_wsl" and value is True:
            machine["wsl"] = True
            operator["wsl"] = True
            machine_evidence.append("operator_signal:machine_wsl")
        elif key == "machine_physical" and value is True:
            machine["physical"] = True
            operator["physical"] = True
            machine_evidence.append("operator_signal:machine_physical")
    return {
        "machine_hints": machine,
        "workload_hints": workload,
        "machine_evidence": machine_evidence,
        "workload_evidence": workload_evidence,
        "operator_hints": operator,
    }


def classify(signals):
    """Classify machine type and workload role independently."""
    signals = signals or {}
    hints = dict(signals.get("machine_hints") or {})
    evidence = list(signals.get("machine_evidence") or [])
    operator = signals.get("operator_hints") or {}
    if hints.get("wsl"):
        machine_type = "WSL"
        confidence = "HIGH" if operator.get("wsl") or len(evidence) >= 2 else "MEDIUM"
    elif hints.get("container"):
        machine_type = "CONTAINER"
        confidence = "HIGH" if operator.get("container") or len(evidence) >= 2 else "MEDIUM"
    elif hints.get("vm"):
        machine_type = "VM"
        confidence = "HIGH" if operator.get("vm") or len(evidence) >= 2 else "MEDIUM"
    elif hints.get("physical"):
        machine_type = "PHYSICAL"
        confidence = "HIGH" if operator.get("physical") else "LOW"
    else:
        machine_type = "UNKNOWN"
        confidence = "LOW"
    machine = {
        "type": machine_type,
        "confidence": confidence,
        "evidence": evidence,
        "hints": {k: bool(hints.get(k)) for k in ("wsl", "container", "vm", "physical")},
        "note": "Hints are evidence, not proof. Guests are never inferred.",
    }

    whints = dict(signals.get("workload_hints") or {})
    wevidence = list(signals.get("workload_evidence") or [])
    present = []
    if whints.get("developer"):
        present.append("DEVELOPER")
    if whints.get("ci"):
        present.append("CI_CD")
    if whints.get("deployment"):
        present.append("DEPLOYMENT")
    if whints.get("production"):
        present.append("PRODUCTION")
    groups = 0
    if whints.get("developer"):
        groups += 1
    if whints.get("ci"):
        groups += 1
    if whints.get("deployment") or whints.get("production"):
        groups += 1
    operator_cats = {k for k in operator if k in ("developer", "ci", "deployment", "production")}
    if groups >= 2:
        role, rconf = "MIXED", "MEDIUM"
    elif whints.get("developer"):
        role = "DEVELOPER"
        rconf = "HIGH" if operator_cats or len(wevidence) >= 2 else "MEDIUM"
    elif whints.get("ci"):
        role = "CI_CD"
        rconf = "HIGH" if operator_cats or len(wevidence) >= 2 else "MEDIUM"
    elif whints.get("production"):
        role = "PRODUCTION"
        rconf = "HIGH" if operator_cats or len(wevidence) >= 2 else "MEDIUM"
    elif whints.get("deployment"):
        role = "DEPLOYMENT"
        rconf = "HIGH" if operator_cats or len(wevidence) >= 2 else "MEDIUM"
    else:
        role, rconf = "UNKNOWN", "LOW"
    workload = {
        "role": role,
        "confidence": rconf,
        "evidence": wevidence,
        "roles_present": present,
        "hints": {k: bool(whints.get(k)) for k in ("developer", "ci", "deployment", "production")},
        "note": "Machine type never determines workload role.",
    }
    return {"machine": machine, "workload_role": workload}


def capability_availability(tools_dir=None):
    tools_dir = Path(tools_dir) if tools_dir else Path(__file__).resolve().parent
    result = {}
    for cap in CAPABILITIES:
        if cap["id"] == "sentinel":
            result[cap["id"]] = "PLANNED"
            continue
        files = AVAILABILITY_FILES.get(cap["id"], [])
        present = all((tools_dir / name).is_file() for name in files)
        result[cap["id"]] = "AVAILABLE" if present else "MISSING"
    return result


def select_capabilities(classification, approved_targets=(), availability=None):
    """Select capabilities for a role. Pure and deterministic."""
    availability = availability or capability_availability()
    targets = set(approved_targets or ())
    role = classification["workload_role"]["role"]
    present_roles = set(classification["workload_role"].get("roles_present") or [])
    selected = []
    for cap in CAPABILITIES:
        entry = {
            "id": cap["id"], "name": cap["name"],
            "implementation_status": availability.get(cap["id"], "MISSING"),
            "applicable_workload_roles": list(cap["roles"]),
            "required_evidence": list(cap["tools"]),
            "required_permissions": list(cap["permissions"]),
            "coverage_limitations": cap["limitations"],
            "recommended_additional_actions": list(cap["actions"]),
            "execution_status": "NOT_RUN",
        }
        if cap["id"] == "sentinel":
            entry.update({"selection": "NOT_SELECTED", "applicable": False,
                          "reason": "Sentinel is a planned capability. No implementation exists in this checkout."})
            selected.append(entry)
            continue
        if availability.get(cap["id"]) == "MISSING":
            entry.update({"selection": "NOT_SELECTED", "applicable": False,
                          "reason": "Required Witch Dog tool files are missing from this checkout."})
            selected.append(entry)
            continue
        role_ok = role in cap["roles"]
        mixed_ok = role == "MIXED" and bool(present_roles & set(cap["roles"]))
        unknown_core = role == "UNKNOWN" and cap["id"] == "host_baseline"
        if not (role_ok or mixed_ok or unknown_core):
            if cap["id"] == "pr_review" and role in ("PRODUCTION", "DEPLOYMENT"):
                reason = ("Production or deployment role has no development workflow "
                          "signal. Pull request review is not applicable.")
            elif role == "UNKNOWN":
                reason = "Workload role is unknown. Capability needs a developer or CI signal."
            else:
                reason = f"Workload role {role} is outside the applicable roles for this capability."
            entry.update({"selection": "NOT_APPLICABLE", "applicable": False, "reason": reason,
                          "execution_status": "NOT_APPLICABLE"})
            selected.append(entry)
            continue
        if not targets.intersection(cap["targets"]):
            entry.update({"selection": "NOT_SELECTED", "applicable": True,
                          "reason": "No approved target of this kind is in scope.",
                          "execution_status": "RECOMMENDED_NOT_EXECUTED"})
            selected.append(entry)
            continue
        note = ""
        if mixed_ok and not role_ok:
            note = " Mixed role contains an applicable present role; uncertainty is preserved."
        if unknown_core:
            note = " Role unknown; host baseline only, with low confidence."
        entry.update({"selection": "SELECTED", "applicable": True,
                      "reason": f"Role {role} matches applicable roles." + note,
                      "execution_status": "RECOMMENDED_NOT_EXECUTED"})
        selected.append(entry)
    return selected


def _load_witchdog():
    path = Path(__file__).resolve().with_name("witchdog.py")
    tools_dir = str(path.parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    spec = importlib.util.spec_from_file_location("_witchdog_environment_host", path)
    if spec is None or spec.loader is None:
        raise ValueError("Trusted Witch Dog module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pr_workflow_present(root, witchdog):
    """True/False/None for the pinned review workflow in an approved repo."""
    if root is None:
        return None
    try:
        targets, _gaps = witchdog.resolve_feature_scope(Path(root), ["."])
    except Exception:
        return None
    repos = [t["repo"] for t in targets]
    if not repos:
        try:
            repos_found, _g = witchdog.discover(Path(root))
            repos = repos_found[:1]
        except Exception:
            return None
    if not repos:
        return None
    workflow = repos[0] / ".github" / "workflows" / "witchdog-review.yml"
    try:
        info = workflow.lstat()
    except OSError:
        return False
    import stat as _stat

    return _stat.S_ISREG(info.st_mode) and not _stat.S_ISLNK(info.st_mode)


def run_execution(selected, *, root, output_dir, features=None, dependency_db=None,
                  git_provenance=False, max_repos=25, witchdog=None):
    """Run selected read-only checks. Called only after explicit authorization."""
    witchdog = witchdog or _load_witchdog()
    by_id = {entry["id"]: entry for entry in selected}
    scan_ids = {"source_review", "developer_malware", "secret_filename",
                "source_sast", "git_provenance", "dependency_match",
                "intelligence_correlation"}
    ran_scan = False
    scan_error = None
    scan_dir = Path(output_dir) / "scan"
    if root is not None and any(
            by_id.get(i, {}).get("selection") == "SELECTED" for i in scan_ids):
        try:
            witchdog.scan(
                Path(root), scan_dir, max_repos,
                database=Path(dependency_db) if dependency_db else None,
                source_sast=by_id.get("source_sast", {}).get("selection") == "SELECTED",
                include_git_provenance=bool(git_provenance) and
                by_id.get("git_provenance", {}).get("selection") == "SELECTED",
                features=list(features or []) or None)
            ran_scan = True
        except Exception as exc:  # recorded, never hidden behind a pass
            scan_error = type(exc).__name__
    elif root is None and by_id.get("host_baseline", {}).get("selection") == "SELECTED":
        try:
            witchdog.scan(None, scan_dir, 1)
            ran_scan = True
        except Exception as exc:
            scan_error = type(exc).__name__
    for entry in selected:
        cid = entry["id"]
        if entry["selection"] != "SELECTED":
            continue
        if cid in scan_ids and ran_scan:
            if cid == "git_provenance" and not git_provenance:
                entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
                entry["reason"] += " Git provenance needs its explicit opt-in flag."
            elif cid == "dependency_match" and not dependency_db:
                entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
                entry["reason"] += " No reviewed local snapshot path was supplied."
            elif cid == "source_sast" and ran_scan:
                entry["execution_status"] = "EXECUTED"
            else:
                entry["execution_status"] = "EXECUTED"
        elif cid in scan_ids:
            entry["execution_status"] = "HELD"
            if scan_error:
                entry["reason"] += f" Scan execution failed ({scan_error})."
        elif cid == "host_baseline" and ran_scan:
            entry["execution_status"] = "EXECUTED"
        else:
            entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
    return {"ran_scan": ran_scan, "scan_error": scan_error, "scan_dir": "scan" if ran_scan else None}


def assess(signals=None, *, environ=None, operator_hints=None,
           approved_targets=(), availability=None):
    if signals is None:
        signals = live_signals(environ=environ, operator_hints=operator_hints)
    classification = classify(signals)
    selected = select_capabilities(classification, approved_targets, availability)
    return {"classification": classification, "capabilities": selected, "signals": signals}


def report_md(doc):
    lines = ["# Witch Dog environment assessment", "",
             "> PRIVATE LOCAL REPORT. Do not publish this report in public issues.", ""]
    machine = doc["classification"]["machine"]
    role = doc["classification"]["workload_role"]
    lines.extend([
        "Machine type: **" + machine["type"] + "** (" + machine["confidence"] + " confidence).",
        "Machine evidence: `" + ", ".join(machine["evidence"] or ["none recorded"]) + "`.",
        "Workload role: **" + role["role"] + "** (" + role["confidence"] + " confidence).",
        "Roles present: `" + (", ".join(role["roles_present"]) or "none recorded") + "`.",
        "Role evidence: `" + ", ".join(role["evidence"] or ["none recorded"]) + "`.",
        "Status: **" + doc["status"] + "**. Execution: " + doc["execution"] + ".",
        ""])
    for entry in doc["capabilities"]:
        lines.append(
            "- **" + entry["id"] + "**: " + entry["selection"] + " / " +
            entry["execution_status"] + " (" + entry["implementation_status"] + "). " +
            entry["reason"])
        lines.append("  - Limit: " + entry["coverage_limitations"])
    lines.extend(["", "A detected role grants no permission. Installations, CI changes,",
                  "enrollment and remote tests always need separate approval.", ""])
    return "\n".join(lines)


def _parse_signal(text):
    key, sep, value = text.partition("=")
    if not sep or key not in list(OPERATOR_HINTS) + [
            "machine_vm", "machine_container", "machine_wsl", "machine_physical"]:
        raise argparse.ArgumentTypeError("signal key is not supported")
    if value.strip().casefold() not in ("true", "false", "1", "0", "yes", "no"):
        raise argparse.ArgumentTypeError("signal value must be true or false")
    return key, value.strip().casefold() in ("true", "1", "yes")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Classify this environment and select Witch Dog checks")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--output", type=Path, required=True,
                        help="New private report folder outside scanned repositories")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm approved read-only scope. Without this flag nothing runs.")
    parser.add_argument("--root", type=Path, help="Approved local root or feature directory")
    parser.add_argument("--feature", action="append", default=[],
                        help="Approved path relative to --root; repeat for multiple paths")
    parser.add_argument("--target", action="append", default=[],
                        choices=sorted(TARGET_KINDS),
                        help="Approved target kind; repeat as needed")
    parser.add_argument("--signal", action="append", default=[], type=_parse_signal,
                        metavar="KEY=true|false",
                        help="Operator-observed hint, recorded as operator evidence")
    parser.add_argument("--dependency-db", type=Path,
                        help="Reviewed local advisory snapshot for dependency matching")
    parser.add_argument("--git-provenance", action="store_true",
                        help="Include offline Git provenance in an authorized scan")
    parser.add_argument("--max-repos", type=int, default=25)
    args = parser.parse_args(argv)
    if not 1 <= args.max_repos <= 250:
        parser.error("--max-repos must be between 1 and 250")

    targets = set(args.target)
    if args.root is not None:
        targets.update({"repository", "host"})
    if not targets:
        targets.add("host")
    operator_hints = dict(args.signal)
    signals = live_signals(operator_hints=operator_hints)
    doc = assess(signals, approved_targets=sorted(targets))
    witchdog = _load_witchdog()
    workflow = _pr_workflow_present(args.root, witchdog) if args.root else None
    for entry in doc["capabilities"]:
        if entry["id"] == "pr_review" and entry["selection"] == "SELECTED":
            if workflow is False:
                entry["recommended_additional_actions"] = [
                    "Pinned review workflow is not present in the approved repository. "
                    "Recommend it for separate approval; never install it automatically."]
            elif workflow is True:
                entry["recommended_additional_actions"] = [
                    "Pinned review workflow is present. Publication still needs separate approval."]

    if args.authorized:
        doc["status"] = "ASSESSED"
        doc["execution"] = "AUTHORIZED_READ_ONLY"
    else:
        doc["status"] = "HELD"
        doc["execution"] = "NOT_EXECUTED_NO_AUTHORIZATION"
        for entry in doc["capabilities"]:
            if entry["selection"] == "SELECTED":
                entry["execution_status"] = "HELD_NO_AUTHORIZATION"
    doc["schema_version"] = 1
    doc["version"] = VERSION
    doc["approved_targets"] = sorted(targets)
    doc["features"] = list(args.feature)

    # Resolve forbidden output locations before creating the report folder.
    boundary = witchdog.BOUNDARY
    forbidden = []
    if args.root is not None:
        try:
            if args.feature:
                records, _ = witchdog.resolve_feature_scope(Path(args.root), args.feature)
                forbidden = [r["repo"] for r in records]
            else:
                found, _ = witchdog.discover(boundary.local_path(Path(args.root)))
                forbidden = list(found)
                if not found:
                    parent, _f = witchdog.resolve_parent_repo(Path(args.root))
                    if parent is not None:
                        forbidden = [parent]
        except Exception:
            forbidden = []
    execution = {"ran_scan": False, "scan_error": None, "scan_dir": None}
    try:
        output, output_info = boundary.new_output(args.output, forbidden)
        if args.authorized:
            execution = run_execution(
                doc["capabilities"], root=args.root, output_dir=output,
                features=args.feature, dependency_db=args.dependency_db,
                git_provenance=args.git_provenance, max_repos=args.max_repos,
                witchdog=witchdog)
            doc["execution_result"] = execution
            if execution["scan_error"]:
                doc["status"] = "HELD"
        boundary.write_new(output, output_info, "environment-report.md", report_md(doc))
        boundary.write_new(output, output_info, "environment.json",
                           json.dumps(doc, indent=2, sort_keys=True) + "\n")
    except FileExistsError:
        print("Witch Dog HOLD: Choose a new report folder.", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Witch Dog HOLD: Check local paths, permissions and report scope.", file=sys.stderr)
        return 2
    selected_ids = [e["id"] for e in doc["capabilities"] if e["selection"] == "SELECTED"]
    payload = {
        "status": doc["status"],
        "machine_type": doc["classification"]["machine"]["type"],
        "workload_role": doc["classification"]["workload_role"]["role"],
        "selected": selected_ids,
        "executed_scan": bool(execution.get("ran_scan")),
        "authority_granted": False,
    }
    print(json.dumps(payload, sort_keys=True))
    return 0 if doc["status"] == "ASSESSED" else 2


if __name__ == "__main__":
    sys.exit(main())

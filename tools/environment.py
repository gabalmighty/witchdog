#!/usr/bin/env python3
"""Environment-aware Witch Dog entry point. Read-only classification and selection.

Machine type and workload role are separate classifications. Each carries
evidence codes and a confidence value. No environment value is recorded.
A URL grants no permission. A detected role grants no permission. Execution
needs the explicit ``--authorized`` flag and an approved local root or host
scope. This tool installs nothing and changes no CI configuration.

Execution has two separate phases. The minimal preview classifies the local
environment from presence-only signals. It never inspects the supplied
target. Approved collection runs only after authorization. Collection may
then validate the root, discover repositories and run the selected scan.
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
VM_WORDS = re.compile(
    r"hyper-v|virtual machine|kvm|qemu|vmware|xen|virtualbox|"
    r"amazon ec2|azure|google compute|openstack|ovirt|cloud", re.I)

# Compact registry of existing components. Sentinel has no implementation
# in this checkout. Its status stays PLANNED until source proves otherwise.
CAPABILITIES = [
    {
        "id": "host_baseline", "name": "Host baseline",
        "tools": ["tools/witchdog.py host"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["host"],
        "permissions": ["read local operating-system metadata"],
        "limitations": ("Hints are not proof. Services and guests stay not inspected. "
                        "A repository scan records only the disclosed limited host "
                        "section, not a separate host scan."),
        "actions": ["Run the host baseline only with explicit host scope."],
    },
    {
        "id": "host_inventory", "name": "Expanded host inventory",
        "tools": ["tools/witchdog.py host --host-inventory", "tools/host_inventory.py"],
        "roles": ["DEVELOPER", "CI_CD", "DEPLOYMENT", "PRODUCTION"],
        "targets": ["host"],
        "permissions": ["explicit host scope", "opt-in --host-inventory flag",
                        "read approved local host metadata"],
        "limitations": ("Local host only. No remote queries, guest inspection or persistence. "
                        "Live runtime evidence stays UNKNOWN."),
        "actions": ["Run only with explicit host scope and the --host-inventory opt-in."],
    },
    {
        "id": "runtime_evidence", "name": "Deployed runtime evidence",
        "tools": [],
        "roles": ["DEPLOYMENT", "PRODUCTION"],
        "targets": ["host", "repository", "web_application"],
        "permissions": ["separate approval for authenticated deployment evidence"],
        "limitations": ("Deferred recommendation only. A generic local assessment does not "
                        "inspect deployed artifacts, live listeners, logs or monitoring. "
                        "Remote queries stay deferred."),
        "actions": [
            "Collect authenticated deployed artifact digest bound to the assessed commit "
            "under separate approval.",
            "Verify live listener and reachability evidence under separate approval.",
            "Confirm monitoring and alerting coverage for the deployed service "
            "under separate approval.",
        ],
    },
    {
        "id": "developer_malware", "name": "Developer malware indicators",
        "tools": ["tools/developer_guard.py via tools/witchdog.py scan"],
        "roles": ["DEVELOPER", "CI_CD"],
        "targets": ["repository"],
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
        "limitations": ("Changed lines only. Not a full repository scan or merge gate. "
                         "Workflow evidence is bounded configuration inspection, "
                         "not execution of the workflow."),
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
    "host_inventory": ["witchdog.py", "host_inventory.py"],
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
        generic = ("", "none", "to be filled by o.e.m.", "default string")
        for name in ("product_name", "sys_vendor"):
            value = _small_text(Path("/sys/class/dmi/id") / name)
            if value and value.strip().casefold() not in generic:
                dmi_values.append(value)
        if any(VM_WORDS.search(v) for v in dmi_values):
            machine["vm"] = True
            machine_evidence.append("dmi:vm_keyword_hint")
        elif len(dmi_values) >= 2:
            # Positive product and vendor evidence, with no VM keyword.
            machine["physical"] = True
            machine_evidence.append("dmi:product_and_vendor_no_vm_keyword")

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
        if cap["id"] in ("sentinel", "runtime_evidence"):
            # PLANNED until a reviewed implementation file actually exists.
            result[cap["id"]] = ("AVAILABLE" if (tools_dir / (cap["id"] + ".py")).is_file()
                                 else "PLANNED")
            continue
        files = AVAILABILITY_FILES.get(cap["id"], [])
        present = all((tools_dir / name).is_file() for name in files)
        result[cap["id"]] = "AVAILABLE" if present else "MISSING"
    return result


def select_capabilities(classification, approved_targets=(), availability=None):
    """Select capabilities for a role. Pure and deterministic."""
    availability = availability if availability is not None else capability_availability()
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
        if cap["id"] == "runtime_evidence" and availability.get(cap["id"]) == "PLANNED":
            deployment_present = bool(
                present_roles & {"DEPLOYMENT", "PRODUCTION"}
                or role in ("DEPLOYMENT", "PRODUCTION"))
            if deployment_present:
                entry.update({
                    "selection": "NOT_SELECTED", "applicable": True,
                    "execution_status": "RECOMMENDED_NOT_EXECUTED",
                    "reason": ("Deferred runtime recommendation for a deployment role. "
                               "No runtime collector exists in this checkout. "
                               "Live remote queries stay deferred.")})
            else:
                entry.update({
                    "selection": "NOT_APPLICABLE", "applicable": False,
                    "execution_status": "NOT_APPLICABLE",
                    "reason": ("No deployment or production signal. Deployed runtime "
                               "evidence is not applicable to this role.")})
            selected.append(entry)
            continue
        if cap["id"] == "sentinel" and availability.get(cap["id"]) == "PLANNED":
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
        # An explicitly approved repository receives its safe scoped baseline
        # even when the workload role is unknown. Conditional recommendations
        # such as pull request review stay not applicable.
        unknown_repo_core = (
            role == "UNKNOWN" and "repository" in targets
            and cap["id"] in ("source_review", "secret_filename", "developer_malware"))
        unknown_core = role == "UNKNOWN" and cap["id"] in ("host_baseline", "host_inventory")
        if not (role_ok or mixed_ok or unknown_core or unknown_repo_core):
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
            reason = "No approved target of this kind is in scope."
            if cap["id"] in ("host_baseline", "host_inventory") and "repository" in targets:
                reason = ("No separate approved host target is in scope. A repository "
                          "scan records only the disclosed limited host section. "
                          "Expanded host inventory needs explicit host scope.")
            entry.update({"selection": "NOT_SELECTED", "applicable": True,
                          "reason": reason,
                          "execution_status": "RECOMMENDED_NOT_EXECUTED"})
            selected.append(entry)
            continue
        note = ""
        if mixed_ok and not role_ok:
            note = " Mixed role contains an applicable present role; uncertainty is preserved."
            if cap["id"] == "pr_review" and "PRODUCTION" in present_roles:
                note += (" Warning: a production signal is also present. "
                         "Corroborate the development workflow out of band "
                         "before using this recommendation.")
        if unknown_repo_core:
            note = (" Role unknown; explicitly approved repository baseline runs "
                    "regardless of role uncertainty, with low confidence.")
        elif unknown_core:
            note = " Role unknown; approved host checks run with low confidence."
        deployment_present = role in ("DEPLOYMENT", "PRODUCTION") or bool(
            present_roles & {"DEPLOYMENT", "PRODUCTION"})
        if deployment_present and cap["id"] in (
                "host_inventory", "host_baseline", "source_review"):
            for action in (
                    "Collect authenticated deployed artifact digest bound to the "
                    "assessed commit under separate approval.",
                    "Confirm monitoring and alerting coverage for the deployed "
                    "service under separate approval."):
                if action not in entry["recommended_additional_actions"]:
                    entry["recommended_additional_actions"].append(action)
            entry["coverage_limitations"] += (
                " Deployed runtime coverage stays UNKNOWN without separate "
                "runtime evidence.")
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


PR_WORKFLOW_REL = ".github/workflows/witchdog-review.yml"
_PR_PINNED_TOKEN = re.compile(r"gabalmighty/witchdog@[0-9a-fA-F]{40}")
_PR_TOOL_REF = re.compile(r"pr_review\.py\b")


def _workflow_evidence_text(text):
    """Evidence codes for one bounded workflow file. Content is not recorded.

    Only active configuration lines count. Comment lines never count. The
    pin must be the complete ``uses:`` token. The trigger must be an exact
    event token in the ``on:`` block, inline or as a nested key.
    """

    def strip_comment(line):
        # A quote opens only at a scalar start. An apostrophe inside a
        # plain scalar (for example don't) never opens a quoted string.
        quote = None
        for index, char in enumerate(line):
            if quote:
                if char == quote:
                    quote = None
            elif char in ("'", '"') and (
                    index == 0 or line[index - 1] in " \t[:,{-"):
                quote = char
            elif char == "#" and (index == 0 or line[index - 1] in " \t"):
                return line[:index].rstrip()
        return line

    active = [strip_comment(line) for line in text.splitlines()]
    active = [line for line in active if line.strip()]

    def uses_token(line):
        # The complete scalar after uses: must be the pin. Trailing extra
        # words make the value invalid as a uses reference, never pinned.
        stripped = line.lstrip()
        if stripped.startswith("- "):
            stripped = stripped[2:].lstrip()
        if not stripped.startswith("uses:"):
            return None
        rest = stripped[len("uses:"):].strip()
        if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in ("'", '"'):
            return rest[1:-1]
        return rest

    uses_tokens = [token for token in (uses_token(line) for line in active)
                   if token is not None]
    pinned = any(_PR_PINNED_TOKEN.fullmatch(token or "") for token in uses_tokens)

    def event_tokens(fragment):
        return [token.strip("\"'")
                for token in re.split(r"[\s,\[\]{}:]+", fragment) if token]

    def is_event_candidate(candidate):
        # Key position only, at the immediate child level of on:.
        head = event_tokens(candidate)
        return bool(head) and head[0] == "pull_request"

    trigger_present = False
    in_on_block = False
    child_indent = None
    for line in active:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if not line[:1].isspace():
            if in_on_block and stripped.startswith("- "):
                if is_event_candidate(stripped[2:].strip()):
                    trigger_present = True
                continue
            if re.match(r"^[\"']?on[\"']?\s*:", stripped):
                rest = stripped.split(":", 1)[1].strip()
                if "pull_request" in event_tokens(rest):
                    trigger_present = True
                in_on_block = not rest
                child_indent = None
                continue
            in_on_block = False
            child_indent = None
        elif in_on_block:
            # Only immediate children of on: establish the trigger. Deeper
            # keys and values (branches, inputs, options) never do.
            if child_indent is None:
                child_indent = indent
            if indent == child_indent:
                candidate = stripped[2:].strip() if stripped.startswith("- ") else stripped
                if is_event_candidate(candidate):
                    trigger_present = True
    codes = []
    if trigger_present:
        codes.append("pull_request_trigger_present")
    if pinned:
        codes.append("pinned_action_sha_present")
    elif any("witchdog@" in token for token in uses_tokens):
        codes.append("witchdog_action_reference_present")
    if any(_PR_TOOL_REF.search(line) for line in active):
        codes.append("pr_review_tool_reference_present")
    if re.search(r"(?m)^[ \t]*contents:[ \t]*read[ \t]*$", "\n".join(active)):
        codes.append("contents_read_present")
    if pinned and "pull_request_trigger_present" in codes:
        status = "VERIFIED_PINNED"
    elif pinned or "witchdog_action_reference_present" in codes or \
            "pr_review_tool_reference_present" in codes:
        status = "PRESENT_UNPINNED"
    else:
        status = "FILENAME_ONLY"
    return status, codes


def _pr_workflow_evidence(root, witchdog, features=None):
    """Inspect approved workflow configuration after authorization.

    Only the named workflow file is read, bounded, and only when it lies
    inside the approved feature scope. Only evidence codes are returned.
    """
    if root is None:
        return {"status": "NOT_INSPECTED", "evidence": [],
                "reason_code": "no_approved_repository", "repositories_checked": 0}
    root = Path(root)
    scopes = []
    try:
        if features:
            targets, _gaps = witchdog.resolve_feature_scope(root, list(features))
            scopes = [(t["repo"], list(t.get("features") or [])) for t in targets]
        else:
            targets, _gaps = witchdog.resolve_feature_scope(root, ["."])
            scopes = [(t["repo"], list(t.get("features") or ["."])) for t in targets]
            if not scopes:
                found, _gaps2 = witchdog.discover(root)
                scopes = [(repo, ["."]) for repo in found]
            if not scopes:
                parent, feature = witchdog.resolve_parent_repo(root)
                if parent is not None:
                    scopes = [(parent, [feature] if feature else ["."])]
    except Exception:
        return {"status": "NOT_INSPECTED", "evidence": [],
                "reason_code": "repository_unavailable", "repositories_checked": 0}
    if not scopes:
        return {"status": "NOT_INSPECTED", "evidence": [],
                "reason_code": "no_approved_repository", "repositories_checked": 0}
    results = []
    all_codes = []
    outside_feature_scope = False
    checked = 0
    for repo, prefixes in scopes:
        in_scope = any(
            prefix in (".", "") or PR_WORKFLOW_REL == prefix
            or PR_WORKFLOW_REL.startswith(prefix.rstrip("/") + "/")
            for prefix in prefixes)
        if not in_scope:
            # Feature-scoped metadata stays out of scope. No widening.
            outside_feature_scope = True
            continue
        checked += 1
        try:
            raw = witchdog.BOUNDARY.repo_file(repo, PR_WORKFLOW_REL, 65536)
        except FileNotFoundError:
            results.append("MISSING")
            continue
        except Exception:
            results.append("NOT_INSPECTED")
            continue
        status, codes = _workflow_evidence_text(raw.decode("utf-8", errors="replace"))
        results.append(status)
        all_codes.extend(codes)
    if "VERIFIED_PINNED" in results:
        status = "VERIFIED_PINNED"
    elif "PRESENT_UNPINNED" in results:
        status = "PRESENT_UNPINNED"
    elif "FILENAME_ONLY" in results:
        status = "FILENAME_ONLY"
    elif results and all(result == "MISSING" for result in results):
        status = "MISSING"
    elif outside_feature_scope and checked == 0:
        status = "NOT_INSPECTED_OUTSIDE_FEATURE_SCOPE"
    elif "MISSING" in results:
        status = "MISSING"
    else:
        status = "NOT_INSPECTED"
    if status == "NOT_INSPECTED" and "NOT_INSPECTED" in results:
        reason_code = "workflow_unreadable"
    elif status == "NOT_INSPECTED_OUTSIDE_FEATURE_SCOPE":
        reason_code = "outside_feature_scope"
    else:
        reason_code = ""
    return {"status": status, "evidence": sorted(set(all_codes)),
            "reason_code": reason_code,
            "repositories_checked": checked}


def _scan_summary(scan_dir: Path):
    """Read back status fields from the scan this tool just requested."""
    path = Path(scan_dir) / "scan.json"
    try:
        info = path.lstat()
        if info.st_size > 32_000_000:
            return {}
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(doc, dict):
        return {}
    repos = doc.get("repos") if isinstance(doc.get("repos"), list) else []
    host_doc = doc.get("host") if isinstance(doc.get("host"), dict) else {}
    inventory = host_doc.get("inventory") if isinstance(host_doc.get("inventory"), dict) else {}
    return {
        "scan_status": doc.get("status", "UNKNOWN"),
        "repositories_scanned": len(repos),
        "kev_correlation": doc.get("kev_correlation", "NOT_INSPECTED"),
        "dependency_report": doc.get("dependency_report", "UNKNOWN"),
        "host_present": bool(host_doc),
        "inventory_status": inventory.get("status", "NOT_INSPECTED"),
    }


EXECUTABLE_IDS = frozenset({
    "source_review", "developer_malware", "secret_filename", "source_sast",
    "git_provenance", "dependency_match", "intelligence_correlation",
    "host_baseline", "host_inventory",
})
REPOSITORY_SCAN_IDS = frozenset({
    "source_review", "developer_malware", "secret_filename", "source_sast",
    "git_provenance", "dependency_match", "intelligence_correlation",
})


def run_execution(selected, *, root, output_dir, features=None, dependency_db=None,
                  git_provenance=False, max_repos=25, witchdog=None,
                  include_inventory=False, approved_targets=()):
    """Run selected read-only checks. Called only after explicit authorization.

    A repository scan runs only for an approved repository target with a
    supplied root. A host scan runs only for an explicit host target.
    Neither target kind ever substitutes for the other. Expanded inventory
    runs only with explicit host scope and the inventory opt-in.

    EXECUTED is claimed only for the scan kind that actually ran, and only
    without gaps. Gapped runs are EXECUTED_WITH_GAPS. Failed or unrun
    selections are HELD. Nothing is invented from a discarded return code.
    """
    witchdog = witchdog or _load_witchdog()
    by_id = {entry["id"]: entry for entry in selected}
    scan_ids = REPOSITORY_SCAN_IDS
    scan_dir = Path(output_dir) / "scan"
    approved = set(approved_targets or ())
    if not approved:
        # Legacy direct callers: a root means repository scope, no root
        # means host scope. The CLI always passes explicit targets.
        approved = {"repository"} if root is not None else {"host"}
    host_selected = any(
        by_id.get(i, {}).get("selection") == "SELECTED"
        for i in ("host_baseline", "host_inventory"))
    inventory_selected = by_id.get("host_inventory", {}).get("selection") == "SELECTED"
    effective_inventory = bool(
        include_inventory and "host" in approved and inventory_selected)
    want_repo = (
        root is not None and "repository" in approved and any(
            by_id.get(i, {}).get("selection") == "SELECTED" for i in scan_ids))
    want_host = (
        "host" in approved and host_selected and not want_repo)
    ran_kind = None
    scan_error = None
    scan_exit_code = None
    summary = {}
    gaps = []
    if "repository" in approved and root is None and any(
            e.get("selection") == "SELECTED" and e["id"] in scan_ids for e in selected):
        gaps.append("No approved repository root was supplied for the requested "
                    "repository target.")
    try:
        if want_repo:
            scan_exit_code = witchdog.scan(
                Path(root), scan_dir, max_repos,
                database=Path(dependency_db) if dependency_db else None,
                include_inventory=effective_inventory,
                source_sast=by_id.get("source_sast", {}).get("selection") == "SELECTED",
                include_git_provenance=bool(git_provenance) and
                by_id.get("git_provenance", {}).get("selection") == "SELECTED",
                features=list(features or []) or None)
            ran_kind = "repository"
        elif want_host:
            scan_exit_code = witchdog.scan(
                None, scan_dir, 1, include_inventory=effective_inventory)
            ran_kind = "host"
    except Exception as exc:  # recorded, never hidden behind a pass
        scan_error = type(exc).__name__
        gaps.append("Requested scan execution failed.")
    if ran_kind is not None:
        summary = _scan_summary(scan_dir)
    clean = (scan_error is None and scan_exit_code == 0
             and summary.get("scan_status") == "COLLECTED")
    if ran_kind == "repository" and not summary.get("repositories_scanned"):
        clean = False
    if ran_kind is not None and not summary.get("host_present"):
        clean = False
    executed = "EXECUTED" if clean else "EXECUTED_WITH_GAPS"
    executed_ids = []
    held_ids = []
    recommended_ids = []
    for entry in selected:
        cid = entry["id"]
        if entry["selection"] != "SELECTED":
            # The deferred runtime recommendation is accounted even though
            # no runtime collector is selected for local execution.
            if cid == "runtime_evidence" and entry.get(
                    "execution_status") == "RECOMMENDED_NOT_EXECUTED":
                recommended_ids.append(cid)
            continue
        if ran_kind == "repository" and cid in scan_ids:
            if cid == "git_provenance" and not git_provenance:
                entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
                entry["reason"] += " Git provenance needs its explicit opt-in flag."
                recommended_ids.append(cid)
            elif cid == "dependency_match" and not dependency_db:
                entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
                entry["reason"] += " No reviewed local snapshot path was supplied."
                recommended_ids.append(cid)
            elif cid == "intelligence_correlation" and not dependency_db:
                # No snapshot was supplied, so correlation did not run.
                # That is an unrequested prerequisite, not a gapped check.
                entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
                entry["reason"] += (" No reviewed local snapshot path was supplied; "
                                    "KEV correlation did not run.")
                recommended_ids.append(cid)
            elif cid == "intelligence_correlation" and summary.get(
                    "kev_correlation") in (None, "NOT_INSPECTED"):
                entry["execution_status"] = "EXECUTED_WITH_GAPS"
                entry["reason"] += (" No KEV correlation evidence was produced; "
                                    "offline dependency comparison alone ran.")
                executed_ids.append(cid)
            else:
                entry["execution_status"] = executed
                executed_ids.append(cid)
        elif cid == "host_inventory" and entry["selection"] == "SELECTED":
            if ran_kind is not None and effective_inventory:
                if summary.get("inventory_status") == "OBSERVED" and clean:
                    entry["execution_status"] = "EXECUTED"
                else:
                    entry["execution_status"] = "EXECUTED_WITH_GAPS"
                executed_ids.append(cid)
            elif ran_kind is not None:
                entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
                entry["reason"] += (" Expanded inventory needs explicit host scope "
                                    "and the --host-inventory opt-in.")
                recommended_ids.append(cid)
            else:
                entry["execution_status"] = "HELD"
                held_ids.append(cid)
                if scan_error:
                    entry["reason"] += f" Scan execution failed ({scan_error})."
        elif ran_kind in ("repository", "host") and cid == "host_baseline":
            # A repository scan records the disclosed limited host section.
            # It ran only when the scan result actually contains it.
            if summary.get("host_present"):
                entry["execution_status"] = executed
                executed_ids.append(cid)
                if ran_kind == "repository":
                    entry["reason"] += (
                        " Host evidence came from the repository scan host "
                        "section; no separate host scan ran.")
            else:
                entry["execution_status"] = "EXECUTED_WITH_GAPS"
                executed_ids.append(cid)
        elif ran_kind == "host" and cid in scan_ids:
            entry["execution_status"] = "HELD"
            entry["reason"] += " Only a host scan ran; no repository was in scope."
            held_ids.append(cid)
        elif cid in scan_ids or cid in ("host_baseline", "host_inventory"):
            entry["execution_status"] = "HELD"
            held_ids.append(cid)
            if scan_error:
                entry["reason"] += f" Scan execution failed ({scan_error})."
            elif cid in scan_ids and root is None and "repository" in approved:
                entry["reason"] += " No approved repository root was supplied."
            elif cid in scan_ids:
                entry["reason"] += " No repository scan ran for this selection."
        else:
            entry["execution_status"] = "RECOMMENDED_NOT_EXECUTED"
            recommended_ids.append(cid)
    if ran_kind is None and not gaps:
        gaps.append("No requested executable check ran.")
    return {
        "ran_scan": ran_kind is not None,
        "scan_kind": ran_kind,
        "scan_error": scan_error,
        "scan_exit_code": scan_exit_code,
        "scan_status": summary.get("scan_status", "UNKNOWN"),
        "repositories_scanned": summary.get("repositories_scanned", 0),
        "inventory_status": summary.get("inventory_status", "NOT_INSPECTED"),
        "include_inventory": effective_inventory,
        "scan_dir": "scan" if ran_kind is not None else None,
        "approved_targets": sorted(approved),
        "executed_ids": executed_ids,
        "held_ids": held_ids,
        "gapped_ids": [
            entry["id"] for entry in selected
            if entry.get("selection") == "SELECTED"
            and entry.get("execution_status") == "EXECUTED_WITH_GAPS"],
        "recommended_ids": recommended_ids,
        "gaps": gaps,
    }


def _final_status(execution):
    """Derive assessment status from actual execution accounting only."""
    if execution.get("scan_error") or not execution.get("ran_scan"):
        return "HELD"
    if (execution.get("scan_exit_code") != 0
            or execution.get("scan_status") != "COLLECTED"
            or execution.get("held_ids")
            or execution.get("gapped_ids")
            or execution.get("gaps")):
        return "PARTIAL"
    return "ASSESSED"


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
    for gap in (doc.get("execution_result") or {}).get("gaps") or []:
        lines.append("- Execution gap: " + gap)
    if lines and lines[-1].startswith("- Execution gap:"):
        lines.append("")
    workflow_evidence = doc.get("pr_workflow_evidence") or {}
    if workflow_evidence:
        lines.append("Pull request workflow evidence: **" +
                     workflow_evidence.get("status", "NOT_INSPECTED") + "** (`" +
                     ", ".join(workflow_evidence.get("evidence") or ["none recorded"]) +
                     "`).")
        lines.append("")
    for entry in doc["capabilities"]:
        lines.append(
            "- **" + entry["id"] + "**: " + entry["selection"] + " / " +
            entry["execution_status"] + " (" + entry["implementation_status"] + "). " +
            entry["reason"])
        lines.append("  - Limit: " + entry["coverage_limitations"])
        for action in entry.get("recommended_additional_actions") or []:
            lines.append("  - Recommend: " + action)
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


PR_WORKFLOW_ACTIONS = {
    "VERIFIED_PINNED": [
        "Verified pinned pull request review workflow configuration in the "
        "approved repository. Publication still needs separate approval."],
    "PRESENT_UNPINNED": [
        "Pull request review workflow reference is present but is not verified "
        "as pinned to a full commit SHA. Recommend the pinned review workflow "
        "for separate approval; never install it automatically."],
    "FILENAME_ONLY": [
        "A file with the review workflow filename is present, but verified "
        "pull request review configuration was not found in it. Treat the "
        "filename as a hint only. Recommend the pinned review workflow for "
        "separate approval."],
    "MISSING": [
        "Verified pinned pull request review workflow configuration was not "
        "found in the approved repository. Recommend it for separate approval; "
        "never install it automatically."],
    "NOT_INSPECTED_OUTSIDE_FEATURE_SCOPE": [
        "Pull request review workflow evidence lies outside the approved "
        "feature scope and was not inspected. No scope was widened."],
    "NOT_INSPECTED": [
        "Pull request review workflow configuration was not inspected. "
        "Recommend verification under separate approval."],
}


def _pr_workflow_actions(evidence):
    """Recommendation text derived from the recorded evidence codes."""
    evidence = evidence or {}
    if (evidence.get("status") == "PRESENT_UNPINNED"
            and "pinned_action_sha_present" in (evidence.get("evidence") or [])):
        return [
            "Pinned pull request review workflow reference is present, but a "
            "pull_request trigger was not verified. Publication still needs "
            "separate approval."]
    return list(PR_WORKFLOW_ACTIONS.get(
        evidence.get("status", "NOT_INSPECTED"),
        PR_WORKFLOW_ACTIONS["NOT_INSPECTED"]))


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
    parser.add_argument("--host-inventory", action="store_true",
                        help="Opt in to expanded host inventory; needs --target host")
    parser.add_argument("--max-repos", type=int, default=25)
    args = parser.parse_args(argv)
    if not 1 <= args.max_repos <= 250:
        parser.error("--max-repos must be between 1 and 250")

    targets = set(args.target)
    if args.root is not None:
        # A root approves a repository target only. Host approval, and
        # expanded host inventory, always stay explicit.
        targets.add("repository")
    if not targets:
        targets.add("host")

    # Phase 1: minimal local preview. This classifies the executing
    # environment from presence-only signals and operator hints. It never
    # enumerates, reads or inspects the supplied root, features or target
    # worktree. Target collection is a separate, later phase.
    operator_hints = dict(args.signal)
    signals = live_signals(operator_hints=operator_hints)
    doc = assess(signals, approved_targets=sorted(targets))
    doc["minimal_preview"] = "local_environment_only_no_supplied_target_inspection"
    doc["approved_collection"] = (
        "authorized_read_only" if args.authorized else "not_run_without_authorization")
    doc["schema_version"] = 1
    doc["version"] = VERSION
    doc["approved_targets"] = sorted(targets)
    doc["features"] = list(args.feature)
    if args.authorized:
        doc["status"] = "HELD"
        doc["execution"] = "AUTHORIZED_READ_ONLY"
    else:
        doc["status"] = "HELD"
        doc["execution"] = "NOT_EXECUTED_NO_AUTHORIZATION"
        for entry in doc["capabilities"]:
            if entry["selection"] == "SELECTED":
                entry["execution_status"] = "HELD_NO_AUTHORIZATION"

    witchdog = _load_witchdog()
    boundary = witchdog.BOUNDARY
    execution = {"ran_scan": False, "scan_error": None, "scan_dir": None,
                 "gaps": [], "held_ids": [], "executed_ids": []}
    try:
        # Output path safety inspects only output ancestors. It runs before
        # any approved target discovery, in both authorized and held runs.
        boundary.require_output_outside_worktrees(boundary.local_path(Path(args.output)))
        forbidden = []
        effective_root = None
        root_gap = None
        discovery_gap = None
        if args.authorized:
            # Phase 2: approved target collection. This is the first point
            # at which the supplied root may be validated or enumerated.
            if "repository" in targets:
                if args.root is None:
                    root_gap = ("No approved repository root was supplied for "
                                "the requested repository target.")
                else:
                    try:
                        root_path = boundary.local_path(Path(args.root))
                        boundary.require_directory(root_path)
                    except (OSError, ValueError):
                        root_gap = ("Approved repository root is missing, linked "
                                    "or not a directory; repository checks did not run.")
                    else:
                        effective_root = root_path
                        try:
                            if args.feature:
                                records, _ = witchdog.resolve_feature_scope(
                                    root_path, args.feature)
                                forbidden = [r["repo"] for r in records]
                                if not records:
                                    found, _ = witchdog.discover(root_path)
                                    forbidden.extend(found)
                                parent, _f = witchdog.resolve_parent_repo(root_path)
                                if parent is not None:
                                    forbidden.append(parent)
                            else:
                                found, _ = witchdog.discover(root_path)
                                forbidden = list(found)
                                if not found:
                                    parent, _f = witchdog.resolve_parent_repo(root_path)
                                    if parent is not None:
                                        forbidden = [parent]
                        except (OSError, ValueError):
                            # Output ancestors were already checked. The scan
                            # itself records any discovery outcome as a gap.
                            forbidden = []
                            discovery_gap = (
                                "Approved repository discovery was unavailable "
                                "before output creation.")
            if effective_root is not None:
                for entry in doc["capabilities"]:
                    if entry["id"] == "pr_review" and entry["selection"] == "SELECTED":
                        evidence = _pr_workflow_evidence(
                            effective_root, witchdog, features=args.feature)
                        doc["pr_workflow_evidence"] = evidence
                        entry["recommended_additional_actions"] = (
                            _pr_workflow_actions(evidence))
                        entry["reason"] += (
                            " Workflow evidence: " + evidence["status"] + ".")
                        break
        output, output_info = boundary.new_output(args.output, forbidden)
        if args.authorized:
            execution = run_execution(
                doc["capabilities"], root=effective_root, output_dir=output,
                features=args.feature, dependency_db=args.dependency_db,
                git_provenance=args.git_provenance, max_repos=args.max_repos,
                witchdog=witchdog, include_inventory=args.host_inventory,
                approved_targets=sorted(targets))
            extra_gaps = [gap for gap in (root_gap, discovery_gap) if gap]
            if extra_gaps:
                execution["gaps"] = extra_gaps + [
                    gap for gap in execution.get("gaps", []) if gap not in extra_gaps]
            doc["execution_result"] = execution
            doc["status"] = _final_status(execution)
        else:
            execution = {
                "ran_scan": False, "scan_kind": None, "scan_error": None,
                "scan_exit_code": None, "scan_status": "NOT_RUN",
                "repositories_scanned": 0, "inventory_status": "NOT_INSPECTED",
                "include_inventory": False, "scan_dir": None,
                "approved_targets": sorted(targets),
                "held_ids": [
                    e["id"] for e in doc["capabilities"]
                    if e["selection"] == "SELECTED" and e["id"] in EXECUTABLE_IDS],
                "gapped_ids": [],
                "executed_ids": [],
                "recommended_ids": [
                    e["id"] for e in doc["capabilities"]
                    if e["id"] == "runtime_evidence"
                    and e.get("execution_status") == "RECOMMENDED_NOT_EXECUTED"],
                "gaps": ["No authorization was supplied; no target collection ran."],
            }
            doc["execution_result"] = execution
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
        "executed": list(execution.get("executed_ids") or []),
        "held": list(execution.get("held_ids") or []),
        "executed_scan": bool(execution.get("ran_scan")),
        "scan_status": execution.get("scan_status", "NOT_RUN"),
        "authority_granted": False,
    }
    print(json.dumps(payload, sort_keys=True))
    return 0 if doc["status"] == "ASSESSED" else 2


if __name__ == "__main__":
    sys.exit(main())

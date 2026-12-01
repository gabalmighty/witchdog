"""Check supplied VM records offline. This module has no provider adapter."""
import datetime
import json
import re
import stat
import sys


MAX_RECORD_BYTES = 16_384
BACKEND_TOOLS = {"hyperv": ("powershell", "pwsh"), "libvirt": ("virsh",)}
RESOURCES = ("vcpus", "memory_mib", "disk_gib")


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def identifier(value):
    return matches(value, r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def nonnegative_int(value):
    return type(value) is int and 0 <= value <= 2**63 - 1


def positive_int(value):
    return nonnegative_int(value) and value > 0


def git_sha(value):
    return matches(value, r"(?:[0-9a-f]{40}|[0-9a-f]{64})") and bool(value.strip("0"))


def utc_timestamp(value):
    if not matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"):
        return False
    try:
        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


IDENTITY_FIELDS = {
    "schema_version": lambda value: type(value) is int and value == 1,
    "backend": lambda value: isinstance(value, str) and value in BACKEND_TOOLS,
    "job_id": identifier,
    "host_id": identifier,
    "owner_id": identifier,
}
JOB_FIELDS = {
    **IDENTITY_FIELDS,
    "approval_ref": identifier,
    "hypervisor": {
        "tool": identifier,
        "access_ref": identifier,
    },
    "capacity": {
        "requested": dict.fromkeys(RESOURCES, positive_int),
        "available": dict.fromkeys(RESOURCES, nonnegative_int),
    },
    "image": {
        "digest": lambda value: matches(value, r"sha256:[0-9a-f]{64}"),
        "signature_ref": identifier,
    },
    "repository": {
        "id": identifier,
        "commit_sha": git_sha,
        "read_token_ref": identifier,
    },
    "network": {
        "egress_policy_ref": identifier,
        "production_network": lambda value: value is False,
    },
    "ttl_minutes": positive_int,
    "cost": {
        "currency": lambda value: matches(value, r"[A-Z]{3}"),
        "expected_minor_units": nonnegative_int,
        "limit_minor_units": nonnegative_int,
    },
    "cleanup": {
        "authority_ref": identifier,
        "evidence_hold": lambda value: type(value) is bool,
    },
}
VM_FIELDS = {**IDENTITY_FIELDS, "vm_id": identifier}
CREATION_FIELDS = {
    **VM_FIELDS,
    "created_at_utc": utc_timestamp,
    "creation_ref": identifier,
}
RECEIPT_FIELDS = {
    **VM_FIELDS,
    "destroyed_at_utc": utc_timestamp,
    "destruction_ref": identifier,
    "absent_observed_at_utc": utc_timestamp,
    "absence_ref": identifier,
}


def unique_keys(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("Duplicate JSON key")
        record[key] = value
    return record


def field_issues(record, fields, prefix=""):
    if not isinstance(record, dict):
        return [f"{prefix or 'record'} must be an object"]
    issues = []
    if record.keys() - fields.keys():
        issues.append(f"{prefix or 'record'} contains unknown fields")
    for key, check in fields.items():
        field = f"{prefix}.{key}" if prefix else key
        if key not in record:
            issues.append(f"{field} is missing")
        elif isinstance(check, dict):
            issues.extend(field_issues(record[key], check, field))
        elif not check(record[key]):
            issues.append(f"{field} has an invalid value")
    return issues


def read_record(path, fields):
    if path is None:
        return None, {"structure": "MISSING", "issues": []}
    try:
        if str(path).startswith(("\\\\", "//")):
            return None, {"structure": "INVALID", "issues": ["Use a local file path"]}
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            return None, {"structure": "INVALID", "issues": ["Use a regular file"]}
        with path.open("rb") as stream:
            raw = stream.read(MAX_RECORD_BYTES + 1)
    except (OSError, ValueError):
        return None, {"structure": "INVALID", "issues": ["Record could not be read"]}
    if len(raw) > MAX_RECORD_BYTES:
        return None, {"structure": "INVALID", "issues": ["Record exceeds 16384 bytes"]}
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        return None, {"structure": "INVALID", "issues": ["Record is not valid UTF-8 JSON with unique keys"]}
    issues = field_issues(record, fields)
    if issues:
        return None, {"structure": "INVALID", "issues": issues}
    return record, {"structure": "SUPPLIED", "issues": []}


def job_issues(backend, job):
    issues = []
    if job["backend"] != backend:
        issues.append("Job backend differs from the selected backend")
    if job["hypervisor"]["tool"] not in BACKEND_TOOLS[job["backend"]]:
        issues.append("Job hypervisor tool does not match its backend")
    for resource in RESOURCES:
        if job["capacity"]["requested"][resource] > job["capacity"]["available"][resource]:
            issues.append(f"Requested {resource} exceeds declared available capacity")
    if job["cost"]["expected_minor_units"] > job["cost"]["limit_minor_units"]:
        issues.append("Expected cost exceeds the declared limit")
    return issues


def cleanup_issues(job, creation, receipt):
    issues = []
    for field in IDENTITY_FIELDS:
        if creation[field] != job[field] or receipt[field] != job[field]:
            issues.append(f"Records disagree on {field}")
    if receipt["vm_id"] != creation["vm_id"]:
        issues.append("Creation record and cleanup receipt disagree on vm_id")
    # Validated timestamps use a fixed-width UTC format, so string order is time order.
    destroyed_at = receipt["destroyed_at_utc"]
    if not creation["created_at_utc"] <= destroyed_at <= receipt["absent_observed_at_utc"]:
        issues.append("Creation, destruction, and absence claims are out of order")
    if job["cleanup"]["evidence_hold"]:
        issues.append("Destruction claim conflicts with the job's evidence hold")
    return issues


def preflight(backend, job_path=None, creation_path=None, receipt_path=None):
    job, job_report = read_record(job_path, JOB_FIELDS)
    creation, creation_report = read_record(creation_path, CREATION_FIELDS)
    receipt, receipt_report = read_record(receipt_path, RECEIPT_FIELDS)
    job_consistency = {"status": "NOT_CHECKED", "issues": []}
    if job is not None:
        issues = job_issues(backend, job)
        job_consistency = {"status": "CONFLICTING" if issues else "CONSISTENT", "issues": issues}
    cleanup_consistency = {"status": "NOT_CHECKED", "issues": []}
    if job is not None and creation is not None and receipt is not None:
        issues = cleanup_issues(job, creation, receipt)
        if job["backend"] != backend:
            issues.append("Job backend differs from the selected backend")
        cleanup_consistency = {"status": "CONFLICTING" if issues else "CONSISTENT", "issues": issues}
    return {
        "schema_version": 1,
        "backend": backend,
        "host": {"win32": "Windows", "linux": "Linux", "darwin": "Darwin"}.get(sys.platform, sys.platform),
        "verdict": "HOLD",
        "vm_created": False,
        "reason": "No disposable VM backend or independent verifier is implemented",
        "evidence": {
            "source": "OPERATOR_SUPPLIED",
            "independent_verification": "NOT_PERFORMED",
            "job": job_report,
            "job_consistency": job_consistency,
            "creation_record": creation_report,
            "cleanup_receipt": receipt_report,
            "cleanup_consistency": cleanup_consistency,
        },
    }

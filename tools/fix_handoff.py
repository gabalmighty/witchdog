#!/usr/bin/env python3
"""Bind a manually reviewed fix proposal to an independently pinned approval."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

VERSION = "0.1.0"
JSON_LIMIT = 8_192
PATCH_LIMIT = 2_000_000
SHA256 = re.compile(r"[0-9a-f]{64}")
OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
IDENTIFIER = r"[a-z0-9][a-z0-9._-]{0,63}"
APPROVAL_KEYS = {
    "schema_version", "approval_id", "repository", "base", "head",
    "patch_sha256", "review_sha256",
}
REVIEW_KEYS = {
    "schema_version", "repository", "base", "head", "patch_sha256",
    "disposition", "regression",
}


def private_bundle(path: Path) -> Path:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Use an absolute, local private bundle directory")
    if os.name == "nt":
        from ctypes import c_wchar_p, windll

        if (not re.fullmatch(r"[A-Za-z]:\\", path.anchor)
                or windll.kernel32.GetDriveTypeW(c_wchar_p(path.anchor)) != 3):
            raise ValueError("Use a local fixed drive for the private bundle")
        reserved = getattr(os.path, "isreserved", lambda part: Path(part).is_reserved())
        if any(reserved(part) or ":" in part or part.endswith((".", " "))
               for part in path.parts[1:]):
            raise ValueError("Bundle path contains a device or ambiguous name")
    elif path.anchor != "/":
        raise ValueError("Use an absolute, local private bundle directory")

    for directory in [*reversed(path.parents), path]:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or is_reparse_point(info):
            raise ValueError("Bundle path must use ordinary directories without links")
        if directory.name.casefold() == ".git" or os.path.lexists(directory / ".git"):
            raise ValueError("Keep the private bundle outside Git checkouts")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("The private bundle must be owner-only")
    return path


def is_reparse_point(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_bounded(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or is_reparse_point(info) or info.st_nlink != 1:
        raise ValueError("Bundle inputs must be unlinked ordinary files")
    if not 0 < info.st_size <= limit:
        raise ValueError("Bundle input is empty or exceeds its size limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Bundle input changed during read")
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("Bundle input changed during read")
    return data


def unique_keys(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return data


def manifest(data: bytes, keys: set[str]) -> dict:
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise ValueError("Bundle manifest must be valid UTF-8 JSON with unique fields") from None
    if (not isinstance(document, dict) or document.keys() != keys
            or type(document["schema_version"]) is not int or document["schema_version"] != 1
            or any(not isinstance(document[key], str) for key in keys - {"schema_version"})):
        raise ValueError("Bundle manifest does not match schema version 1")
    return document


def approved_artifact(bundle: Path, name: str, digest: str, limit: int) -> bytes:
    if not SHA256.fullmatch(digest):
        raise ValueError("Approval requires exact artifact SHA-256 values")
    data = read_bounded(bundle / name, limit)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{name} differs from the artifact pinned in the approval")
    return data


def approved_receipt(bundle: Path, approval_sha256: str) -> bytes:
    if not SHA256.fullmatch(approval_sha256):
        raise ValueError("An independent, exact approval SHA-256 is required")
    approval_data = read_bounded(bundle / "approval.json", JSON_LIMIT)
    if hashlib.sha256(approval_data).hexdigest() != approval_sha256:
        raise ValueError("Approval does not match the operator's pinned SHA-256")
    approval = manifest(approval_data, APPROVAL_KEYS)
    if (not re.fullmatch(IDENTIFIER, approval["approval_id"])
            or not re.fullmatch(IDENTIFIER + "/" + IDENTIFIER, approval["repository"])):
        raise ValueError("Approval requires a canonical approval and repository identifier")
    base, head = approval["base"], approval["head"]
    if (not all(OBJECT_ID.fullmatch(ref) and ref.strip("0") for ref in (base, head))
            or len(base) != len(head) or base == head):
        raise ValueError("Approval requires distinct full commit IDs of the same format")
    approved_artifact(bundle, "proposal.patch", approval["patch_sha256"], PATCH_LIMIT)
    review_data = approved_artifact(bundle, "review.json", approval["review_sha256"], JSON_LIMIT)
    review = manifest(review_data, REVIEW_KEYS)

    for key in ("repository", "base", "head", "patch_sha256"):
        if review[key] != approval[key]:
            raise ValueError("Review and approval must identify the same repository, commits, and patch")
    if (review["disposition"] not in {"REVIEWED", "CHANGES_REQUESTED", "HELD"}
            or review["regression"] not in {"PASSED", "FAILED", "NOT_RUN"}):
        raise ValueError("Review disposition or regression status is unknown")
    receipt = {
        **approval, "approval_sha256": approval_sha256,
        "tool": "witchdog-fix-handoff", "tool_version": VERSION,
        "result": "ARTIFACTS_MATCH_APPROVAL",
        "review_disposition": review["disposition"], "reported_regression": review["regression"],
        "runtime_status": "NOT_VERIFIED",
    }
    return (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")


def record(bundle: Path, receipt: bytes) -> None:
    # Publish the complete file atomically. A competing writer cannot overwrite it.
    descriptor, temp_path = tempfile.mkstemp(dir=bundle, prefix=".receipt-")
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(receipt)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp_path, bundle / "receipt.json")
    except FileExistsError:
        raise ValueError("Receipt already exists; use verify") from None
    finally:
        os.unlink(temp_path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("action", choices=("record", "verify"))
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--approval-sha256", required=True,
                        help="Exact digest obtained independently from the authorizing operator")
    args = parser.parse_args(argv)
    try:
        bundle = private_bundle(args.bundle)
        receipt = approved_receipt(bundle, args.approval_sha256)
        if args.action == "record":
            record(bundle, receipt)
        elif read_bounded(bundle / "receipt.json", JSON_LIMIT) != receipt:
            raise ValueError("Receipt does not match the current approved bundle")
    except ValueError as exc:
        print(f"HOLD: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("HOLD: Unable to access the private bundle or receipt", file=sys.stderr)
        return 2
    print("ARTIFACTS_MATCH_APPROVAL")
    return 0


if __name__ == "__main__":
    sys.exit(main())

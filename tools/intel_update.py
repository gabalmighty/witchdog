#!/usr/bin/env python3
"""Update a local Witch Dog intel bundle. Data only; never executes content.

Online mode fetches the six bundle files at the current `main` commit
through fixed GitHub API/raw hosts (the pr_policy.py pattern), verifies
the Ed25519-signed manifest with the pinned public key, enforces a
monotonic issue time, then atomically installs the bundle. Any failure
preserves the previous bundle and exits 2 (HOLD).
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.request
from pathlib import Path

import intel_bundle
from intel_bundle import FILE_LIMITS, OPTIONAL_BUNDLE_FILES
from validate_intel import parse_json

REPO = "gabalmighty/witchdog"
API_MAIN = f"https://api.github.com/repos/{REPO}/commits/main"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO}"
SHA = re.compile(r"[0-9a-f]{40}")
BUNDLE_LOCAL = {
    "data/intel/latest.json": "latest.json",
    "data/intel/epss.json": "epss.json",
    "data/intel/npm-advisories.json": "npm-advisories.json",
    "data/intel/campaigns/developer-supply-chain-2026.json":
        "campaigns/developer-supply-chain-2026.json",
    "data/intel/bundle-manifest.json": "bundle-manifest.json",
    "data/intel/bundle-manifest.sig": "bundle-manifest.sig",
}


def _download(url, limit):
    if url.startswith(f"https://api.github.com/repos/{REPO}/"):
        allowed = True
    elif url.startswith(f"{RAW_BASE}/"):
        allowed = True
    else:
        allowed = False
    if not allowed:
        raise ValueError("Bundle URL is not on the allowlist")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise ValueError("Unexpected bundle redirect")

    request = urllib.request.Request(
        url, headers={"User-Agent": "WitchDog-Intel-Update/0.1",
                      "Accept": "application/vnd.github+json"})
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=30) as response:
        if response.status != 200:
            raise ValueError("Bundle source was not successful")
        raw = _read_capped(response, limit)
        return raw


def _read_capped(response, limit):
    chunks, total = [], 0
    while True:
        chunk = response.read(min(65_536, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise ValueError("Bundle file exceeds size limit")
    return b"".join(chunks)


def fetch_online():
    meta = parse_json(_download(API_MAIN, 20_000))
    sha = meta.get("sha") if isinstance(meta, dict) else None
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise ValueError("Invalid main commit reference")
    files = {}
    for path in intel_bundle.BUNDLE_FILES + OPTIONAL_BUNDLE_FILES + (
            "data/intel/bundle-manifest.json", "data/intel/bundle-manifest.sig"):
        url = f"{RAW_BASE}/{sha}/{path}"
        try:
            files[path] = _download(url, FILE_LIMITS[path])
        except (OSError, ValueError, http.client.HTTPException):
            if path in OPTIONAL_BUNDLE_FILES:
                continue
            raise
    return files


def fetch_offline(source):
    source = Path(source)
    files = {}
    for path, local in BUNDLE_LOCAL.items():
        candidate = source / local
        if candidate.is_symlink():
            raise ValueError("Bundle source file is linked")
        if not candidate.is_file():
            if path in OPTIONAL_BUNDLE_FILES:
                continue
            raise ValueError("Bundle source file is missing")
        raw = candidate.read_bytes()
        if len(raw) > FILE_LIMITS[path]:
            raise ValueError("Bundle file exceeds size limit")
        files[path] = raw
    return files


def verify_bundle(files, public_hex):
    raw_manifest = parse_json(files["data/intel/bundle-manifest.json"])
    manifest = intel_bundle.validate_manifest(raw_manifest)
    signature = files["data/intel/bundle-manifest.sig"].decode("ascii")
    if not intel_bundle.verify_manifest(public_hex, manifest, signature):
        raise ValueError("Bundle signature verification failed")
    covered = {path: files[path] for path in manifest["files"]}
    if not intel_bundle.check_files(manifest, covered):
        raise ValueError("Bundle file digest mismatch")
    from validate_intel import validate_document as validate_latest
    rows = validate_latest(parse_json(covered["data/intel/latest.json"]), complete=True)
    counts = manifest["counts"]
    if counts["advisories"] != len(rows) or counts["kev"] != sum(
            1 for row in rows if row["source"] == "cisa-kev"):
        raise ValueError("Bundle counts do not match the snapshot")
    from npm_advisories import validate as validate_npm
    _, _, npm_rows = validate_npm(
        parse_json(covered["data/intel/npm-advisories.json"]))
    active = sum(1 for row in npm_rows if row["withdrawn"] is None)
    if counts["npm_ranges"] != active:
        raise ValueError("Bundle npm counts do not match the snapshot")
    if "data/intel/epss.json" in covered:
        from epss_sync import validate_document as validate_epss
        if counts["epss_scores"] != len(validate_epss(
                parse_json(covered["data/intel/epss.json"]))):
            raise ValueError("Bundle EPSS counts do not match the snapshot")
    return manifest


def _existing_issued(out):
    manifest_path = Path(out) / "bundle-manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return None, None
    try:
        raw = manifest_path.read_bytes()
        if len(raw) > FILE_LIMITS["data/intel/bundle-manifest.json"]:
            return None, None
        manifest = intel_bundle.validate_manifest(parse_json(raw))
        digest = hashlib.sha256(raw).hexdigest()
        return manifest["issued_utc"], digest
    except (OSError, ValueError, RecursionError):
        return None, None


def install_bundle(files, manifest, out):
    out = Path(out)
    issued = manifest["issued_utc"]
    existing_issued, existing_digest = _existing_issued(out)
    new_digest = hashlib.sha256(files["data/intel/bundle-manifest.json"]).hexdigest()
    if existing_issued is not None:
        if issued < existing_issued:
            raise ValueError("Bundle rollback refused: issue time is older")
        if issued == existing_issued and new_digest != existing_digest:
            raise ValueError("Conflicting bundle for the same issue time")
        if issued == existing_issued:
            return "CURRENT"
    parent = out.parent
    parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".witchdog-intel-", dir=parent))
    try:
        for path, local in BUNDLE_LOCAL.items():
            if path not in files:
                continue
            destination = stage / local
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(files[path])
        # Validate the curated campaign catalog from the staged copy.
        from validate_campaign import validate as validate_campaign
        validate_campaign(stage / "campaigns" / "developer-supply-chain-2026.json")
        (out / "campaigns").mkdir(parents=True, exist_ok=True)
        for path, local in BUNDLE_LOCAL.items():
            if path not in files:
                continue
            target = out / local
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise ValueError("Bundle destination is linked")
            os.replace(stage / local, target)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return "UPDATED"


def update(out, source=None, public_hex=intel_bundle.PINNED_PUBLIC_KEY_HEX):
    if not public_hex or not re.fullmatch(r"[0-9a-f]{64}", public_hex):
        raise ValueError("No pinned bundle public key is configured")
    files = fetch_offline(source) if source else fetch_online()
    manifest = verify_bundle(files, public_hex)
    status = install_bundle(files, manifest, out)
    return {
        "status": status,
        "issued_utc": manifest["issued_utc"],
        "advisories": manifest["counts"]["advisories"],
        "kev": manifest["counts"]["kev"],
        "epss_scores": manifest["counts"]["epss_scores"],
        "npm_ranges": manifest["counts"]["npm_ranges"],
        "manifest_sha256": hashlib.sha256(
            files["data/intel/bundle-manifest.json"]).hexdigest(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True,
                        help="Local bundle directory (for example .witchdog/intel)")
    parser.add_argument("--offline-source", type=Path,
                        help="Existing bundle directory to verify and install from")
    parser.add_argument("--pubkey-hex", default=intel_bundle.PINNED_PUBLIC_KEY_HEX)
    args = parser.parse_args(argv)
    try:
        result = update(args.out, source=args.offline_source,
                        public_hex=args.pubkey_hex)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        print("Witch Dog intel update HOLD: bundle unavailable, invalid, "
              "or unverifiable; previous bundle preserved", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

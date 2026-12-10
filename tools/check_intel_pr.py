#!/usr/bin/env python3
"""Check immutable Git objects from a data-only bot PR without checkout.

A bundle proposal must change exactly the intelligence bundle files,
match the collect-job snapshot digest, validate against every schema,
and carry a manifest signature from the pinned bundle key. The campaign
catalog (unchanged in a normal data PR) must match the manifest digest.
"""
import argparse
import hashlib
import re
import subprocess
import sys

import intel_bundle
from validate_intel import parse_json, validate_document as validate_latest

LATEST_PATH = "data/intel/latest.json"
DATA_PATH = LATEST_PATH  # compatibility for existing imports/tests
NPM_PATH = "data/intel/npm-advisories.json"
EPSS_PATH = "data/intel/epss.json"
MANIFEST_PATH = "data/intel/bundle-manifest.json"
SIGNATURE_PATH = "data/intel/bundle-manifest.sig"
CAMPAIGN_PATH = "data/intel/campaigns/developer-supply-chain-2026.json"
# The manifest and its signature must change in every proposal. Snapshot
# files may be unchanged when a reissue covers the same feed content;
# covered blobs are then read from the head tree and digest-checked.
REQUIRED_CHANGED = {MANIFEST_PATH, SIGNATURE_PATH}
ALLOWED_CHANGED = REQUIRED_CHANGED | {LATEST_PATH, NPM_PATH, EPSS_PATH}


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], stderr=subprocess.DEVNULL)


def _blob(head, path):
    tree = git("ls-tree", "-z", head, "--", path)
    if not tree.startswith(b"100644 blob "):
        raise ValueError("Proposal file is not a regular non-executable file: " + path)
    raw = git("cat-file", "blob", f"{head}:{path}")
    if len(raw) > intel_bundle.FILE_LIMITS[path]:
        raise ValueError("Proposal file exceeds the validated size limit: " + path)
    return raw


def verify(base, head, snapshot_sha256, public_hex=None):
    for value, length in ((base, 40), (head, 40), (snapshot_sha256, 64)):
        if not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
            raise ValueError("Invalid commit SHA or snapshot digest")

    parents = git("cat-file", "commit", head).split(b"\n\n", 1)[0].splitlines()
    if [row for row in parents if row.startswith(b"parent ")] != [
        b"parent " + base.encode("ascii")
    ]:
        raise ValueError("Proposal is not a single commit on the tested base")

    changed_raw = git("diff-tree", "--no-commit-id", "-r", "--no-renames",
                      "--name-only", "-z", base, head)
    changed = {row.decode("ascii") for row in changed_raw.split(b"\0") if row}
    if not REQUIRED_CHANGED <= changed <= ALLOWED_CHANGED:
        raise ValueError("Proposal must change only the signed intel bundle files")

    files = {path: _blob(head, path) for path in sorted(changed)}
    files[CAMPAIGN_PATH] = _blob(head, CAMPAIGN_PATH)

    manifest = intel_bundle.validate_manifest(parse_json(files[MANIFEST_PATH]))
    for path in manifest["files"]:
        if path not in files:
            files[path] = _blob(head, path)
    # Digest is over the LF-normalized snapshot form (see intel_bundle).
    if hashlib.sha256(intel_bundle._normalize(files[LATEST_PATH])).hexdigest() \
            != snapshot_sha256 and \
            hashlib.sha256(files[LATEST_PATH]).hexdigest() != snapshot_sha256:
        raise ValueError("Proposal differs from the validated snapshot")
    signature = files[SIGNATURE_PATH].decode("ascii")
    pinned = public_hex or intel_bundle.PINNED_PUBLIC_KEY_HEX
    if not intel_bundle.verify_manifest(pinned, manifest, signature):
        raise ValueError("Proposal bundle signature verification failed")
    covered = {path: files[path] for path in manifest["files"]}
    if not intel_bundle.check_files(manifest, covered):
        raise ValueError("Proposal bundle file digest mismatch")

    rows = validate_latest(parse_json(files[LATEST_PATH]), complete=True)
    from npm_advisories import validate as validate_npm
    _, _, npm_rows = validate_npm(parse_json(files[NPM_PATH]))
    counts = manifest["counts"]
    expected = {
        "advisories": len(rows),
        "kev": sum(1 for row in rows if row["source"] == "cisa-kev"),
        "zero_wire": sum(1 for row in rows if row["source"] == "cloudflare-zero-wire"),
        "npm_ranges": sum(1 for row in npm_rows if row["withdrawn"] is None),
    }
    for key, value in expected.items():
        if counts[key] != value:
            raise ValueError("Proposal bundle counts do not match the snapshot")
    if "data/intel/epss.json" in manifest["files"]:
        from epss_sync import validate_document as validate_epss
        if counts["epss_scores"] != len(validate_epss(parse_json(files[EPSS_PATH]))):
            raise ValueError("Proposal EPSS counts do not match the snapshot")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--snapshot-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        # Production verification always uses the pinned bundle key.
        # The public_hex parameter exists only for offline unit tests.
        verify(args.base, args.head, args.snapshot_sha256)
    except (OSError, subprocess.CalledProcessError):
        print("Witch Dog proposal HOLD: failed to read Git objects", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Witch Dog proposal HOLD: {exc}", file=sys.stderr)
        return 2
    print("The bot commit changes only the validated signed intel bundle")
    return 0


if __name__ == "__main__":
    sys.exit(main())

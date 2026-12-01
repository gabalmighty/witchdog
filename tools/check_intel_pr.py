#!/usr/bin/env python3
"""Check immutable Git objects from a data-only bot PR without checkout."""
import argparse
import hashlib
import re
import subprocess
import sys

from validate_intel import MAX_FILE_BYTES

DATA_PATH = "data/intel/latest.json"


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], stderr=subprocess.DEVNULL)


def verify(base, head, snapshot_sha256):
    for value, length in ((base, 40), (head, 40), (snapshot_sha256, 64)):
        if not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
            raise ValueError("Invalid commit SHA or snapshot digest")

    parents = git("cat-file", "commit", head).split(b"\n\n", 1)[0].splitlines()
    if [row for row in parents if row.startswith(b"parent ")] != [
        b"parent " + base.encode("ascii")
    ]:
        raise ValueError("Proposal is not a single commit on the tested base")

    changed = git("diff-tree", "--no-commit-id", "-r", "--no-renames",
                  "--name-only", "-z", base, head)
    if changed != DATA_PATH.encode("ascii") + b"\0":
        raise ValueError("Proposal must change only the public data file")

    tree = git("ls-tree", "-z", head, "--", DATA_PATH)
    if not tree.startswith(b"100644 blob "):
        raise ValueError("Proposal data is not a regular non-executable file")
    blob = f"{head}:{DATA_PATH}"
    if int(git("cat-file", "-s", blob)) > MAX_FILE_BYTES:
        raise ValueError("Proposal data exceeds the validated size limit")
    if hashlib.sha256(git("cat-file", "blob", blob)).hexdigest() != snapshot_sha256:
        raise ValueError("Proposal differs from the validated snapshot")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--snapshot-sha256", required=True)
    args = parser.parse_args()
    try:
        verify(args.base, args.head, args.snapshot_sha256)
    except (OSError, subprocess.CalledProcessError):
        print("Witch Dog proposal HOLD: failed to read Git objects", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Witch Dog proposal HOLD: {exc}", file=sys.stderr)
        return 2
    print("The bot commit changes only the validated public data file")
    return 0


if __name__ == "__main__":
    sys.exit(main())

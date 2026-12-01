"""Bounded, local-only E01 scanner for quiescent copies of loose-object Git repositories."""
import argparse
import hashlib
import hmac
import io
import json
import os
import re
import stat
import sys
import time
import zlib
from pathlib import Path


ENGINE = "witchdog-builtin-e01-v1"
LIMITS = {"seconds": 15, "input_bytes": 64 * 1024 * 1024, "file_bytes": 1024 * 1024,
          "entries": 40_000, "findings": 100}
SCOPES = ("worktree", "index", "branch_heads", "history")
REGULAR_MODES = {b"100644", b"100755"}
OID = re.compile(rb"[0-9a-f]{40}")
WORKTREE_COMPONENT = re.compile(rb"[a-zA-Z0-9._ -]{1,200}")
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])", re.I)
RULES = (
    ("github-token", re.compile(rb"(?<![a-zA-Z0-9_])(?:gh[pousr]_[a-zA-Z0-9]{36}|"
                                rb"github_pat_[a-zA-Z0-9_]{82})(?![a-zA-Z0-9_])")),
    ("private-key-header", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----")),
    ("literal-credential", re.compile(
        rb"\b(?:api[_-]?key|auth[_-]?token|client[_-]?secret|password|secret)"
        rb"""['"]?[ \t]{0,12}[:=][ \t]{0,12}['"]([a-zA-Z0-9_./+=-]{16,100})['"]""",
        re.IGNORECASE)),
)


class ScanGap(Exception):
    """An unsupported or unavailable source. Messages are fixed reason codes."""


class ScanLimit(Exception):
    """A global scan limit was reached."""


def require_local_path(path):
    if not path.is_absolute() or ".." in path.parts:
        raise ScanGap("absolute_local_path_required")
    if os.name == "nt":
        import ctypes

        if len(path.drive) != 2 or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3:
            raise ScanGap("fixed_local_drive_required")
        if any(not portable_windows_name(part) for part in path.parts[1:]):
            raise ScanGap("invalid_windows_path")


def portable_windows_name(name):
    return (not name.endswith((" ", "."))
            and not any(ord(char) < 32 or char in '<>:"|?*' for char in name)
            and not WINDOWS_DEVICE.fullmatch(name.split(".", 1)[0].rstrip(" ")))


def checked_stat(path):
    """Reject symlinks and Windows reparse points in an operator-stable directory tree."""
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ScanGap("link_or_reparse_point")
        if part != path and not stat.S_ISDIR(info.st_mode):
            raise ScanGap("invalid_parent")
    return info


def marker_exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


class Scanner:
    def __init__(self, repo):
        self.repo = repo
        self.git = repo / ".git"
        self.key = os.urandom(32)
        self.deadline = time.monotonic() + LIMITS["seconds"]
        self.bytes_left = LIMITS["input_bytes"]
        self.entries_left = LIMITS["entries"]
        self.findings_left = LIMITS["findings"]

    def check_time(self):
        if time.monotonic() >= self.deadline:
            raise ScanLimit("time_limit")

    def count_entry(self):
        self.check_time()
        if not self.entries_left:
            raise ScanLimit("entry_limit")
        self.entries_left -= 1

    def read(self, path):
        self.count_entry()
        before = checked_stat(path)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ScanGap("not_an_unlinked_regular_file")
        if before.st_size > LIMITS["file_bytes"]:
            raise ScanGap("file_size_limit")
        if before.st_size + 1 > self.bytes_left:
            raise ScanLimit("input_size_limit")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb", buffering=0) as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened)
                    or opened.st_nlink != 1 or opened.st_mtime_ns != before.st_mtime_ns
                    or opened.st_size != before.st_size):
                raise ScanGap("file_changed")
            data = stream.read(before.st_size + 1)
            self.bytes_left -= len(data)
            after = os.fstat(stream.fileno())
        if (len(data) != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns
                or after.st_ctime_ns != opened.st_ctime_ns or after.st_size != opened.st_size):
            raise ScanGap("file_changed")
        self.check_time()
        return data

    def git_object(self, oid, kind):
        if not OID.fullmatch(oid):
            raise ScanGap("invalid_object_id")
        name = oid.decode("ascii")
        try:
            raw = self.read(self.git / "objects" / name[:2] / name[2:])
        except FileNotFoundError:
            raise ScanGap("loose_object_unavailable") from None
        cap = min(LIMITS["file_bytes"], self.bytes_left)
        decoder = zlib.decompressobj()
        try:
            data = decoder.decompress(raw, cap + 1)
        except zlib.error:
            # A malformed stream can consume the expansion budget before failing.
            self.bytes_left -= cap
            raise ScanGap("invalid_loose_object") from None
        self.bytes_left -= len(data)
        if len(data) > cap:
            if cap < LIMITS["file_bytes"]:
                raise ScanLimit("input_size_limit")
            raise ScanGap("expanded_object_size_limit")
        header, separator, body = data.partition(b"\0")
        expected = kind + b" " + str(len(body)).encode("ascii")
        if (not decoder.eof or decoder.unused_data or not separator or header != expected
                or hashlib.sha1(data, usedforsecurity=False).hexdigest() != name):
            raise ScanGap("invalid_loose_object")
        self.check_time()
        return body

    def index(self):
        raw = self.read(self.git / "index")
        if (len(raw) < 32 or raw[:8] != b"DIRC\0\0\0\x02"
                or hashlib.sha1(raw[:-20], usedforsecurity=False).digest() != raw[-20:]):
            raise ScanGap("unsupported_or_invalid_index")
        entries = []
        end = len(raw) - 20
        pos = 12
        count = int.from_bytes(raw[8:12], "big")
        for _ in range(count):
            self.count_entry()
            name = pos + 62
            nul = raw.find(b"\0", name, end)
            if nul <= name:
                raise ScanGap("invalid_index_entry")
            next_entry = pos + ((nul + 8 - pos) // 8) * 8
            flags = int.from_bytes(raw[pos + 60:name], "big")
            path_size = min(nul - name, 0xfff)
            if (next_entry > end or any(raw[nul:next_entry])
                    or flags & 0x4000 or (flags & 0xfff) != path_size):
                raise ScanGap("unsupported_or_invalid_index_entry")
            mode = f"{int.from_bytes(raw[pos + 24:pos + 28], 'big'):o}".encode("ascii")
            oid = raw[pos + 40:pos + 60].hex().encode("ascii")
            entries.append((mode, oid, raw[name:nul]))
            pos = next_entry
        while pos < end:
            self.count_entry()
            extension = raw[pos:pos + 4]
            if pos + 8 > end or not b"A" <= extension[:1] <= b"Z":
                raise ScanGap("unsupported_or_invalid_index_extension")
            pos += 8 + int.from_bytes(raw[pos + 4:pos + 8], "big")
        if pos != end:
            raise ScanGap("invalid_index_extension")
        return entries

    def branch_tips(self, scope):
        heads = self.git / "refs" / "heads"
        if marker_exists(self.git / "reftable"):
            raise ScanGap("reftable_not_inspected")
        tips = {}
        try:
            tips = self.packed_branches()
        except (OSError, ScanGap) as exc:
            self.gap(scope, self.reason(exc))
        directories = [heads]
        while directories:
            self.count_entry()
            folder = directories.pop()
            if not stat.S_ISDIR(checked_stat(folder).st_mode):
                raise ScanGap("invalid_ref_directory")
            with os.scandir(folder) as children:
                for child in children:
                    self.count_entry()
                    path = Path(child.path)
                    try:
                        if child.name.startswith(".") or child.name.endswith(".lock"):
                            raise ScanGap("invalid_or_locked_ref")
                        name = os.fsencode(path.relative_to(heads).as_posix())
                        packed_tip = tips.pop(name, None)
                        mode = checked_stat(path).st_mode
                        if stat.S_ISDIR(mode):
                            if packed_tip is not None:
                                self.gap(scope, "conflicting_branch_ref")
                            directories.append(path)
                            continue
                        oid = self.read(path).removesuffix(b"\n")
                        if not OID.fullmatch(oid):
                            raise ScanGap("unsupported_or_invalid_ref")
                        tips[name] = oid
                    except (OSError, ScanGap) as exc:
                        self.gap(scope, self.reason(exc))
        return sorted(set(tips.values()))

    def packed_branches(self):
        try:
            raw = self.read(self.git / "packed-refs")
        except FileNotFoundError:
            return {}
        tips = {}
        for line in io.BytesIO(raw):
            self.count_entry()
            line = line.removesuffix(b"\n")
            if not line or line.startswith(b"#"):
                continue
            if line.startswith(b"^") and OID.fullmatch(line[1:]):
                continue
            oid, _, ref = line.partition(b" ")
            if not OID.fullmatch(oid) or not ref.startswith(b"refs/") or b"\0" in ref:
                raise ScanGap("invalid_packed_refs")
            if ref.startswith(b"refs/heads/"):
                name = ref.removeprefix(b"refs/heads/")
                if not name or name in tips:
                    raise ScanGap("invalid_packed_refs")
                tips[name] = oid
        return tips

    def commit(self, oid):
        data = self.git_object(oid, b"commit")
        line, _, rest = data.partition(b"\n")
        tree = line.removeprefix(b"tree ")
        if tree == line or not OID.fullmatch(tree):
            raise ScanGap("invalid_commit_tree")
        parents = []
        pos = 0
        while rest.startswith(b"parent ", pos):
            self.count_entry()
            parent = rest[pos + 7:pos + 47]
            if not OID.fullmatch(parent) or rest[pos + 47:pos + 48] != b"\n":
                raise ScanGap("invalid_commit_parent")
            parents.append(parent)
            pos += 48
        if not rest.startswith(b"author ", pos):
            raise ScanGap("invalid_commit_headers")
        author_end = rest.find(b"\n", pos)
        if author_end == -1 or not rest.startswith(b"committer ", author_end + 1):
            raise ScanGap("invalid_commit_headers")
        return tree, parents

    def tree_entries(self, oid):
        data = self.git_object(oid, b"tree")
        pos = 0
        while pos < len(data):
            self.count_entry()
            space = data.find(b" ", pos, pos + 8)
            nul = data.find(b"\0", space + 1, min(len(data), space + 4098))
            name = data[space + 1:nul]
            if space == -1 or nul == -1 or not name or b"/" in name or nul + 21 > len(data):
                raise ScanGap("invalid_tree_entry")
            yield data[pos:space], data[nul + 1:nul + 21].hex().encode("ascii"), name
            pos = nul + 21

    def fingerprint(self, domain, value):
        return hmac.digest(self.key, domain + b"\0" + value, "sha256").hex()[:24]

    def detect(self, scope, data, path, commit=None):
        for rule, pattern in RULES:
            self.check_time()
            line, offset = 1, 0
            for match in pattern.finditer(data):
                self.check_time()
                if not self.findings_left:
                    raise ScanLimit("finding_limit")
                start = match.start(match.lastindex or 0)
                line += data.count(b"\n", offset, start)
                offset = start
                scope["findings"].append({
                    "rule_id": rule, "path_id": self.fingerprint(b"path", path),
                    "commit": commit.decode("ascii") if commit else None, "line": line,
                    "fingerprint": self.fingerprint(b"match", match.group(match.lastindex or 0)),
                })
                self.findings_left -= 1
        scope["files_scanned"] += 1

    @staticmethod
    def gap(scope, reason):
        if reason not in scope["coverage_gaps"]:
            scope["coverage_gaps"].append(reason)

    @staticmethod
    def reason(exc):
        return str(exc) if isinstance(exc, ScanGap) else "source_unavailable"

    def blob(self, scope, mode, oid, path, commit=None):
        try:
            if mode not in REGULAR_MODES:
                raise ScanGap("non_regular_entry_not_inspected")
            self.detect(scope, self.git_object(oid, b"blob"), path, commit)
        except (OSError, ScanGap) as exc:
            self.gap(scope, self.reason(exc))

    def worktree(self, scope, entries):
        for path in dict.fromkeys(path for _, _, path in entries):
            self.count_entry()
            raw_parts = path.split(b"/")
            if any(not WORKTREE_COMPONENT.fullmatch(part) or part.lower() == b".git"
                   for part in raw_parts):
                self.gap(scope, "worktree_path_unsupported")
                continue
            parts = [part.decode("ascii") for part in raw_parts]
            if any(not portable_windows_name(part) for part in parts):
                self.gap(scope, "worktree_path_unsupported")
                continue
            try:
                self.detect(scope, self.read(self.repo.joinpath(*parts)), path)
            except (OSError, ScanGap) as exc:
                self.gap(scope, self.reason(exc))

    def index_blobs(self, scope, entries):
        for mode, oid, path in dict.fromkeys(entries):
            self.blob(scope, mode, oid, path)

    def snapshot(self, scope, tree, commit):
        trees = [(tree, b"")]
        while trees:
            oid, prefix = trees.pop()
            try:
                for mode, child, name in self.tree_entries(oid):
                    path = prefix + name
                    if len(path) > 4096:
                        self.gap(scope, "tree_path_size_limit")
                    elif mode == b"40000":
                        trees.append((child, path + b"/"))
                    else:
                        self.blob(scope, mode, child, path, commit)
            except (OSError, ScanGap) as exc:
                self.gap(scope, self.reason(exc))

    def revisions(self, scope, tips, include_parents):
        pending = list(reversed(tips))
        seen = set(tips)
        while pending:
            self.count_entry()
            oid = pending.pop()
            try:
                tree, parents = self.commit(oid)
                self.snapshot(scope, tree, oid)
                if include_parents:
                    for parent in parents:
                        if parent not in seen:
                            seen.add(parent)
                            pending.append(parent)
            except (OSError, ScanGap) as exc:
                self.gap(scope, self.reason(exc))

    def scan_scopes(self, scopes):
        try:
            require_local_path(self.repo)
            if self.repo == Path(self.repo.anchor) or not stat.S_ISDIR(checked_stat(self.git).st_mode):
                raise ScanGap("standalone_git_directory_required")
        except (OSError, ScanGap) as exc:
            for scope in scopes.values():
                self.gap(scope, self.reason(exc))
            return

        limit = None
        for name, scope in scopes.items():
            if limit:
                self.gap(scope, limit)
                scope["status"] = "PARTIAL"
                continue
            try:
                if name == "worktree":
                    self.worktree(scope, self.index())
                elif name == "index":
                    self.index_blobs(scope, self.index())
                else:
                    tips = self.branch_tips(scope)
                    if name == "history" and marker_exists(self.git / "shallow"):
                        self.gap(scope, "shallow_history")
                    self.revisions(scope, tips, include_parents=name == "history")
                scope["status"] = ("PARTIAL" if scope["coverage_gaps"]
                                   else "FINDINGS" if scope["findings"] else "NO_MATCHES")
            except ScanLimit as exc:
                limit = str(exc)
                self.gap(scope, limit)
                scope["status"] = "PARTIAL"
            except (OSError, ScanGap) as exc:
                self.gap(scope, self.reason(exc))

    def run(self):
        scopes = {name: {"status": "UNKNOWN", "files_scanned": 0,
                         "findings": [], "coverage_gaps": []} for name in SCOPES}
        self.scan_scopes(scopes)
        if any(scope["status"] in {"PARTIAL", "UNKNOWN"} for scope in scopes.values()):
            status = ("PARTIAL" if any(scope["status"] != "UNKNOWN" for scope in scopes.values())
                      else "UNKNOWN")
        else:
            status = "FAIL" if any(scope["findings"] for scope in scopes.values()) else "UNKNOWN"
        for name in ("dangling_objects", "ci_artifacts"):
            scopes[name] = {"status": "NOT_INSPECTED", "files_scanned": 0, "findings": [],
                            "coverage_gaps": ["outside_builtin_scope"]}
        return {"schema_version": 1, "control": "E01", "evidence_class": "SOURCE_SECRET_SCAN",
                "engine": ENGINE, "limits": LIMITS.copy(), "status": status, "scopes": scopes}


def write_report(repo, output):
    require_local_path(output)
    parent = checked_stat(output.parent)
    if (not stat.S_ISDIR(parent.st_mode)
            or (os.name == "posix" and (parent.st_mode & 0o077 or parent.st_uid != os.geteuid()))):
        raise ScanGap("private_output_parent_required")
    if marker_exists(output):
        raise ScanGap("private_output_already_exists")
    if output.is_relative_to(repo):
        raise ScanGap("private_output_must_be_outside_repo")
    try:
        require_local_path(repo)
        repo_info = checked_stat(repo)
    except (OSError, ScanGap):
        repo_info = None
    if repo_info and any(os.path.samestat(repo_info, parent.lstat()) for parent in output.parents):
        raise ScanGap("private_output_must_be_outside_repo")
    report = Scanner(repo).run()
    if not os.path.samestat(parent, checked_stat(output.parent)):
        raise ScanGap("private_output_parent_changed")
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                   "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return report["status"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="Absolute path to the approved offline copy")
    parser.add_argument("--output", type=Path, required=True, help="New private JSON file outside the copy")
    args = parser.parse_args(argv)
    try:
        status = write_report(args.repo, args.output)
    except (OSError, ValueError, ScanGap):
        print("Witch Dog E01: UNKNOWN; could not write a new private report", file=sys.stderr)
        return 2
    print("Witch Dog E01: " + status)
    return 1 if status == "FAIL" else 2


if __name__ == "__main__":
    sys.exit(main())

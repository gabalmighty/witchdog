"""Bounded, offline inspection of selected files at locally stored Git tips."""
import os
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from queue import Empty, Queue
from threading import Thread

MAX_SECONDS = 15
MAX_COMMAND_SECONDS = 3
MAX_REFS = 24  # Per branch namespace; neither consumes the other's ref cap.
MAX_REF_FILES = 2048
MAX_REF_BYTES = 512_000
MAX_OBJECT_FILES = 50_000
# Match the shared index boundary in scan_boundary.py. Cap hits stay gaps.
MAX_INDEX_BYTES = 32_000_000
MAX_INDEX_ENTRIES = 100_000
MAX_UNREACHABLE = 100
OID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
REGULAR_BLOB = (b"100644", b"100755")
OBJECT_TYPES = (b"blob", b"tree", b"commit", b"tag")


class Unavailable(Exception):
    """An approved check could not complete. Messages must be static."""


class LocalGit:
    def __init__(self, executable, scratch, objects):
        self.scratch = scratch
        self.deadline = time.monotonic() + MAX_SECONDS
        self.env = {
            "HOME": str(scratch),
            "XDG_CONFIG_HOME": str(scratch),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(scratch / "no-global-config"),
            "GIT_OBJECT_DIRECTORY": str(objects),
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_PROTOCOL_FROM_USER": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
        if os.name == "nt":
            self.env["SystemRoot"] = os.environ.get("SystemRoot", r"C:\Windows")
        self.command = [
            str(executable), "--no-pager", "--git-dir=" + str(scratch),
            "--work-tree=" + str(scratch),
            "-c", "core.hooksPath=" + str(scratch / "no-hooks"),
            "-c", "core.fsmonitor=false", "-c", "core.commitGraph=false",
            "-c", "core.multiPackIndex=false", "-c", "maintenance.auto=false",
            "-c", "gc.auto=0", "-c", "protocol.allow=never",
        ]

    def check_time(self):
        if time.monotonic() >= self.deadline:
            raise Unavailable("Git provenance time cap reached")

    def run(self, args, limit, *, allowed=(0,), allow_stderr=False):
        self.check_time()
        deadline = min(self.deadline, time.monotonic() + MAX_COMMAND_SECONDS)
        results = Queue()

        def read_pipe(label, stream, cap):
            try:
                results.put((label, stream.read(cap + 1)))
            except OSError:
                results.put((label, None))

        with subprocess.Popen(self.command + list(args), cwd=self.scratch, env=self.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, shell=False) as process:
            caps = {"out": limit, "err": 8192}
            for label, stream in (("out", process.stdout), ("err", process.stderr)):
                Thread(target=read_pipe, args=(label, stream, caps[label]), daemon=True).start()
            try:
                captured = {}
                for _ in caps:
                    label, data = results.get(timeout=max(0, deadline - time.monotonic()))
                    if data is None or len(data) > caps[label]:
                        raise Unavailable("Git command output exceeded its cap or was unavailable")
                    captured[label] = data
                code = process.wait(timeout=max(0, deadline - time.monotonic()))
                if code not in allowed or (captured["err"] and not allow_stderr):
                    raise Unavailable("Git command failed or reported incomplete evidence")
                return captured["out"]
            except (Empty, subprocess.TimeoutExpired):
                raise Unavailable("Git command time cap reached") from None
            finally:
                if process.poll() is None:
                    process.kill()


def metadata_type(path, guard):
    info = path.lstat()
    if guard.linked(info):
        raise Unavailable("Linked Git metadata is outside the supported scope")
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise Unavailable("Unsupported Git metadata file type")
    return info


def local_bytes(path, limit, guard):
    if metadata_type(path, guard).st_dev != metadata_type(path.parent, guard).st_dev:
        raise Unavailable("Git metadata crosses a filesystem boundary")
    return guard.BOUNDARY.regular_file(path, limit)


def git_entries(source, guard, git, limit):
    """Visit local metadata with entry and depth caps, without following links."""
    device = metadata_type(source, guard).st_dev
    pending = [(source, 0)]
    count = 0
    while pending:
        base, depth = pending.pop()
        if depth >= 32:
            raise Unavailable("Git metadata depth cap reached")
        with os.scandir(base) as entries:
            for entry in entries:
                git.check_time()
                count += 1
                if count > limit:
                    raise Unavailable("Git metadata entry cap reached")
                path = Path(entry.path)
                info = metadata_type(path, guard)
                if info.st_dev != device:
                    raise Unavailable("Git metadata crosses a filesystem boundary")
                if stat.S_ISDIR(info.st_mode):
                    pending.append((path, depth + 1))
                else:
                    yield path


def snapshot(repo, git, guard):
    """Use only copied ref/index metadata and the primary local object store."""
    original, scratch = repo / ".git", git.scratch
    repo_device = guard.BOUNDARY.directory_chain(repo).st_dev
    metadata = metadata_type(original, guard)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_dev != repo_device:
        raise Unavailable("Gitfiles and linked worktrees are outside the supported scope")
    for name in ("commondir", "reftable"):
        if os.path.lexists(original / name):
            raise Unavailable("Shared Git metadata or reftable is outside the supported scope")
    objects = original / "objects"
    object_metadata = metadata_type(objects, guard)
    if not stat.S_ISDIR(object_metadata.st_mode) or object_metadata.st_dev != repo_device:
        raise Unavailable("Local Git objects directory unavailable")
    info = objects / "info"
    if os.path.lexists(info) and not stat.S_ISDIR(metadata_type(info, guard).st_mode):
        raise Unavailable("Unsupported Git object metadata")
    for name in ("alternates", "http-alternates"):
        if os.path.lexists(info / name):
            raise Unavailable("Git object alternates are outside the supported scope")
    partial_objects = False
    for path in git_entries(objects, guard, git, MAX_OBJECT_FILES):
        if path.parent == objects / "pack" and path.suffix == ".promisor":
            partial_objects = True

    (scratch / "objects").mkdir()
    (scratch / "refs").mkdir()
    head = local_bytes(original / "HEAD", 1024, guard)
    (scratch / "HEAD").write_bytes(head)
    config = original / "config"
    object_format = b"sha1"
    if os.path.lexists(config):
        # Query only format keys from a bounded copy. Never install target config.
        copied = scratch / "source-config"
        copied.write_bytes(local_bytes(config, 128_000, guard))
        raw = git.run(("config", "--file", str(copied), "--no-includes", "--null", "--get-regexp",
                       r"^(extensions\.(objectformat|refstorage|partialclone)|remote\..+\.promisor)$"),
                      4096, allowed=(0, 1))
        for record in raw.split(b"\0")[:-1]:
            key, _, value = record.partition(b"\n")
            if key == b"extensions.objectformat":
                object_format = value
            elif key == b"extensions.refstorage" and value != b"files":
                raise Unavailable("Unsupported Git ref storage")
            elif key == b"extensions.partialclone" or (key.startswith(b"remote.") and
                    value.lower() not in (b"false", b"no", b"off", b"0")):
                partial_objects = True
    if object_format not in (b"sha1", b"sha256"):
        raise Unavailable("Unsupported Git object format")
    if object_format == b"sha256":
        (scratch / "config").write_bytes(
            b"[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n"
        )

    for name in ("packed-refs", "refs"):
        source = original / name
        if not os.path.lexists(source):
            continue
        if name == "packed-refs":
            (scratch / name).write_bytes(local_bytes(source, MAX_REF_BYTES, guard))
            continue
        if not stat.S_ISDIR(metadata_type(source, guard).st_mode):
            raise Unavailable("Git refs directory unavailable")
        for path in git_entries(source, guard, git, MAX_REF_FILES):
            target = scratch / path.relative_to(original)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(local_bytes(path, 1024, guard))
    return head.strip(), partial_objects or os.path.lexists(original / "shallow")


def index_records(repo, git, guard):
    original = repo / ".git"
    if os.path.lexists(original / "index"):
        (git.scratch / "index").write_bytes(local_bytes(original / "index", MAX_INDEX_BYTES, guard))
    raw = git.run(("ls-files", "--stage", "-z", "--"), MAX_INDEX_BYTES)
    rows = raw.split(b"\0")[:-1]
    if len(rows) > MAX_INDEX_ENTRIES:
        raise Unavailable("Git index entry cap reached")
    entries = []
    for row in rows:
        fields, path = row.split(b"\t", 1)
        mode, oid, stage = fields.split()
        if not OID.fullmatch(oid) or stage not in (b"0", b"1", b"2", b"3"):
            raise Unavailable("Invalid Git index metadata")
        entries.append((mode, oid, stage, path))
    return entries


def check_blob(git, guard, path, oid, mode, source, result, cache):
    if mode not in REGULAR_BLOB:
        raise Unavailable("Selected editor file is not a regular Git blob")
    if oid not in cache:
        cache[oid] = None  # Remember unavailable objects, too.
        oid_text = oid.decode("ascii")
        if git.run(("cat-file", "-t", oid_text), 32) == b"blob\n":
            cache[oid] = git.run(("cat-file", "blob", oid_text), guard.MAX_TEXT)
    raw = cache[oid]
    if raw is None:
        raise Unavailable("Selected editor file is not a readable bounded regular blob")
    results, gap = guard.editor_findings(path, raw.decode("utf-8", "replace"))
    for item in results:
        if len(result["findings"]) == guard.MAX_FINDINGS:
            raise Unavailable("Git provenance finding cap reached")
        result["findings"].append(dict(item, **source, object_type="blob", object_id=oid.decode("ascii")))
    if gap:
        raise Unavailable(gap)


def _selected_editor_paths(guard, feature_paths):
    paths = list(guard.EDITOR_PATHS)
    if feature_paths is None:
        return paths
    helper = getattr(guard, "_in_feature_scope", None)
    if helper is None:
        return paths
    return [name for name in paths if helper(name, feature_paths)]


def check_tip(git, guard, tip, result, trees, blobs, editor_paths=None):
    oid = tip["tip_id"]
    if oid not in trees:
        trees[oid] = (None, None)
        object_type = git.run(("cat-file", "-t", oid), 32).strip()
        if object_type not in OBJECT_TYPES:
            raise Unavailable("Unknown Git tip object type")
        kind = object_type.decode("ascii")
        tip["tip_type"] = kind
        trees[oid] = (kind, None)
        if kind == "commit":
            selected = tuple(editor_paths if editor_paths is not None else guard.EDITOR_PATHS)
            raw = git.run(("ls-tree", "-z", "--full-tree", oid, "--", *selected), 4096) \
                if selected else b""
            trees[oid] = (kind, raw)
    kind, raw = trees[oid]
    tip["tip_type"] = kind
    if raw is None:
        raise Unavailable("Tip is not a locally readable commit and tree")
    candidates = {}
    for row in raw.split(b"\0")[:-1]:
        fields, path = row.split(b"\t", 1)
        mode, item_type, item_oid = fields.split()
        name = path.decode("utf-8")
        allowed_paths = editor_paths if editor_paths is not None else guard.EDITOR_PATHS
        if name in candidates or name not in allowed_paths or not OID.fullmatch(item_oid):
            raise Unavailable("Invalid selected editor path in Git tree")
        candidates[name] = (mode, item_type, item_oid)
    source = {name: tip[name] for name in ("provenance", "ref", "tip_id", "tip_type")}
    gaps = []
    for name in (editor_paths if editor_paths is not None else guard.EDITOR_PATHS):
        if name not in candidates:
            continue
        mode, item_type, item_oid = candidates[name]
        try:
            if item_type != b"blob":
                raise Unavailable("Selected editor path is not an ordinary Git blob")
            check_blob(git, guard, name, item_oid, mode, source, result, blobs)
        except Unavailable as exc:
            gaps.append(str(exc))
    return gaps


def inspect_tips(git, guard, head, report, trees, blobs, editor_paths=None):
    namespaces = (("BRANCH_HEAD", "refs/heads/"), ("REMOTE_TRACKING", "refs/remotes/"))
    for provenance, namespace in namespaces + (("DETACHED_HEAD", None),):
        coverage = report["coverage"][provenance]
        try:
            if namespace:
                raw = git.run(("for-each-ref", f"--count={MAX_REFS + 1}",
                               "--format=%(refname)%00%(objectname)%00%(symref)", namespace),
                              MAX_REF_BYTES)
                refs = [tuple(row.split(b"\0")) for row in raw.splitlines()]
                if len(refs) > MAX_REFS:
                    coverage["gaps"].append("Git ref cap reached")
            elif head.startswith(b"ref: refs/heads/"):
                coverage["status"] = "NOT_APPLICABLE"
                continue
            else:
                refs = [(b"HEAD", head, b"")]
            for ref, oid, symref in refs[:MAX_REFS]:
                if symref:
                    coverage["symbolic_refs_skipped"] += 1
                    continue
                if not OID.fullmatch(oid):
                    raise Unavailable("Invalid Git tip object ID")
                tip = {"provenance": provenance, "ref": guard.path_text(ref.decode("utf-8", "replace")),
                       "tip_id": oid.decode("ascii"), "tip_type": None, "status": "UNKNOWN"}
                report["tips"].append(tip)
                try:
                    gaps = check_tip(git, guard, tip, report, trees, blobs, editor_paths)
                    tip["status"] = "PARTIAL" if gaps else "TESTED"
                except (Unavailable, ValueError) as exc:
                    gaps = [str(exc) if isinstance(exc, Unavailable) else "Invalid Git tip metadata"]
                if gaps:
                    tip["gaps"] = gaps
                    coverage["gaps"].extend(gaps)
            coverage["status"] = "PARTIAL" if coverage["gaps"] else "TESTED"
        except (Unavailable, ValueError):
            coverage["gaps"].append("Git tip enumeration unavailable")


def unreachable(git, report, incomplete):
    scope = report["coverage"]["UNREACHABLE_OBJECT"]
    if incomplete:
        scope["gaps"].append("Partial or shallow object storage leaves reachability UNKNOWN")
        return
    try:
        raw = git.run(("fsck", "--connectivity-only", "--cache", "--unreachable", "--no-reflogs",
                       "--no-dangling", "--no-progress"), 256_000, allow_stderr=True)
        objects = []
        for row in raw.splitlines():
            marker, kind, oid = row.split()
            if (marker != b"unreachable" or not OID.fullmatch(oid) or
                    kind not in OBJECT_TYPES):
                raise Unavailable("Unexpected Git reachability output")
            objects.append({"provenance": "UNREACHABLE_OBJECT", "object_type": kind.decode("ascii"),
                            "object_id": oid.decode("ascii")})
        report["unreachable_objects"] = objects[:MAX_UNREACHABLE]
        if len(objects) > MAX_UNREACHABLE:
            scope["gaps"].append("Unreachable object report cap reached")
        scope["status"] = "PARTIAL" if scope["gaps"] else "TESTED"
    except (Unavailable, ValueError):
        scope["gaps"].append("Git object reachability check did not complete")


def inspect(repo, guard, scope=None, *, feature_paths=None):
    """Return Git provenance and the index names used by the worktree scanner.

    ``feature_paths`` limits selected editor blobs to approved features.
    Index names are still listed for the caller's scoped collection.
    """
    editor_paths = _selected_editor_paths(guard, feature_paths)
    local_scopes = ("BRANCH_HEAD", "REMOTE_TRACKING", "DETACHED_HEAD", "INDEX", "UNREACHABLE_OBJECT")
    coverage = {name: {"status": "UNKNOWN", "gaps": []} for name in local_scopes}
    for name in ("BRANCH_HEAD", "REMOTE_TRACKING"):
        coverage[name]["symbolic_refs_skipped"] = 0
    coverage["LIVE_REMOTE"] = {"status": "NOT_INSPECTED", "evidence_class": "UNKNOWN",
                               "gaps": ["No live remote verification"]}
    report = {"coverage": coverage, "evidence_class": "SOURCE_DECLARED",
              "git_version": None, "tips": [], "findings": [], "unreachable_objects": [],
              "status": "UNKNOWN"}
    files = None
    try:
        repo = guard.BOUNDARY.local_path(repo)
        scope = repo if scope is None else scope
        executable = guard.BOUNDARY.trusted_git(repo, scope)
        temp_parent = guard.BOUNDARY.local_path(Path(tempfile.gettempdir()))
        if temp_parent.is_relative_to(scope):
            raise Unavailable("Git scratch directory must be local and outside the target repository")
        guard.BOUNDARY.directory_chain(temp_parent)
        with tempfile.TemporaryDirectory(prefix="witchdog-git-", dir=temp_parent) as folder:
            git = LocalGit(executable, Path(folder).resolve(), repo / ".git" / "objects")
            version = git.run(("--version",), 120).strip()
            if re.fullmatch(rb"git version [a-zA-Z0-9.+-]+", version):
                report["git_version"] = version.decode("ascii").removeprefix("git version ")
            head, incomplete = snapshot(repo, git, guard)
            index = coverage["INDEX"]
            blobs = {}
            try:
                entries = index_records(repo, git, guard)
                files = sorted({path.decode("utf-8", "replace") for _, _, _, path in entries})
            except (Unavailable, OSError, ValueError):
                index["gaps"].append("Git index unavailable or exceeds a cap")
            inspect_tips(git, guard, head, report, {}, blobs, editor_paths)
            if files is not None:
                selected_paths = {name.encode(): name for name in editor_paths}
                for mode, oid, stage, path in entries:
                    if path in selected_paths:
                        try:
                            source = {"provenance": "INDEX", "index_stage": int(stage)}
                            check_blob(git, guard, selected_paths[path], oid, mode, source, report, blobs)
                        except Unavailable as exc:
                            index["gaps"].append(str(exc))
                index["status"] = "PARTIAL" if index["gaps"] else "TESTED"
                unreachable(git, report, incomplete)
            else:
                coverage["UNREACHABLE_OBJECT"]["gaps"].append("Index roots unavailable")
    except (Unavailable, OSError, ValueError) as exc:
        gap = str(exc) if isinstance(exc, Unavailable) else "Local Git metadata unavailable or invalid"
        for name in local_scopes:
            if coverage[name]["status"] == "UNKNOWN":
                coverage[name]["gaps"].append(gap)
    if report["findings"]:
        report["status"] = "SUSPECTED"
    elif all(coverage[name]["status"] in ("TESTED", "NOT_APPLICABLE") for name in local_scopes):
        report["status"] = "NO_INDICATOR_IN_CHECKED_PATHS"
    return report, files

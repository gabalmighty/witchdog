"""Local file and Git-index boundaries for the source scanner."""
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path, PureWindowsPath

MAX_INDEX = 32_000_000
MAX_NAMES_BYTES = 16_000_000
MAX_NAMES = 100_000
# Hard ceilings. A caller may lower a limit. A caller may not exceed a ceiling.
MAX_INDEX_CEILING = 32_000_000
MAX_NAMES_BYTES_CEILING = 16_000_000
MAX_NAMES_CEILING = 100_000
GIT_TIMEOUT = 10
SENSITIVE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]*)?|\.npmrc|id_rsa|id_ed25519|[^/]*\.(?:pem|p12|pfx|key))(?=/|$)", re.I,
)


def sensitive_path(name):
    return bool(SENSITIVE.search(name))


def linked(info):
    return (stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def local_path(path):
    path = path.expanduser()
    if str(path).startswith(("//", "\\\\")) or (path.drive and not path.root):
        raise ValueError("Use a local filesystem path")
    path = Path(os.path.abspath(path))
    if str(path).startswith(("//", "\\\\")):
        raise ValueError("Use a local filesystem path")
    if os.name == "nt":
        from ctypes import WinDLL, c_uint, c_wchar_p

        drive_type = WinDLL("kernel32", winmode=0x800).GetDriveTypeW
        drive_type.restype = c_uint
        drive_type.argtypes = [c_wchar_p]
        if drive_type(path.anchor) != 3:  # DRIVE_FIXED
            raise ValueError("Use a local fixed drive")
        if any(not portable_component(part) for part in path.parts[1:]):
            raise ValueError("Use unambiguous filesystem names")
    return path


def portable_component(part):
    if not part or not part.isprintable() or part in (".", ".."):
        return False
    if os.name == "nt":
        reserved = getattr(os.path, "isreserved", lambda s: PureWindowsPath(s).is_reserved())
        if reserved(part) or part.endswith((" ", ".")) or any(c in part for c in '<>:"|?*'):
            return False
    return True


def source_path(name):
    return (isinstance(name, str) and len(name) <= 600 and "\\" not in name
            and "\ufffd" not in name and 1 <= len(name.split("/")) <= 20
            and all(portable_component(part) and part.casefold() != ".git" for part in name.split("/")))


def require_directory(path):
    info = path.lstat()
    if linked(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Linked or non-directory paths are not supported")
    return info


def directory_chain(path, *, create=False):
    for parent in (*reversed(path.parents), path):
        try:
            info = require_directory(parent)
        except FileNotFoundError:
            if not create:
                raise
            try:
                parent.mkdir(mode=0o700)
            except FileExistsError:
                pass
            info = require_directory(parent)
    return info


def regular_file(path, limit):
    info = path.lstat()
    if linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected an unlinked regular file")
    if info.st_size > limit:
        raise ValueError("File exceeds byte limit")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not os.path.samestat(info, opened) or not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1 or opened.st_size > limit):
            raise ValueError("Input changed before it was read")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (len(data) != opened.st_size or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns or after.st_ctime_ns != opened.st_ctime_ns):
        raise ValueError("Input changed while it was read")
    return data


def repo_file(repo, name, limit):
    if not source_path(name) or sensitive_path(name):
        raise ValueError("File path is outside supported source scope")
    path = repo.joinpath(*name.split("/"))
    if directory_chain(path.parent).st_dev != require_directory(repo).st_dev:
        raise ValueError("File is on a different filesystem from the repository")
    return regular_file(path, limit)


def repo_regular_file(repo, name):
    if not source_path(name):
        return False
    path = repo.joinpath(*name.split("/"))
    try:
        if directory_chain(path.parent).st_dev != require_directory(repo).st_dev:
            return False
        info = path.lstat()
        return not linked(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    except (OSError, ValueError):
        return False


def _git_marker(directory):
    try:
        (directory / ".git").lstat()
    except OSError:
        return False
    return True


def _same_path(left, right):
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def require_output_outside_worktrees(path, trusted_checkout=None):
    """Refuse an output path inside any Git worktree or behind a linked part.

    Only output ancestors are inspected. The one documented exception is
    the trusted Witch Dog checkout's ignored ``.witchdog`` folder.
    """
    path = local_path(path)
    trusted = Path(trusted_checkout).resolve() if trusted_checkout else Path(__file__).resolve().parents[1]
    for ancestor in (path, *path.parents):
        try:
            info = ancestor.lstat()
        except OSError:
            continue
        if linked(info):
            raise ValueError("Output path contains a linked component")
        if _git_marker(ancestor):
            # Compare real paths on both sides. Short-path spellings of the
            # trusted checkout must not false-refuse, and must not bypass.
            allowed_trusted = (
                _same_path(ancestor, trusted)
                and Path(os.path.realpath(path)).is_relative_to(
                    Path(os.path.realpath(trusted / ".witchdog"))))
            if not allowed_trusted:
                raise ValueError("Output folder is inside a Git worktree")
            break
    return path


def new_output(path, forbidden):
    path = local_path(path)
    if path == Path(path.anchor) or any(path.is_relative_to(repo) for repo in forbidden):
        raise ValueError("Choose a new report folder outside scanned repositories")
    if any(part.casefold() == ".git" for part in path.parts):
        raise ValueError("Do not save reports under Git metadata")
    require_output_outside_worktrees(path)
    directory_chain(path.parent, create=True)
    path.mkdir(mode=0o700, exist_ok=False)
    return path, require_directory(path)


def write_new(output, output_info, name, text):
    if not os.path.samestat(output_info, directory_chain(output)):
        raise ValueError("Report folder changed during the scan")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(output / name, flags, 0o600), "w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)


def trusted_git(*excluded):
    filename = "git.exe" if os.name == "nt" else "git"
    for entry in os.get_exec_path():
        directory = Path(entry)
        if (not directory.is_absolute() or str(directory).startswith(("//", "\\\\"))
                or any(directory.is_relative_to(path) for path in excluded)):
            continue
        try:
            directory_chain(local_path(directory))
            candidate = (directory / filename).resolve(strict=True)
            if any(candidate.is_relative_to(path) for path in excluded):
                continue
            directory_chain(local_path(candidate.parent))
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
        except (OSError, ValueError, RuntimeError):
            continue
    raise ValueError("Trusted Git executable unavailable")


def index_config(data):
    if len(data) < 32 or data[:4] != b"DIRC":
        raise ValueError("Git index header is invalid")
    if hashlib.sha1(data[:-20], usedforsecurity=False).digest() == data[-20:]:
        return b""
    if len(data) >= 44 and hashlib.sha256(data[:-32]).digest() == data[-32:]:
        return b"[core]\nrepositoryformatversion=1\n[extensions]\nobjectFormat=sha256\n"
    raise ValueError("Unsupported or invalid Git index checksum")


def _bounded_limit(value, default, ceiling):
    if value is None:
        return default
    if type(value) is not int or not 1 <= value <= ceiling:
        raise ValueError("Index limit outside supported range")
    return value


def read_index(repo, scope=None, *, max_names=None, max_names_bytes=None,
               max_index_bytes=None):
    """List copied index names. Never load the audited repository's Git config.

    Limits stay explicit and bounded. The defaults support repositories with
    more than 10,000 tracked files. An over-limit index returns None. The
    caller records that state. It must not imply complete coverage.
    """
    try:
        max_names = _bounded_limit(max_names, MAX_NAMES, MAX_NAMES_CEILING)
        max_names_bytes = _bounded_limit(
            max_names_bytes, MAX_NAMES_BYTES, MAX_NAMES_BYTES_CEILING)
        max_index_bytes = _bounded_limit(
            max_index_bytes, MAX_INDEX, MAX_INDEX_CEILING)
    except (TypeError, ValueError):
        return None
    try:
        metadata = repo / ".git"
        directory_chain(metadata)
        try:
            data = regular_file(metadata / "index", max_index_bytes)
        except FileNotFoundError:
            return []
        config = index_config(data)
        executable = trusted_git(repo, scope or repo)
        local_temp = local_path(Path(tempfile.gettempdir()))
        if local_temp.is_relative_to(scope or repo):
            raise ValueError("Git scratch storage must be outside scan scope")
        directory_chain(local_temp)
        with tempfile.TemporaryDirectory(prefix="witchdog-index-", dir=local_temp) as directory:
            scratch = Path(directory)
            (scratch / "index").write_bytes(data)
            (scratch / "HEAD").write_bytes(b"ref: refs/heads/snapshot\n")
            (scratch / "objects").mkdir()
            (scratch / "refs").mkdir()
            (scratch / "config").write_bytes(config)
            env = {"LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
                   "HOME": str(scratch), "XDG_CONFIG_HOME": str(scratch)}
            if os.name == "nt":
                env["SystemRoot"] = os.environ.get("SystemRoot", r"C:\Windows")
            command = [str(executable), "--no-pager", f"--git-dir={scratch}",
                       f"--work-tree={scratch}", "-c", "core.fsmonitor=false", "ls-files", "-z", "--"]
            with subprocess.Popen(command, cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    reading = pool.submit(proc.stdout.read, max_names_bytes + 1)
                    try:
                        output = reading.result(timeout=GIT_TIMEOUT)
                        if len(output) > max_names_bytes or proc.wait(timeout=1) != 0:
                            return None
                    finally:
                        if proc.poll() is None:
                            proc.kill()
            if output and not output.endswith(b"\0"):
                return None
            names = list(dict.fromkeys(output[:-1].split(b"\0"))) if output else []
            if len(names) > max_names or any(not name for name in names):
                return None
            return [name.decode("utf-8", errors="replace") for name in names]
    except (OSError, ValueError, RuntimeError, TimeoutError, subprocess.TimeoutExpired):
        return None

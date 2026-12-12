"""Match local lockfile records to an explicit offline advisory snapshot."""

import datetime
import hashlib
import json
import re
import stat
import tomllib
from collections import defaultdict, deque
from pathlib import Path
from typing import NamedTuple

VERSION = "0.1.0"
MAX_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 10_000
MAX_LOCKFILES = 16
MAX_SCAN_LOCKFILES = 128
MAX_FINDINGS = 1_000
# Match the shared tracked-name ceiling in scan_boundary.py.
MAX_TRACKED = 100_000
MAX_DEPTH = 16
MAX_AGE_DAYS = 30

NPM_NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
PYPI_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
GO_NAME = r"[A-Za-z0-9.-]+\.[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~+-]+)*"
SEMVER = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
PYPI_VERSION = r"(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?"
IDENTITIES = {
    "npm": (NPM_NAME, SEMVER),
    "PyPI": (PYPI_NAME, PYPI_VERSION),
    "Go": (GO_NAME, "v" + SEMVER),
}
CVE = r"CVE-[0-9]{4}-[0-9]{4,}"
TOKEN = r"[A-Za-z0-9][A-Za-z0-9._:-]*"
NPM_REGISTRY = "https://registry.npmjs.org/"
YARN_REGISTRY = "https://registry.yarnpkg.com/"


class Package(NamedTuple):
    name: str
    version: str
    locator: str
    chain: tuple = ()


def matches(pattern, value, length=200):
    return isinstance(value, str) and len(value) <= length and re.fullmatch(pattern, value)


def valid_identity(ecosystem, package, version):
    name_pattern, version_pattern = IDENTITIES[ecosystem]
    return (matches(name_pattern, package) and matches(version_pattern, version, 100)
            and all(part not in (".", "..") for part in package.split("/")))


def package_key(ecosystem, name, version):
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return ecosystem, name, version


def strict_json(text):
    def unique_object(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate JSON key")
        return result

    return json.loads(text, object_pairs_hook=unique_object)


def bounded_read(path):
    # Reject symlinks, Windows reparse points and special files before opening.
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Expected a regular file")
    if info.st_size > MAX_BYTES:
        raise ValueError("File exceeds byte limit")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("File exceeds byte limit")
    return raw


def require_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Expected a regular directory")


def load_snapshot(path, today=None):
    if path is None:
        return {"status": "UNKNOWN", "reason": "No offline advisory snapshot configured"}, {}
    if today is None:
        today = datetime.datetime.now(datetime.timezone.utc).date()
    try:
        path = path.expanduser().absolute()
        if path.anchor.startswith(("//", "\\\\")):
            raise ValueError("Snapshot must be on a local filesystem")
        for parent in reversed(path.parents):
            require_directory(parent)
        raw = bounded_read(path)
        document = strict_json(raw.decode("utf-8"))
        if (not isinstance(document, dict)
                or document.keys() != {"schema_version", "database_version", "published", "advisories"}
                or type(document["schema_version"]) is not int or document["schema_version"] != 1
                or not matches(TOKEN, document["database_version"], 80)
                or not matches(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", document["published"])):
            raise ValueError("Invalid snapshot schema")
        published = datetime.date.fromisoformat(document["published"])
        age = (today - published).days
        entries = document["advisories"]
        if age < 0 or not isinstance(entries, list) or not 1 <= len(entries) <= MAX_RECORDS:
            raise ValueError("Invalid snapshot date or advisory count")
        index = defaultdict(dict)
        version_count = 0
        for entry in entries:
            required = {"advisory_id", "ecosystem", "package", "affected_versions"}
            if (not isinstance(entry, dict) or not required <= entry.keys()
                    or entry.keys() - required - {"aliases", "fixed_version"}):
                raise ValueError("Invalid advisory fields")
            advisory = entry["advisory_id"]
            ecosystem, package = entry["ecosystem"], entry["package"]
            versions, fixed = entry["affected_versions"], entry.get("fixed_version")
            aliases = entry.get("aliases", [])
            if (not matches(TOKEN, advisory, 80)
                    or not isinstance(ecosystem, str) or ecosystem not in IDENTITIES
                    or not isinstance(versions, list) or not versions
                    or not isinstance(aliases, list) or len(aliases) > 16
                    or not all(matches(CVE, alias, 24) for alias in aliases)
                    or (fixed is not None and not valid_identity(ecosystem, package, fixed))
                    or fixed in versions):
                raise ValueError("Invalid advisory record")
            version_count += len(versions)
            if version_count > MAX_RECORDS:
                raise ValueError("Too many affected versions")
            for version in versions:
                if not valid_identity(ecosystem, package, version):
                    raise ValueError("Invalid exact affected version")
                key = package_key(ecosystem, package, version)
                if advisory in index[key]:
                    raise ValueError("Duplicate advisory/package/version")
                index[key][advisory] = {"advisory_id": advisory, "aliases": sorted(set(aliases)),
                                        "fixed_version": fixed}
        return {
            "status": "STALE" if age > MAX_AGE_DAYS else "CURRENT",
            "database_version": document["database_version"], "published": published.isoformat(),
            "age_days": age, "max_age_days": MAX_AGE_DAYS,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }, {key: tuple(entries[advisory] for advisory in sorted(entries))
            for key, entries in index.items()}
    except (OSError, ValueError, RecursionError):
        return {"status": "UNKNOWN", "reason": "Offline advisory snapshot is missing, unreadable, or invalid"}, {}


def npm_location(value):
    return matches(r"node_modules/" + NPM_NAME + r"(?:/node_modules/" + NPM_NAME + r")*", value, 500)


def npm_edges(info):
    result = set()
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = info.get(field, {})
        if (not isinstance(entries, dict)
                or any(not matches(NPM_NAME, name) or not isinstance(spec, str)
                       for name, spec in entries.items())):
            raise ValueError("Invalid npm dependencies")
        result.update(entries)
    return sorted(result)


def npm_archive(name, version):
    return f"{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


def npm_lock(text):
    document = strict_json(text)
    if not isinstance(document, dict) or type(document.get("lockfileVersion")) is not int:
        raise ValueError("Invalid npm lockfile")
    if document["lockfileVersion"] not in (2, 3):
        raise ValueError("Unsupported npm lockfile version")
    entries = document.get("packages")
    if not isinstance(entries, dict) or not isinstance(entries.get(""), dict) or len(entries) > MAX_RECORDS:
        raise ValueError("Missing or oversized npm packages map")
    packages, edges = {}, {"": npm_edges(entries[""])}
    incomplete = False
    for location, info in sorted(entries.items()):
        if location == "":
            continue
        if not isinstance(info, dict):
            raise ValueError("Invalid npm package record")
        if not npm_location(location) or info.get("link"):
            incomplete = True
            continue
        name = location.removeprefix("node_modules/").rsplit("/node_modules/", 1)[-1]
        version = info.get("version")
        resolved = info.get("resolved", "")
        if (info.get("name", name) != name or not valid_identity("npm", name, version)
                or not isinstance(resolved, str)
                or (resolved and resolved != NPM_REGISTRY + npm_archive(name, version))):
            incomplete = True
            continue
        packages[location] = Package(name, version, location)
        edges[location] = npm_edges(info)

    paths = {"": ()}
    pending = deque([""])
    while pending:
        parent = pending.popleft()
        chain = paths[parent]
        for name in edges[parent]:
            # Try the package's own node_modules, then ascend the installation tree.
            base = parent
            while True:
                target = (base + "/" if base else "") + "node_modules/" + name
                if target in entries or not base:
                    break
                base = base.rpartition("/node_modules/")[0]
            if target in paths:
                continue
            if target not in packages or len(chain) >= MAX_DEPTH:
                incomplete = True
            else:
                package = packages[target]
                paths[target] = (*chain, f"{package.name}@{package.version}")
                pending.append(target)
    result = [pkg._replace(chain=paths.get(location, ())) for location, pkg in packages.items()]
    gaps = ["npm graph or package coverage is incomplete"] if incomplete or len(paths) - 1 != len(result) else []
    return result, gaps


def python_lock(text, filename):
    document = tomllib.loads(text)
    if filename == "uv.lock":
        supported = type(document.get("version")) is int and document["version"] == 1
    else:
        metadata = document.get("metadata")
        supported = isinstance(metadata, dict) and metadata.get("lock-version") in ("2.0", "2.1")
    entries = document.get("package")
    if not supported or not isinstance(entries, list) or len(entries) > MAX_RECORDS:
        raise ValueError("Unsupported Python lockfile or package list")
    result = []
    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ValueError("Invalid Python package record")
        source = entry.get("source")
        if filename == "uv.lock":
            registry = source == {"registry": "https://pypi.org/simple"} or source == {
                "registry": "https://pypi.org/simple/"}
        else:
            registry = source is None
        name, version = entry.get("name"), entry.get("version")
        if registry and valid_identity("PyPI", name, version):
            result.append(Package(name, version, f"package[{number}]"))
    gaps = ["Python lockfile root selection and dependency graph not checked"]
    if len(result) != len(entries):
        gaps.append("Non-registry or unsupported Python package records skipped")
    return result, gaps


def line_records(text, ecosystem):
    result, skipped = [], False
    for line_no, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ecosystem == "PyPI" and (line.startswith("-") or line.endswith("\\")):
            raise ValueError("Unsupported requirement options or continuations")
        if len(line) > 512:
            skipped = True
            continue
        if ecosystem == "PyPI":
            record = re.fullmatch(rf"({PYPI_NAME})==({PYPI_VERSION})(?:[ \t]+#.*)?", line)
        else:
            if re.fullmatch(rf"{GO_NAME}[ \t]+v{SEMVER}/go\.mod[ \t]+h1:[A-Za-z0-9+/]{{43}}=", line):
                continue
            record = re.fullmatch(rf"({GO_NAME})[ \t]+(v{SEMVER})[ \t]+h1:[A-Za-z0-9+/]{{43}}=", line)
        if record and valid_identity(ecosystem, *record.groups()):
            result.append(Package(*record.groups(), f"line:{line_no}"))
            if len(result) > MAX_RECORDS:
                raise ValueError("Lockfile record limit exceeded")
        else:
            skipped = True
    if skipped and not result:
        raise ValueError("No supported version records")
    gaps = ["Selected build list and dependency graph not checked" if ecosystem == "Go"
            else "Requirement dependency graph and index configuration not checked"]
    if skipped:
        gaps.append("Unsupported lockfile lines skipped")
    return result, gaps


def indent_blocks(lines, spaces):
    """Recognize simple block headers at one exact indent; ignore nested data."""
    header, body = None, []
    for number, line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent < spaces or "\t" in line[:indent + 1]:
            raise ValueError("Unsupported lockfile indentation")
        if indent == spaces:
            if header is not None:
                yield header, body
            header, body = (number, line[spaces:]), []
        elif header is not None:
            body.append((number, line))
        else:
            raise ValueError("Missing lockfile block header")
    if header is not None:
        yield header, body


def pnpm_lock(text):
    sections = {}
    for (_, header), body in indent_blocks(enumerate(text.splitlines(), 1), 0):
        section, sep, value = header.partition(":")
        if not sep or not matches(r"[A-Za-z][A-Za-z0-9]*", section) or section in sections:
            raise ValueError("Invalid pnpm section")
        sections[section] = (value.strip(), body)
    if sections.get("lockfileVersion") not in (("'9.0'", []), ('"9.0"', []), ("9.0", [])):
        raise ValueError("Unsupported pnpm lockfile version")
    if not {"importers", "packages"}.intersection(sections):
        raise ValueError("Missing pnpm importers and packages")
    value, lines = sections.get("packages", ("", []))
    if value not in ("", "{}") or (value and lines):
        raise ValueError("Unsupported pnpm packages map")
    result, skipped, seen = [], False, set()
    for (number, header), body in indent_blocks(lines, 2):
        key = header.removesuffix(":")
        if key.startswith("'") and key.endswith("'"):
            key = key[1:-1]
        record = matches(rf"({NPM_NAME})@({SEMVER})", key, 301)
        if header.endswith(":") and record:
            if key in seen:
                raise ValueError("Duplicate pnpm package record")
            seen.add(key)
        resolution = [line for _, line in body if line.startswith("    resolution:")]
        if (not header.endswith(":") or not record or not valid_identity("npm", *record.groups())
                or len(resolution) != 1
                or not re.fullmatch(r"    resolution: \{integrity: sha(?:1|256|384|512)-[A-Za-z0-9+/=]+\}", resolution[0])):
            skipped = True
            continue
        result.append(Package(*record.groups(), f"line:{number}"))
        if len(result) > MAX_RECORDS:
            raise ValueError("Lockfile record limit exceeded")
    gaps = ["pnpm importer graph and peer-specific paths not checked"]
    if skipped:
        gaps.append("Non-registry or unsupported pnpm package records skipped")
    return result, gaps


def yarn_lock(text):
    lines = text.splitlines()
    if "# yarn lockfile v1" not in lines[:6]:
        raise ValueError("Unsupported Yarn lockfile version")
    result, skipped, seen = [], False, set()
    for (number, header), body in indent_blocks(enumerate(lines, 1), 0):
        if not header.endswith(":") or len(header) > 4_096:
            skipped = True
            continue
        selectors = [s[1:-1] if s.startswith('"') and s.endswith('"') else s
                     for s in header[:-1].split(", ")]
        names = {selector.rsplit("@", 1)[0] for selector in selectors}
        versions = [line for _, line in body if line.startswith("  version ")]
        sources = [line for _, line in body if line.startswith("  resolved ")]
        if (len(names) != 1
                or not all(matches(rf"{NPM_NAME}@[~^*<>=| .0-9A-Za-z+-]+", s, 400) for s in selectors)):
            skipped = True
            continue
        if seen.intersection(selectors):
            raise ValueError("Duplicate Yarn selector")
        seen.update(selectors)
        if len(versions) != 1 or len(sources) != 1:
            skipped = True
            continue
        name = names.pop()
        version = matches(rf'  version "({SEMVER})"', versions[0], 112)
        resolved = matches(r'  resolved "([^"]+)"', sources[0], 1_024)
        if not version or not resolved:
            skipped = True
            continue
        version = version[1]
        archive = npm_archive(name, version)
        if (not valid_identity("npm", name, version)
                or resolved[1].split("#", 1)[0] not in (NPM_REGISTRY + archive, YARN_REGISTRY + archive)):
            skipped = True
            continue
        result.append(Package(name, version, f"line:{number}"))
        if len(result) > MAX_RECORDS:
            raise ValueError("Lockfile record limit exceeded")
    gaps = ["Yarn root selectors and dependency graph not checked"]
    if skipped:
        gaps.append("Non-registry or unsupported Yarn package records skipped")
    return result, gaps


PARSERS = {
    "package-lock.json": ("npm", npm_lock),
    "npm-shrinkwrap.json": ("npm", npm_lock),
    "pnpm-lock.yaml": ("npm", pnpm_lock),
    "yarn.lock": ("npm", yarn_lock),
    "poetry.lock": ("PyPI", lambda text: python_lock(text, "poetry.lock")),
    "uv.lock": ("PyPI", lambda text: python_lock(text, "uv.lock")),
    "requirements.txt": ("PyPI", lambda text: line_records(text, "PyPI")),
    "go.sum": ("Go", lambda text: line_records(text, "Go")),
}
UNSUPPORTED = {"bun.lock", "bun.lockb", "Pipfile.lock", "Cargo.lock", "Gemfile.lock",
               "composer.lock", "packages.lock.json", "gradle.lockfile"}
OMIT_DIRS = {".git", ".witchdog", "node_modules", ".venv", "venv", "vendor"}


def lockfile_parts(name):
    parts = name.split("/")
    if (len(name) > 300 or "\ufffd" in name or len(parts) > 16
            or any(part in ("", ".", "..") for part in parts)
            or any(not part.isprintable() or part.endswith((" ", ".")) or re.search(r'[\\:*?"<>|]', part)
                   for part in parts)
            or OMIT_DIRS.intersection(parts[:-1])):
        return None
    return parts


def read_lockfile(repo, parts):
    path = repo
    for part in parts[:-1]:
        path /= part
        require_directory(path)
    return bounded_read(path / parts[-1]).decode("utf-8-sig")


def inspect(repo, repo_name, tracked, database, index, file_budget, finding_budget):
    summary = {"repo": repo_name, "status": "UNKNOWN", "lockfiles": [], "coverage_gaps": []}
    gaps = summary["coverage_gaps"]
    findings = []
    if not index or tracked is None:
        gaps.append(database["reason"] if not index else "Git index unavailable")
        return summary, findings, 0
    if repo.anchor.startswith(("//", "\\\\")):
        gaps.append("Repository must use a local filesystem path")
        return summary, findings, 0
    try:
        for parent in reversed(repo.parents):
            require_directory(parent)
        require_directory(repo)
    except (OSError, ValueError):
        gaps.append("Repository path unavailable or linked")
        return summary, findings, 0
    if len(tracked) >= MAX_TRACKED:
        gaps.append("Git index file count reached its limit")
    recognized = PARSERS.keys() | UNSUPPORTED
    candidates = sorted({name for name in tracked if name.rsplit("/", 1)[-1] in recognized})
    # A staged rename/deletion can leave the tracked lockfile unavailable on disk.
    limit = min(MAX_LOCKFILES, file_budget)
    if len(candidates) > limit:
        gaps.append("Lockfile count limit exceeded")
    if not candidates:
        gaps.append("No recognized lockfiles in the Git index")
    tested = 0
    for name in candidates[:limit]:
        parts = lockfile_parts(name)
        if parts is None:
            gaps.append("Lockfile path outside supported scope")
            continue
        evidence = {"path": name, "status": "UNKNOWN", "records": 0, "coverage_gaps": []}
        summary["lockfiles"].append(evidence)
        if parts[-1] not in PARSERS:
            evidence["coverage_gaps"].append("Unsupported lockfile format")
            continue
        ecosystem, parser = PARSERS[parts[-1]]
        try:
            records, limits = parser(read_lockfile(repo, parts))
        except (OSError, ValueError, RecursionError):
            evidence["coverage_gaps"].append("Lockfile unavailable, malformed, or unsupported")
            continue
        evidence.update(status="PARTIAL" if limits else "TESTED", records=len(records), coverage_gaps=limits)
        tested += 1
        for package in records:
            key = package_key(ecosystem, package.name, package.version)
            for advisory in index.get(key, ()):
                if len(findings) >= finding_budget:
                    if "Finding count limit exceeded" not in gaps:
                        gaps.append("Finding count limit exceeded")
                    break
                findings.append({
                    **advisory, "package": key[1], "version": package.version, "ecosystem": ecosystem,
                    "repo": repo_name, "lockfile": name, "lockfile_locator": package.locator,
                    "dependency_path": [name, *package.chain] if package.chain else [name, package.locator],
                    "path_kind": "dependency_chain" if package.chain else "lock_record",
                    "evidence_class": "SOURCE_DECLARED",
                })
    incomplete = gaps or any(item["coverage_gaps"] for item in summary["lockfiles"])
    summary["status"] = result_status(tested, incomplete, findings, database)
    return summary, findings, min(len(candidates), limit)


def result_status(tested, incomplete, findings, database):
    if not tested:
        return "UNKNOWN"
    if database["status"] == "STALE":
        return "STALE"
    if incomplete:
        return "PARTIAL"
    return "MATCHES" if findings else "NO_MATCHES"


class Audit:
    def __init__(self, path, today=None):
        self.database, self.index = load_snapshot(path, today)
        self.files_remaining = MAX_SCAN_LOCKFILES
        self.summaries = []
        self.findings = []

    def inspect(self, repo, repo_name, tracked):
        summary, findings, consumed = inspect(
            repo, repo_name, tracked, self.database, self.index,
            self.files_remaining, MAX_FINDINGS - len(self.findings),
        )
        self.files_remaining -= consumed
        self.summaries.append(summary)
        self.findings.extend(findings)
        return summary["status"], bool(findings)

    def report(self, discovery_gaps):
        gaps = list(discovery_gaps)
        if not self.summaries:
            gaps.append("No target Git repositories were scanned")
        status = result_status(
            any(item["status"] != "UNKNOWN" for item in self.summaries),
            gaps or any(item["status"] in ("UNKNOWN", "PARTIAL") for item in self.summaries),
            self.findings, self.database,
        )
        return {
            "schema_version": 1, "matcher_version": VERSION, "status": status,
            "database": self.database, "repos": self.summaries, "findings": self.findings,
            "coverage_gaps": gaps, "runtime": "NOT_INSPECTED",
        }

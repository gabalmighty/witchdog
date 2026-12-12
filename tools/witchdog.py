#!/usr/bin/env python3
"""Witch Dog: read-only, bounded host and multi-Git-repository inventory."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path

VERSION = "0.6.0"
SOURCE_FILE_LIMIT = 262144
SOURCE_FILE_COUNT = 500
SOURCE_BYTES = 8 * 1024 * 1024
# Collection budgets are separate from report presentation budgets.
# A per-collector budget stops one noisy collector from starving the others.
# The per-repository budget bounds total stored findings in scan.json.
DEFAULT_MAX_FINDINGS_PER_COLLECTOR = 250
DEFAULT_MAX_FINDINGS_PER_REPO = 2000
HARD_MAX_FINDINGS_PER_COLLECTOR = 5000
HARD_MAX_FINDINGS_PER_REPO = 10000
HARD_MAX_SOURCE_FILES = 20000
HARD_MAX_SOURCE_BYTES = 64 * 1024 * 1024
REPORT_EXAMPLES_PER_GROUP = 3
SKIP = {".git", ".witchdog", "node_modules", ".venv", "venv", ".next",
        "__pycache__", "dist", "build", "vendor", "target", ".terraform"}
EXAMPLE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)
DEV = re.compile(r"(?:--host(?:=|\s+)(?:0\.0\.0\.0|::)|(?:vite|react-router)\s+dev\s+--host(?:\s|$))", re.I)
PUBLIC = re.compile(r"(?:\.(?:sql|dump|bak|har|pem|key|p12|pfx)$|(?:^|[/_-])(?:backup|payroll|private|credential|export)(?:[/_.-]|$))", re.I)

def safe(s, limit=200):
    return "".join(c if c.isprintable() and c not in ("|", chr(96)) else "_"
                   for c in str(s)).replace("\r", " ").replace("\n", " ")[:limit]

def small(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 262144:
            return None
        return path.read_text("utf-8", errors="replace")
    except OSError:
        return None

def trusted_module(name):
    """Load only the trusted Witch Dog module, never a file in the target repo."""
    path = Path(__file__).resolve().with_name(name + ".py")
    # Script execution puts this directory on sys.path. Importlib-loaded
    # use (tests, embeddings) needs the same sibling-import support.
    tools_dir = str(path.parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    spec = importlib.util.spec_from_file_location("_witchdog_" + name, path)
    if spec is None or spec.loader is None:
        raise ValueError("Trusted Witch Dog module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BOUNDARY = trusted_module("scan_boundary")


def developer_guard_module():
    return trusted_module("developer_guard")


def dependency_audit(database):
    try:
        module = trusted_module("dependency_match")
    except (OSError, ValueError, ImportError):
        return None
    return module.Audit(database)


def _resolve_intel_dir(intel_dir=None):
    """Return (directory, kind). Never returns a target-repository path."""
    checkout = Path(__file__).resolve().parents[1]
    candidates = []
    if intel_dir is not None:
        candidates.append((Path(intel_dir), "EXPLICIT"))
    env_dir = os.getenv("WITCHDOG_INTEL_DIR")
    if env_dir:
        candidates.append((Path(env_dir), "ENV"))
    candidates.append((checkout / ".witchdog" / "intel", "INSTALLED_BUNDLE"))
    candidates.append((checkout / "data" / "intel", "BUNDLED"))
    for directory, kind in candidates:
        try:
            latest = directory / "latest.json"
            if latest.is_file() and not latest.is_symlink():
                return directory, kind
        except OSError:
            continue
        if kind == "EXPLICIT":
            # An explicit bundle path must never silently fall back.
            return None, "NONE"
    return None, "NONE"


_SIGNATURE_CACHE = {}


def _read_bounded_file(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Intel file is missing or linked")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise ValueError("Intel file exceeds size limit")
    return raw


def intel_status(intel_dir=None, now=None, public_hex=None):
    """Report local intel freshness. Pure local reads; no network access.

    Status is CURRENT at 24 hours or younger, STALE above that, and
    UNKNOWN when the snapshot is missing, invalid, or signature-invalid.
    Age alone never changes scan coverage unless the caller enforces a
    freshness limit; an invalid signature always blocks trust.
    """
    result = {
        "status": "UNKNOWN", "signature_status": "MISSING", "source": "NONE",
        "updated_utc": None, "issued_utc": None, "age_hours": None,
        "advisories": 0, "kev": 0, "zero_wire": 0,
        "manifest_sha256": None, "epss_scores": None, "npm_ranges": None,
        "reason": "",
    }
    directory, kind = _resolve_intel_dir(intel_dir)
    result["source"] = kind
    if directory is None:
        result["reason"] = "No local intel snapshot found"
        return result
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    try:
        validator = trusted_module("validate_intel")
        bundle = trusted_module("intel_bundle")
        limits = bundle.FILE_LIMITS
        snapshot = validator.load_snapshot(directory / "latest.json")
        rows = validator.validate_document(snapshot, complete=True)
        updated_raw = snapshot.get("updated_utc")
        if not isinstance(updated_raw, str):
            raise ValueError("Intel snapshot has no issue time")
        validator.validate_timestamp(updated_raw)
        updated = datetime.datetime.fromisoformat(updated_raw)
        age_hours = (now - updated).total_seconds() / 3600.0
        if age_hours < -1 / 12:
            raise ValueError("Intel snapshot is dated in the future")
        result.update({
            "updated_utc": updated_raw,
            "age_hours": round(age_hours, 2),
            "advisories": len(rows),
            "kev": sum(1 for row in rows if row["source"] == "cisa-kev"),
            "zero_wire": sum(1 for row in rows if row["source"] == "cloudflare-zero-wire"),
            "status": "CURRENT" if age_hours <= 24 else "STALE",
            "signature_status": "UNVERIFIED_BUNDLED",
        })
        manifest_path = directory / "bundle-manifest.json"
        if manifest_path.is_file() and not manifest_path.is_symlink():
            raw_manifest = _read_bounded_file(
                manifest_path, limits["data/intel/bundle-manifest.json"])
            manifest = bundle.validate_manifest(validator.parse_json(raw_manifest))
            result["issued_utc"] = manifest["issued_utc"]
            result["manifest_sha256"] = hashlib.sha256(raw_manifest).hexdigest()
            raw_sig = _read_bounded_file(
                directory / "bundle-manifest.sig", limits["data/intel/bundle-manifest.sig"])
            covered = {}
            for path in manifest["files"]:
                covered[path] = _read_bounded_file(
                    directory / Path(path).relative_to("data/intel"), limits[path])
            pinned = public_hex or bundle.PINNED_PUBLIC_KEY_HEX
            cache_key = (pinned, result["manifest_sha256"],
                         hashlib.sha256(raw_sig).hexdigest())
            if cache_key not in _SIGNATURE_CACHE:
                _SIGNATURE_CACHE[cache_key] = bool(pinned) and bundle.verify_manifest(
                    pinned, manifest, raw_sig.decode("ascii"))
            verified = _SIGNATURE_CACHE[cache_key] and \
                bundle.check_files(manifest, covered)
            result["signature_status"] = "VERIFIED" if verified else "INVALID"
            if not verified:
                result["status"] = "UNKNOWN"
                result["reason"] = "Intel bundle signature or digest check failed"
        epss_path = directory / "epss.json"
        if epss_path.is_file() and not epss_path.is_symlink():
            try:
                epss = trusted_module("epss_sync")
                result["epss_scores"] = len(epss.validate_document(validator.parse_json(
                    _read_bounded_file(epss_path, limits["data/intel/epss.json"]))))
            except (OSError, ValueError, RecursionError, ImportError):
                result["epss_scores"] = None
        npm_path = directory / "npm-advisories.json"
        if npm_path.is_file() and not npm_path.is_symlink():
            try:
                npm = trusted_module("npm_advisories")
                _, _, npm_rows = npm.validate(validator.parse_json(
                    _read_bounded_file(
                        npm_path, limits["data/intel/npm-advisories.json"])))
                result["npm_ranges"] = sum(
                    1 for row in npm_rows if row["withdrawn"] is None)
            except (OSError, ValueError, RecursionError, ImportError):
                result["npm_ranges"] = None
    except (OSError, ValueError, RecursionError, TypeError, ImportError):
        result.update({
            "status": "UNKNOWN", "signature_status": "INVALID",
            "reason": "Local intel snapshot is invalid",
            "advisories": 0, "kev": 0, "zero_wire": 0,
        })
    return result


def host(include_inventory=False):
    system = platform.system()
    hints = []
    if os.getenv("WSL_DISTRO_NAME") or "microsoft" in platform.release().lower():
        hints.append("WSL_HINT")
    if system == "Linux" and (Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()):
        hints.append("CONTAINER_HINT")
    if os.getenv("CI", "").lower() in ("true", "1"):
        hints.append("CI_HINT")
    if system == "Linux":
        for f in ("/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor"):
            value = small(Path(f))
            if value and re.search(r"hyper-v|virtual machine|kvm|qemu|vmware|xen", value, re.I):
                hints.append("VM_DMI_HINT")
                break
    tools = ["git", "python", "python3", "docker", "kubectl", "virsh", "qemu-img",
             "powershell", "pwsh", "opencode"]
    try:
        malware_artifacts = developer_guard_module().scan_home()
    except (OSError, ValueError, TypeError):
        malware_artifacts = {
            "status": "UNKNOWN", "artifact_names": [], "paths_checked": 0,
            "note": "Developer loader filename checks were unavailable",
        }
    metadata = {
        "evidence_class": "HOST_OBSERVED", "system": system,
        "release": safe(platform.release(), 70), "architecture": safe(platform.machine(), 50),
        "signals_not_proof": hints,
        "tools_present_not_authorized": {x: bool(shutil.which(x)) for x in tools},
        "running_services": "NOT_INSPECTED", "guests": "NOT_INSPECTED",
        "remote_hosts": "NOT_INSPECTED",
        "developer_loader_artifacts": malware_artifacts,
    }
    if include_inventory:
        inventory = trusted_module("host_inventory").collect(system)
        metadata["inventory"] = inventory
        service_row = next((row for row in inventory["checks"]
                            if row["area"] == "Windows services"), {})
        metadata["running_services"] = service_row.get("evidence_class", "UNKNOWN")
    return metadata

def discover(root, max_repos=25, depth_limit=4):
    if root == Path(root.anchor):
        raise ValueError("Choose an existing non-symlink directory, not a drive root")
    root_info = BOUNDARY.directory_chain(root)
    found, gaps, count = [], [], 0

    def gap(message):
        if message not in gaps:
            gaps.append(message)

    def unreadable(_):
        gap("A workspace directory could not be listed")

    for base, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=unreadable):
        count += 1
        here = Path(base)
        depth = len(here.relative_to(root).parts)
        if count > 15000:
            gap("Directory budget exhausted")
            break
        if ".git" in dirs or ".git" in files:
            if len(found) >= max_repos:
                gap("Repository budget exhausted")
                break
            found.append(here)
        eligible = []
        for name in sorted(dirs):
            if name.casefold() in SKIP:
                continue
            try:
                info = (here / name).lstat()
                if BOUNDARY.linked(info) or info.st_dev != root_info.st_dev:
                    gap("Linked or separately mounted workspace directories were not inspected")
                elif depth >= depth_limit:
                    gap("Repository discovery depth limit reached")
                else:
                    eligible.append(name)
            except OSError:
                gap("A workspace directory was unavailable")
        dirs[:] = eligible
    return found, gaps

HIGH_RISK_PREFIXES = ("D09", "F04", "F09", "C07", "E01", "M0")


def finding_priority(item):
    """Rank significant risks ahead of repeated hardening observations."""
    control = str(item.get("control", ""))
    if item.get("risk_hint") == "HIGH" or control.startswith(HIGH_RISK_PREFIXES):
        return "HIGH"
    return "NORMAL"


def normalize_budgets(budgets=None):
    """Return validated collection budgets with explicit defaults."""
    budgets = dict(budgets or {})
    def pick(key, default, ceiling):
        value = budgets.get(key, default)
        if type(value) is not int or not 1 <= value <= ceiling:
            raise ValueError(f"Budget {key} outside supported range")
        return value
    return {
        "max_findings_per_collector": pick(
            "max_findings_per_collector", DEFAULT_MAX_FINDINGS_PER_COLLECTOR,
            HARD_MAX_FINDINGS_PER_COLLECTOR),
        "max_findings_per_repo": pick(
            "max_findings_per_repo", DEFAULT_MAX_FINDINGS_PER_REPO,
            HARD_MAX_FINDINGS_PER_REPO),
        "max_source_files": pick(
            "max_source_files", SOURCE_FILE_COUNT, HARD_MAX_SOURCE_FILES),
        "max_source_bytes": pick(
            "max_source_bytes", SOURCE_BYTES, HARD_MAX_SOURCE_BYTES),
        "max_index_names": pick(
            "max_index_names", BOUNDARY.MAX_NAMES, BOUNDARY.MAX_NAMES_CEILING),
        "max_index_bytes": pick(
            "max_index_bytes", BOUNDARY.MAX_INDEX, BOUNDARY.MAX_INDEX_CEILING),
    }


KNOWN_COLLECTORS = (
    "dependencies", "git_index", "secret_filename", "package_scripts",
    "public_files", "source_config", "source_sast", "developer_guard",
    "runtime_unknown", "general",
)


class FindingCollector:
    """Bounded finding store for one repository.

    Each collector has a strict budget. Priority orders presentation only.
    It never grants extra storage. A reserve slice is held for every known
    collector that has not run yet. One noisy collector therefore cannot
    starve later detectors, whatever its finding priority is. Omitted
    attempts are counted explicitly.
    """

    def __init__(self, budgets=None):
        self.budgets = normalize_budgets(budgets)
        self.items = []
        self.collector = "general"
        self.per_collector = {}
        self.seen_collectors = set()
        self.omitted_total = 0

    def _slot(self, name=None):
        name = name or self.collector
        return self.per_collector.setdefault(
            name, {"collected": 0, "omitted": 0,
                   "budget": self.budgets["max_findings_per_collector"]})

    def _reserve_for_unseen(self, current):
        per_repo = self.budgets["max_findings_per_repo"]
        slice_size = max(1, -(-per_repo // len(KNOWN_COLLECTORS)))
        unseen = [name for name in KNOWN_COLLECTORS
                  if name not in self.seen_collectors and name != current]
        return slice_size * len(unseen)

    def add(self, item, *, collector=None):
        name = collector or self.collector
        slot = self._slot(name)
        self.seen_collectors.add(name)
        over_collector = slot["collected"] >= slot["budget"]
        allowed_total = (self.budgets["max_findings_per_repo"]
                         - self._reserve_for_unseen(name))
        over_total = len(self.items) >= max(0, allowed_total)
        if over_total or over_collector:
            slot["omitted"] += 1
            self.omitted_total += 1
            return False
        self.items.append(item)
        slot["collected"] += 1
        return True

    def extend(self, items, *, collector=None):
        for item in items:
            self.add(item, collector=collector)

    def collector_state(self, name):
        return self._slot(name)

    def summary(self):
        per = {k: dict(v) for k, v in sorted(self.per_collector.items())}
        return {
            "status": "TRUNCATED" if self.omitted_total else "COLLECTED",
            "truncated": bool(self.omitted_total),
            "collected": len(self.items),
            "omitted": self.omitted_total,
            "max_findings_per_repo": self.budgets["max_findings_per_repo"],
            "max_findings_per_collector": self.budgets["max_findings_per_collector"],
            "per_collector": per,
        }


def _collector_add(out, item, *, collector=None):
    """Add to a FindingCollector, or append to a legacy plain list."""
    if isinstance(out, FindingCollector):
        return out.add(item, collector=collector)
    out.append(item)
    return True


def finding(items, code, status, evidence, why, *, line=None,
            evidence_class="SOURCE_DECLARED", provenance="WORKTREE",
            collector=None):
    suffix = ":" + str(line) if line else ""
    item = {"control": code, "status": status,
            "evidence": safe(evidence, 200 - len(suffix)) + suffix,
            "reason": safe(why, 300), "evidence_class": evidence_class,
            "provenance": provenance}
    if isinstance(items, FindingCollector):
        items.add(item, collector=collector)
    else:
        items.append(item)


def bounded_source(repo, path, remaining, guard=None):
    guard = developer_guard_module() if guard is None else guard
    limit = min(SOURCE_FILE_LIMIT, remaining)
    raw = guard.bounded_bytes(repo, path, limit)
    if raw is None:
        raise OSError("Source file is unavailable, linked, or over the byte limit")
    return raw


def source_pass(repo, files, out, *, sast=False, guard=None, budgets=None):
    module_name = "source_sast" if sast else "source_config"
    control = "D09-SAST" if sast else "SOURCE-CONFIG"
    collector_name = "source_sast" if sast else "source_config"
    budgets = normalize_budgets(budgets) if isinstance(out, FindingCollector) or budgets else None
    limits = budgets or normalize_budgets(None)
    coverage = {"control": control, "status": "UNKNOWN", "files_checked": 0,
                "files_considered": 0, "files_unprocessed": 0,
                "findings_omitted": 0, "coverage_gaps": []}
    gaps = coverage["coverage_gaps"]
    if files is None:
        gaps.append("Git index unavailable")
        return coverage
    try:
        module = trusted_module(module_name)
    except (OSError, ValueError, ImportError, SyntaxError):
        gaps.append("Bundled scanner unavailable")
        return coverage
    if sast:
        coverage.update(engine=module.ENGINE_VERSION, rule_set=module.RULESET_VERSION)
    eligible = []
    for path in dict.fromkeys(files):
        kind = "python" if sast else module.config_kind(path)
        if not kind or (sast and not path.lower().endswith(".py")):
            continue
        eligible.append((path, kind))
    coverage["files_considered"] = len(eligible)
    remaining, visited = limits["max_source_bytes"], 0
    before_omitted = (out.collector_state(collector_name)["omitted"]
                      if isinstance(out, FindingCollector) else 0)
    budget_gap = False
    for path, kind in eligible:
        if visited >= limits["max_source_files"] or remaining <= 0:
            budget_gap = True
            break
        visited += 1
        try:
            source = bounded_source(repo, path, remaining, guard)
            remaining -= len(source)
            text = source.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            checks = module.findings(text) if sast else module.config_findings(text, kind)
            for rule, status, line, reason in checks:
                if status == "UNKNOWN" and "Some source checks were incomplete" not in gaps:
                    gaps.append("Some source checks were incomplete")
                # A spent budget for this pass is recorded. Later passes run.
                finding(out, rule, status, path, reason, line=line,
                        collector=collector_name)
            coverage["files_checked"] += 1
        except (OSError, UnicodeError, SyntaxError, ValueError, RuntimeError) as exc:
            if "Some source files could not be checked" not in gaps:
                gaps.append("Some source files could not be checked")
            line = exc.lineno if isinstance(exc, SyntaxError) else None
            finding(out, control, "UNKNOWN", path,
                    "Source input unavailable, invalid, unsupported or outside scan limits",
                    line=line, collector=collector_name)
    coverage["files_unprocessed"] = coverage["files_considered"] - coverage["files_checked"]
    if budget_gap:
        gaps.append("Source file or byte budget exhausted")
    if isinstance(out, FindingCollector):
        coverage["findings_omitted"] = (
            out.collector_state(collector_name)["omitted"] - before_omitted)
        if coverage["findings_omitted"]:
            gaps.append("Source finding budget reached; later collectors still ran")
    if not gaps:
        coverage["status"] = "TESTED" if coverage["files_checked"] else ("UNKNOWN" if sast else "N/A")
        if sast and not coverage["files_checked"]:
            gaps.append("No tracked Python files")
    return coverage


def _git_marker(directory):
    try:
        (directory / ".git").lstat()
    except OSError:
        return False
    return True


def _valid_feature_parts(feature):
    """Return portable repository-relative parts, or None when unsafe."""
    if not isinstance(feature, str) or not feature:
        return None
    if "\\" in feature:
        # Windows users commonly type backslashes. Normalize them here only.
        # Drive and UNC forms still fail the checks below.
        if os.name != "nt":
            return None
        feature = feature.replace("\\", "/")
    if feature.startswith("/") or re.match(r"^[A-Za-z]:", feature):
        return None
    if feature == ".":
        return ()
    parts = feature.split("/")
    if any(not BOUNDARY.portable_component(part) or part.casefold() == ".git"
           for part in parts):
        return None
    return tuple(parts)


def resolve_feature_scope(root, features, max_repos=25):
    """Resolve approved feature paths under ``root`` to parent Git roots.

    ``features`` are paths relative to ``root``. When ``root`` is the
    repository root, each feature is repository-relative. Repository
    identity and investigation path stay separate in the returned records.
    Nothing outside ``root`` is added. Unsafe, missing, linked and
    cross-device paths produce gaps and are skipped.
    """
    root = BOUNDARY.local_path(root)
    root_info = BOUNDARY.directory_chain(root)
    targets, gaps = [], []

    def gap(message):
        if message not in gaps:
            gaps.append(message)

    for feature in features or []:
        parts = _valid_feature_parts(feature)
        if parts is None:
            gap("Feature path is unsafe or unsupported")
            continue
        target = root.joinpath(*parts) if parts else root
        is_file = False
        try:
            info = BOUNDARY.directory_chain(target.parent if parts else root.parent)
            target_info = target.lstat()
            if BOUNDARY.linked(target_info):
                gap("Feature path is linked or unsupported")
                continue
            import stat as _stat
            if _stat.S_ISREG(target_info.st_mode):
                is_file = True
            elif not _stat.S_ISDIR(target_info.st_mode):
                gap("Feature path type is unsupported")
                continue
            if info.st_dev != root_info.st_dev or target_info.st_dev != root_info.st_dev:
                gap("Feature path crosses a filesystem boundary")
                continue
        except (OSError, ValueError):
            gap("Feature path is missing or unavailable")
            continue
        start = target.parent if is_file else target
        repo = None
        current = start
        while True:
            if _git_marker(current):
                repo = current
                break
            if current == root:
                break
            current = current.parent
        if repo is None and not parts:
            # The approved root itself is the feature path. Its parent
            # repository is the identity. Collection stays feature-scoped.
            repo, _feature = resolve_parent_repo(root)
        if repo is None:
            gap("Feature path is not inside a Git repository under the approved root")
            continue
        repo_rel = (target.relative_to(repo).as_posix()
                    if target != repo else ".")
        existing = next((t for t in targets if t["repo"] == repo), None)
        if existing is None:
            if len(targets) >= max_repos:
                gap("Repository budget exhausted")
                continue
            existing = {"repo": repo, "features": [], "workspace_features": []}
            targets.append(existing)
        if repo_rel not in existing["features"]:
            existing["features"].append(repo_rel)
        ws_rel = target.relative_to(root).as_posix() if target != root else "."
        if ws_rel not in existing["workspace_features"]:
            existing["workspace_features"].append(ws_rel)
    return targets, gaps


def resolve_parent_repo(root):
    """Resolve ``root`` itself as a feature inside a parent Git repository.

    Used only when downward discovery finds no repository under ``root``.
    Collection stays limited to the feature prefix inside that repository.
    Returns (repo, repo_relative_feature) or (None, None). Unsafe or
    cross-device ancestors stop the walk with no target.
    """
    root = BOUNDARY.local_path(root)
    root_info = BOUNDARY.directory_chain(root)
    current = root
    while True:
        if _git_marker(current):
            feature = root.relative_to(current).as_posix() if root != current else "."
            return current, feature
        parent = current.parent
        if parent == current:
            return None, None
        try:
            info = BOUNDARY.require_directory(parent)
        except (OSError, ValueError):
            return None, None
        if info.st_dev != root_info.st_dev:
            return None, None
        current = parent


def _under_features(path, features):
    fold = os.name == "nt"
    candidate = path.casefold() if fold else path
    for feature in features or []:
        if feature in (".", ""):
            return True
        prefix = feature.rstrip("/")
        if fold:
            prefix = prefix.casefold()
        if candidate == prefix or candidate.startswith(prefix + "/"):
            return True
    return False


def inspect(repo, root, *, dependencies=None, source_sast=False,
            include_git_provenance=False, budgets=None, feature_paths=None):
    developer = developer_guard_module()
    budgets = normalize_budgets(budgets)
    respecting_features = None
    feature_gaps = []
    if feature_paths is not None:
        cleaned = []
        for feature in feature_paths:
            parts = _valid_feature_parts(feature)
            if parts is None:
                if "Some approved feature paths were unsafe or unsupported" not in feature_gaps:
                    feature_gaps.append(
                        "Some approved feature paths were unsafe or unsupported")
            else:
                cleaned.append("/".join(parts) if parts else ".")
        # Supplied-but-invalid features fail closed. They never widen scope.
        respecting_features = cleaned
    git_report = None
    if include_git_provenance:
        git_report, index_files = trusted_module("git_provenance").inspect(
            repo, developer, root, feature_paths=respecting_features)
    else:
        index_files = BOUNDARY.read_index(
            repo, root, max_names=budgets["max_index_names"],
            max_names_bytes=BOUNDARY.MAX_NAMES_BYTES_CEILING,
            max_index_bytes=budgets["max_index_bytes"])
    files = [path for path in (index_files or []) if BOUNDARY.source_path(path)]
    content_paths = [path for path in files if not BOUNDARY.sensitive_path(path)]
    if respecting_features is not None:
        collection_paths = [p for p in content_paths if _under_features(p, respecting_features)]
    else:
        collection_paths = content_paths
    # ``root`` can be an approved workspace or a feature inside ``repo``.
    try:
        relative_repo = repo.relative_to(root)
    except ValueError:
        relative_repo = Path(repo.name)
    out = FindingCollector(budgets)
    coverage_gaps = list(feature_gaps)
    if respecting_features is not None and index_files is not None and not collection_paths:
        coverage_gaps.append("No tracked files under approved feature paths")
    if respecting_features is not None:
        coverage_gaps.append(
            "Feature-scoped collection: deterministic checks cover approved "
            "feature paths; shared helpers need investigation evidence")
    if index_files is None:
        coverage_gaps.append("Git index unavailable or unsupported")
    elif len(files) != len(index_files):
        coverage_gaps.append("Some Git paths were unsafe or unsupported")
    if git_report and any(record["status"] in ("UNKNOWN", "PARTIAL") for record in git_report["coverage"].values()):
        coverage_gaps.append("Offline Git provenance was incomplete")
    lock_status, matched = ("UNKNOWN", False) if dependencies is None else dependencies.inspect(
        repo, safe(relative_repo.as_posix()), collection_paths if index_files is not None else None,
    )
    control_status = "STALE" if lock_status == "STALE" else "WARN" if matched else "UNKNOWN"
    for control in ("B02", "B08"):
        finding(out, control, control_status, "dependencies.json",
                f"Offline lockfile comparison: {lock_status}. Running-artifact checks not performed.",
                provenance="WORKTREE" if dependencies else "NOT_INSPECTED",
                collector="dependencies")
    if index_files is None:
        finding(out, "F01", "UNKNOWN", ".git", "Git index unavailable; source coverage incomplete",
                provenance="INDEX", collector="git_index")
    else:
        sensitive = [p for p in files
                     if BOUNDARY.sensitive_path(p) and not EXAMPLE.search(p)
                     and (respecting_features is None
                          or _under_features(p, respecting_features))]
        for p in sensitive:
            finding(out, "E01", "WARN", p, "Tracked secret-like file name; value NOT read",
                    provenance="INDEX", collector="secret_filename")
        if not sensitive:
            finding(out, "E01", "UNKNOWN", "git ls-files",
                    "No secret-like tracked paths in collection scope; secret contents, refs, history and CI artifacts NOT assessed",
                    provenance="INDEX", collector="secret_filename")
    tracked_count = len(files)
    if respecting_features is None:
        feature_tracked_count = tracked_count
    else:
        feature_tracked_count = len(
            [p for p in files if _under_features(p, respecting_features)])
    files = [path for path in collection_paths if developer.allowed_path(path)]
    package_files = [p for p in files if p.rsplit("/", 1)[-1] == "package.json" and
                     len(Path(p).parts) <= 5 and "node_modules" not in p]
    if not package_files and (respecting_features is None
                              or _under_features("package.json", respecting_features)) \
            and developer.regular_file(repo, "package.json"):
        package_files = ["package.json"]
    omitted_package_manifests = max(0, len(package_files) - 25)
    locks = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
             "yarn.lock", "bun.lock", "bun.lockb")
    if len(package_files) > 25:
        coverage_gaps.append(
            "Package manifest count limit reached; "
            f"{omitted_package_manifests} manifests omitted")
    for p in package_files[:25]:
        raw = developer.bounded_text(repo, p)
        if raw is None:
            finding(out, "F02", "UNKNOWN", p, "Selected manifest unavailable or unsafe",
                    collector="package_scripts")
            coverage_gaps.append("Selected manifest unavailable, linked or over budget")
            continue
        try:
            pkg = json.loads(raw)
        except (ValueError, RecursionError):
            finding(out, "B02", "WARN", p, "Malformed package.json; vulnerability comparison unavailable",
                    collector="package_scripts")
            coverage_gaps.append("Selected manifests could not be parsed")
            continue
        scripts = pkg.get("scripts", {}) if isinstance(pkg, dict) else {}
        if isinstance(scripts, dict):
            if len(scripts) > 100:
                coverage_gaps.append("Package script count limit reached")
            for name, body in list(scripts.items())[:100]:
                if not isinstance(body, str):
                    continue
                if DEV.search(body):
                    finding(out, "A06", "WARN", p + ":scripts." + name,
                            "Potential all-interface dev server; live listener/reachability UNKNOWN",
                            collector="package_scripts")
                if name in ("preinstall", "install", "postinstall", "prepare"):
                    finding(out, "F02", "WARN", p + ":scripts." + name,
                            "Lifecycle execution path needs review; NOT executed",
                            collector="package_scripts")
        if not any(developer.regular_file(repo, (Path(p).parent / lock).as_posix()) for lock in locks):
            finding(out, "F01", "WARN", p, "No sibling lockfile found; may use workspace root lockfile",
                    collector="package_scripts")
    for p in files:
        if any(part in ("public", "wwwroot") for part in p.split("/")[:-1]) and PUBLIC.search(p):
            finding(out, "E03", "WARN", p, "Filename-only sensitive public file heuristic; no contents inspected",
                    collector="public_files")
    source_paths = collection_paths if index_files is not None else None
    config_coverage = source_pass(repo, source_paths, out, guard=developer, budgets=budgets)
    sast_coverage = (source_pass(repo, source_paths, out, sast=True, guard=developer, budgets=budgets)
                     if source_sast else {
        "control": "D09-SAST", "status": "UNKNOWN", "files_checked": 0,
        "files_considered": 0, "files_unprocessed": 0, "findings_omitted": 0,
        "coverage_gaps": ["Optional SAST was not enabled"],
    })
    if config_coverage["status"] == "UNKNOWN" or (source_sast and sast_coverage["status"] == "UNKNOWN"):
        coverage_gaps.append("Requested source configuration or static analysis was incomplete")
    if ".gitmodules" in files:
        finding(out, "F01", "WARN", ".gitmodules", "Verify gitlink, tracked branch and built artifact alignment",
                provenance="INDEX", collector="git_index")
    try:
        guard_budget = budgets["max_findings_per_collector"]
        try:
            guard = developer.scan_repo(
                repo, files if index_files is not None else None,
                max_findings=guard_budget, feature_paths=respecting_features)
        except TypeError:
            # A guard double without the new parameters keeps legacy shape.
            guard = developer.scan_repo(repo, files if index_files is not None else None)
        out.extend(guard["findings"], collector="developer_guard")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        guard = {
            "status": "UNKNOWN", "checked_files": 0, "checked_npm_locks": 0,
            "findings": [], "coverage_gaps": ["Developer guard could not run"],
            "scope": "NOT_INSPECTED", "omitted_findings": 0, "finding_budget": 0,
        }
        finding(out, "M00", "UNKNOWN", "developer malware patterns",
                "Developer guard unavailable; no malware-clearance claim",
                collector="developer_guard")
        coverage_gaps.append("Developer guard could not run")
    if guard.get("incomplete"):
        coverage_gaps.append("Selected developer-malware checks were incomplete")
    if guard.get("omitted_findings"):
        coverage_gaps.append(
            "Developer guard finding budget reached; omitted findings counted")
    finding(out, "A03", "UNKNOWN", "source vs deployed runtime",
            "No authenticated deployed-image/commit/digest evidence was collected",
            evidence_class="UNKNOWN", provenance="NOT_INSPECTED",
            collector="runtime_unknown")
    finding(out, "A02", "UNKNOWN", "listeners and network reachability",
            "Source review does not establish local binds or deployed network reachability",
            evidence_class="UNKNOWN", provenance="NOT_INSPECTED",
            collector="runtime_unknown")
    collection = out.summary()
    # Guard omissions inside its own budget are collection omissions too.
    guard_omitted = int(guard.get("omitted_findings", 0) or 0)
    if guard_omitted:
        collection["omitted"] += guard_omitted
        collection["truncated"] = True
        collection["status"] = "TRUNCATED"
        slot = collection["per_collector"].setdefault(
            "developer_guard",
            {"collected": 0, "omitted": 0,
             "budget": budgets["max_findings_per_collector"]})
        slot["omitted"] += guard_omitted
    if collection["omitted"]:
        coverage_gaps.append(
            "Finding collection truncated by collector budgets; omitted "
            "findings are counted in the collection record")
    evaluated = {guard["status"], git_report["status"] if git_report else "UNKNOWN"}
    malware_status = ("SUSPECTED" if "SUSPECTED" in evaluated else "UNKNOWN"
                      if "UNKNOWN" in evaluated else "NO_INDICATOR_IN_CHECKED_PATHS")
    return {"repo": safe(relative_repo), "tracked_count": tracked_count,
             "feature_tracked_count": feature_tracked_count,
             "investigation_features": list(respecting_features or []),
             "omitted_package_manifests": omitted_package_manifests,
             "collection_scope": "FEATURE_PATHS" if respecting_features is not None else "REPOSITORY",
             "source_revision": "UNKNOWN",
             "evidence_class": "SOURCE_DECLARED", "findings": list(out.items),
             "collection": collection,
             "coverage_gaps": sorted(set(coverage_gaps)),
             "developer_malware_status": malware_status, "git_provenance": git_report,
            "source_config": config_coverage, "source_sast": sast_coverage,
            "developer_guard": {
                "status": guard["status"],
                "checked_files": guard["checked_files"],
                "checked_npm_locks": guard["checked_npm_locks"],
                "coverage_gaps": guard["coverage_gaps"],
                "scope": guard["scope"],
                "omitted_findings": guard_omitted,
                "finding_budget": guard.get("finding_budget", 0),
            }}

def _presentation_rank(item):
    if finding_priority(item) == "HIGH":
        return 0
    if item.get("status") == "WARN":
        return 1
    if item.get("status") in ("UNKNOWN", "STALE"):
        return 2
    return 3


def grouped_finding_rows(findings):
    """Group repeats for presentation. Collection keeps every entry."""
    groups = {}
    order = {}
    for index, item in enumerate(findings or []):
        key = (item.get("control"), item.get("status"), item.get("evidence_class"),
               item.get("provenance", "WORKTREE"), item.get("reason"))
        groups.setdefault(key, []).append(item)
        order.setdefault(key, index)
    keys = sorted(groups, key=lambda k: (_presentation_rank(groups[k][0]), order[k]))
    rows = []
    for key in keys:
        items = groups[key]
        rows.extend(items[:REPORT_EXAMPLES_PER_GROUP])
        if len(items) > REPORT_EXAMPLES_PER_GROUP:
            marker = dict(items[0])
            marker["_group_count"] = len(items)
            rows.append(marker)
    return rows


def report_md(doc):
    lines = ["# Witch Dog local audit", "",
             "> PRIVATE LOCAL REPORT. Do not publish client information in public Witch Dog issues.", "",
             "UTC: " + doc["timestamp_utc"], "",
             "Collection status: **" + safe(doc.get("status", "UNKNOWN")) + "**.",
             "Host: " + safe(doc["host"]["system"]) + " / " + safe(doc["host"]["release"]), "",
             "Known home loader artifacts: " +
             safe(doc["host"].get("developer_loader_artifacts", {}).get("status", "UNKNOWN")),
             ""]
    intel = doc.get("intel") or {}
    if intel:
        age = intel.get("age_hours")
        age_text = ("%s hours" % age) if isinstance(age, (int, float)) else "age unknown"
        lines.extend([
            "Intel snapshot: **" + safe(intel.get("status", "UNKNOWN")) +
            "** (signature " + safe(intel.get("signature_status", "MISSING")) +
            ", updated " + safe(intel.get("updated_utc") or "unknown") +
            ", " + age_text + ", " + safe(intel.get("advisories", 0)) +
            " advisories from " + safe(intel.get("source", "NONE")) + ").",
            ""])


    inventory = doc["host"].get("inventory")
    if inventory is None:
        lines.extend(["Local host inventory: **NOT INSPECTED**.", ""])
    else:
        lines.extend(["## Local host inventory", "", "Scope: current local host.", "",
                      "Inventory status: **" + inventory["status"] + "**.", ""])
        if "reason" in inventory:
            lines.extend([safe(inventory["reason"]), ""])
        for row in inventory["checks"]:
            if row["status"] == "UNKNOWN":
                result = safe(row["reason"])
            else:
                result = "`" + safe(json.dumps(row["metadata"]), 8000) + "`"
            lines.extend(["- **" + safe(row["area"]) + "** (" + safe(row["controls"]) + "): " +
                          row["evidence_class"] + ". `" + safe(row["source"]) + "`. " + result,
                          "  - Limit: " + safe(row["limit"])])
        lines.append("")
    lines.extend(["## Deployed runtime", "",
                  "**UNKNOWN**: No authenticated evidence of a deployed artifact was collected.",
                  "Guest virtual machines, containers, clusters and remote assets were not queried.",
                  ""])
    for gap in doc["coverage_gaps"]:
        lines.append("- Coverage gap: " + safe(gap))
    if "dependency_report" in doc:
        lines.append("- Offline lockfile comparison: **" + safe(doc["dependency_report"]) +
                     "**. See `dependencies.json` for evidence and coverage.")
    if "kev_correlation" in doc:
        lines.append("- CISA KEV correlation: **" + safe(doc["kev_correlation"]) +
                     "**. See `kev-correlation.json` when present; matches stay POTENTIAL.")
    for repo in doc["repos"]:
        lines.extend(["", "## `" + safe(repo["repo"]) + "`", ""])
        for gap in repo.get("coverage_gaps", []):
            lines.append("- Source coverage gap: " + safe(gap))
        if "developer_malware_status" in repo:
            lines.append("Developer-malware indicators: **" + repo["developer_malware_status"] + "**")
        for gap in repo.get("developer_guard", {}).get("coverage_gaps", []):
            lines.append("- Developer guard coverage gap: " + safe(gap))
        for key, label in (("source_config", "Source configuration"), ("source_sast", "D09-SAST")):
            coverage = repo.get(key, {})
            lines.append("- " + label + ": **" + safe(coverage.get("status", "UNKNOWN")) + "**")
            if "engine" in coverage:
                lines.append("  - Engine: " + safe(coverage["engine"]) +
                             "; rule set: " + safe(coverage["rule_set"]))
            for gap in coverage.get("coverage_gaps", []):
                lines.append("  - Coverage gap: " + safe(gap))
        collection = repo.get("collection") or {}
        if collection:
            tracked_shown = (repo.get("feature_tracked_count", repo.get("tracked_count", "unknown"))
                             if repo.get("collection_scope") == "FEATURE_PATHS"
                             else repo.get("tracked_count", "unknown"))
            lines.append("- Collection: **" + safe(collection.get("status", "UNKNOWN")) +
                         "** (" + safe(collection.get("collected", len(repo["findings"]))) +
                         " collected, " + safe(collection.get("omitted", 0)) +
                         " omitted, " + safe(tracked_shown) +
                         " tracked files in collection scope). Individual evidence stays in `scan.json`.")
        if repo.get("investigation_features"):
            lines.append("- Investigation features: `" +
                         safe(", ".join(repo["investigation_features"])) + "`")
        for key in ("source_config", "source_sast"):
            coverage = repo.get(key, {})
            if "files_considered" in coverage:
                lines.append("- " + key + " files: " +
                             safe(coverage.get("files_checked", 0)) + " checked, " +
                             safe(coverage.get("files_unprocessed", 0)) + " unprocessed, " +
                             safe(coverage.get("findings_omitted", 0)) + " findings omitted")
        lines.extend(["", "| Control | Status | Evidence class | Provenance | Evidence | Explanation |",
                      "|---|---|---|---|---|---|"])
        for item in grouped_finding_rows(repo["findings"]):
            if item.get("_group_count"):
                lines.append("| " + item["control"] + " | GROUPED | " + item["evidence_class"] +
                             " | " + item.get("provenance", "WORKTREE") +
                             " | `scan.json` | " + safe(item["_group_count"]) +
                             " repeated entries in this group; examples above, "
                             "all entries preserved in scan.json |")
                continue
            lines.append("| " + item["control"] + " | " + item["status"] + " | " +
                         item["evidence_class"] + " | " + item.get("provenance", "WORKTREE") +
                         " | `" + safe(item["evidence"], 300) + "` | " +
                         safe(item["reason"], 300) + " |")
        if repo.get("git_provenance"):
            lines.extend(git_report_md(repo["git_provenance"]))
        elif "git_provenance" in repo:
            lines.extend(["", "Offline Git provenance: **NOT INSPECTED** (opt-in)."])
    lines += ["", "PASS covers only the narrow listed rule. Missing live evidence remains UNKNOWN.",
              "No secrets were intentionally read. No host configurations were changed.", ""]
    return "\n".join(lines)

def git_report_md(report):
    lines = ["", "### Offline Git provenance", "",
             "Evidence class: SOURCE_DECLARED. Live remote evidence: NOT INSPECTED.",
             "Git version: " + (report["git_version"] or "UNKNOWN"), ""]
    for source, coverage in report["coverage"].items():
        lines.append(f"- {source}: **{coverage['status']}**")
        for gap in sorted(set(coverage["gaps"])):
            lines.append("  - " + safe(gap))
    if report["tips"]:
        lines.extend(["", "| Provenance | Ref | Tip object ID | Object type | Status |",
                      "|---|---|---|---|---|"])
    for tip in report["tips"]:
        lines.append(f"| {tip['provenance']} | `{tip['ref']}` | `{tip['tip_id']}` | "
                     f"{tip['tip_type'] or 'UNKNOWN'} | {tip['status']} |")
    if report["findings"]:
        lines.extend(["", "| Control | Provenance | Ref or index stage | Blob ID | Risk | Evidence |",
                      "|---|---|---|---|---|---|"])
    for item in report["findings"]:
        location = item.get("ref") or "index stage " + str(item.get("index_stage"))
        lines.append(f"| {item['control']} | {item['provenance']} | `{location}` | "
                     f"`{item['object_id']}` | {item['risk_hint']} | `{item['evidence']}` |")
    if report["unreachable_objects"]:
        lines.extend(["", "Unreachable objects (metadata only):"])
    for item in report["unreachable_objects"]:
        lines.append(f"- {item['object_type']}: `{item['object_id']}`")
    return lines


def scan(root, output, max_repos, database=None, *, include_inventory=False, source_sast=False,
         include_git_provenance=False, intel_dir=None, intel_max_age_hours=None,
         intel_public_hex=None, budgets=None, features=None):
    budgets = normalize_budgets(budgets)
    host_only = root is None
    root = None if host_only else BOUNDARY.local_path(root)
    own_checkout = Path(__file__).resolve().parents[1]
    target_records = []
    if host_only:
        gaps = []
    elif features:
        target_records, gaps = resolve_feature_scope(root, features, max_repos=max_repos)
    else:
        repos, gaps = discover(root, max_repos=max_repos)
        if repos:
            target_records = [{"repo": path, "features": [], "workspace_features": []}
                              for path in repos]
        else:
            parent_repo, feature = resolve_parent_repo(root)
            if parent_repo is not None:
                target_records = [{"repo": parent_repo,
                                   "features": [] if feature == "." else [feature],
                                   "workspace_features": ["."]}]
                # Discovery gaps stay recorded. The fallback adds a target.
    def _is_own(path):
        return (os.path.normcase(os.path.realpath(path))
                == os.path.normcase(os.path.realpath(own_checkout)))

    target_records = [t for t in target_records if not _is_own(t["repo"])]
    targets = [t["repo"] for t in target_records]
    output_forbidden = list(targets)
    if not host_only and features and not targets:
        # Failed feature resolution still protects candidate repositories.
        try:
            candidates, _cg = discover(root, max_repos=max_repos)
            output_forbidden.extend(candidates)
        except (OSError, ValueError):
            pass
        try:
            parent_repo, _feature = resolve_parent_repo(root)
            if parent_repo is not None:
                output_forbidden.append(parent_repo)
        except (OSError, ValueError):
            pass
    output, output_info = BOUNDARY.new_output(output, output_forbidden)
    intel_directory, _intel_kind = _resolve_intel_dir(intel_dir)
    intel = intel_status(intel_dir, public_hex=intel_public_hex)
    if intel.get("signature_status") == "INVALID":
        gaps.append("Intel bundle signature is invalid; intel evidence is not trusted")
    elif intel_max_age_hours is not None and (
            intel.get("status") == "UNKNOWN" or intel.get("age_hours") is None
            or intel["age_hours"] > intel_max_age_hours):
        gaps.append("Intel snapshot exceeds the requested freshness limit")
    data = {"schema_version": 1, "version": VERSION,
             "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "scope": "CURRENT_LOCAL_HOST" if host_only else safe(root.name),
             "host": host(include_inventory), "intel": intel, "repos": [],
            "deployed_runtime": {"status": "UNKNOWN", "evidence_class": "UNKNOWN",
                                 "reason": "No authenticated deployed artifact evidence"},
            "coverage_gaps": gaps, "action": "READ_ONLY",
            "budgets": budgets,
            "feature_scope": {
                "mode": "FEATURE_PATHS" if features else "REPOSITORY_OR_ROOT_FEATURE",
                "features": list(features or []),
                "targets": [{"repo": safe(t["repo"].name),
                             "features": t.get("features", [])} for t in target_records],
            }}
    if not host_only and not targets:
        data["coverage_gaps"].append("No git roots found in authorized scan scope")
    if include_inventory and data["host"].get("inventory", {}).get("status") != "OBSERVED":
        gaps.append("Requested local host inventory was incomplete")
    if data["host"].get("developer_loader_artifacts", {}).get("status") == "UNKNOWN":
        gaps.append("Local developer-loader filename checks were incomplete")
    if not host_only:
        dependencies = dependency_audit(database)
        for record in target_records:
            path = record["repo"]
            data["repos"].append(inspect(
                path, root, dependencies=dependencies, source_sast=source_sast,
                include_git_provenance=include_git_provenance, budgets=budgets,
                feature_paths=record.get("features") or None))
        dependency_report = dependencies.report(gaps) if dependencies is not None else {
            "schema_version": 1, "matcher_version": None, "status": "UNKNOWN",
            "database": {"status": "UNKNOWN", "reason": "Offline lockfile matcher unavailable"},
            "repos": [], "findings": [], "coverage_gaps": list(gaps), "runtime": "NOT_INSPECTED",
        }
        if database is not None and dependency_report["status"] in ("UNKNOWN", "STALE", "PARTIAL"):
            gaps.append("Requested dependency comparison was incomplete or stale")
        dependency_report["timestamp_utc"] = data["timestamp_utc"]
        data["dependency_report"] = dependency_report["status"]
        BOUNDARY.write_new(output, output_info, "dependencies.json", json.dumps(dependency_report, indent=2) + "\n")
        data["kev_correlation"] = "NOT_INSPECTED"
        if database is not None and dependencies is not None and \
                intel_directory is not None and intel.get("status") in ("CURRENT", "STALE"):
            try:
                matcher = trusted_module("intel_match")
                correlation = matcher.correlate(
                    output / "dependencies.json", intel_directory / "latest.json")
                BOUNDARY.write_new(output, output_info, "kev-correlation.json",
                                   json.dumps(correlation, indent=2) + "\n")
                data["kev_correlation"] = correlation["status"]
                if correlation["status"] == "PARTIAL":
                    gaps.append("KEV correlation was partial")
            except (OSError, ValueError, RecursionError):
                gaps.append("KEV correlation unavailable")
    suspected = sum(repo.get("developer_malware_status") == "SUSPECTED" for repo in data["repos"])
    partial_repos = sum(bool(repo.get("coverage_gaps")) for repo in data["repos"])
    data["status"] = "PARTIAL" if gaps or partial_repos else "COLLECTED"
    BOUNDARY.write_new(output, output_info, "report.md", report_md(data))
    BOUNDARY.write_new(output, output_info, "scan.json", json.dumps(data, indent=2) + "\n")
    if host_only:
        print(f"Witch Dog host: local report written, {len(gaps)} coverage gaps")
    else:
        print(f"Witch Dog scan: {len(data['repos'])} repositories, {suspected} with suspected developer "
              f"indicators, {partial_repos} with incomplete source coverage, {len(gaps)} scan-wide gaps")
    return 2 if gaps or partial_repos else 0

def main():
    p = argparse.ArgumentParser(description="Read-only, bounded Witch Dog host/source inventory")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="action", required=True)
    s = sub.add_parser("scan", allow_abbrev=False)
    s.add_argument("--root", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    s.add_argument("--max-repos", type=int, default=25)
    s.add_argument("--host-inventory", action="store_true",
                   help="Opt in to read-only inventory of this approved local host")
    s.add_argument("--dependency-db", type=Path, help="Reviewed local exact-version advisory snapshot")
    s.add_argument("--source-sast", action="store_true",
                   help="Enable bundled offline Python static analysis")
    s.add_argument("--git-provenance", action="store_true",
                    help="Inspect locally cached Git tips, selected staged blobs and object reachability")
    s.add_argument("--intel-dir", type=Path,
                   help="Local signed intel bundle directory (default: installed bundle, then bundled snapshot)")
    s.add_argument("--intel-max-age-hours", type=float,
                   help="Treat intel older than this limit as a coverage gap")
    s.add_argument("--feature", action="append", default=[],
                   help="Approved path relative to --root; repeat for multiple paths")
    s.add_argument("--max-findings-per-collector", type=int,
                   help="Per-collector finding budget (default 250, max 5000)")
    s.add_argument("--max-findings-per-repo", type=int,
                   help="Per-repository stored finding budget (default 2000, max 10000)")
    s.add_argument("--max-source-files", type=int,
                   help="Source files per pass budget (default 500, max 20000)")
    s.add_argument("--max-source-bytes", type=int,
                   help="Source bytes per pass budget (default 8388608, max 67108864)")
    h = sub.add_parser("host", allow_abbrev=False, help="Report on this machine without repository discovery")
    h.add_argument("--output", type=Path, required=True)
    h.add_argument("--intel-dir", type=Path,
                   help="Local signed intel bundle directory (default: installed bundle, then bundled snapshot)")
    h.add_argument("--host-inventory", action="store_true",
                   help="Opt in to expanded Windows or Linux inventory")
    v = sub.add_parser("preflight", help="No VM is created")
    v.add_argument("--backend", choices=("hyperv", "libvirt"), required=True)
    v.add_argument("--job", type=Path, help="Local job metadata JSON")
    v.add_argument("--creation-record", type=Path, help="Local VM creation record JSON")
    v.add_argument("--cleanup-receipt", type=Path, help="Local VM cleanup receipt JSON")
    args = p.parse_args()
    if args.action == "preflight":
        from vm_preflight import preflight

        report = preflight(args.backend, args.job, args.creation_record, args.cleanup_receipt)
        print(json.dumps(report, indent=2))
        return 2
    try:
        if args.action == "host":
            return scan(None, args.output, 1, include_inventory=args.host_inventory,
                        intel_dir=args.intel_dir)
        if not 1 <= args.max_repos <= 250:
            p.error("--max-repos must be between 1 and 250")
        if args.intel_max_age_hours is not None and \
                not 0 < args.intel_max_age_hours <= 720:
            p.error("--intel-max-age-hours must be greater than 0 and at most 720")
        budgets = {}
        for key, attr in (("max_findings_per_collector", "max_findings_per_collector"),
                          ("max_findings_per_repo", "max_findings_per_repo"),
                          ("max_source_files", "max_source_files"),
                          ("max_source_bytes", "max_source_bytes")):
            value = getattr(args, attr)
            if value is not None:
                budgets[key] = value
        try:
            budgets = normalize_budgets(budgets)
        except ValueError:
            p.error("Collector budget outside supported range")
        return scan(args.root, args.output, args.max_repos, include_inventory=args.host_inventory,
                    database=args.dependency_db, source_sast=args.source_sast,
                    include_git_provenance=args.git_provenance, intel_dir=args.intel_dir,
                    intel_max_age_hours=args.intel_max_age_hours,
                    budgets=budgets, features=args.feature or None)
    except FileExistsError:
        print("Witch Dog HOLD: Choose a new report folder.", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Witch Dog HOLD: Check local paths, permissions and report scope.", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

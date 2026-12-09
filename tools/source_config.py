"""Bounded, source-only checks for Docker, GitHub Actions, Compose and Kubernetes."""
import ipaddress
import json
import re
from collections import deque


ISSUES = {
    "F04": "Review privileged CI event and untrusted inputs",
    "F04-ACTION-PIN": "External action or reusable workflow uses a mutable or unresolved reference",
    "F04-PERMISSIONS": "Declared workflow token permissions include high-impact write access",
    "F04-RUN-INPUT": "Workflow shell step interpolates a potentially untrusted context directly",
    "C07-PRIVILEGED": "Configuration declares a privileged container",
    "C07-HOST-NETWORK": "Configuration declares host networking",
    "G03-HOST-MOUNT": "Configuration declares a mount from the host filesystem",
    "G08-DEBUG-PORT": "Configuration declares publication of a potential debug port; runtime reachability UNKNOWN",
    "F09-KUBE-SECRET": "Kubernetes Secret declares a literal value; use an external secret store. Value not reported",
    "SOURCE-CONFIG": "Unsupported or unresolved configuration syntax; source coverage incomplete",
}
COMPOSE = re.compile(r"(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$", re.I)
KUBE_HINT = re.compile(r"""(?:^|[{,][ \t]*)['"]?(?:apiVersion|kind)['"]?[ \t]*:""", re.M)
KUBE_POD_PATHS = {
    "Pod": ("spec",),
    "PodTemplate": ("template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
    **{kind: ("spec", "template", "spec") for kind in (
        "DaemonSet", "Deployment", "Job", "ReplicaSet", "ReplicationController", "StatefulSet")},
}
HIGH_IMPACT_WRITE = {
    "actions", "contents", "deployments", "id-token", "packages", "pull-requests",
}
DEBUG_PORTS = {2345, 5005, 5678, 5858, 8787, 9222, 9229, 40000}
UNTRUSTED_CONTEXT = re.compile(
    r"\b(?:inputs\s*[.\[]|github\s*(?:\.\s*(?:event|head_ref|ref_name|ref)\b"
    r"|\[\s*['\"](?:event|head_ref|ref_name|ref)['\"]\s*\]))", re.I,
)
KEY = re.compile(r"""(?:[\w./-]+|<<|'(?:[^']|'')*'|"(?:[^"\\]|\\.)*")""")
BLOCK = re.compile(r"[|>](?:[1-9][+-]?|[+-][1-9]?)?")
DOCUMENT = re.compile(r"(?:---|\.\.\.)(?:\s+(?:#.*)?)?$")


def config_kind(path):
    name = path.rsplit("/", 1)[-1]
    if re.fullmatch(r"dockerfile(?:[._-].*)?|.+\.dockerfile", name, re.I):
        return "docker"
    if not name.lower().endswith((".yml", ".yaml")):
        return None
    if path.startswith(".github/workflows/") and "/" not in path[len(".github/workflows/"):]:
        return "workflow"
    return "compose" if COMPOSE.fullmatch(name) else "kubernetes"


def docker_findings(raw):
    aliases = set()
    # Only leading parser directives can change Docker's escape character.
    escape = "\\"
    for line in raw.splitlines():
        directive = re.fullmatch(r"\s*#\s*\w+\s*=\s*(\S+)\s*", line)
        if not directive:
            break
        if re.fullmatch(r"\s*#\s*escape\s*=\s*[\\`]\s*", line, re.I):
            escape = directive[1]
    pending, start = [], 0
    heredocs = deque()
    for number, line in enumerate(raw.splitlines(), 1):
        if heredocs:
            delimiter, strip_tabs = heredocs[0]
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                heredocs.popleft()
            continue
        if line.lstrip().startswith("#"):
            continue
        if not pending:
            start = number
        stripped = line.rstrip()
        if stripped.endswith(escape) and not stripped.endswith(escape * 2):
            pending.append(stripped[:-1])
            continue
        instruction = "".join(pending) + line
        pending.clear()
        if re.match(r"^\s*(?:RUN|COPY|ADD)\s+", instruction, re.I):
            for match in re.finditer(r"""(?<!\S)<<(-?)(?:'([\w.-]+)'|"([\w.-]+)"|([\w.-]+))(?=\s|$)""",
                                     instruction):
                heredocs.append((match[2] or match[3] or match[4], bool(match[1])))
            if not heredocs and re.search(r"(?<!\S)<<-?[^<\s]", instruction):
                yield ("SOURCE-CONFIG", "UNKNOWN", start, ISSUES["SOURCE-CONFIG"])
                return
        match = re.match(r"^\s*FROM(?:\s+|$)(.*?)(?:\s+#.*)?$", instruction, re.I)
        if not match:
            continue
        parts = match[1].split()
        if parts and parts[0].lower().startswith("--platform=") and parts[0].partition("=")[2]:
            parts = parts[1:]
        elif parts and parts[0].lower() == "--platform":
            parts = parts[2:]
        image = parts[0].lower() if parts else ""
        alias = len(parts) == 3 and parts[1].lower() == "as" and re.fullmatch(r"[\w.-]+", parts[2])
        if not image or "$" in image or image.startswith("--") or (len(parts) != 1 and not alias):
            status, why = "UNKNOWN", "Dynamic or invalid Docker base image"
        elif image == "scratch":
            status, why = "N/A", "Docker scratch base has no registry digest"
        elif image in aliases:
            status, why = "N/A", "Reference to an earlier Docker build stage"
        elif re.fullmatch(r"[^@]+@sha256:[a-f0-9]{64}", image):
            status, why = "PASS", "Image reference has a SHA-256 digest"
        else:
            status, why = "WARN", "Base image lacks a valid SHA-256 digest"
        yield ("F06", status, start, why + "; source declaration only; running image UNKNOWN")
        if alias:
            aliases.add(parts[2].lower())
    if pending or heredocs:
        yield ("SOURCE-CONFIG", "UNKNOWN", start, ISSUES["SOURCE-CONFIG"])


def uncomment(text):
    return re.split(r"(?<!\S)#", text, maxsplit=1)[0].strip()


def scalar(text):
    if text.startswith("'") and re.fullmatch(r"'(?:[^']|'')*'", text):
        return text[1:-1].replace("''", "'")
    if text.startswith('"'):
        return json.loads(text)
    if text.startswith(("'", "&", "*", "!", "%")):
        raise ValueError("Unsupported scalar")
    return text


class Flow:
    """Read simple inline collections without interpreting YAML tags or aliases."""

    def __init__(self, text, line, entries):
        self.text = text
        self.pos = 0
        self.line = line
        self.entries = entries

    def skip_space(self):
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1
        return self.text[self.pos:self.pos + 1]

    def value(self, path):
        if len(path) > 32:
            raise ValueError("Nesting limit")
        char = self.skip_space()
        if char in ("[", "{"):
            self.collection(path, char)
            return
        start = self.pos
        if char in ("'", '"'):
            quoted = KEY.match(self.text, self.pos)
            if not quoted:
                raise ValueError("Unsupported quote")
            self.pos = quoted.end()
        else:
            while self.pos < len(self.text) and self.text[self.pos] not in ",[]{}":
                self.pos += 1
        text = self.text[start:self.pos].strip()
        if not text:
            raise ValueError("Empty flow scalar")
        add(self.entries, path, scalar(text), self.line)

    def collection(self, path, opener):
        closer = "]" if opener == "[" else "}"
        add(self.entries, path, "", self.line)
        self.pos += 1
        index = 0
        while self.skip_space() != closer:
            if opener == "{":
                match = KEY.match(self.text, self.pos)
                if not match:
                    raise ValueError("Unsupported mapping key")
                key = scalar(match[0])
                self.pos = match.end()
                if self.skip_space() != ":":
                    raise ValueError("Missing flow separator")
                self.pos += 1
            else:
                key = index
            self.value(path + (key,))
            index += 1
            delimiter = self.skip_space()
            if delimiter == closer:
                break
            if delimiter != ",":
                raise ValueError("Missing flow delimiter")
            self.pos += 1
        self.pos += 1


def add(entries, path, value, line):
    if len(entries) >= 8000 or len(path) > 32 or path in entries or path[-1:] == ("<<",):
        raise ValueError("Duplicate or unsupported key, or structure limit")
    entries[path] = (value, line)


def assigned(entries, path, text, line):
    """Return true for a block parent, or the block-scalar marker if present."""
    if text.startswith(("{", "[")):
        flow = Flow(text, line, entries)
        flow.value(path)
        tail = text[flow.pos:].strip()
        if tail and not tail.startswith("#"):
            raise ValueError("Unexpected data after flow collection")
        return False
    if text.startswith(("'", '"')):
        match = KEY.match(text)
        if match and (not text[match.end():].strip() or text[match.end():].lstrip().startswith("#")):
            add(entries, path, scalar(match[0]), line)
            return False
        raise ValueError("Unsupported quoted scalar")
    text = uncomment(text)
    add(entries, path, scalar(text), line)
    return text if BLOCK.fullmatch(text) else not text


def documents(raw):
    """Return flat block/flow paths with source locations, or an UNKNOWN location."""
    entries, parents = {}, []
    block = None
    failed = 0
    for line, raw_line in enumerate(raw.split("\n"), 1):
        if DOCUMENT.fullmatch(raw_line):
            if block:
                _, path, first, lines = block
                entries[path] = ("\n".join(lines), first)
            yield entries, failed
            entries, parents, block, failed = {}, [], None, 0
            continue
        if failed:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if block:
            level, path, first, lines = block
            if indent > level or not raw_line.strip():
                lines.append(raw_line)
                continue
            entries[path] = ("\n".join(lines), first)
            block = None
        text = raw_line[indent:]
        if not text.strip() or text.startswith("#"):
            continue
        try:
            item = re.match(r"-(?: +|$)", text)
            while parents and (indent < parents[-1][0] or (
                indent == parents[-1][0] and not (item and parents[-1][2])
            )):
                parents.pop()
            path = parents[-1][1] if parents else ()
            if item:
                path += (line,)
                parents.append((indent, path, False))
                text = text[item.end():]
                indent += item.end()
            key = KEY.match(text)
            tail = text[key.end():] if key else ""
            if re.match(r":(?:\s|$)", tail):
                if item:
                    add(entries, path, "", line)
                path += (scalar(key[0]),)
                value = assigned(entries, path, tail[1:].lstrip(), line)
                if value is True:
                    parents.append((indent, path, True))
            elif item or (not path and not entries and text.startswith("{")):
                value = assigned(entries, path, text, line)
            else:
                raise ValueError("Unsupported block line")
            if isinstance(value, str):
                block = (indent if not item or tail.startswith(":") else indent - item.end(),
                         path, line + 1, [])
        except (ValueError, RecursionError):
            failed = line
    if block:
        _, path, first, lines = block
        entries[path] = ("\n".join(lines), first)
    yield entries, failed


def untrusted_expression_line(script):
    start = None
    for marker in re.finditer(r"\$\{\{|\}\}", script):
        if marker[0] == "${{":
            start = marker.end()
        elif start is not None:
            if UNTRUSTED_CONTEXT.search(script, start, marker.start()):
                return script.count("\n", 0, start)
            start = None
    return None


def workflow(entries):
    for path, (value, line) in entries.items():
        job = len(path) >= 2 and path[0] == "jobs" and isinstance(path[1], str)
        step = job and len(path) == 5 and path[2] == "steps" and isinstance(path[3], int)
        permission = path[2:] if job else path
        if permission == ("permissions",) and value.lower() == "write-all":
            yield ("F04-PERMISSIONS", line)
        if (len(permission) == 2 and permission[0] == "permissions"
                and permission[1] in HIGH_IMPACT_WRITE and value.lower() == "write"):
            yield ("F04-PERMISSIONS", line)
        if ((path == ("on",) or (len(path) == 2 and path[0] == "on")) and (
            path == ("on", "pull_request_target") or value == "pull_request_target"
        )):
            yield ("F04", line)
        if path[-1:] == ("uses",) and (step or job and len(path) == 3):
            if value.startswith("docker://"):
                pinned = re.fullmatch(r"docker://[^@]+@sha256:[0-9a-fA-F]{64}", value)
            else:
                pinned = value.startswith("./") or re.fullmatch(r"[^@]+@[\da-fA-F]{40}", value, re.ASCII)
            if value and not pinned:
                yield ("F04-ACTION-PIN", line)
        if step and path[-1] == "run":
            offset = untrusted_expression_line(value)
            if offset is not None:
                yield ("F04-RUN-INPUT", line + offset)


def debug_port(value):
    value = value.split("/", 1)[0]
    if re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", value, re.ASCII):
        start, _, end = value.partition("-")
        return any(int(start) <= port <= int(end or start) for port in DEBUG_PORTS)
    return value.lower() in {"debug", "debugger", "jdwp", "debugpy", "inspector"}


def loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def compose(entries):
    for path, (value, line) in entries.items():
        if len(path) < 3 or path[0] != "services" or not isinstance(path[1], str):
            continue
        field = path[2:]
        if field == ("privileged",) and value.lower() in {"true", "yes", "on"}:
            yield ("C07-PRIVILEGED", line)
        if field == ("network_mode",) and value.lower() == "host":
            yield ("C07-HOST-NETWORK", line)
        if field[0] in {"privileged", "network_mode", "volumes", "ports"} and (
            "$" in value and (len(field) < 3 or field[-1] in {"type", "target", "published", "host_ip"})
        ):
            yield ("SOURCE-CONFIG", line)
            continue
        if field[0] not in {"volumes", "ports"} or len(field) != 2 or not isinstance(field[1], int):
            continue
        if field[0] == "volumes":
            mount_type, mount_line = entries.get(path + ("type",), ("", line))
            source_and_target = value[2:] if re.match(r"[a-zA-Z]:[/\\]", value) else value
            if mount_type == "bind" or (":" in source_and_target and re.match(
                r"(?:[~/\\]|\.{1,2}[/\\]|[a-zA-Z]:[/\\])", value
            )):
                yield ("G03-HOST-MOUNT", mount_line)
        elif value:
            parts = value.rsplit(":", 2)
            if not (len(parts) == 3 and loopback(parts[0])) and any(
                debug_port(port) for port in parts[-2:]
            ):
                yield ("G08-DEBUG-PORT", line)
        else:
            host, _ = entries.get(path + ("host_ip",), ("", line))
            if not loopback(host):
                for key in ("target", "published"):
                    port, port_line = entries.get(path + (key,), ("", line))
                    if debug_port(port):
                        yield ("G08-DEBUG-PORT", port_line)
                        break


def indexed(path, parent, field):
    offset = len(parent)
    return (len(path) > offset + 1 and path[:offset] == parent and path[offset] == field
            and isinstance(path[offset + 1], int))


def kubernetes(entries):
    # Only recognized objects with a literal apiVersion count as Kubernetes objects.
    objects = set()
    known_lists = set()
    candidates = sorted((path[:-1] for path in entries if path[-1:] == ("kind",)), key=len)
    for obj in candidates:
        if obj and not (obj[:-2] in known_lists and obj[-2:-1] == ("items",)
                        and isinstance(obj[-1], int)):
            continue
        kind = entries[obj + ("kind",)][0]
        api = entries.get(obj + ("apiVersion",), ("", 0))[0]
        if not re.fullmatch(r"(?:(?:apps|batch|extensions)/)?v\d+(?:(?:alpha|beta)\d+)?", api):
            continue
        if kind == "List":
            known_lists.add(obj)
        elif kind in KUBE_POD_PATHS or kind in ("Service", "Secret"):
            objects.add(obj)
    external_services = {path[:-3] for path, (value, _) in entries.items()
                         if value and path[-3:-1] == ("spec", "externalIPs") and isinstance(path[-1], int)}
    for path, (value, line) in entries.items():
        end = 0
        while path[:end] in known_lists and path[end:end + 1] == ("items",):
            end += 2
        obj = path[:end]
        if obj not in objects:
            continue
        kind = entries[obj + ("kind",)][0]
        if kind == "Secret":
            # One finding per Secret object. Values never enter findings.
            for field in ("data", "stringData"):
                hits = [(line, path[-1]) for path, (entry_value, line)
                        in entries.items()
                        if len(path) == len(obj) + 2 and path[:len(obj)] == obj
                        and path[len(obj)] == field and entry_value]
                if hits:
                    hits.sort()
                    yield ("F09-KUBE-SECRET", hits[0][0])
                    break
            continue
        if kind == "Service":
            spec = obj + ("spec",)
            if indexed(path, spec, "ports") and len(path) == len(spec) + 2:
                service_type = entries.get(spec + ("type",), ("", 0))[0]
                if service_type not in {"NodePort", "LoadBalancer"} and obj not in external_services:
                    continue
                for field in ("nodePort", "targetPort", "port", "name"):
                    port, port_line = entries.get(path + (field,), ("", 0))
                    if debug_port(port):
                        yield ("G08-DEBUG-PORT", port_line)
                        break
            continue
        pod = obj + KUBE_POD_PATHS[kind]
        host_mode, _ = entries.get(pod + ("hostNetwork",), ("", 0))
        if path == pod + ("hostNetwork",) and value.lower() == "true":
            yield ("C07-HOST-NETWORK", line)
        if indexed(path, pod, "volumes") and path[len(pod) + 2:] == ("hostPath",):
            yield ("G03-HOST-MOUNT", line)
        for container in ("containers", "initContainers", "ephemeralContainers"):
            if not indexed(path, pod, container):
                continue
            unit = pod + (container, path[len(pod) + 1])
            if path == unit + ("securityContext", "privileged") and value.lower() == "true":
                yield ("C07-PRIVILEGED", line)
            if not indexed(path, unit, "ports") or len(path) != len(unit) + 2:
                continue
            host, _ = entries.get(path + ("hostIP",), ("", 0))
            host_port, host_line = entries.get(path + ("hostPort",), ("", 0))
            container_port, container_line = entries.get(path + ("containerPort",), ("", 0))
            host_bound = not loopback(host) and re.fullmatch(r"[1-9][0-9]{0,4}", host_port)
            if host_bound and debug_port(host_port):
                yield ("G08-DEBUG-PORT", host_line)
            elif (host_bound or host_mode.lower() == "true") and debug_port(container_port):
                yield ("G08-DEBUG-PORT", container_line)


def config_findings(raw, kind):
    if kind == "docker":
        yield from docker_findings(raw)
        return
    if kind == "kubernetes" and not KUBE_HINT.search(raw):
        return
    check = {"workflow": workflow, "compose": compose, "kubernetes": kubernetes}[kind]
    for entries, failed in documents(raw):
        if failed:
            yield ("SOURCE-CONFIG", "UNKNOWN", failed, ISSUES["SOURCE-CONFIG"])
        else:
            for rule, line in sorted(set(check(entries)), key=lambda item: (item[1], item[0])):
                yield (rule, "UNKNOWN" if rule == "SOURCE-CONFIG" else "WARN", line, ISSUES[rule])

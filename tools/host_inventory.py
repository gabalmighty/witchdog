"""Opt-in local inventory. No subprocesses, remote connections, or guest APIs."""

import base64
from contextlib import contextmanager
import ctypes
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time


MAX_ROWS = 10_000
MAX_TABLE_BYTES = 1 << 20
MAX_PACKAGE_BYTES = 8 << 20
MAX_BINARY_BYTES = 8 << 20
TIME_BUDGET_SECONDS = 10
MAX_TASK_DEPTH = 8
VITE_PORTS = range(5173, 5180)


class InventoryLimit(ValueError):
    pass


def check_budget(deadline, rows=0):
    if time.monotonic() >= deadline or rows > MAX_ROWS:
        raise InventoryLimit


def observe(control, area, source, limit, read):
    try:
        metadata = read()
        reason = None
    except InventoryLimit:
        reason = "Local inventory budget exceeded"
    except PermissionError:
        reason = "Local access denied"
    except FileNotFoundError:
        reason = "Local source unavailable"
    except (OSError, ValueError):
        reason = "Local source failed or returned unsupported data"
    record = {"controls": control, "area": area, "source": source, "limit": limit}
    if reason:
        record.update(status="UNKNOWN", evidence_class="UNKNOWN", reason=reason)
    else:
        record.update(status="OBSERVED", evidence_class="HOST_OBSERVED", metadata=metadata)
    return record


def listener_counts():
    return {"loopback_count": 0, "wildcard_count": 0, "other_bind_count": 0,
            "vite_range_non_loopback_count": 0}


def count_listener(counts, address, port, tcp):
    # IPv4-mapped IPv6 loopback must be counted as loopback.
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback:
        counts["loopback_count"] += 1
    else:
        category = "wildcard_count" if address.is_unspecified else "other_bind_count"
        counts[category] += 1
        if tcp and port in VITE_PORTS:
            counts["vite_range_non_loopback_count"] += 1


LISTENER_TABLES = ("tcp", "tcp6", "udp", "udp6")
BIND_LIMIT = ("Bind counts only. TCP ports 5173–5179 are a Vite hint; "
              "process identity and reachability are UNKNOWN.")


class LinuxInventory:
    def __init__(self, deadline, root=Path("/"), pid=None):
        self.deadline = deadline
        # Alternate roots are internal test fixtures only.
        self.root = root
        self.proc = "proc/" + str(os.getpid() if pid is None else pid)

    def identity(self):
        uid, euid, gid, egid = os.getuid(), os.geteuid(), os.getgid(), os.getegid()
        status = self.read(self.proc + "/status", 64 << 10)
        capabilities = re.search(rb"^CapEff:[ \t]*([0-9a-fA-F]{1,16})$", status, re.M)
        if not capabilities:
            raise ValueError
        return {"elevated": euid == 0 or uid != euid or gid != egid or
                int(capabilities[1], 16) != 0}

    @contextmanager
    def directory(self, path):
        # Walk from an anchored directory. Do not follow links in any component.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        descriptor = os.open(self.root, flags)
        try:
            for part in path.split("/") if path else ():
                check_budget(self.deadline)
                child = os.open(part, flags, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            yield descriptor
        finally:
            os.close(descriptor)

    @contextmanager
    def open_file(self, path):
        parent, name = path.rsplit("/", 1)
        with self.directory(parent) as descriptor:
            expected = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if not stat.S_ISREG(expected.st_mode):
                raise ValueError
            child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                            dir_fd=descriptor)
            with os.fdopen(child, "rb") as stream:
                actual = os.fstat(stream.fileno())
                if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(expected, actual):
                    raise ValueError
                yield stream, actual

    def read(self, path, limit):
        with self.open_file(path) as (stream, _):
            content = stream.read(limit + 1)
        check_budget(self.deadline)
        if len(content) > limit:
            raise InventoryLimit
        return content

    def metadata(self, path, kind):
        parent, _, name = path.rpartition("/")
        with self.directory(parent) as descriptor:
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if not kind(info.st_mode):
            raise ValueError
        return info

    def count_entries(self, path, match):
        count = 0
        with self.directory(path) as descriptor, os.scandir(descriptor) as entries:
            for rows, entry in enumerate(entries, 1):
                check_budget(self.deadline, rows)
                count += bool(match(entry))
        return {"entry_count": count}

    def listeners(self, table):
        counts = listener_counts()
        tcp = table.startswith("tcp")
        ipv6 = table.endswith("6")
        data = self.read(self.proc + "/net/" + table, MAX_TABLE_BYTES)
        lines = iter(data.splitlines())
        header = next(lines, b"").split()
        if header[:2] != [b"sl", b"local_address"]:
            raise ValueError
        for rows, line in enumerate(lines, 1):
            check_budget(self.deadline, rows)
            fields = line.split()
            if len(fields) < 4 or not re.fullmatch(rb"[0-9A-Fa-f]{2}", fields[3]):
                raise ValueError
            address, port = fields[1].split(b":")
            width = 32 if ipv6 else 8
            if len(address) != width or not re.fullmatch(rb"[0-9A-Fa-f]+", address):
                raise ValueError
            if not re.fullmatch(rb"[0-9A-Fa-f]{4}", port):
                raise ValueError
            port = int(port, 16)
            if fields[3] == (b"0A" if tcp else b"07") and port:
                packed = b"".join(int(address[i:i + 8], 16).to_bytes(4, sys.byteorder)
                                  for i in range(0, width, 8))
                count_listener(counts, ipaddress.ip_address(packed), port, tcp)
        return counts

    def vendor(self):
        data = self.read("usr/lib/os-release", 16 << 10)
        vendor = re.search(rb'^ID="?([a-z0-9_-]+)"?$', data, re.M)
        version = re.search(rb'^VERSION_ID="?([0-9]+(?:\.[0-9]+){0,3})"?$', data, re.M)
        known = {b"alpine", b"amzn", b"arch", b"centos", b"debian", b"fedora", b"ol",
                 b"opensuse-leap", b"rhel", b"rocky", b"sles", b"ubuntu", b"almalinux"}
        if not vendor or vendor[1] not in known:
            raise ValueError
        result = {"vendor_id": vendor[1].decode("ascii")}
        if version and len(version[1]) <= 24:
            result["version_id"] = version[1].decode("ascii")
        return result

    def packages(self):
        data = self.read("var/lib/dpkg/status", MAX_PACKAGE_BYTES)
        installed = 0
        builds = set()
        nginx = {b"nginx", b"nginx-core", b"nginx-full", b"nginx-light", b"nginx-extras",
                 b"libnginx-mod-http-geoip", b"libnginx-mod-http-image-filter",
                 b"libnginx-mod-http-xslt-filter", b"libnginx-mod-mail", b"libnginx-mod-stream"}
        for rows, paragraph in enumerate(data.strip().split(b"\n\n"), 1):
            check_budget(self.deadline, rows)
            package = re.search(rb"^Package: ([a-z0-9][a-z0-9+.-]{0,127})$", paragraph, re.M)
            status = re.search(rb"^Status: ([a-z-]+) ([a-z-]+) ([a-z-]+)$", paragraph, re.M)
            if not package or not status:
                raise ValueError
            if status[3] != b"installed":
                continue
            installed += 1
            if package[1] in nginx:
                version = re.search(rb"^Version: ([0-9][0-9A-Za-z.+:~_-]{0,95})$", paragraph, re.M)
                if not version:
                    raise ValueError
                builds.add((package[1].decode("ascii"), version[1].decode("ascii")))
        if len(builds) > 32:
            raise InventoryLimit
        return {"installed_count": installed,
                "nginx_package_builds": [{"package": package, "version": version}
                                         for package, version in sorted(builds)]}

    def sudo(self):
        info = self.metadata("etc/sudoers", stat.S_ISREG)
        return {"root_owned": info.st_uid == 0, "mode": format(stat.S_IMODE(info.st_mode), "04o")}

    def nginx_binary(self):
        with self.open_file("usr/sbin/nginx") as (stream, info):
            mode = info.st_mode
            if info.st_uid != 0 or (mode & 0o022) or not (mode & 0o111):
                raise ValueError
            if info.st_size > MAX_BINARY_BYTES:
                raise InventoryLimit
            header = stream.read(20)
            if len(header) != 20 or header[:4] != b"\x7fELF":
                raise ValueError
            if header[4] not in (1, 2) or header[5] not in (1, 2):
                raise ValueError
            byte_order = "little" if header[5] == 1 else "big"
            if int.from_bytes(header[16:18], byte_order) not in (2, 3):  # ET_EXEC or ET_DYN
                raise ValueError
            digest = hashlib.sha256(header)
            total = len(header)
            while chunk := stream.read(64 << 10):
                check_budget(self.deadline)
                total += len(chunk)
                if total > MAX_BINARY_BYTES:
                    raise InventoryLimit
                digest.update(chunk)
            final = os.fstat(stream.fileno())
            if total != info.st_size or final.st_mtime_ns != info.st_mtime_ns:
                raise ValueError
        return {"sha256": digest.hexdigest(), "size_bytes": total}

    def fingerprint(self, key_type):
        path = "etc/ssh/ssh_host_" + key_type + "_key.pub"
        algorithms = {"rsa": {b"ssh-rsa"}, "ed25519": {b"ssh-ed25519"},
                      "ecdsa": {b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384",
                                b"ecdsa-sha2-nistp521"}}[key_type]
        data = self.read(path, 8 << 10)
        if len(data.splitlines()) != 1:
            raise ValueError
        fields = data.split(None, 2)
        if len(fields) < 2 or fields[0] not in algorithms:
            raise ValueError
        algorithm = fields[0]
        blob = base64.b64decode(fields[1], validate=True)
        prefix = len(algorithm).to_bytes(4, "big") + algorithm
        if not blob.startswith(prefix) or len(blob) <= len(prefix) + 4:
            raise ValueError
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
        return {"fingerprint": "SHA256:" + digest}

    def file_present(self, path):
        try:
            self.metadata(path, stat.S_ISREG)
        except FileNotFoundError:
            return False
        return True

    def checks(self):
        yield "A01", "Container markers", "Fixed local marker metadata", \
            "Hints only; guest identity and access are UNKNOWN.", lambda: {
                "dockerenv_present": self.file_present(".dockerenv"),
                "containerenv_present": self.file_present("run/.containerenv"),
            }
        yield "A01", "Visible processes", "/proc directory metadata", \
            "Current PID namespace and permissions; no process identity.", lambda: \
            self.count_entries("proc", lambda entry: entry.name.isascii() and
                               entry.name.isdecimal() and entry.is_dir(follow_symlinks=False))
        for table in LISTENER_TABLES:
            yield "A02/A06", table.upper() + " local binds", "/proc/<self-pid>/net/" + table, \
                "Current network namespace. UDP counts unconnected binds. " + BIND_LIMIT, \
                lambda table=table: self.listeners(table)
        yield "A04", "Linux vendor release", "/usr/lib/os-release", \
            "Allowlisted vendor ID and numeric version only.", self.vendor
        yield "A04/B04/B09", "Debian-family packages", "/var/lib/dpkg/status", \
            "dpkg record only; vendor patch status and loaded NGINX modules are UNKNOWN.", self.packages
        yield "A04/B04", "Debian-family reboot marker", "/run/reboot-required", \
            "Marker only; absence does not establish patch status.", lambda: \
            {"present": self.file_present("run/reboot-required")}
        yield "A04/A08/G02", "On-disk NGINX binary fingerprint", "/usr/sbin/nginx", \
            "Root-owned executable ELF file only; provenance and running identity are UNKNOWN.", self.nginx_binary
        yield "A04/G02", "On-disk NGINX modules", "/usr/lib/nginx/modules", \
            "Regular .so file count only; built-in and loaded modules are UNKNOWN.", lambda: \
            self.count_entries("usr/lib/nginx/modules", lambda entry: entry.name.endswith(".so") and
                               entry.is_file(follow_symlinks=False))
        for path, area in (("etc/systemd/system", "Local systemd entries"),
                           ("usr/lib/systemd/system", "Vendor systemd entries"),
                           ("etc/cron.d", "System cron drop-in entries"),
                           ("etc/sudoers.d", "Sudoers drop-in entries")):
            yield ("C01" if "sudoers" in path else "C05"), area, "/" + path, \
                "Regular file count only; links, other locations and effective state excluded.", \
                lambda path=path: self.count_entries(path, lambda entry: entry.is_file(follow_symlinks=False))
        yield "C01", "Sudoers file metadata", "/etc/sudoers", \
            "Owner and mode only; grants and included policies are UNKNOWN.", self.sudo
        for key_type in ("rsa", "ecdsa", "ed25519"):
            yield "C03", "SSH " + key_type + " host fingerprint", "Fixed SSH host public key file", \
                "Fingerprint only; user keys and keys actually served are UNKNOWN.", \
                lambda key_type=key_type: self.fingerprint(key_type)


def windows_call(library, name, result, *arguments):
    # LOAD_LIBRARY_SEARCH_SYSTEM32 avoids a DLL search in the target or current directory.
    function = getattr(ctypes.WinDLL(library, use_last_error=True, winmode=0x800), name)
    function.restype = result
    function.argtypes = arguments
    return function


DWORD = ctypes.c_uint32
HANDLE = ctypes.c_void_p
POINTER = ctypes.c_void_p
BOOL = ctypes.c_int
WSTR = ctypes.c_wchar_p


class ServiceRow(ctypes.Structure):
    # The API returns service names but not command lines. Never dereference the names.
    _fields_ = [("name", POINTER), ("display_name", POINTER), ("service_type", DWORD),
                ("state", DWORD), ("other_status_fields", DWORD * 7)]


class WindowsInventory:
    def __init__(self, deadline):
        self.deadline = deadline

    def identity(self):
        current = windows_call("kernel32", "GetCurrentProcess", HANDLE)
        open_token = windows_call("advapi32", "OpenProcessToken", BOOL, HANDLE, DWORD, POINTER)
        info = windows_call("advapi32", "GetTokenInformation", BOOL,
                            HANDLE, DWORD, POINTER, DWORD, POINTER)
        close = windows_call("kernel32", "CloseHandle", BOOL, HANDLE)
        token, elevation, written = HANDLE(), DWORD(), DWORD()
        if not open_token(current(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not info(token, 20, ctypes.byref(elevation), 4, ctypes.byref(written)):
                raise ctypes.WinError(ctypes.get_last_error())
            if written.value != 4 or elevation.value not in (0, 1):
                raise ValueError
            return {"elevated": bool(elevation.value)}
        finally:
            close(token)

    def services(self):
        open_manager = windows_call("advapi32", "OpenSCManagerW", HANDLE, WSTR, WSTR, DWORD)
        close_manager = windows_call("advapi32", "CloseServiceHandle", BOOL, HANDLE)
        query = windows_call("advapi32", "EnumServicesStatusExW", BOOL,
                             HANDLE, DWORD, DWORD, DWORD, POINTER, DWORD, POINTER,
                             POINTER, POINTER, WSTR)
        manager = open_manager(None, None, 0x0004)  # Local SCM, SC_MANAGER_ENUMERATE_SERVICE
        if not manager:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            buffer = ctypes.create_string_buffer(256 << 10)
            needed, count, resume = DWORD(), DWORD(), DWORD()
            # WIN32 services only, all states. If the buffer is full, do not use partial data.
            if not query(manager, 0, 0x30, 3, buffer, len(buffer), ctypes.byref(needed),
                         ctypes.byref(count), ctypes.byref(resume), None):
                error = ctypes.get_last_error()
                if error == 234:  # ERROR_MORE_DATA
                    raise InventoryLimit
                raise ctypes.WinError(error)
            check_budget(self.deadline, count.value)
            if count.value * ctypes.sizeof(ServiceRow) > len(buffer):
                raise ValueError
            rows = (ServiceRow * count.value).from_buffer(buffer)
            return {"visible_count": count.value, "running_count": sum(row.state == 4 for row in rows)}
        finally:
            close_manager(manager)

    def listeners(self, table):
        tcp = table.startswith("tcp")
        ipv6 = table.endswith("6")
        # These layouts describe the OWNER_PID rows. The collector does not retain PIDs.
        layouts = {"tcp": "<4x4sI12x", "tcp6": "<16s4xI32x",
                   "udp": "<4sI4x", "udp6": "<16s4xI4x"}
        layout = struct.Struct(layouts[table])
        query = windows_call("iphlpapi", "GetExtendedTcpTable" if tcp else "GetExtendedUdpTable",
                             DWORD, POINTER, POINTER, BOOL, DWORD, DWORD, DWORD)
        buffer = ctypes.create_string_buffer(MAX_TABLE_BYTES)
        size = DWORD(len(buffer))
        result = query(buffer, ctypes.byref(size), False, 23 if ipv6 else 2, 3 if tcp else 1, 0)
        if result == 122:  # ERROR_INSUFFICIENT_BUFFER
            raise InventoryLimit
        if result:
            raise ctypes.WinError(result)
        count = struct.unpack_from("<I", buffer)[0]
        check_budget(self.deadline, count)
        length = 4 + count * layout.size
        if not length <= size.value <= len(buffer):
            raise ValueError
        counts = listener_counts()
        for row in layout.iter_unpack(memoryview(buffer)[4:length]):
            address, port = row
            port = ((port & 0xff) << 8) | ((port >> 8) & 0xff)
            if port:
                count_listener(counts, ipaddress.ip_address(address), port, tcp)
        return counts

    def tasks(self):
        return self.count_tasks(self.tasks_root())

    def tasks_root(self):
        directory = windows_call("kernel32", "GetSystemWindowsDirectoryW", DWORD, WSTR, DWORD)
        drive_type = windows_call("kernel32", "GetDriveTypeW", DWORD, WSTR)
        buffer = ctypes.create_unicode_buffer(260)
        size = directory(buffer, len(buffer))
        if not 0 < size < len(buffer):
            raise ValueError
        path = Path(buffer.value)
        if not re.fullmatch(r"[a-zA-Z]:", path.drive) or not path.is_absolute():
            raise ValueError
        if drive_type(path.anchor) != 3 or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise ValueError  # No mapped drives or paths subject to WOW64 redirection.
        return path / "System32" / "Tasks"

    def count_tasks(self, path):
        for directory in (*reversed(path.parents), path):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or self.is_reparse(info):
                raise ValueError
        count = rows = skipped_links = 0
        pending = [(path, 0)]
        while pending:
            directory, depth = pending.pop()
            check_budget(self.deadline, rows)
            if depth > MAX_TASK_DEPTH:
                raise InventoryLimit
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or self.is_reparse(info):
                raise ValueError
            with os.scandir(directory) as entries:
                for entry in entries:
                    rows += 1
                    check_budget(self.deadline, rows)
                    info = entry.stat(follow_symlinks=False)
                    if self.is_reparse(info):
                        skipped_links += 1
                    elif stat.S_ISDIR(info.st_mode):
                        pending.append((Path(entry.path), depth + 1))
                    elif stat.S_ISREG(info.st_mode):
                        count += 1
        return {"task_file_count": count, "skipped_links": skipped_links}

    @staticmethod
    def is_reparse(info):
        return (stat.S_ISLNK(info.st_mode) or
                bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))

    @staticmethod
    def registry(path, value=None, kind=None):
        import winreg
        access = winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
            if value is None:
                return True
            data, actual_kind = winreg.QueryValueEx(key, value)
            if actual_kind != kind:
                raise ValueError
            return data

    def firewall(self, profile):
        import winreg
        path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
        value = self.registry(path + "\\" + profile, "EnableFirewall", winreg.REG_DWORD)
        if value not in (0, 1):
            raise ValueError
        return {"stored_firewall_enabled": bool(value)}

    def build(self):
        import winreg
        path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        build = self.registry(path, "CurrentBuildNumber", winreg.REG_SZ)
        revision = self.registry(path, "UBR", winreg.REG_DWORD)
        if not re.fullmatch(r"[0-9]{1,8}", build) or not 0 <= revision <= 0xffffffff:
            raise ValueError
        return {"build": int(build), "update_build_revision": revision}

    def key_present(self, path, name):
        try:
            present = self.registry(path)
        except FileNotFoundError:
            present = False
        return {name: present}

    def checks(self):
        yield "A01", "Hyper-V guest marker", "Local Hyper-V Guest Parameters registry key", \
            "Key presence only; guest identity and access are UNKNOWN.", lambda: \
            self.key_present(r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", "key_present")
        yield "A01", "Hyper-V management service registration", "Local vmms service registry key", \
            "Registration only; guest identity and access are UNKNOWN.", lambda: \
            self.key_present(r"SYSTEM\CurrentControlSet\Services\vmms", "key_present")
        yield "A01/C02", "Windows services", "Local Service Control Manager", \
            "Visible Win32 services only; the API can omit inaccessible services.", self.services
        for table in LISTENER_TABLES:
            yield "A02/A06", table.upper() + " local binds", "Local Windows IP Helper API", \
                "UDP counts bound endpoints. " + BIND_LIMIT, lambda table=table: self.listeners(table)
        yield "C05", "Task Scheduler file metadata", r"%SystemRoot%\System32\Tasks", \
            "Visible files only; task registration and actions are UNKNOWN.", self.tasks
        for profile, key in (("domain", "DomainProfile"), ("private", "StandardProfile"),
                             ("public", "PublicProfile")):
            yield "C04/G08", "Stored firewall profile (" + profile + ")", "Local FirewallPolicy registry", \
                "Stored EnableFirewall only; effective policy, rules and active profiles are UNKNOWN.", \
                lambda key=key: self.firewall(key)
        yield "A04/B04", "Windows build and update revision", "Local CurrentVersion registry key", \
            "Recorded build only; installed update history and missing patches are UNKNOWN.", self.build
        yield "A04/B04", "Component Based Servicing reboot marker", "Local RebootPending registry key", \
            "Marker only; absence does not establish patch status.", lambda: \
            self.key_present(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
                             r"\RebootPending", "key_present")


def collect(system):
    inventory = {"scope": "CURRENT_LOCAL_HOST", "checks": []}
    backend = {"Linux": LinuxInventory, "Windows": WindowsInventory}.get(system)
    if backend is None:
        inventory.update(status="UNKNOWN", reason="Unsupported operating system")
        return inventory
    deadline = time.monotonic() + TIME_BUDGET_SECONDS
    collector = backend(deadline)

    def read(check):
        check_budget(deadline)
        metadata = check()
        check_budget(deadline)
        return metadata

    identity = observe("C01/C07", "Collector privilege", "Current local execution identity",
                       "Does not examine other accounts or effective application privileges.",
                       lambda: read(collector.identity))
    inventory["checks"].append(identity)
    if identity["status"] == "UNKNOWN" or identity["metadata"]["elevated"]:
        inventory.update(status="UNKNOWN", reason="An unprivileged execution identity is required")
        return inventory

    for controls, area, source, limit, check in collector.checks():
        inventory["checks"].append(observe(controls, area, source, limit, lambda: read(check)))
    inventory["status"] = ("PARTIAL" if any(row["status"] == "UNKNOWN" for row in inventory["checks"])
                           else "OBSERVED")
    return inventory

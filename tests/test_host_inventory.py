import base64
import ctypes
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inventory = load("host_inventory")
scanner = load("witchdog")


def deadline():
    return time.monotonic() + 10


class CollectionTests(unittest.TestCase):
    def test_unknown_rows_discard_error_details_and_allow_other_checks(self):
        backend = mock.Mock()
        backend.identity.return_value = {"elevated": False}
        backend.checks.return_value = [
            ("A01", "Denied", "local mock", "limit", mock.Mock(side_effect=PermissionError("private"))),
            ("A02", "Valid", "local mock", "limit", lambda: {"count": 0}),
        ]
        with mock.patch.object(inventory, "LinuxInventory", return_value=backend):
            result = inventory.collect("Linux")
        self.assertEqual(result["status"], "PARTIAL")
        denied, valid = result["checks"][1:]
        self.assertEqual((denied["status"], denied["evidence_class"]), ("UNKNOWN", "UNKNOWN"))
        self.assertNotIn("metadata", denied)
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual((valid["evidence_class"], valid["metadata"]), ("HOST_OBSERVED", {"count": 0}))

    def test_unsupported_or_unprivileged_identity_not_proven(self):
        result = inventory.collect("Darwin")
        self.assertEqual((result["status"], result["checks"]), ("UNKNOWN", []))
        for identity in (mock.Mock(return_value={"elevated": True}),
                         mock.Mock(side_effect=OSError("private"))):
            with self.subTest(identity=identity):
                check = mock.Mock()
                backend = SimpleNamespace(identity=identity, checks=check)
                with mock.patch.object(inventory, "WindowsInventory", return_value=backend):
                    result = inventory.collect("Windows")
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(len(result["checks"]), 1)
                check.assert_not_called()

    def test_elapsed_budget_does_not_start_next_check(self):
        first, second = mock.Mock(return_value={"count": 0}), mock.Mock()
        backend = mock.Mock()
        backend.identity.return_value = {"elevated": False}
        backend.checks.return_value = [
            ("A01", "First", "local mock", "limit", first),
            ("A02", "Second", "local mock", "limit", second),
        ]
        with (mock.patch.object(inventory, "WindowsInventory", return_value=backend),
              mock.patch.object(inventory.time, "monotonic", side_effect=[0, 1, 2, 9, 11, 12])):
            result = inventory.collect("Windows")
        first.assert_called_once()
        second.assert_not_called()
        self.assertEqual([row["status"] for row in result["checks"]], ["OBSERVED", "UNKNOWN", "UNKNOWN"])
        self.assertIn("budget", result["checks"][-1]["reason"])


class LinuxFixtureTests(unittest.TestCase):
    def setUp(self):
        self.linux = inventory.LinuxInventory(deadline(), pid=123)

    @staticmethod
    def proc_record(index, address, port, state):
        packed = ipaddress.ip_address(address).packed
        local = "".join(f"{int.from_bytes(packed[i:i+4], sys.byteorder):08X}"
                        for i in range(0, len(packed), 4))
        return f" {index}: {local}:{port:04X} {'0' * len(local)}:0000 {state} ignored\n".encode()

    def test_linux_local_bind_counts_and_vite_hint(self):
        data = b"  sl  local_address rem_address   st\n" + b"".join([
            self.proc_record(0, "::", 5173, "0A"),
            self.proc_record(1, "::ffff:127.0.0.1", 5173, "0A"),
            self.proc_record(2, "2001:db8::1", 5179, "0A"),
            self.proc_record(3, "2001:db8::2", 5174, "01"),
            self.proc_record(4, "::", 8000, "0A"),
        ])
        with mock.patch.object(self.linux, "read", return_value=data) as read:
            self.assertEqual(self.linux.listeners("tcp6"), {
                "loopback_count": 1, "wildcard_count": 2, "other_bind_count": 1,
                "vite_range_non_loopback_count": 2,
            })
            read.assert_called_once_with("proc/123/net/tcp6", inventory.MAX_TABLE_BYTES)
        data = b"sl local_address rem_address st\n" + b"".join([
            self.proc_record(0, "192.0.2.1", 5173, "07"),
            self.proc_record(1, "192.0.2.1", 53, "01"),
        ])
        with mock.patch.object(self.linux, "read", return_value=data):
            self.assertEqual(self.linux.listeners("udp")["other_bind_count"], 1)
            self.assertEqual(self.linux.listeners("udp")["vite_range_non_loopback_count"], 0)

    def test_linux_malformed_and_over_budget_tables(self):
        data = b"sl local_address rem_address st\n"
        data += self.proc_record(0, "127.0.0.1", 53, "0A")
        data += self.proc_record(1, "127.0.0.1", 53, "0A")
        with (mock.patch.object(self.linux, "read", return_value=data),
              mock.patch.object(inventory, "MAX_ROWS", 1)):
            with self.assertRaises(inventory.InventoryLimit):
                self.linux.listeners("tcp")
        with mock.patch.object(self.linux, "read", return_value=data + b"truncated"):
            with self.assertRaises(ValueError):
                self.linux.listeners("tcp")

    def test_vendor_and_package_allowlist(self):
        vendor = b'NAME="private vendor string"\nID=debian\nVERSION_ID="12"\n'
        with mock.patch.object(self.linux, "read", return_value=vendor):
            self.assertEqual(self.linux.vendor(), {"vendor_id": "debian", "version_id": "12"})
        data = (b"Package: private-internal-app\nStatus: install ok installed\nVersion: 99\n\n"
                b"Package: nginx\nStatus: install ok installed\nVersion: 1.22.1-9+deb12u4\n"
                b"Description: private application name\n\n"
                b"Package: libnginx-mod-http-geoip\nStatus: install ok installed\n"
                b"Version: 1:1.22.1-9+deb12u4\n\n"
                b"Package: nginx-extras\nStatus: deinstall ok config-files\nVersion: 0.1\n")
        with mock.patch.object(self.linux, "read", return_value=data):
            self.assertEqual(self.linux.packages(), {
                "installed_count": 3, "nginx_package_builds": [
                    {"package": "libnginx-mod-http-geoip", "version": "1:1.22.1-9+deb12u4"},
                    {"package": "nginx", "version": "1.22.1-9+deb12u4"},
                ],
            })

    def test_ssh_public_host_key_fingerprint_only(self):
        algorithm = b"ssh-ed25519"
        key = struct.pack(">I", len(algorithm)) + algorithm + struct.pack(">I", 32) + b"\x01" * 32
        encoded = base64.b64encode(key)
        with mock.patch.object(self.linux, "read", return_value=algorithm + b" " + encoded
                               + b" synthetic comment\n") as read:
            result = self.linux.fingerprint("ed25519")
            read.assert_called_once_with("etc/ssh/ssh_host_ed25519_key.pub", 8192)
        expected = base64.b64encode(hashlib.sha256(key).digest()).decode("ascii").rstrip("=")
        self.assertEqual(result, {"fingerprint": "SHA256:" + expected})
        with mock.patch.object(self.linux, "read", return_value=b"ssh-ed25519 YWJj fake\n"):
            with self.assertRaises(ValueError):
                self.linux.fingerprint("ed25519")

    def test_linux_nginx_disk_fingerprint_requires_bounded_executable_elf(self):
        data = b"\x7fELF\x02\x01" + b"\x00" * 10 + b"\x03\x00\x3e\x00" + b"\x00" * 64
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0,
                               st_size=len(data), st_mtime_ns=1)
        stream = io.BytesIO(data)
        with (mock.patch.object(self.linux, "open_file", return_value=nullcontext((stream, info))) as read,
              mock.patch.object(inventory.os, "fstat", return_value=info),
              mock.patch.object(stream, "fileno", return_value=0)):
            self.assertEqual(self.linux.nginx_binary(), {
                "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
            })
            read.assert_called_once_with("usr/sbin/nginx")
        with mock.patch.object(self.linux, "open_file",
                               return_value=nullcontext((io.BytesIO(b"Pretend secret"), info))):
            with self.assertRaises(ValueError):
                self.linux.nginx_binary()
        with (mock.patch.object(self.linux, "open_file",
                                return_value=nullcontext((io.BytesIO(data), info))),
              mock.patch.object(inventory, "MAX_BINARY_BYTES", 32)):
            with self.assertRaises(inventory.InventoryLimit):
                self.linux.nginx_binary()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux descriptor APIs required")
    def test_descriptor_traversal_rejects_links_and_large_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "fixture-only"
            outside.mkdir()
            (outside / "no-read").write_text("synthetic private data")
            (root / "etc").mkdir()
            (root / "etc" / "link").symlink_to(outside, target_is_directory=True)
            (root / "etc" / "key.pub").symlink_to(outside / "no-read")
            (root / "etc" / "large").write_bytes(b"a" * 32)
            linux = inventory.LinuxInventory(deadline(), root)
            with self.assertRaises(OSError):
                linux.read("etc/link/no-read", 128)
            with self.assertRaises(ValueError):
                linux.read("etc/key.pub", 128)
            with self.assertRaises(inventory.InventoryLimit):
                linux.read("etc/large", 31)
            self.assertEqual(linux.count_entries("etc", lambda entry: entry.is_file(follow_symlinks=False)),
                             {"entry_count": 1})

    def test_linux_privilege_is_reported_without_ids_or_capabilities(self):
        with (mock.patch.object(self.linux, "read", return_value=b"CapEff:\t0000000000000001\n"),
              mock.patch.object(inventory.os, "getuid", create=True, return_value=1000),
              mock.patch.object(inventory.os, "geteuid", create=True, return_value=1000),
              mock.patch.object(inventory.os, "getgid", create=True, return_value=1000),
              mock.patch.object(inventory.os, "getegid", create=True, return_value=1000)):
            self.assertEqual(self.linux.identity(), {"elevated": True})


class WindowsFixtureTests(unittest.TestCase):
    def setUp(self):
        self.windows = inventory.WindowsInventory(deadline())

    def test_service_api_uses_local_read_only_flags_and_counts_states(self):
        def query(handle, info, service_type, state, buffer, size, needed, count, resume, group):
            self.assertEqual((handle, info, service_type, state, group), (7, 0, 0x30, 3, None))
            self.assertEqual(resume._obj.value, 0)
            self.assertEqual(size, 256 << 10)
            rows = (inventory.ServiceRow * 2).from_buffer(buffer)
            rows[0].name = rows[1].name = 1  # Simulate name pointers that must never be dereferenced.
            rows[0].state = 4
            rows[1].state = 1
            count._obj.value = 2
            return True

        local = mock.Mock(return_value=7)
        close = mock.Mock()
        functions = {"OpenSCManagerW": local, "CloseServiceHandle": close, "EnumServicesStatusExW": query}
        with mock.patch.object(inventory, "windows_call", side_effect=lambda _, name, *args: functions[name]):
            self.assertEqual(self.windows.services(), {"visible_count": 2, "running_count": 1})
        local.assert_called_once_with(None, None, 0x0004)
        close.assert_called_once_with(7)

    def test_native_privilege_check_uses_current_query_token_only(self):
        def open_token(handle, access, token):
            self.assertEqual((handle, access), (12, 8))
            token._obj.value = 34
            return True

        def query(token, info_class, info, size, written):
            self.assertEqual((token.value, info_class, size), (34, 20, 4))
            info._obj.value = 0
            written._obj.value = 4
            return True

        close = mock.Mock()
        functions = {"GetCurrentProcess": lambda: 12, "OpenProcessToken": open_token,
                     "GetTokenInformation": query, "CloseHandle": close}
        with mock.patch.object(inventory, "windows_call", side_effect=lambda _, name, *args: functions[name]):
            self.assertEqual(self.windows.identity(), {"elevated": False})
        self.assertEqual(close.call_args.args[0].value, 34)

    def test_native_listener_layouts_and_metadata_projection(self):
        addr4 = ipaddress.ip_address("192.0.2.1").packed
        addr6 = ipaddress.ip_address("::ffff:127.0.0.1").packed
        port = int.from_bytes((5173).to_bytes(2, "big"), "little")
        rows = {
            "tcp": (2, 3, struct.pack("<I4sI4sII", 2, addr4, port, b"\0" * 4, 0, 123)),
            "tcp6": (23, 3, struct.pack("<16sII16sIIII", addr6, 0, port, b"\0" * 16, 0, 0, 2, 123)),
            "udp": (2, 1, struct.pack("<4sII", addr4, port, 123)),
            "udp6": (23, 1, struct.pack("<16sIII", b"\0" * 16, 0, port, 123)),
        }
        for table, (family, table_type, row) in rows.items():
            with self.subTest(table=table):
                data = struct.pack("<I", 2) + row * 2

                def query(buffer, size, sort, actual_family, actual_table, reserved):
                    self.assertEqual((sort, actual_family, actual_table, reserved),
                                     (False, family, table_type, 0))
                    ctypes.memmove(buffer, data, len(data))
                    size._obj.value = len(data)
                    return 0

                with mock.patch.object(inventory, "windows_call", return_value=query) as api:
                    result = self.windows.listeners(table)
                self.assertEqual(api.call_args.args[:2], (
                    "iphlpapi", "GetExtendedTcpTable" if table.startswith("tcp") else "GetExtendedUdpTable",
                ))
                self.assertEqual(result, {
                    "loopback_count": 2 if table == "tcp6" else 0,
                    "wildcard_count": 2 if table == "udp6" else 0,
                    "other_bind_count": 2 if table in ("tcp", "udp") else 0,
                    "vite_range_non_loopback_count": 2 if table == "tcp" else 0,
                })

    def test_native_table_refuses_truncated_or_oversized_output(self):
        def truncated(buffer, size, *_):
            ctypes.memmove(buffer, b"\x02\0\0\0", 4)
            size._obj.value = 4
            return 0

        with mock.patch.object(inventory, "windows_call", return_value=truncated):
            with self.assertRaises(ValueError):
                self.windows.listeners("tcp")
        with mock.patch.object(inventory, "windows_call", return_value=lambda *_: 122):
            with self.assertRaises(inventory.InventoryLimit):
                self.windows.listeners("tcp")

    def test_local_task_metadata_does_not_open_files_and_skips_reparse_points(self):
        registry = mock.Mock()
        fake_task = SimpleNamespace(stat=lambda **_: SimpleNamespace(st_mode=stat.S_IFREG))
        fake_link = SimpleNamespace(stat=lambda **_: SimpleNamespace(
            st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT))
        registry.__enter__ = mock.Mock(return_value=iter([fake_task, fake_link]))
        registry.__exit__ = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(inventory.os, "scandir", return_value=registry) as list_entries:
                self.assertEqual(self.windows.count_tasks(Path(tmp).resolve()),
                                 {"task_file_count": 1, "skipped_links": 1})
        list_entries.assert_called_once()

    def test_windows_registry_scope_and_type_projection(self):
        registry = mock.MagicMock()
        registry.KEY_QUERY_VALUE, registry.KEY_WOW64_64KEY = 1, 256
        registry.REG_DWORD, registry.REG_SZ = 4, 1
        with mock.patch.dict(sys.modules, {"winreg": registry}):
            registry.QueryValueEx.return_value = (1, registry.REG_DWORD)
            self.assertEqual(self.windows.firewall("PublicProfile"), {"stored_firewall_enabled": True})
            registry.OpenKey.assert_called_once_with(
                registry.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
                0, 257,
            )
            registry.QueryValueEx.side_effect = [("26100", registry.REG_SZ), (1234, registry.REG_DWORD)]
            self.assertEqual(self.windows.build(), {"build": 26100, "update_build_revision": 1234})
            registry.QueryValueEx.side_effect = None
            registry.QueryValueEx.return_value = ("1", registry.REG_SZ)
            with self.assertRaises(ValueError):
                self.windows.firewall("PublicProfile")


class ScannerIntegrationTests(unittest.TestCase):
    def test_cli_requires_exact_opt_in_flag(self):
        command = ["witchdog.py", "scan", "--root", "fixtures", "--output", "results"]
        with mock.patch.object(scanner, "scan", return_value=0) as scan:
            for flag, value in (([], False), (["--host-inventory"], True)):
                with mock.patch.object(sys, "argv", command + flag):
                    self.assertEqual(scanner.main(), 0)
                scan.assert_called_with(Path("fixtures"), Path("results"), 25,
                                        include_inventory=value, database=None, source_sast=False,
                                        include_git_provenance=False, intel_dir=None,
                                        intel_max_age_hours=None,
                                        budgets=scanner.normalize_budgets(None),
                                        features=None)
            with (mock.patch.object(sys, "argv", command + ["--host-inv"]), redirect_stderr(io.StringIO()),
                  self.assertRaises(SystemExit) as error):
                scanner.main()
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(scan.call_count, 2)

    def test_scan_keeps_runtime_and_source_evidence_separate(self):
        guard = mock.Mock()
        guard.scan_home.return_value = {"status": "NOT_DETECTED_IN_CHECKED_PATHS"}
        result = {"scope": "CURRENT_LOCAL_HOST", "status": "PARTIAL", "checks": [
            {"area": "Windows services", "controls": "A01", "source": "Fixture",
             "status": "OBSERVED", "evidence_class": "HOST_OBSERVED",
             "metadata": {"running_count": 2}, "limit": "Fixture only"},
        ]}
        backend = mock.Mock()
        backend.collect.return_value = result
        source = {"repo": "fixture", "evidence_class": "SOURCE_DECLARED", "findings": []}
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(scanner.platform, "system", return_value="Windows"),
              mock.patch.object(scanner.platform, "release", return_value="fixture"),
              mock.patch.object(scanner.platform, "machine", return_value="fixture"),
              mock.patch.object(scanner.os, "getenv", return_value=""),
              mock.patch.object(scanner.shutil, "which", return_value=None),
              mock.patch.object(scanner, "developer_guard_module", return_value=guard),
              mock.patch.object(scanner, "dependency_audit", return_value=None),
              mock.patch.object(scanner, "intel_status", return_value={
                  "status": "CURRENT", "signature_status": "VERIFIED",
                  "source": "BUNDLED", "updated_utc": "2026-12-10T00:00:00+00:00",
                  "issued_utc": None, "age_hours": 1.0, "advisories": 0,
                  "kev": 0, "zero_wire": 0, "manifest_sha256": None,
                  "epss_scores": None, "npm_ranges": None, "reason": ""}),
              mock.patch.object(scanner, "trusted_module", return_value=backend) as load_backend,
              mock.patch.object(scanner, "inspect", return_value=source),
              redirect_stdout(io.StringIO())):
            root = Path(tmp)
            (root / "fixture" / ".git").mkdir(parents=True)
            self.assertEqual(scanner.scan(root, root / "default", 25), 0)
            baseline = json.loads((root / "default" / "scan.json").read_text(encoding="utf-8"))
            self.assertNotIn("inventory", baseline["host"])
            load_backend.assert_not_called()
            self.assertEqual(scanner.scan(root, root / "opt-in", 25, include_inventory=True), 2)
            load_backend.assert_called_once_with("host_inventory")
            backend.collect.assert_called_once_with("Windows")
            data = json.loads((root / "opt-in" / "scan.json").read_text(encoding="utf-8"))
            report = (root / "opt-in" / "report.md").read_text(encoding="utf-8")
        self.assertEqual(data["host"]["inventory"], result)
        self.assertEqual(data["host"]["running_services"], "HOST_OBSERVED")
        self.assertEqual(data["repos"][0]["evidence_class"], "SOURCE_DECLARED")
        self.assertEqual(data["deployed_runtime"]["evidence_class"], "UNKNOWN")
        self.assertIn("## Deployed runtime\n\n**UNKNOWN**", report)
        self.assertIn('HOST_OBSERVED. `Fixture`. `{"running_count": 2}`', report)
        self.assertNotIn("LIVE_VERIFIED", report)


if __name__ == "__main__":
    unittest.main()

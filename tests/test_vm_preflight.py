"""Offline tests with synthetic records. No host or provider is needed."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import vm_preflight
import witchdog


def records(backend="hyperv"):
    identity = {
        "schema_version": 1, "backend": backend, "job_id": "job-test",
        "host_id": "host-test", "owner_id": "owner-test",
    }
    job = {
        **identity,
        "approval_ref": "approval-test",
        "hypervisor": {
            "tool": "powershell" if backend == "hyperv" else "virsh",
            "access_ref": "access-test",
        },
        "capacity": {
            "requested": {"vcpus": 1, "memory_mib": 1024, "disk_gib": 10},
            "available": {"vcpus": 2, "memory_mib": 2048, "disk_gib": 20},
        },
        "image": {"digest": "sha256:" + "a" * 64, "signature_ref": "signature-test"},
        "repository": {"id": "repo-test", "commit_sha": "b" * 40, "read_token_ref": "token-ref-test"},
        "network": {"egress_policy_ref": "egress-test", "production_network": False},
        "ttl_minutes": 30,
        "cost": {"currency": "USD", "expected_minor_units": 10, "limit_minor_units": 50},
        "cleanup": {"authority_ref": "cleanup-test", "evidence_hold": False},
    }
    vm = {**identity, "vm_id": "vm-test"}
    creation = {**vm, "created_at_utc": "2026-12-02T10:00:00Z", "creation_ref": "create-test"}
    receipt = {
        **vm, "destroyed_at_utc": "2026-12-02T10:01:00Z", "destruction_ref": "destroy-test",
        "absent_observed_at_utc": "2026-12-02T10:02:00Z", "absence_ref": "absence-test",
    }
    return job, creation, receipt


class VMPreflightTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write(self, name, record):
        path = self.directory / (name + ".json")
        path.write_text(json.dumps(record), encoding="utf-8")
        return path

    def cli(self, backend="hyperv", job_path=None, creation_path=None, receipt_path=None):
        args = ["witchdog.py", "preflight", "--backend", backend]
        for flag, path in (("--job", job_path), ("--creation-record", creation_path),
                           ("--cleanup-receipt", receipt_path)):
            if path is not None:
                args.extend((flag, str(path)))
        output = io.StringIO()
        with (mock.patch.object(sys, "argv", args),
              mock.patch.object(witchdog, "host", side_effect=AssertionError("Host probe")),
              mock.patch.object(subprocess, "Popen", side_effect=AssertionError("External command")),
              contextlib.redirect_stdout(output)):
            self.assertEqual(witchdog.main(), 2)
        report = json.loads(output.getvalue())
        self.assertEqual(report["verdict"], "HOLD")
        self.assertIs(report["vm_created"], False)
        self.assertEqual(report["evidence"]["independent_verification"], "NOT_PERFORMED")
        return report["evidence"]

    def check_records(self, backend, job, creation, receipt):
        return self.cli(backend, self.write("job", job), self.write("creation", creation),
                        self.write("receipt", receipt))

    def test_no_records(self):
        evidence = self.cli()
        for name in ("job", "creation_record", "cleanup_receipt"):
            self.assertEqual(evidence[name]["structure"], "MISSING")
        for name in ("job_consistency", "cleanup_consistency"):
            self.assertEqual(evidence[name]["status"], "NOT_CHECKED")

    def test_complete_records_stay_unverified_on_each_backend(self):
        for backend in ("hyperv", "libvirt"):
            with self.subTest(backend=backend):
                evidence = self.check_records(backend, *records(backend))
                for name in ("job", "creation_record", "cleanup_receipt"):
                    self.assertEqual(evidence[name], {"structure": "SUPPLIED", "issues": []})
                for name in ("job_consistency", "cleanup_consistency"):
                    self.assertEqual(evidence[name], {"status": "CONSISTENT", "issues": []})

    def test_job_limits_and_backend_conflicts(self):
        job, creation, receipt = records()
        job["capacity"]["available"]["vcpus"] = 0
        job["cost"]["expected_minor_units"] = 51
        job["hypervisor"]["tool"] = "virsh"
        evidence = self.check_records("libvirt", job, creation, receipt)
        self.assertEqual(evidence["job"]["structure"], "SUPPLIED")
        self.assertEqual(evidence["job_consistency"]["status"], "CONFLICTING")
        self.assertEqual(len(evidence["job_consistency"]["issues"]), 4)
        self.assertEqual(evidence["cleanup_consistency"]["status"], "CONFLICTING")

    def test_invalid_fields_are_reported_without_reflecting_values_or_unknown_keys(self):
        job, _, _ = records()
        job["ttl_minutes"] = True
        job["network"]["production_network"] = True
        job["repository"]["commit_sha"] = "main"
        job["repository"]["read_token_ref"] = "sensitive-synthetic"
        job["repository"]["sensitive-synthetic"] = "unexpected"
        del job["image"]["signature_ref"]
        evidence = self.cli(job_path=self.write("job", job))
        self.assertEqual(evidence["job"]["structure"], "INVALID")
        self.assertEqual(evidence["job"]["issues"], [
            "image.signature_ref is missing",
            "repository contains unknown fields",
            "repository.commit_sha has an invalid value",
            "network.production_network has an invalid value",
            "ttl_minutes has an invalid value",
        ])
        self.assertNotIn("sensitive-synthetic", json.dumps(evidence))

    def test_unreadable_oversized_and_malformed_records(self):
        path = self.directory / "receipt.json"
        self.assertEqual(self.cli(receipt_path=path)["cleanup_receipt"]["structure"], "INVALID")
        for raw in (b"{", b"[]", b"\xff", b'{"a": {"id": 1, "id": 2}}',
                    b"[" * 5_000 + b"]" * 5_000, b" " * (vm_preflight.MAX_RECORD_BYTES + 1)):
            with self.subTest(size=len(raw), prefix=raw[:16]):
                path.write_bytes(raw)
                result = self.cli(receipt_path=path)
                self.assertEqual(result["cleanup_receipt"]["structure"], "INVALID")

    def test_unbound_receipt_is_supplied_only(self):
        job, _, receipt = records()
        evidence = self.cli(job_path=self.write("job", job), receipt_path=self.write("receipt", receipt))
        self.assertEqual(evidence["cleanup_receipt"]["structure"], "SUPPLIED")
        self.assertEqual(evidence["cleanup_consistency"]["status"], "NOT_CHECKED")

    def test_receipt_must_match_job_and_creation_record(self):
        for name in ("backend", "owner_id", "host_id", "job_id", "vm_id"):
            with self.subTest(name=name):
                job, creation, receipt = records()
                receipt[name] = "libvirt" if name == "backend" else "different"
                evidence = self.check_records("hyperv", job, creation, receipt)
                self.assertEqual(evidence["cleanup_receipt"]["structure"], "SUPPLIED")
                self.assertEqual(evidence["cleanup_consistency"]["status"], "CONFLICTING")
                self.assertIn(name, evidence["cleanup_consistency"]["issues"][0])

    def test_cleanup_chronology_and_evidence_hold(self):
        job, creation, receipt = records()
        job["cleanup"]["evidence_hold"] = True
        receipt["absent_observed_at_utc"] = "2026-12-02T10:00:00Z"
        evidence = self.check_records("hyperv", job, creation, receipt)
        self.assertEqual(evidence["cleanup_consistency"]["status"], "CONFLICTING")
        self.assertEqual(evidence["cleanup_consistency"]["issues"], [
            "Creation, destruction, and absence claims are out of order",
            "Destruction claim conflicts with the job's evidence hold",
        ])
        receipt["destroyed_at_utc"] = "2026-02-30T10:01:00Z"
        evidence = self.check_records("hyperv", job, creation, receipt)
        self.assertEqual(evidence["cleanup_receipt"]["structure"], "INVALID")
        self.assertEqual(evidence["cleanup_consistency"]["status"], "NOT_CHECKED")


if __name__ == "__main__":
    unittest.main()

"""Check that model diagnostics do not disclose raw logs."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from intel_model_diagnostic import TAIL_BYTES, diagnostic, read_tail
sys.path.pop(0)


class IntelModelDiagnosticTests(unittest.TestCase):
    def test_timeout_reports_budget_even_without_model_output(self):
        notice = diagnostic(124, 300, 301, "")
        self.assertIn("timed out after a 300-second budget", notice)
        self.assertIn("exit 124", notice)
        self.assertIn("no recognized diagnostic signal", notice)

    def test_killed_is_not_reported_as_confirmed_oom(self):
        notice = diagnostic(137, 300, 310, "")
        self.assertIn("runner kill is possible", notice)
        self.assertNotIn("memory", notice)

    def test_runtime_signals_are_reported_without_raw_log_fragments(self):
        notice = diagnostic(1, 300, 12, "cannot allocate memory: PRIVATE_TEXT\nFailed to load model")
        self.assertIn("memory allocation failure reported", notice)
        self.assertIn("model load or runner failure reported", notice)
        self.assertNotIn("PRIVATE_TEXT", notice)

    def test_only_reads_the_tail_and_ignores_missing_logs(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.log"
            self.assertEqual(read_tail(path), "")
            path.write_bytes(b"old" + b" " * TAIL_BYTES + b"end")
            tail = read_tail(path)
            self.assertEqual(len(tail), TAIL_BYTES)
            self.assertTrue(tail.endswith("end"))
            self.assertNotIn("old", tail)

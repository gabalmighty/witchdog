"""Test the daily intelligence packet without a network or model."""

import datetime as dt
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import intel_brief as brief
import validate_intel as validator
sys.path.pop(0)

UTC = dt.timezone.utc
END = dt.datetime(2026, 12, 2, 1, 17, tzinfo=UTC)


def kev(cve, due_date="2026-12-20"):
    return {
        "id": f"cisa-kev:{cve}", "cve": cve, "source": "cisa-kev",
        "source_kind": "KNOWN_EXPLOITED", "url": validator.KEV_CATALOG,
        "title": "Public advisory fixture", "published": "2026-12-01",
        "summary": "", "vendor": "Vendor", "product": "Product",
        "required_action": "Fixture action", "due_date": due_date,
    }


def wire(item, title="Untrusted feed title"):
    return {
        "id": f"zero-wire:{item}", "source": "cloudflare-zero-wire",
        "source_kind": "CURATED_NEWS_NOT_PATCH_AUTHORITY",
        "url": "https://blog.cloudflare.com/fixture/",
        "title": title, "published": "2026-12-01",
        "summary": "Untrusted feed text is excluded from the packet.",
    }


def snapshot(*items):
    return {
        "schema_version": 1, "sources": [validator.ZERO_WIRE, validator.CISA_KEV],
        "advisories": list(items),
    }


class IntelBriefTests(unittest.TestCase):
    def test_windows_are_fixed_when_run_is_delayed(self):
        day = dt.timedelta(days=1)
        self.assertEqual(brief.window(END + dt.timedelta(hours=7)), (END - day, END))
        self.assertEqual(brief.window(END - dt.timedelta(seconds=1)), (END - 2 * day, END - day))
        self.assertEqual(brief.window(END), (END - day, END))

    def test_counts_changes_and_ignores_raw_feed_text(self):
        unchanged = kev("CVE-2026-9001")
        removed = kev("CVE-2026-9002")
        new = kev("CVE-2026-9003")
        updated = kev("CVE-2026-9001", due_date="2026-12-22")
        before = snapshot(unchanged, removed, wire("a"), wire("b"))
        after = snapshot(new, updated, wire("a", title="Untrusted replacement"), wire("c"))
        changes = brief.compare(before, after)
        self.assertEqual(changes["cisa-kev"], {
            "added": 1, "updated": 1, "removed": 1, "new_cves": ["CVE-2026-9003"],
        })
        self.assertEqual(changes["cloudflare-zero-wire"], {"added": 1, "updated": 1, "removed": 1})
        packet = brief.brief(END, changes)
        self.assertEqual(set(packet["choices"]), {"kev", "catalog", "news"})
        self.assertIn("CVE-2026-9003", packet["brief"])
        self.assertNotIn("Untrusted", json.dumps(packet))

    def test_no_changes_ignores_reordering_and_snapshot_timestamp(self):
        a, b = kev("CVE-2026-9001"), wire("a")
        before = snapshot(a, b)
        after = {**snapshot(b, a), "updated_utc": "2026-12-02T00:00:00+00:00"}
        packet = brief.brief(END, brief.compare(before, after))
        self.assertEqual(packet["choices"], {})
        self.assertIn("No changes", packet["brief"])

    def test_lead_choices_only_include_applicable_categories(self):
        row = kev("CVE-2026-9001")
        packet = brief.brief(END, brief.compare(snapshot(row, wire("a")), snapshot(row, wire("b"))))
        self.assertEqual(set(packet["choices"]), {"news"})

    def test_cve_sample_is_bounded_even_for_oversized_identifiers(self):
        rows = (kev("CVE-2026-9001"), wire("a"))
        added = [kev("CVE-2026-" + str(i)) for i in range(9100, 9110)]
        added.append(kev("CVE-2026-" + "1" * 500))
        kev_changes = brief.compare(snapshot(*rows), snapshot(*rows, *added))["cisa-kev"]
        self.assertEqual(kev_changes["added"], 11)
        self.assertEqual(len(kev_changes["new_cves"]), 8)
        self.assertTrue(all(len(cve) == 13 for cve in kev_changes["new_cves"]))

    def test_rejects_snapshots_missing_either_source(self):
        row = kev("CVE-2026-9001")
        with self.assertRaises(ValueError):
            brief.compare(snapshot(row), snapshot(row, wire("a")))

    def test_snapshot_path_is_selected_by_first_parent_and_cutoff(self):
        sha = "1" * 40
        with mock.patch.object(brief, "git", side_effect=[sha.encode(), b"10\n", b"fixture"]) as git:
            self.assertEqual(brief.snapshot_at(END), b"fixture")
        self.assertEqual(git.call_args_list[0].args, (
            "rev-list", "--first-parent", "-1", "--before=2026-12-02T01:17:00+00:00", "HEAD",
        ))
        self.assertEqual(git.call_args.args, ("show", f"{sha}:data/intel/latest.json"))

    def test_rejects_large_snapshot_before_loading_the_blob(self):
        with mock.patch.object(brief, "git", side_effect=[b"1" * 40, b"8000001"]) as git:
            with self.assertRaises(ValueError):
                brief.snapshot_at(END)
        self.assertEqual(git.call_count, 2)

    def test_synthetic_test_does_not_read_git(self):
        with mock.patch.object(brief, "git") as git, mock.patch("builtins.print") as emit:
            self.assertEqual(brief.main(["--synthetic"]), 0)
        git.assert_not_called()
        payload = json.loads(emit.call_args.args[0])
        self.assertIn("synthetic data", payload["brief"])
        self.assertEqual(set(payload["choices"]), {"kev", "news"})

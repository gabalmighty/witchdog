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

    def test_manual_window_ends_at_run_time(self):
        now = END + dt.timedelta(hours=7, minutes=10)
        self.assertEqual(brief.window(now, latest=True), (now - dt.timedelta(days=1), now))

    def test_counts_changes_and_excludes_raw_feed_text_from_model(self):
        unchanged = kev("CVE-2026-9001")
        removed = kev("CVE-2026-9002")
        new = kev("CVE-2026-9003")
        updated = kev("CVE-2026-9001", due_date="2026-12-22")
        before = snapshot(unchanged, removed, wire("a"), wire("b"))
        after = snapshot(new, updated, wire("a", title="Untrusted replacement"), wire("c"))
        changes, details = brief.compare(before, after)
        self.assertEqual(changes["cisa-kev"], {
            "total": 2, "added": 1, "updated": 1, "removed": 1, "new_cves": ["CVE-2026-9003"],
        })
        self.assertEqual(changes["cloudflare-zero-wire"], {"total": 2, "added": 1, "updated": 1, "removed": 1})
        packet = brief.brief(END - dt.timedelta(days=1), END, changes, details)
        self.assertEqual(set(packet["model"]["choices"]), {"kev", "catalog", "news"})
        self.assertIn("09:17 (Manila)", packet["header"])
        self.assertIn("CVE-2026-9003", packet["sections"][0])
        self.assertIn("Vendor Product", packet["sections"][0])
        self.assertIn("CISA due 2026-12-22", packet["sections"][0])
        self.assertIn("Untrusted replacement", packet["sections"][1])
        self.assertNotIn("Untrusted", json.dumps(packet["model"]))
        self.assertNotIn("Synthetic", json.dumps(packet))

    def test_telegram_escapes_feed_fields_and_limits_links(self):
        old = snapshot(kev("CVE-2026-9001"), wire("a"))
        hostile = wire("b", title='News <b> & "links"')
        hostile["url"] = 'https://blog.cloudflare.com/article/"<b>?q=offsite#anchor'
        new_kev = {**kev("CVE-2026-9002"), "product": "<b> & product"}
        packet = brief.brief(END - dt.timedelta(days=1), END, *brief.compare(
            old, snapshot(*old["advisories"], hostile, new_kev)
        ))
        kev_html, news_html = packet["sections"]
        self.assertIn("Vendor &lt;b&gt; &amp; product", kev_html)
        self.assertIn('href="https://nvd.nist.gov/vuln/detail/CVE-2026-9002"', kev_html)
        self.assertIn("News &lt;b&gt; &amp; &quot;links&quot;", news_html)
        self.assertIn('href="https://blog.cloudflare.com/article/&quot;&lt;b&gt;"', news_html)
        self.assertNotIn("offsite", news_html)

    def test_detail_budget_keeps_counts_and_reports_omissions(self):
        old = snapshot(kev("CVE-2026-9001"), wire("a"))
        news = [{**wire(str(i), title="&" * 180),
                 "url": "https://blog.cloudflare.com/" + ("&" * 460) + str(i)} for i in range(5)]
        packet = brief.brief(END - dt.timedelta(days=1), END, *brief.compare(
            old, snapshot(*old["advisories"], *news)
        ))
        self.assertIn("5 added", packet["sections"][1])
        self.assertIn("5 more new or updated entries", packet["sections"][1])
        self.assertLess(len("\n".join(packet["sections"]).encode("utf-16-le")) // 2, 3400)

    def test_no_changes_ignores_reordering_and_snapshot_timestamp(self):
        a, b = kev("CVE-2026-9001"), wire("a")
        before = snapshot(a, b)
        after = {**snapshot(b, a), "updated_utc": "2026-12-02T00:00:00+00:00"}
        packet = brief.brief(END - dt.timedelta(days=1), END, *brief.compare(before, after))
        self.assertEqual(packet["model"]["choices"], {})
        self.assertIn("No changes", packet["header"])
        self.assertTrue(all("1 in snapshot" in section for section in packet["sections"]))

    def test_lead_choices_only_include_applicable_categories(self):
        row = kev("CVE-2026-9001")
        packet = brief.brief(END - dt.timedelta(days=1), END,
                             *brief.compare(snapshot(row, wire("a")), snapshot(row, wire("b"))))
        self.assertEqual(set(packet["model"]["choices"]), {"news"})

    def test_cve_sample_is_bounded_even_for_oversized_identifiers(self):
        rows = (kev("CVE-2026-9001"), wire("a"))
        added = [kev("CVE-2026-" + str(i)) for i in range(9100, 9110)]
        added.append(kev("CVE-2026-" + "1" * 500))
        changes, _ = brief.compare(snapshot(*rows), snapshot(*rows, *added))
        kev_changes = changes["cisa-kev"]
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

    def test_manual_run_reads_real_git_snapshots(self):
        row = kev("CVE-2026-9001")
        before = json.dumps(snapshot(row, wire("a"))).encode()
        after = json.dumps(snapshot(row, wire("a"), kev("CVE-2026-9002"))).encode()
        with mock.patch.object(brief, "snapshot_at", side_effect=[before, after]) as read, \
                mock.patch.object(brief, "window", return_value=(END - dt.timedelta(days=1), END)) as window, \
                mock.patch("builtins.print") as emit:
            self.assertEqual(brief.main(["--latest"]), 0)
        self.assertTrue(window.call_args.kwargs["latest"])
        self.assertEqual(read.call_count, 2)
        payload = json.loads(emit.call_args.args[0])
        self.assertIn("CVE-2026-9002", payload["sections"][0])
        self.assertEqual(set(payload["model"]["choices"]), {"kev"})

    def test_kev_alert_ignores_news_cosmetic_changes_and_removals_alone(self):
        row = kev("CVE-2026-9001")
        before = snapshot(row, kev("CVE-2026-9002"), wire("a"))
        after = snapshot({**row, "title": "Edited title"}, wire("b"))
        packet = brief.brief(END - dt.timedelta(days=1), END,
                             *brief.compare(before, after, material_kev=True), kev_only=True)
        self.assertEqual(packet["model"]["choices"], {})
        self.assertNotIn("cloudflare-zero-wire", packet["model"]["changes"])
        self.assertIn("No new or materially updated", packet["header"])

    def test_published_push_uses_exact_ancestors_and_alerts_on_material_edits(self):
        before, after = "1" * 40, "2" * 40
        row = kev("CVE-2026-9001")
        snapshots = [snapshot(row, wire("a")), snapshot({**row, "required_action": "Revised action"}, wire("a"))]
        encoded = [json.dumps(item).encode() for item in snapshots]
        with mock.patch.object(brief, "git", side_effect=[after.encode(), b""]) as git, \
                mock.patch.object(brief, "snapshot_for_commit", side_effect=encoded) as load, \
                mock.patch("builtins.print") as emit:
            self.assertEqual(brief.main(["--published", before, after]), 0)
        git.assert_called_with("merge-base", "--is-ancestor", before, after)
        self.assertEqual([call.args[0] for call in load.call_args_list], [before, after])
        payload = json.loads(emit.call_args.args[0])
        self.assertEqual(set(payload["model"]["choices"]), {"catalog"})
        self.assertIn("/commit/" + after, payload["header"])

    def test_push_requires_the_checked_out_after_commit(self):
        with mock.patch.object(brief, "git", return_value=b"3" * 40), \
                mock.patch.object(brief, "snapshot_for_commit") as load, mock.patch("builtins.print"):
            self.assertEqual(brief.main(["--published", "1" * 40, "2" * 40]), 2)
        load.assert_not_called()

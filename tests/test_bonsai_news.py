"""Check news selection and rendering without invoking any service."""

import datetime as dt
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bonsai_news as news
sys.path.pop(0)
from test_intel_brief import kev, snapshot, wire

NOW = dt.datetime(2026, 12, 2, 12, tzinfo=dt.timezone.utc)


def article(key, published, title="A public headline", query=""):
    row = wire(key, title)
    row.update(published=published, url=f"https://radar.cloudflare.com/zero-wire/{key}{query}")
    return row


class BonsaiNewsTests(unittest.TestCase):
    def test_selects_recent_sorted_headlines_without_sending_links_or_feed_prose_to_model(self):
        rows = [
            article("older", "2026-11-10"),
            article("newest", "Tue, 01 Dec 2026 00:00:00 GMT", "Headline <b>&", "?track=1#fragment"),
            article("old", "2026-10-01"),
            article("future", "2026-12-03"),
            article("invalid", "not a date"),
        ]
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), *rows), NOW)
        self.assertEqual(packet["model"]["choices"], ["n1", "n2"])
        self.assertEqual(packet["items"]["n1"]["url"], "https://radar.cloudflare.com/zero-wire/newest")
        self.assertNotIn("https://", json.dumps(packet["model"]))
        self.assertNotIn("Untrusted feed text", json.dumps(packet["model"]))
        self.assertNotIn("CVE-2026-9001", json.dumps(packet))

    def test_escapes_headlines_and_promotes_only_known_keys(self):
        rows = [article("old", "2026-11-10", "nginx on public ingress"),
                article("new", "2026-11-30", "Headline <b>&")]
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), *rows), NOW)
        selected = news.render(packet, "n2", "42")
        self.assertIn("<b>1. nginx on public ingress</b>", selected)
        self.assertIn('href="https://radar.cloudflare.com/zero-wire/old"', selected)
        self.assertIn("<b>Why it matters:</b>", selected)
        self.assertIn("<b>Client check:</b> Ask for the running version or image digest", selected)
        self.assertIn("Headline &lt;b&gt;&amp;", selected)
        fallback = news.render(packet, "<b>fake</b>", "42")
        self.assertIn("<b>1. Headline &lt;b&gt;&amp;</b>", fallback)
        self.assertNotIn("fake", fallback)
        self.assertNotIn("Bonsai", selected + fallback)
        self.assertIn("not client findings", selected)
        self.assertIn("/actions/runs/42", fallback)

    def test_source_excerpt_is_attributed_escaped_and_not_passed_to_model(self):
        row = article("php", "2026-12-01", "phpAfterShell")
        row["summary"] = "Prioritize patching. The source reports updates for <PHP> & its supported release branches."
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), row), NOW)
        rendered = news.render(packet, "n1", "42")
        self.assertIn("<b>What was reported:</b> The source reports updates for &lt;PHP&gt; &amp;", rendered)
        self.assertIn("web pool and container", rendered)
        self.assertNotIn("release branches", json.dumps(packet["model"]))
        self.assertNotIn("Prioritize patching", rendered)

    def test_omits_incomplete_summary_and_version_at_storage_limit(self):
        self.assertEqual(news.source_context("Cloudflare reported an update but the normalized feed was cut"), "")
        truncated = "Prioritize patching. " + ("x" * 195) + " 8.6."
        self.assertEqual(len(truncated), 221)
        self.assertEqual(news.source_context(truncated[:219] + "."), "")

    def test_bounds_the_candidate_set_and_deduplicates_article_links(self):
        rows = [article(str(i), "2026-12-01") for i in range(12)]
        alias = {**rows[0], "id": "zero-wire:alias", "url": rows[0]["url"] + "?other=1"}
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), *rows, alias), NOW)
        self.assertEqual(len(packet["items"]), 6)
        self.assertEqual(len({row["url"] for row in packet["items"].values()}), 6)
        self.assertEqual(news.render(packet, "", "42").count("<b>Client check:</b>"), 3)

    def test_worst_case_escaping_keeps_message_within_limit(self):
        rows = [article(str(i), "2026-12-01", title="&" * 145) for i in range(6)]
        for row in rows:
            row["summary"] = "&" * 180 + "."
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), *rows), NOW)
        rendered = news.render(packet, "n2", "42")
        self.assertLessEqual(len(rendered.encode("utf-16-le")) // 2, 3800)
        self.assertIn("Other candidates omitted", rendered)

    def test_expired_snapshot_does_not_receive_a_model_pick(self):
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), article("stale", "2026-10-01")), NOW)
        self.assertEqual(packet["model"]["choices"], [])
        self.assertIn("No eligible articles", news.render(packet, "", "42"))

    def test_evening_uses_fixed_manila_cutoffs(self):
        end = dt.datetime(2026, 12, 2, 10, tzinfo=dt.timezone.utc)
        day = dt.timedelta(days=1)
        self.assertEqual(news.evening_window(NOW), (end - day, end))
        self.assertEqual(news.evening_window(end - dt.timedelta(seconds=1)), (end - 2 * day, end - day))

    def test_scheduled_digest_suppresses_repeats_but_includes_editorial_changes(self):
        row = kev("CVE-2026-9001")
        start, end = news.evening_window(NOW)
        unchanged = article("same", "2026-11-20")
        updated = article("updated", "2026-11-21")
        prior = snapshot(row, unchanged, updated)
        current = snapshot(row, {**unchanged, "published": "2026-12-01", "url": unchanged["url"] + "?tracking=1"},
                           {**updated, "summary": "The provider reported an update."}, article("new", "2026-12-01"))
        packet = news.reading_list(current, end, prior=prior, start=start)
        self.assertEqual([item["url"].rsplit("/", 1)[1] for item in packet["items"].values()], ["new", "updated"])
        self.assertIn("18:00 (Manila)", packet["window"])
        repeat = news.reading_list(current, end, prior=current, start=start)
        self.assertEqual(repeat["items"], {})
        self.assertIn("No new or updated", news.render(repeat, "", "42"))


if __name__ == "__main__":
    unittest.main()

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
        self.assertNotIn("Untrusted feed text", json.dumps(packet))
        self.assertNotIn("CVE-2026-9001", json.dumps(packet))

    def test_escapes_headlines_and_promotes_only_known_keys(self):
        rows = [article("old", "2026-11-10", "Older headline"),
                article("new", "2026-11-30", "Headline <b>&")]
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), *rows), NOW)
        selected = news.render(packet, "n2", "42")
        self.assertIn('★ <a href="https://radar.cloudflare.com/zero-wire/old">', selected)
        self.assertIn("Headline &lt;b&gt;&amp;", selected)
        fallback = news.render(packet, "<b>fake</b>", "42")
        self.assertIn("Latest reads by date", fallback)
        self.assertNotIn("fake", fallback)
        self.assertNotIn("Bonsai 2 27B pick", fallback)
        self.assertIn("/actions/runs/42", fallback)

    def test_bounds_the_candidate_set_and_deduplicates_article_links(self):
        rows = [article(str(i), "2026-12-01") for i in range(12)]
        alias = {**rows[0], "id": "zero-wire:alias", "url": rows[0]["url"] + "?other=1"}
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), *rows, alias), NOW)
        self.assertEqual(len(packet["items"]), 6)
        self.assertEqual(len({row["url"] for row in packet["items"].values()}), 6)
        self.assertEqual(news.render(packet, "", "42").count("•"), 3)

    def test_expired_snapshot_does_not_receive_a_model_pick(self):
        packet = news.reading_list(snapshot(kev("CVE-2026-9001"), article("stale", "2026-10-01")), NOW)
        self.assertEqual(packet["model"]["choices"], [])
        self.assertIn("No eligible articles", news.render(packet, "", "42"))


if __name__ == "__main__":
    unittest.main()

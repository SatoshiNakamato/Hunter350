"""Regression tests for complete API-visible HackerOne discovery."""
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from hunter350 import hackerone


def api_program(handle, state="public_mode", submission="open", bounty=True):
    return {
        "id": handle,
        "attributes": {
            "handle": handle,
            "name": handle.title(),
            "state": state,
            "submission_state": submission,
            "offers_bounties": bounty,
            "policy": "Program policy",
        },
    }


class HackerOneDiscoveryTests(unittest.TestCase):
    def test_inventory_keeps_closed_non_bounty_and_accessible_private_programs(self):
        rows = [
            hackerone._program(api_program("open-bounty")),
            hackerone._program(api_program("closed", submission="closed")),
            hackerone._program(api_program("no-bounty", bounty=False)),
            hackerone._program(api_program("private", state="private_mode")),
        ]
        self.assertEqual(len(rows), 4)
        eligible = {row["handle"] for row in rows if row["research_eligible"]}
        self.assertEqual(eligible, {"open-bounty", "no-bounty", "private"})

    def test_discovery_follows_more_than_ten_pages(self):
        def page_payload(url):
            page = int(parse_qs(urlsplit(url).query)["page[number]"][0])
            if page <= 12:
                return {"data": [api_program(f"program-{page}")],
                        "links": {"next": "next-page"}}
            return {"data": [], "links": {}}

        with patch.object(hackerone, "_get_json", side_effect=page_payload), \
             patch.object(hackerone.time, "sleep"):
            rows = hackerone.discover_programs(page_size=1)
        self.assertEqual(len(rows), 12)
        self.assertEqual(
            {row["handle"] for row in rows},
            {f"program-{i}" for i in range(1, 13)},
        )

    def test_explicit_page_limit_is_available_for_diagnostics(self):
        def page_payload(url):
            page = int(parse_qs(urlsplit(url).query)["page[number]"][0])
            return {"data": [api_program(f"program-{page}")],
                    "links": {"next": "next-page"}}

        with patch.object(hackerone, "_get_json", side_effect=page_payload) as fetch, \
             patch.object(hackerone.time, "sleep"):
            rows = hackerone.discover_programs(max_pages=2, page_size=1)
        self.assertEqual(len(rows), 2)
        self.assertEqual(fetch.call_count, 2)

    def test_repeated_page_fails_instead_of_claiming_complete_inventory(self):
        payload = {"data": [api_program("same")], "links": {"next": "next-page"}}
        with patch.object(hackerone, "_get_json", return_value=payload), \
             patch.object(hackerone.time, "sleep"):
            with self.assertRaises(hackerone.HackerOneError):
                hackerone.discover_programs(page_size=1)


if __name__ == "__main__":
    unittest.main()

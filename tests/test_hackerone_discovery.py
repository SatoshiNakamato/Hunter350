"""Regression tests for complete API-visible HackerOne discovery."""
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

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
    def test_personal_api_token_uses_hackerone_username_and_accepts_username_alias(self):
        with patch.dict("os.environ", {
            "HACKERONE_USERNAME": "", "HACKERONE_API_USERNAME": "researcher-handle",
            "HACKERONE_API_TOKEN": "token-value",
        }, clear=False):
            self.assertEqual(hackerone._credentials(), ("researcher-handle", "token-value"))

    def test_missing_api_username_is_reported_separately_from_missing_token(self):
        with patch.dict("os.environ", {
            "HACKERONE_USERNAME": "", "HACKERONE_API_USERNAME": "",
            "HACKERONE_API_TOKEN": "token-value",
        }, clear=False):
            with self.assertRaisesRegex(hackerone.HackerOneError, "HackerOne username"):
                hackerone._credentials()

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

    def test_configured_wickr_url_is_normalized_to_program_handle(self):
        self.assertEqual(hackerone.configured_program_handles(), ["wickr", "stripchat", "shopify"])

    def test_seeded_program_can_be_fetched_when_broad_index_fails(self):
        with (
            patch.object(hackerone, "configured_program_handles", return_value=["wickr"]),
            patch.object(hackerone, "_get_json", side_effect=[
                hackerone.HackerOneError("index unavailable"),
                {"data": api_program("wickr")},
            ]),
        ):
            rows = hackerone.discover_programs()
        self.assertEqual([row["handle"] for row in rows], ["wickr"])
        self.assertEqual(rows[0]["discovery_source"], "configured_hackerone_url")

    def test_discovery_follows_more_than_ten_pages(self):
        def page_payload(url):
            page = int(parse_qs(urlsplit(url).query)["page[number]"][0])
            if page <= 12:
                return {"data": [api_program(f"program-{page}")],
                        "links": {"next": "next-page"}}
            return {"data": [], "links": {}}

        with patch.object(hackerone, "configured_program_handles", return_value=[]), \
             patch.object(hackerone, "_get_json", side_effect=page_payload), \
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

        with patch.object(hackerone, "configured_program_handles", return_value=[]), patch.object(hackerone, "_get_json", side_effect=page_payload) as fetch, \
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

"""Tests for current public HackerOne program policy and structured scope."""
import unittest
from unittest.mock import patch

from hunter350.hackerone import (
    HackerOneError,
    fetch_program_details,
    fetch_structured_scopes,
)


def public_team(handle="sample-program"):
    return {
        "id": "team-123",
        "handle": handle,
        "name": "Sample",
        "state": "public_mode",
        "submission_state": "open",
        "policy": "Automated security testing is permitted within defined scope.",
        "offers_bounties": True,
        "currency": "USD",
    }


class HackerOnePublicProgramDetailsTests(unittest.TestCase):
    def test_fetches_current_policy_without_account_credentials(self):
        with (
            patch("hunter350.hackerone._graphql", return_value={
                "team": public_team()
            }) as graphql,
            patch.dict("os.environ", {
                "HACKERONE_USERNAME": "",
                "HACKERONE_API_USERNAME": "",
                "HACKERONE_API_TOKEN": "",
            }, clear=False),
        ):
            program = fetch_program_details("sample-program")
        graphql.assert_called_once()
        self.assertEqual(
            graphql.call_args.args[1], {"handle": "sample-program"}
        )
        self.assertEqual(
            program["policy"],
            "Automated security testing is permitted within defined scope.",
        )
        self.assertTrue(program["research_eligible"])

    def test_invalid_handle_is_rejected_before_graphql_request(self):
        with patch("hunter350.hackerone._graphql") as graphql:
            with self.assertRaises(HackerOneError):
                fetch_program_details("../other-program")
        graphql.assert_not_called()

    def test_mismatched_public_program_fails_closed(self):
        with patch("hunter350.hackerone._graphql", return_value={
            "team": public_team("different-program")
        }):
            with self.assertRaises(HackerOneError):
                fetch_program_details("sample-program")

    def test_structured_scopes_are_paginated_and_deduplicated(self):
        first = {
            "team": {"structured_scopes": {
                "nodes": [{
                    "id": "scope-1", "asset_type": "DOMAIN",
                    "asset_identifier": "example.com",
                    "eligible_for_submission": True,
                    "eligible_for_bounty": True,
                    "instruction": "", "max_severity": "high",
                }],
                "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
            }}
        }
        second = {
            "team": {"structured_scopes": {
                "nodes": [{
                    "id": "scope-1", "asset_type": "DOMAIN",
                    "asset_identifier": "example.com",
                    "eligible_for_submission": True,
                    "eligible_for_bounty": True,
                    "instruction": "", "max_severity": "high",
                }, {
                    "id": "scope-2", "asset_type": "URL",
                    "asset_identifier": "https://example.com/app",
                    "eligible_for_submission": False,
                    "eligible_for_bounty": False,
                    "instruction": "Do not test",
                    "max_severity": "none",
                }],
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            }}
        }
        with patch(
            "hunter350.hackerone._graphql", side_effect=[first, second]
        ) as graphql, patch("hunter350.hackerone.time.sleep"):
            rows = fetch_structured_scopes("sample-program")
        self.assertEqual(len(rows), 2)
        self.assertEqual(graphql.call_count, 2)
        self.assertEqual(
            rows[0]["attributes"]["reference"], "scope-1"
        )
        self.assertFalse(
            rows[1]["attributes"]["eligible_for_submission"]
        )

    def test_repeated_cursor_fails_closed(self):
        page = {
            "team": {"structured_scopes": {
                "nodes": [],
                "pageInfo": {"hasNextPage": True, "endCursor": "same"},
            }}
        }
        with patch(
            "hunter350.hackerone._graphql", side_effect=[page, page]
        ), patch("hunter350.hackerone.time.sleep"):
            with self.assertRaisesRegex(
                HackerOneError, "pagination is incomplete"
            ):
                fetch_structured_scopes("sample-program")


if __name__ == "__main__":
    unittest.main()

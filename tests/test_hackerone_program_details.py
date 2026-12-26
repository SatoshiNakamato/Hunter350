"""Tests for the anonymous HackerOne GraphQL public-program contract."""
import unittest
from contextlib import nullcontext
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from hunter350 import hackerone
from hunter350.hackerone import (
    HackerOneError,
    fetch_program_details,
    fetch_structured_scopes,
)


def public_team(handle="sample-program"):
    return {
        "handle": handle,
        "name": "Sample",
        "state": "public_mode",
        "submission_state": "open",
        "policy": "Automated security testing is permitted within defined scope.",
        "offers_bounties": True,
    }


def scope(identifier, asset_id="scope-1", eligible=True):
    return {
        "id": asset_id,
        "identifier": identifier,
        "asset_type": "URL",
        "eligible_for_submission": eligible,
        "eligible_for_bounty": eligible,
        "instruction": "",
    }


def scope_page(nodes, has_next, total):
    return {
        "team": {
            "structured_scopes_search": {
                "nodes": nodes,
                "pageInfo": {"hasNextPage": has_next, "endCursor": None},
                "total_count": total,
            }
        }
    }


class HackerOnePublicProgramDetailsTests(unittest.TestCase):
    def test_queries_only_confirmed_public_team_fields(self):
        query = hackerone.TEAM_QUERY
        for field in ("handle", "name", "state", "submission_state", "offers_bounties", "policy"):
            self.assertIn(field, query)
        for unsupported_guess in (
            "minimum_bounty_table_value", "maximum_bounty_table_value",
            "base_bounty", "scope_description", "currency",
        ):
            self.assertNotIn(unsupported_guess, query)

    def test_scope_query_uses_public_search_union_and_offset_pagination(self):
        query = hackerone.SCOPES_QUERY
        self.assertIn("structured_scopes_search", query)
        self.assertIn("... on StructuredScopeDocument", query)
        self.assertIn("identifier", query)
        self.assertNotIn("structured_scopes(first:", query)
        self.assertNotIn("asset_identifier", query)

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
        self.assertEqual(graphql.call_args.args[1], {"handle": "sample-program"})
        self.assertEqual(
            program["policy"],
            "Automated security testing is permitted within defined scope.",
        )
        self.assertTrue(program["research_eligible"])
        self.assertIsNone(program["minimum_bounty"])

    def test_public_graphql_retries_transient_502_then_succeeds(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b'{"data": {"team": {"handle": "sample-program"}}}'
        opener = MagicMock()
        opener.open.side_effect = [
            HTTPError("https://hackerone.com/graphql", 502, "Bad Gateway", {}, None),
            nullcontext(response),
        ]
        with (
            patch("hunter350.hackerone.safe_https_opener", return_value=opener),
            patch("hunter350.hackerone.time.sleep") as sleep,
        ):
            data = hackerone._graphql("query", {"handle": "sample-program"})
        self.assertEqual(data["team"]["handle"], "sample-program")
        self.assertEqual(opener.open.call_count, 2)
        sleep.assert_called_once_with(1)

    def test_public_graphql_does_not_retry_permanent_http_error(self):
        opener = MagicMock()
        opener.open.side_effect = HTTPError(
            "https://hackerone.com/graphql", 403, "Forbidden", {}, None
        )
        with (
            patch("hunter350.hackerone.safe_https_opener", return_value=opener),
            patch("hunter350.hackerone.time.sleep") as sleep,
        ):
            with self.assertRaisesRegex(HackerOneError, "HTTP 403") as caught:
                hackerone._graphql("query", {"handle": "sample-program"})
        self.assertEqual(caught.exception.diagnostic_code, "http_403")
        self.assertEqual(opener.open.call_count, 1)
        sleep.assert_not_called()


    def test_graphql_rejection_uses_safe_diagnostic_without_remote_text(self):
        with patch("hunter350.hackerone.safe_https_opener") as opener_factory:
            response = MagicMock()
            response.status = 200
            response.read.return_value = b'{"errors":[{"message":"secret response text"}]}'
            opener_factory.return_value.open.return_value = nullcontext(response)
            with self.assertRaises(HackerOneError) as caught:
                hackerone._graphql("query", {"handle": "sample-program"})
        self.assertEqual(caught.exception.diagnostic_code, "graphql_rejected")
        self.assertNotIn("secret response text", str(caught.exception))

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

    def test_structured_scopes_are_offset_paginated(self):
        first = scope_page([scope("https://example.com")], True, 2)
        second = scope_page(
            [scope("https://example.com/app", "scope-2", False)], False, 2
        )
        with patch(
            "hunter350.hackerone._graphql", side_effect=[first, second]
        ) as graphql, patch("hunter350.hackerone.time.sleep"):
            rows = fetch_structured_scopes("sample-program")
        self.assertEqual(len(rows), 2)
        self.assertEqual(graphql.call_count, 2)
        self.assertEqual(graphql.call_args_list[0].args[1]["from"], 0)
        self.assertEqual(graphql.call_args_list[1].args[1]["from"], 100)
        self.assertEqual(
            rows[0]["attributes"]["asset_identifier"], "https://example.com"
        )
        self.assertFalse(rows[1]["attributes"]["eligible_for_submission"])

    def test_identical_duplicate_scope_ids_are_deduplicated(self):
        page = scope_page(
            [scope("https://example.com"), scope("https://example.com")],
            False, 1,
        )
        with patch("hunter350.hackerone._graphql", return_value=page):
            rows = fetch_structured_scopes("sample-program")
        self.assertEqual(len(rows), 1)

    def test_conflicting_duplicate_scope_ids_fail_closed(self):
        page = scope_page(
            [scope("https://example.com"), scope("https://evil.example")],
            False, 1,
        )
        with patch("hunter350.hackerone._graphql", return_value=page):
            with self.assertRaisesRegex(HackerOneError, "conflicting duplicate"):
                fetch_structured_scopes("sample-program")

    def test_empty_page_with_more_results_fails_closed(self):
        page = scope_page([], True, 1)
        with patch("hunter350.hackerone._graphql", return_value=page):
            with self.assertRaisesRegex(HackerOneError, "made no progress"):
                fetch_structured_scopes("sample-program")

    def test_page_limit_cannot_silently_truncate_scope(self):
        page = scope_page([scope("https://example.com")], True, 2)
        with patch("hunter350.hackerone._graphql", return_value=page):
            with self.assertRaisesRegex(HackerOneError, "page limit reached"):
                fetch_structured_scopes("sample-program", max_pages=1)

    def test_missing_scope_eligibility_fails_closed(self):
        malformed = scope("https://example.com")
        malformed.pop("eligible_for_submission")
        with patch(
            "hunter350.hackerone._graphql",
            return_value=scope_page([malformed], False, 1),
        ):
            with self.assertRaisesRegex(HackerOneError, "missing required fields"):
                fetch_structured_scopes("sample-program")


if __name__ == "__main__":
    unittest.main()

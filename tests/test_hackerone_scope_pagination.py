"""Offset pagination must advance by the number of returned assets."""
import unittest
from unittest.mock import patch

from hunter350.hackerone import HackerOneError, fetch_structured_scopes


def _node(asset_id, identifier):
    return {
        "id": asset_id,
        "identifier": identifier,
        "asset_type": "URL",
        "eligible_for_bounty": True,
        "eligible_for_submission": True,
        "instruction": "",
    }


def _page(nodes, has_next, total):
    return {
        "team": {
            "structured_scopes_search": {
                "nodes": nodes,
                "pageInfo": {"hasNextPage": has_next},
                "total_count": total,
            }
        }
    }


class HackerOneScopePaginationTests(unittest.TestCase):
    def test_short_page_advances_offset_by_actual_node_count(self):
        responses = [
            _page([_node("1", "https://app.example/a"), _node("2", "https://app.example/b")], True, 3),
            _page([_node("3", "https://app.example/c")], False, 3),
        ]
        with patch("hunter350.hackerone._graphql", side_effect=responses) as graphql, \
                patch("hunter350.hackerone.time.sleep"):
            assets = fetch_structured_scopes("wickr")
        self.assertEqual(len(assets), 3)
        self.assertEqual(
            [call.args[1]["from"] for call in graphql.call_args_list],
            [0, 2],
        )

    def test_page_limit_is_bounded_and_fails_before_incomplete_return(self):
        with patch("hunter350.hackerone._graphql", return_value=_page(
            [_node("1", "https://app.example/a")], True, 2
        )):
            with self.assertRaises(HackerOneError):
                fetch_structured_scopes("wickr", max_pages=1)

    def test_total_asset_count_is_bounded(self):
        with patch("hunter350.hackerone._graphql", return_value=_page([], False, 5001)):
            with self.assertRaises(HackerOneError):
                fetch_structured_scopes("wickr")


if __name__ == "__main__":
    unittest.main()

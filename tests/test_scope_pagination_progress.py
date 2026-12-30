"""Regression tests for fair scope pagination across durable subqueues."""

import unittest

from hunter350.autonomous import MAX_SCOPE_ASSETS_PER_CYCLE, _scope_page_can_advance
from hunter350.engine import _ordered_unique_hosts


class ScopePaginationProgressTests(unittest.TestCase):
    def test_scope_discovery_uses_bounded_five_asset_pages(self):
        # Five sequential assets shorten a 1,625-target inventory from 1,625
        # worker cycles to about 325 without adding concurrent network work.
        self.assertEqual(MAX_SCOPE_ASSETS_PER_CYCLE, 5)

    def test_new_wildcard_hosts_do_not_reorder_saved_pagination_slots(self):
        saved = _ordered_unique_hosts([
            "api.example.com", "www.example.com", "files.example.com",
        ])
        next_page = _ordered_unique_hosts([
            *saved, "0-admin.example.com", "cdn.example.com", "www.example.com",
        ])
        self.assertEqual(next_page[:len(saved)], saved)
        self.assertEqual(next_page[len(saved):], [
            "0-admin.example.com", "cdn.example.com",
        ])

    def test_scope_page_advances_when_asset_page_is_complete(self):
        # Long-running wordlists, validation, AI, browser and chain queues have
        # independent persisted cursors and must not pin the top-level asset page.
        self.assertTrue(_scope_page_can_advance({"page_complete": True}))

    def test_incomplete_asset_page_does_not_advance(self):
        self.assertFalse(_scope_page_can_advance({"page_complete": False}))
        self.assertFalse(_scope_page_can_advance({}))


if __name__ == "__main__":
    unittest.main()

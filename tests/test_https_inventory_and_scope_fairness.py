"""Regression tests for fair scope pagination across durable subqueues."""

import unittest

from hunter350.autonomous import _scope_page_can_advance


class ScopePaginationProgressTests(unittest.TestCase):
    def test_scope_page_advances_when_asset_page_is_complete(self):
        # Long-running wordlists, validation, AI, browser and chain queues have
        # independent persisted cursors and must not pin the top-level asset page.
        self.assertTrue(_scope_page_can_advance({"page_complete": True}))

    def test_incomplete_asset_page_does_not_advance(self):
        self.assertFalse(_scope_page_can_advance({"page_complete": False}))
        self.assertFalse(_scope_page_can_advance({}))


if __name__ == "__main__":
    unittest.main()

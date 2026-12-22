"""Regression tests for safe worker exception diagnostics."""
from __future__ import annotations

import unittest

from hunter350.worker import _safe_exception_detail


class SafeExceptionDetailTests(unittest.TestCase):
    def test_keyerror_reports_safe_identifier(self):
        self.assertEqual(_safe_exception_detail(KeyError("scope_digest")), "missing_key=scope_digest")

    def test_keyerror_does_not_log_arbitrary_or_long_values(self):
        self.assertEqual(_safe_exception_detail(KeyError("secret value")), "missing_key_type=str")
        self.assertEqual(_safe_exception_detail(KeyError("x" * 200)), "missing_key_type=str")

    def test_other_exceptions_have_no_detail(self):
        self.assertEqual(_safe_exception_detail(RuntimeError("failure")), "")


if __name__ == "__main__":
    unittest.main()

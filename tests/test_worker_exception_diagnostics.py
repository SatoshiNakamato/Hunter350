"""Regression tests for safe worker exception diagnostics."""
from __future__ import annotations

import unittest

from hunter350.hackerone import HackerOneError
from hunter350.worker import _discovery_backoff, _safe_exception_detail


class SafeExceptionDetailTests(unittest.TestCase):
    def test_keyerror_reports_safe_identifier(self):
        self.assertEqual(_safe_exception_detail(KeyError("scope_digest")), "missing_key=scope_digest")

    def test_keyerror_does_not_log_arbitrary_or_long_values(self):
        self.assertEqual(_safe_exception_detail(KeyError("secret value")), "missing_key_type=str")
        self.assertEqual(_safe_exception_detail(KeyError("x" * 200)), "missing_key_type=str")

    def test_research_memory_error_reports_bounded_snapshot_diagnostics(self):
        from hunter350.research_memory import MemoryError as ResearchMemoryError

        error = ResearchMemoryError(
            "Research memory recovery failed; primary=research.json[size=9000000; "
            "reason=size_limit]; backup=research.json.bak[size=9100000; reason=size_limit]"
        )
        detail = _safe_exception_detail(error)
        self.assertIn("research.json[size=9000000", detail)
        self.assertIn("reason=size_limit", detail)
        self.assertLessEqual(len(detail), 500)

    def test_hackerone_error_exposes_only_safe_diagnostic_code(self):
        error = HackerOneError(
            "remote response contained secret data", diagnostic_code="http_429"
        )
        self.assertEqual(_safe_exception_detail(error), "diagnostic=http_429")

    def test_hackerone_all_seed_error_logs_only_safe_failure_labels(self):
        error = HackerOneError(
            "remote response contains private data",
            diagnostic_code="all_programs_unavailable",
            diagnostic_detail="wickr[http_403]",
        )
        self.assertEqual(
            _safe_exception_detail(error),
            "diagnostic=all_programs_unavailable; failed_seeds=wickr[http_403]",
        )

    def test_hackerone_error_rejects_untrusted_diagnostic_text(self):
        error = HackerOneError(
            "remote response contained secret data", diagnostic_code="token=secret"
        )
        self.assertEqual(
            _safe_exception_detail(error), "diagnostic=public_lookup_failed"
        )

    def test_discovery_backoff_is_bounded_and_exponential(self):
        self.assertEqual(_discovery_backoff(0), 60)
        self.assertEqual(_discovery_backoff(60), 120)
        self.assertEqual(_discovery_backoff(120), 240)

    def test_discovery_backoff_respects_safe_maximum(self):
        from unittest.mock import patch

        with patch.dict("os.environ", {
            "HUNTER350_DISCOVERY_MAX_BACKOFF_SECONDS": "120"
        }):
            self.assertEqual(_discovery_backoff(120), 120)

    def test_other_exceptions_have_no_detail(self):
        self.assertEqual(_safe_exception_detail(RuntimeError("failure with secret")), "")


if __name__ == "__main__":
    unittest.main()

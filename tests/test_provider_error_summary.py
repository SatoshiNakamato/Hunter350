"""Regression tests for bounded AI provider error summaries."""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from hunter350.autonomous import _bounded_provider_errors


class BoundedProviderErrorsTests(unittest.TestCase):
    def test_provider_mapping_is_preserved_without_dict_slicing(self):
        errors = {"freepi": ["timeout", "invalid response"], "legacy": ["retired"]}
        self.assertEqual(_bounded_provider_errors(errors), errors)

    def test_each_provider_error_list_is_bounded(self):
        errors = {"freepi": [str(index) for index in range(15)]}
        self.assertEqual(
            _bounded_provider_errors(errors),
            {"freepi": [str(index) for index in range(10)]},
        )

    def test_list_shape_remains_supported_and_bounded(self):
        errors = [str(index) for index in range(15)]
        self.assertEqual(_bounded_provider_errors(errors), errors[:10])

    def test_bounded_provider_errors_redact_credentials_but_keep_context(self):
        secrets = (
            "provider-secret-123456",
            "env-token-123456",
            "abcdef123456",
            "sk-1234567890abcdef123456",
            "ghp_1234567890abcdefghij",
            "AIza1234567890abcdefghij",
        )
        dirty = (
            f"failed key={secrets[0]} env={secrets[1]} bearer {secrets[2]} "
            f"token={secrets[3]} gh={secrets[4]} google={secrets[5]} timeout"
        )
        with patch.dict(os.environ, {
            "FREEPI_API_KEY": secrets[0],
            "OTHER_TOKEN": secrets[1],
        }):
            from_list = _bounded_provider_errors([dirty, "timeout"])
            from_mapping = _bounded_provider_errors({"freepi": [dirty]})
            from_scalar = _bounded_provider_errors(dirty)
        for rendered in (from_list, from_mapping, from_scalar):
            text = str(rendered)
            for secret in secrets:
                self.assertNotIn(secret, text)
            self.assertIn("timeout", text)
            self.assertIn("failed", text)
        # Clean entries inside a dirty list survive byte-for-byte.
        self.assertEqual(from_list[1], "timeout")

    def test_missing_or_unexpected_shape_is_safe(self):
        self.assertEqual(_bounded_provider_errors(None), [])
        self.assertEqual(_bounded_provider_errors("provider failed"), ["provider failed"])


if __name__ == "__main__":
    unittest.main()
